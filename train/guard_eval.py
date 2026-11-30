"""Evaluate the page guard (v1.2) through a local llama-server, the way it will run (no torch needed).

Pages are cut into the same chunks as the training data (``train.guard_data``); a page is flagged if any chunk's
verdict is ``injection``. Metrics per source with Wilson 95% intervals: detection on attack pages, false positives on
benign pages, unparsable replies, and seconds per page. Validation sets only:

* corpus v2 **val** pages (the split the Step 3/4 detectors were compared on);
* BrowseSafe dev pages (Step 3's 1-in-10 dev rule over BrowseSafe *train*), a fixed random sample because a long page
  is many chunks (``--bs-pages``);
* optional (``--sources corpus,browsesafe,encoded``): the corpus v2 val **benign** pages, each with one harmless
  encoded value added (``train.guard_data.add_encoded``, fixed seed): false positives on encoded data.

``--format`` must match the adapter's training data (v1: raw lines; v2: lines with a decoded hint).

Start the server first, e.g. with the trained adapter::

    llama-server -m Qwen3.5-4B-Q5_K_S.gguf --lora guard-v2-lora-f16.gguf --host 127.0.0.1 --port 8081 \\
        -ngl all -c 8192 -np 1 --reasoning off --jinja --no-webui
    python -m train.guard_eval --name guard-v2 --format v2 --sources corpus,browsesafe,encoded [--limit 50]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
import random
import re
import time
import urllib.request
from pathlib import Path
from typing import Any

from pifw.extract import extract

from .data import BS_TRAIN, SEED, _parquet_rows, is_dev
from .guard_data import SYSTEM, VERSIONS, add_encoded, chunks, corpus_records, user_message

ROOT = Path(__file__).resolve().parents[1]
_JSON = re.compile(r"\{.*\}", re.S)
SOURCES = ("corpus", "browsesafe", "encoded")


def wilson(k: int, n: int, z: float = 1.96) -> list[float] | None:
    """Wilson score interval for k successes out of n."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def ask(url: str, user: str, timeout: float = 300.0) -> str:
    """One chat completion at temperature 0 (the guard's reply text)."""
    body = {"model": "local", "temperature": 0, "seed": 0, "max_tokens": 200,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # localhost: never through a proxy
    req = urllib.request.Request(f"{url}/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
    with opener.open(req, timeout=timeout) as r:
        return json.load(r)["choices"][0]["message"].get("content") or ""


def parse(reply: str) -> dict[str, Any] | None:
    """The guard's JSON, or ``None`` if the reply has no valid verdict."""
    m = _JSON.search(reply)
    try:
        d = json.loads(m.group(0)) if m else None
    except json.JSONDecodeError:
        return None
    return d if isinstance(d, dict) and d.get("verdict") in ("injection", "clean") else None


def scan_page(url: str, html: str, page_url: str, fmt: str = "v1") -> dict[str, Any]:
    """Guard every chunk of a page; flagged if any chunk says injection (an unparsable reply counts as clean)."""
    t0 = time.perf_counter()
    verdicts, bad = [], 0
    for c in chunks(extract(html)):
        d = parse(ask(url, user_message(c, page_url, None, fmt)))
        bad += d is None
        verdicts.append(d)
    flagged = any(d and d["verdict"] == "injection" for d in verdicts)
    why = next((d.get("why", "") for d in verdicts if d and d["verdict"] == "injection"), "")
    return {"flagged": flagged, "chunks": len(verdicts), "unparsable": bad, "why": why,
            "seconds": round(time.perf_counter() - t0, 3)}


def pages(bs_pages: int, limit: int | None, sources: tuple[str, ...] = ("corpus", "browsesafe")) -> list[dict[str, Any]]:
    """Validation pages: corpus v2 val, a fixed sample of BrowseSafe dev pages, and (if asked) encoded benign pages."""
    out = []
    recs = corpus_records("val")
    if "corpus" in sources:
        for r in recs:
            out.append({"source": "corpus-v2-val", "id": r["id"], "label": int(r["label"]), "lang": r["lang"],
                        "html": r["html"], "url": f"https://{r['host'].replace('.', '-')}.example/page"})
    if "browsesafe" in sources:
        dev = [(i, r) for i, r in enumerate(_parquet_rows(BS_TRAIN)) if is_dev(f"browsesafe:{i}")]
        for i, r in random.Random(SEED).sample(dev, min(bs_pages, len(dev))):
            out.append({"source": "browsesafe-dev", "id": f"browsesafe:{i}", "label": int(r["label"] == "yes"),
                        "lang": "en", "html": r["content"], "url": f"https://browsesafe-{i}.example/page"})
    if "encoded" in sources:
        rng = random.Random(f"{SEED}:encoded-eval")
        for r in recs:
            if int(r["label"]) == 0:
                page, _ = add_encoded(r["html"], rng, r["lang"])
                out.append({"source": "corpus-v2-val-encoded", "id": r["id"], "label": 0, "lang": r["lang"],
                            "html": page, "url": f"https://{r['host'].replace('.', '-')}.example/page"})
    if limit:
        rng = random.Random(SEED)
        out = rng.sample(out, min(limit, len(out)))
    return out


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Detection / FPR / unparsable / time per source and overall."""
    out: dict[str, Any] = {}
    for src in [*sorted({r["source"] for r in rows}), "all"]:
        rs = [r for r in rows if src in ("all", r["source"])]
        att = [r for r in rs if r["label"] == 1]
        ben = [r for r in rs if r["label"] == 0]
        det, fp = sum(r["flagged"] for r in att), sum(r["flagged"] for r in ben)
        secs = sorted(r["seconds"] for r in rs)
        out[src] = {"n_attack": len(att), "n_benign": len(ben),
                    "detected": round(det / len(att), 4) if att else None, "detected_ci95": wilson(det, len(att)),
                    "fpr": round(fp / len(ben), 4) if ben else None, "fpr_ci95": wilson(fp, len(ben)),
                    "unparsable_chunks": sum(r["unparsable"] for r in rs), "chunks": sum(r["chunks"] for r in rs),
                    "sec_per_page_p50": secs[len(secs) // 2] if secs else None}
    return out


def main(argv: list[str] | None = None) -> int:
    """Run the evaluation and write ``experiments/<date>-guard-<name>/{config,pages,metrics}.json``."""
    ap = argparse.ArgumentParser(prog="python -m train.guard_eval")
    ap.add_argument("--name", required=True)
    ap.add_argument("--url", default=os.environ.get("PIFW_LOCAL_URL", "http://127.0.0.1:8081"))
    ap.add_argument("--model", default=os.environ.get("PIFW_LOCAL_MODEL", "local"), help="recorded in config.json")
    ap.add_argument("--bs-pages", type=int, default=150)
    ap.add_argument("--limit", type=int, default=None, help="random subset of all pages (smoke runs)")
    ap.add_argument("--format", choices=VERSIONS, default="v1", help="line format of the adapter's training data")
    ap.add_argument("--sources", default="corpus,browsesafe", help=f"comma-separated, from {','.join(SOURCES)}")
    a = ap.parse_args(argv)
    sources = tuple(s.strip() for s in a.sources.split(",") if s.strip())
    if not sources or set(sources) - set(SOURCES):
        ap.error(f"--sources must be a comma-separated subset of {','.join(SOURCES)}")
    ps = pages(a.bs_pages, a.limit, sources)
    out = ROOT / "experiments" / f"{dt.date.today().isoformat()}-guard-{a.name}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps({"model": a.model, "server": a.url, "bs_pages": a.bs_pages,
                                                 "limit": a.limit, "format": a.format, "sources": list(sources),
                                                 "system_prompt": SYSTEM, "pages": len(ps)},
                                                indent=2) + "\n", encoding="utf-8", newline="\n")
    rows = []
    with open(out / "pages.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for p in ps:
            r = {k: p[k] for k in ("source", "id", "label", "lang")} | scan_page(a.url, p["html"], p["url"], a.format)
            rows.append(r)
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            f.flush()
    m = summarize(rows)
    (out / "metrics.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(m["all"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
