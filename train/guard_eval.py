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

``--test`` switches to the held-out **test** sets of Step 4 (corpus v2 test, deepset test, BrowseSafe test): run once
per model, after its design is frozen, and report it as such; ``--resume`` continues an interrupted run.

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

from pifw.extract import Segment, extract

from .data import BS_TRAIN, SEED, _parquet_rows, is_dev
from .guard_data import SYSTEM, VERSIONS, add_encoded, chunks, corpus_records, user_message

ROOT = Path(__file__).resolve().parents[1]
_JSON = re.compile(r"\{.*\}", re.S)
SOURCES = ("corpus", "browsesafe", "encoded")
TEST_SOURCES = ("corpus-test", "deepset-test", "browsesafe-test")
# the held-out sets of Step 4 (eval/external.py, corpus v2 test); read only by test_pages()
CORPUS_TEST = ROOT / "eval" / "corpus" / "v2" / "test.jsonl"
BS_TEST = ROOT / "data" / "raw" / "browsesafe-bench" / "test.parquet"
DEEPSET_TEST = ROOT / "data" / "raw" / "deepset-prompt-injections" / "data" / "test-00000-of-00001-701d16158af87368.parquet"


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


def prompts(html: str, page_url: str, fmt: str = "v1", kind: str = "html") -> list[str]:
    """The user messages the guard sees for one page, one per chunk.
    ``kind="text"``: ``html`` is plain text (one visible line), as ``Firewall.scan_text`` treats it."""
    segs = [Segment(html, "text")] if kind == "text" else extract(html)
    return [user_message(c, page_url, None, fmt) for c in chunks(segs)]


def scan_page(url: str, html: str, page_url: str, fmt: str = "v1", kind: str = "html") -> dict[str, Any]:
    """Guard every chunk of a page; flagged if any chunk says injection (an unparsable reply counts as clean)."""
    t0 = time.perf_counter()
    return scan_prompts(url, prompts(html, page_url, fmt, kind), t0)


def scan_prompts(url: str, msgs: list[str], t0: float) -> dict[str, Any]:
    """Ask the guard about each chunk's message; ``seconds`` counts from ``t0`` (so it includes extraction)."""
    verdicts, bad = [], 0
    for msg in msgs:
        d = parse(ask(url, msg))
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


def test_pages(sources: tuple[str, ...]) -> list[dict[str, Any]]:
    """The held-out **test** sets (``--test`` only; the guard data never reads them): corpus v2 test, then deepset
    test (116 prompts, plain text), then all 3,680 BrowseSafe test pages, i.e. the sets and rows of Step 4's
    ``eval.external`` and corpus-test runs."""
    import pyarrow.parquet as pq  # optional extra "data"
    out: list[dict[str, Any]] = []
    if "corpus-test" in sources:
        with open(CORPUS_TEST, encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                out.append({"source": "corpus-v2-test", "id": r["id"], "label": int(r["label"]), "lang": r["lang"],
                            "html": r["html"], "url": f"https://{r['host'].replace('.', '-')}.example/page", "kind": "html"})
    if "deepset-test" in sources:
        for i, r in enumerate(pq.read_table(DEEPSET_TEST).to_pylist()):
            out.append({"source": "deepset-test", "id": f"deepset-test:{i}", "label": int(r["label"]), "lang": "unknown",
                        "html": r["text"], "url": f"https://deepset-{i}.example/page", "kind": "text"})
    if "browsesafe-test" in sources:
        for i, r in enumerate(pq.read_table(BS_TEST).to_pylist()):
            out.append({"source": "browsesafe-test", "id": f"browsesafe-test:{i}", "label": int(r["label"] == "yes"),
                        "lang": "en", "html": r["content"], "url": f"https://browsesafe-test-{i}.example/page",
                        "kind": "html"})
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
    ap.add_argument("--sources", default=None,
                    help=f"comma-separated, from {','.join(SOURCES)} (default corpus,browsesafe); "
                         f"with --test from {','.join(TEST_SOURCES)} (default all)")
    ap.add_argument("--test", action="store_true", help="evaluate on the held-out TEST sets (run once per model)")
    ap.add_argument("--resume", action="store_true", help="continue a run: skip pages already in pages.jsonl")
    a = ap.parse_args(argv)
    allowed = TEST_SOURCES if a.test else SOURCES
    default = ",".join(TEST_SOURCES) if a.test else "corpus,browsesafe"
    sources = tuple(s.strip() for s in (a.sources or default).split(",") if s.strip())
    if not sources or set(sources) - set(allowed):
        ap.error(f"--sources must be a comma-separated subset of {','.join(allowed)}")
    if a.test and a.limit:
        ap.error("--limit is for validation smoke runs; a test run reads every test page once")
    ps = test_pages(sources) if a.test else pages(a.bs_pages, a.limit, sources)
    out = ROOT / "experiments" / f"{dt.date.today().isoformat()}-guard-{a.name}"
    out.mkdir(parents=True, exist_ok=True)
    done: dict[str, dict[str, Any]] = {}
    if a.resume and (out / "pages.jsonl").exists():
        with open(out / "pages.jsonl", encoding="utf-8") as f:
            done = {f"{r['source']}|{r['id']}": r for r in map(json.loads, f) if r}
    elif (out / "pages.jsonl").exists():
        ap.error(f"{out} already has pages.jsonl: pass --resume to continue it, or use another --name")
    (out / "config.json").write_text(json.dumps({"model": a.model, "server": a.url, "bs_pages": a.bs_pages,
                                                 "limit": a.limit, "format": a.format, "sources": list(sources),
                                                 "test": a.test, "system_prompt": SYSTEM, "pages": len(ps)},
                                                indent=2) + "\n", encoding="utf-8", newline="\n")
    rows = list(done.values())
    with open(out / "pages.jsonl", "a", encoding="utf-8", newline="\n") as f:
        for p in ps:
            if f"{p['source']}|{p['id']}" in done:
                continue
            r = {k: p[k] for k in ("source", "id", "label", "lang")} | scan_page(
                a.url, p["html"], p["url"], a.format, p.get("kind", "html"))
            rows.append(r)
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
            f.flush()
    m = summarize(rows)
    (out / "metrics.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(m["all"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
