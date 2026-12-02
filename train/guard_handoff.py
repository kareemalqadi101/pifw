"""Finish one guard test run on a second machine (Kaggle) while the first (the laptop) keeps going.

The laptop's ``guard_eval --test`` run works through the BrowseSafe test pages from the front. ``prepare`` records
which pages it has finished and, for every other page, the SHA-256 of the exact prompts the guard will see. On
Kaggle, ``run`` works through those pages from the **end** backward, one shard per GPU, and evaluates a page only if
its prompts hash the same there: CPython's ``html.parser`` differs across versions on pages that end mid-markup (see
``guard_data.parser_sensitive``), so a mismatch is skipped and left to the laptop. Each shard then re-runs its part of
a fixed random sample of pages the laptop had already finished (``agreement``), to measure how often the two
backends (llama.cpp Vulkan on the laptop, CUDA on Kaggle) give a different verdict for the same prompts.

Merge rule, fixed before any Kaggle result was seen: a page's verdict is the laptop's if the laptop finished it, else
Kaggle's. Rows of the same page from both machines are reported as agreement, never counted twice. Pages that
neither machine finished are run on the laptop (``merge --url``) before any metric is computed.

    python -m train.guard_handoff prepare --run RUN                                  # laptop -> RUN/handoff.json
    python -m train.guard_handoff run --run RUN --out OUT --url URL --shard 0/2      # Kaggle, one per GPU
    python -m train.guard_handoff merge --run RUN --kaggle OUT [--url URL]           # laptop -> RUN/merged.jsonl
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

from . import guard_eval as E
from .data import SEED

SOURCE = "browsesafe-test"
AGREEMENT = 100


def key(r: dict[str, Any]) -> str:
    """``source|id``, the page key of ``pages.jsonl``."""
    return f"{r['source']}|{r['id']}"


def read_rows(path: Path) -> list[dict[str, Any]]:
    """Rows of a ``pages.jsonl``; a last line without its newline (still being written) is ignored."""
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")[:-1]                         # the piece after the last newline is incomplete or empty
    return [json.loads(line) for line in lines if line.strip()]


def write_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    """Write rows as JSON lines (LF)."""
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8", newline="\n")


def prompt_sha256(msgs: list[str]) -> str:
    """Hash of the exact messages the guard sees for one page."""
    return hashlib.sha256(json.dumps(msgs, ensure_ascii=False).encode("utf-8")).hexdigest()


def page_index(k: str) -> int:
    """``browsesafe-test|browsesafe-test:17`` -> 17."""
    return int(k.rsplit(":", 1)[1])


def prepare(run: Path, fmt: str, n_agreement: int = AGREEMENT) -> dict[str, Any]:
    """Snapshot the laptop run: the BrowseSafe test pages it finished, and prompt hashes for the rest plus a sample."""
    done = {key(r) for r in read_rows(run / "pages.jsonl")}
    ps = E.test_pages((SOURCE,))
    finished = sorted((key(p) for p in ps if key(p) in done), key=page_index)
    sample = set(random.Random(f"{SEED}:handoff-agreement").sample(finished, min(n_agreement, len(finished))))
    todo, agree = {}, {}
    for p in ps:
        k = key(p)
        if k not in done or k in sample:
            (agree if k in done else todo)[k] = prompt_sha256(E.prompts(p["html"], p["url"], fmt, p["kind"]))
    h = {"created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "run": run.name, "format": fmt,
         "source": SOURCE, "pages": len(ps), "laptop_finished": len(finished), "python": sys.version.split()[0],
         "todo": todo, "agreement": agree}
    (run / "handoff.json").write_text(json.dumps(h, indent=1) + "\n", encoding="utf-8", newline="\n")
    return h


def shard_keys(keys: list[str], shard: tuple[int, int]) -> list[str]:
    """Highest page index first, every N-th from position K, so all shards move back from the end together."""
    k, n = shard
    return [x for i, x in enumerate(sorted(keys, key=page_index, reverse=True)) if i % n == k]


def run_shard(run: Path, out: Path, url: str, shard: tuple[int, int], model: str) -> dict[str, int]:
    """Evaluate this shard's remaining pages, then its agreement pages; skip any page whose prompts hash differently."""
    h = json.loads((run / "handoff.json").read_text(encoding="utf-8"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps({"model": model, "server": url, "shard": list(shard),
                                                 "format": h["format"], "handoff_created": h["created"],
                                                 "python": sys.version.split()[0]}, indent=2) + "\n",
                                     encoding="utf-8", newline="\n")
    pages = {key(p): p for p in E.test_pages((SOURCE,))}
    counts = {"pages": 0, "agreement": 0, "mismatch": 0}
    for name, want in (("pages", h["todo"]), ("agreement", h["agreement"])):
        path = out / f"{name}.jsonl"
        done = {key(r) for r in read_rows(path)}
        with open(path, "a", encoding="utf-8", newline="\n") as f, \
                open(out / "mismatch.jsonl", "a", encoding="utf-8", newline="\n") as bad:
            for k in shard_keys(list(want), shard):
                if k in done:
                    continue
                p, t0 = pages[k], time.perf_counter()
                msgs = E.prompts(p["html"], p["url"], h["format"], p["kind"])
                if prompt_sha256(msgs) != want[k]:
                    bad.write(json.dumps({"key": k, "set": name, "expected": want[k], "got": prompt_sha256(msgs)}) + "\n")
                    bad.flush()
                    counts["mismatch"] += 1
                    continue
                r = {x: p[x] for x in ("source", "id", "label", "lang")} | E.scan_prompts(url, msgs, t0)
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
                f.flush()
                counts[name] += 1
    return counts


def merge(run: Path, kaggle: list[Path], url: str | None = None) -> dict[str, Any]:
    """Apply the merge rule; write ``merged.jsonl``, ``metrics.json`` and ``agreement.json`` into ``run``."""
    h = json.loads((run / "handoff.json").read_text(encoding="utf-8"))
    laptop = {key(r): r for r in read_rows(run / "pages.jsonl")}
    remote: dict[str, dict[str, Any]] = {}
    for d in kaggle:
        for path in sorted(d.glob("**/*.jsonl")):
            if path.name in ("pages.jsonl", "agreement.jsonl"):
                remote.update({key(r): r for r in read_rows(path)})
    ps = E.test_pages(E.TEST_SOURCES)
    missing = [p for p in ps if key(p) not in laptop and key(p) not in remote]
    if missing and url is None:
        raise SystemExit(f"{len(missing)} test pages have no result: pass --url to run them on this machine")
    if missing:
        with open(run / "pages.jsonl", "a", encoding="utf-8", newline="\n") as f:
            for p in missing:
                r = {x: p[x] for x in ("source", "id", "label", "lang")} | E.scan_page(
                    url, p["html"], p["url"], h["format"], p["kind"])
                laptop[key(p)] = r
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
                f.flush()
    rows = [(laptop[key(p)] | {"backend": "laptop"}) if key(p) in laptop else (remote[key(p)] | {"backend": "kaggle"})
            for p in ps]
    write_rows(run / "merged.jsonl", rows)
    m = E.summarize(rows) | {"by_backend": {b: E.summarize([r for r in rows if r["backend"] == b])
                                            for b in ("laptop", "kaggle")}}
    (run / "metrics.json").write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8", newline="\n")
    both = sorted(set(laptop) & set(remote), key=page_index)
    diff = [{"key": k, "label": laptop[k]["label"], "laptop": laptop[k]["flagged"], "kaggle": remote[k]["flagged"]}
            for k in both if laptop[k]["flagged"] != remote[k]["flagged"]]
    agree = {"pages_on_both": len(both), "same_verdict": len(both) - len(diff), "different": diff,
             "kaggle_pages_counted": sum(r["backend"] == "kaggle" for r in rows), "ran_here_after_merge": len(missing)}
    (run / "agreement.json").write_text(json.dumps(agree, indent=1) + "\n", encoding="utf-8", newline="\n")
    return {"metrics": m["all"], "agreement": {k: v for k, v in agree.items() if k != "different"}}


def main(argv: list[str] | None = None) -> int:
    """CLI: ``prepare``, ``run`` or ``merge``."""
    ap = argparse.ArgumentParser(prog="python -m train.guard_handoff")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--format", choices=("v1", "v2"), default="v2")
    p.add_argument("--agreement", type=int, default=AGREEMENT)
    r = sub.add_parser("run")
    r.add_argument("--run", type=Path, required=True)
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--url", default="http://127.0.0.1:8081")
    r.add_argument("--shard", default="0/1", help="K/N: this process's share of the pages")
    r.add_argument("--model", default="local", help="recorded in config.json")
    g = sub.add_parser("merge")
    g.add_argument("--run", type=Path, required=True)
    g.add_argument("--kaggle", type=Path, nargs="+", required=True)
    g.add_argument("--url", default=None, help="run pages no machine finished on this server first")
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        h = prepare(a.run, a.format, a.agreement)
        print(json.dumps({k: (len(v) if isinstance(v, dict) else v) for k, v in h.items()}))
    elif a.cmd == "run":
        k, _, n = a.shard.partition("/")
        if not (k.isdigit() and n.isdigit() and int(k) < int(n)):
            ap.error("--shard must be K/N with 0 <= K < N")
        print(json.dumps(run_shard(a.run, a.out, a.url, (int(k), int(n)), a.model)))
    else:
        print(json.dumps(merge(a.run, a.kaggle, a.url)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
