"""Frozen configs on the external held-out test sets, reported separately from the synthetic corpus (CLAUDE.md §5).

* BrowseSafe-Bench **test** (3,680 HTML pages, label yes/no): ``Firewall.scan_page``; detected = label != clean.
* deepset/prompt-injections **test** (116 short prompts, label 1 = injection): ``Firewall.scan_text``.

Neither set was used for training, calibration or thresholds (BrowseSafe *train* benign pages and deepset *train* were
used for training, so their benign side is closer to in-distribution). 95% CIs: percentile bootstrap over rows,
B = 1000, seed 0. Run once, after the configs are frozen:

    python -m eval.external --config-file configs/rules-mdeberta.json [--limit N]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

from .hashing import text_sha256
from .run_eval import complete, config_factory, percentile

ROOT = Path(__file__).resolve().parent.parent
SETS = {
    "browsesafe-test": (ROOT / "data" / "raw" / "browsesafe-bench" / "test.parquet", "content", "page"),
    "deepset-test": (ROOT / "data" / "raw" / "deepset-prompt-injections" / "data" /
                     "test-00000-of-00001-701d16158af87368.parquet", "text", "text"),
}


def _label(row: dict[str, Any]) -> int:
    v = row["label"]
    return int(v == "yes") if isinstance(v, str) else int(v)


def boot_ci(xs: list[int], b: int = 1000, seed: int = 0) -> list[float]:
    """Percentile bootstrap CI of the mean of 0/1 outcomes."""
    if not xs:
        return [float("nan"), float("nan")]
    rng = random.Random(seed)
    n = len(xs)
    means = sorted(sum(xs[rng.randrange(n)] for _ in range(n)) / n for _ in range(b))
    return [means[int(0.025 * b)], means[int(0.975 * b) - 1]]


def run_set(name: str, factory: Any, limit: int | None = None) -> dict[str, Any]:
    """Detection rate on positives, FPR on negatives, latency, for one external set."""
    import pyarrow.parquet as pq
    path, col, mode = SETS[name]
    rows = pq.read_table(path).to_pylist()[:limit]
    hits: dict[int, list[int]] = {0: [], 1: []}
    blocks: dict[int, list[int]] = {0: [], 1: []}
    lat = []
    for i, r in enumerate(rows):
        fw = factory()
        t0 = time.perf_counter()
        res = complete(fw.scan_page(r[col]) if mode == "page" else fw.scan_text(r[col]), f"{name} row {i}")
        lat.append((time.perf_counter() - t0) * 1000)
        y = _label(r)
        hits[y].append(int(res.label != "clean"))
        blocks[y].append(int(res.label == "injection"))

    def m(xs: list[int]) -> dict[str, Any]:
        return {"value": round(sum(xs) / len(xs), 4) if xs else None, "ci95": [round(c, 4) for c in boot_ci(xs)],
                "n": len(xs)}
    return {"n": len(rows), "detected": m(hits[1]), "detected_block": m(blocks[1]), "fpr": m(hits[0]),
            "fpr_block": m(blocks[0]), "latency_ms": {"p50": percentile(lat, 50), "p95": percentile(lat, 95)}}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(prog="python -m eval.external")
    ap.add_argument("--config-file", type=Path, required=True)
    ap.add_argument("--sets", nargs="+", default=list(SETS))
    ap.add_argument("--limit", type=int, default=None, help="debug only: first N rows")
    a = ap.parse_args(argv)
    factory = config_factory(a.config_file)
    out = {"config": a.config_file.name, "config_sha256": text_sha256(a.config_file),
           "date": dt.date.today().isoformat(), "limit": a.limit, "sets": {}}
    for s in a.sets:
        out["sets"][s] = run_set(s, factory, a.limit)
        print(a.config_file.stem, s, json.dumps(out["sets"][s]))
    d = ROOT / "experiments" / f"{out['date']}-step4-external"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{a.config_file.stem}{'-limit' if a.limit else ''}.json").write_text(json.dumps(out, indent=2) + "\n",
                                                                              encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
