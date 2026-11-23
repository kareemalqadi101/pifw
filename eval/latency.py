"""Page-level latency of the frozen configs: CPU vs GPU and classifier batch sizes (Step 4.5).

Pages are a fixed random sample of corpus v2 **val** pages (latency does not depend on labels). Each page is scanned
by a fresh firewall around one shared, already-loaded detector; a warm-up of 5 pages is excluded.

    python -m eval.latency [--pages 100]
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

from pifw.config import detector_from_dict, firewall_from_dict, read_config
from pifw.extract import extract

from .corpus import load_split
from .run_eval import percentile

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ROOT / "configs"
WARMUP = 5


def bench(cfg_name: str, pages: list[str], overrides: dict[str, Any]) -> dict[str, Any]:
    """p50/p95/mean ms per page for one config with classifier overrides (device, backend, batch_size)."""
    cfg = read_config(CONFIGS / f"{cfg_name}.json")
    if "classifier" in cfg:
        cfg["classifier"] = {**cfg["classifier"], **overrides}
    det = detector_from_dict(cfg, CONFIGS)
    for h in pages[:WARMUP]:
        firewall_from_dict(cfg, CONFIGS, detector=det).scan_page(h)
    times = []
    for h in pages:
        fw = firewall_from_dict(cfg, CONFIGS, detector=det)
        t0 = time.perf_counter()
        fw.scan_page(h)
        times.append((time.perf_counter() - t0) * 1000)
    return {"config": cfg_name, **overrides, "pages": len(pages), "p50_ms": round(percentile(times, 50), 2),
            "p95_ms": round(percentile(times, 95), 2), "mean_ms": round(sum(times) / len(times), 2)}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(prog="python -m eval.latency")
    ap.add_argument("--pages", type=int, default=100)
    ap.add_argument("--cpu-pages", type=int, default=20, help="pages for the (slow) transformer-on-CPU rows")
    a = ap.parse_args(argv)
    recs = load_split(ROOT / "eval" / "corpus" / "v2", "val")
    pages = [r["html"] for r in random.Random(0).sample(recs, a.pages)]
    segs = [len(extract(h)) for h in pages]
    runs = [("rules-default", {}, pages), ("rules-tfidf", {}, pages)]
    runs += [("rules-mdeberta", {"device": "cuda", "backend": "torch", "batch_size": b}, pages) for b in (8, 32, 128)]
    runs += [("rules-mdeberta", {"device": "cpu", "backend": "onnx", "batch_size": 32}, pages[: a.cpu_pages]),
             ("rules-mdeberta", {"device": "cpu", "backend": "torch", "batch_size": 32}, pages[: a.cpu_pages])]
    out: dict[str, Any] = {"date": dt.date.today().isoformat(), "segments_per_page": {
        "p50": percentile(segs, 50), "mean": round(sum(segs) / len(segs), 1)}, "runs": []}
    for name, ov, pg in runs:
        res = bench(name, pg, ov)
        out["runs"].append(res)
        print(json.dumps(res))
    try:
        import torch
        out["gpu"] = torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
        out["cpu_threads"] = torch.get_num_threads()
    except ImportError:
        pass
    d = ROOT / "experiments" / f"{out['date']}-step4-latency"
    d.mkdir(parents=True, exist_ok=True)
    (d / "latency.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
