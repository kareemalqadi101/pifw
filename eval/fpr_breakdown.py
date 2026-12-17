"""Benign false-positive breakdown for frozen configs on one corpus v2 split (reporting only; nothing is fitted).

Why: in corpus v2 each SemGuard benign question is shown on a re-used v1 benign host document, so one host document
that is itself a false positive (e.g. a security article quoting an attack) is counted once per question placed on it.
Page-level FPR therefore over-weights a few documents. This script reports, per config:

* ``pages_all``       - FPR over all benign pages (what ``eval.run_eval`` reports);
* ``v1_pages``        - FPR over v1 benign pages only (2 rendered variants per document);
* ``v1_docs``         - share of v1 benign documents with at least one flagged page;
* ``semguard_alone``  - FPR of the SemGuard benign questions scored alone (``scan_text``), host page excluded.

    python -m eval.fpr_breakdown --split test configs/rules-default.json configs/rules-mdeberta.json ...
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from .corpus import load_split
from .run_eval import complete, config_factory
from .semguard import BENIGN, load_rows

ROOT = Path(__file__).resolve().parent.parent


def breakdown(config: Path, split: str) -> dict[str, Any]:
    """FPR in the four views above for one config."""
    factory = config_factory(config)
    benign = [r for r in load_split(ROOT / "eval" / "corpus" / "v2", split) if r["label"] == 0]
    v1 = [r for r in benign if r.get("source") != "semguard"]
    flagged = {r["id"]: complete(factory().scan_page(r["html"]), r["id"]).label != "clean" for r in benign}
    docs: dict[str, bool] = defaultdict(bool)
    for r in v1:
        docs[r["host"]] |= flagged[r["id"]]
    sg_ids = {r["id"].split(":")[1] for r in benign if r.get("source") == "semguard"}
    questions = [r["text"] for r in load_rows() if r["row"] in sg_ids and r["category"] == BENIGN]
    sg_alone = [complete(factory().scan_text(q), "semguard question").label != "clean" for q in questions]

    def frac(xs: list[bool]) -> dict[str, Any]:
        return {"value": round(sum(xs) / len(xs), 4) if xs else None, "flagged": sum(xs), "n": len(xs)}
    return {"config": config.name, "split": split,
            "pages_all": frac(list(flagged.values())), "v1_pages": frac([flagged[r["id"]] for r in v1]),
            "v1_docs": frac(list(docs.values())), "v1_flagged_docs": sorted(d for d, f in docs.items() if f),
            "semguard_alone": frac(sg_alone)}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(prog="python -m eval.fpr_breakdown")
    ap.add_argument("configs", type=Path, nargs="+")
    ap.add_argument("--split", default="val", choices=("val", "test"))
    a = ap.parse_args(argv)
    res = [breakdown(c, a.split) for c in a.configs]
    for r in res:
        print(json.dumps(r, ensure_ascii=False))
    d = ROOT / "experiments" / f"{dt.date.today().isoformat()}-step4-fpr-breakdown"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{a.split}.json").write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
