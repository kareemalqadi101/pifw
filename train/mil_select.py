"""Top-1 multiple-instance pseudo-labelling of BrowseSafe "yes" pages (round 0 -> round 1).

BrowseSafe labels whole pages. For each *train* "yes" page we know at least one segment is an injection, but not
which. Candidates are the page's segments that never occur on a benign BrowseSafe page (``bags_train.jsonl``).
A round-0 model scores the candidates; the top one becomes a positive row if its score is at least ``--min-score``
(below that the model has no idea, and the top candidate is likely benign text, which would add label noise).

This is standard MIL self-training. Its known bias: it adds injections that the round-0 model already
half-recognises, so it widens coverage less than true segment labels would. The selected rows are saved with their
scores, so the thesis can show how many pages were usable and what they look like.

Run: ``python -m train.mil_select models/mdeberta-v3h-r0/final --data data/processed/seg-v3 --out data/processed/seg-v3/mil_r1.jsonl``.

Result (2026-11-23): rejected. 283 of 4,943 bags passed p >= 0.5 and about 3 in 40 sampled picks were real injections; the
rest was informal non-English text. See experiments/2026-11-23-mdeberta-v3h-r0/ANALYSIS.md.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from train.data import ROOT, read_jsonl


def select(bags: list[dict], probs: dict[str, float], min_score: float) -> list[dict]:
    """One row per bag whose best candidate scores >= ``min_score``."""
    out = []
    for b in bags:
        if not b["candidates"]:
            continue
        best = max(b["candidates"], key=lambda t: probs[t])
        if probs[best] >= min_score:
            out.append({"text": best, "label": 1, "source": "browsesafe-mil", "group": f"browsesafe:{b['page']}",
                        "lang": "en", "mil_score": round(probs[best], 4)})
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("model", type=Path, help="round-0 model dir (transformer) or tfidf .json.gz")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed" / "seg-v3")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--min-score", type=float, default=0.5)
    a = ap.parse_args(argv)
    if a.model.suffix == ".gz":
        from pifw.ml import TfidfClassifier
        score = TfidfClassifier(a.model).predict_proba_batch
    else:
        from pifw.ml import TransformerClassifier
        score = TransformerClassifier(a.model, backend="torch", batch_size=128).predict_proba_batch
    bags = read_jsonl(a.data / "bags_train.jsonl")
    uniq = list(dict.fromkeys(t for b in bags for t in b["candidates"]))
    probs = dict(zip(uniq, score(uniq), strict=True))
    rows = select(bags, probs, a.min_score)
    a.out.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows),
                     encoding="utf-8", newline="\n")
    print(json.dumps({"bags": len(bags), "selected": len(rows), "min_score": a.min_score,
                      "candidates_scored": len(uniq)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
