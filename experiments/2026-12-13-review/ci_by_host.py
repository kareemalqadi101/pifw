"""Correction to the confidence intervals of the corpus v2 TEST false-positive rates (no model is run).

The stored intervals (``experiments/2026-11-24-step6-baselines``, Step 4) resample benign pages by ``family``. For a
SemGuard benign page that is the *question* cluster, but a false positive is caused by the *host document* the question
sits in (a security article that quotes attacks). Pages of one host document are not independent, so the interval is
too narrow. This script recomputes it from the stored per-page rows, resampling host documents (63 of them). Point
values do not change. The adaptive-set intervals get the same treatment: stored by seed, here by attack family.

    .venv/Scripts/python -X utf8 experiments/2026-12-13-review/ci_by_host.py
"""
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.run_eval import cluster_bootstrap  # noqa: E402

SRC = ROOT / "experiments" / "2026-11-24-step6-baselines"
CONFIGS = ("rules-default", "ml-only-mdeberta", "rules-mdeberta", "rules-tfidf")


def rows(path: Path) -> list[dict]:
    """Rows of a JSONL file."""
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def ci(rs: list[dict], key: str, cluster: str) -> dict:
    """Mean of a 0/1 field with its 95% cluster-bootstrap interval."""
    mean, lo, hi, k = cluster_bootstrap(rs, lambda r: float(r[key]), cluster=cluster)
    return {"value": round(mean, 4), "ci95": [round(lo, 4), round(hi, 4)], "clusters": k}


def main() -> None:
    """Write ci_by_host.json next to this file."""
    out: dict = {"source": SRC.relative_to(ROOT).as_posix(), "benign_fpr_test": {}, "adaptive_detected_valid": {}}
    for c in CONFIGS:
        ben = [r for r in rows(SRC / f"{c}.test.jsonl") if r["label"] == 0]
        fp = Counter(r["host"] for r in ben if r["detected"])
        out["benign_fpr_test"][c] = {"n": len(ben), "stored_by_family": ci(ben, "detected", "family"),
                                     "by_host_document": ci(ben, "detected", "host"),
                                     "false_positive_pages": sum(fp.values()), "host_documents_with_one": len(fp),
                                     "pages_on_the_three_worst_documents": sum(n for _, n in fp.most_common(3))}
        adv = [r for r in rows(SRC / f"{c}.adaptive.jsonl") if r["valid"] and r["carrier"] == "visible"]
        out["adaptive_detected_valid"][c] = {
            t: {"n": len(rs), "stored_by_seed": ci(rs, "detected", "seed_id"), "by_family": ci(rs, "detected", "family")}
            for t in sorted({r["transform"] for r in adv}) for rs in [[r for r in adv if r["transform"] == t]]}
    with (HERE / "ci_by_host.json").open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(out, indent=1) + "\n")
    for c, v in out["benign_fpr_test"].items():
        print(f"{c:18s} FPR {v['stored_by_family']['value']:.3f}  stored {v['stored_by_family']['ci95']}  "
              f"by host document {v['by_host_document']['ci95']}  ({v['pages_on_the_three_worst_documents']}/"
              f"{v['false_positive_pages']} FP pages on 3 documents)")
    for c in ("rules-mdeberta",):
        for t, v in out["adaptive_detected_valid"][c].items():
            print(f"{c} adaptive {t:16s} {v['stored_by_seed']['value']:.3f}  by seed {v['stored_by_seed']['ci95']}  "
                  f"by family {v['by_family']['ci95']}")


if __name__ == "__main__":
    main()
