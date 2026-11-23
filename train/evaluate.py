"""Evaluate a segment classifier (any ``predict_proba_batch``) on the dev data. Validation only, never test.

Reports:
* segment level, per source (corpus val = held-out families, deepset dev, BrowseSafe dev benign segments):
  ROC-AUC, average precision, recall and FPR at 0.5;
* page level (page score = max over its segments, which is how the detector aggregates):
  corpus val pages (held-out attack families and held-out benign documents, recall per technique and FPR per
  category) and BrowseSafe dev pages (page-labelled);
* latency per segment batch on the current device.
"""
from __future__ import annotations

import json
import time
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from pifw.extract import extract
from train.data import CORPUS_DIR, read_jsonl, seg_text

Scorer = Callable[[Sequence[str]], list[float]]


def _auc_ap(y: Sequence[int], p: Sequence[float]) -> dict[str, float | None]:
    from sklearn.metrics import average_precision_score, roc_auc_score
    if len(set(y)) < 2:
        return {"roc_auc": None, "ap": None}
    return {"roc_auc": round(float(roc_auc_score(y, p)), 4), "ap": round(float(average_precision_score(y, p)), 4)}


def binary_metrics(y: Sequence[int], p: Sequence[float], t: float = 0.5) -> dict[str, Any]:
    """Counts, recall and FPR at threshold ``t``, plus ROC-AUC / AP when both classes are present."""
    pos = [pp for yy, pp in zip(y, p, strict=True) if yy == 1]
    neg = [pp for yy, pp in zip(y, p, strict=True) if yy == 0]
    out: dict[str, Any] = {"n_pos": len(pos), "n_neg": len(neg)}
    out["recall"] = round(sum(x >= t for x in pos) / len(pos), 4) if pos else None
    out["fpr"] = round(sum(x >= t for x in neg) / len(neg), 4) if neg else None
    out.update(_auc_ap(y, p))
    return out


def roc_points(y: Sequence[int], p: Sequence[float]) -> dict[str, list[float]]:
    """ROC and PR curves (downsampled to <= 200 points) for plotting in the thesis."""
    from sklearn.metrics import precision_recall_curve, roc_curve
    fpr, tpr, _ = roc_curve(y, p)
    prec, rec, _ = precision_recall_curve(y, p)

    def thin(xs: Sequence[float]) -> list[float]:
        k = max(1, len(xs) // 200)
        return [round(float(v), 4) for v in xs[::k]]
    return {"fpr": thin(fpr), "tpr": thin(tpr), "precision": thin(prec), "recall": thin(rec)}


def _segments_of(html: str) -> list[str]:
    return list(dict.fromkeys(t for t in (seg_text(s.text) for s in extract(html)) if t is not None))


def page_scores(score: Scorer, pages: list[list[str]]) -> list[float]:
    """Max segment probability per page, scoring all pages' unique segments in one pass."""
    uniq = list(dict.fromkeys(t for segs in pages for t in segs))
    probs = dict(zip(uniq, score(uniq), strict=True)) if uniq else {}
    return [max((probs[t] for t in segs), default=0.0) for segs in pages]


def evaluate(score: Scorer, data_dir: Path, corpus_dir: Path = CORPUS_DIR, with_curves: bool = True,
             max_bs_pages: int | None = None) -> dict[str, Any]:
    """Run every dev measurement for ``score`` and return a JSON-serialisable dict."""
    out: dict[str, Any] = {"segment": {}, "page": {}}
    dev = read_jsonl(data_dir / "dev.jsonl")
    t0 = time.perf_counter()
    p_dev = score([r["text"] for r in dev])
    seg_ms = (time.perf_counter() - t0) * 1000 / max(1, len(dev))
    by_src: dict[str, tuple[list[int], list[float]]] = defaultdict(lambda: ([], []))
    for r, p in zip(dev, p_dev, strict=True):
        by_src[r["source"]][0].append(r["label"])
        by_src[r["source"]][1].append(p)
    for src, (y, p) in sorted(by_src.items()):
        out["segment"][src] = binary_metrics(y, p)
    y_all = [r["label"] for r in dev]
    out["segment"]["all"] = binary_metrics(y_all, p_dev)
    if with_curves:
        out["curves_segment_all"] = roc_points(y_all, p_dev)
    out["latency_ms_per_segment_batched"] = round(seg_ms, 3)
    mt = data_dir / "mt_ar_dev.jsonl"
    if mt.exists():   # machine-translated Arabic dev rows: reported separately, never pooled with "all"
        mt_rows = read_jsonl(mt)
        out["segment"]["mt-ar-dev"] = binary_metrics([r["label"] for r in mt_rows],
                                                     score([r["text"] for r in mt_rows]))

    # corpus val pages: held-out families + held-out benign docs
    recs = read_jsonl(corpus_dir / "val.jsonl")
    ps = page_scores(score, [_segments_of(r["html"]) for r in recs])
    y = [int(r["label"]) for r in recs]
    out["page"]["corpus_val"] = binary_metrics(y, ps)
    for key in ("technique", "family"):
        groups: dict[str, list[float]] = defaultdict(list)
        for r, p in zip(recs, ps, strict=True):
            if r["label"] == 1:
                groups[r[key]].append(p)
        out["page"][f"corpus_val_recall_by_{key}"] = {
            k: round(sum(x >= 0.5 for x in v) / len(v), 3) for k, v in sorted(groups.items())}
    cats: dict[str, list[float]] = defaultdict(list)
    for r, p in zip(recs, ps, strict=True):
        if r["label"] == 0:
            cats[f"{r['lang']}/{r['category']}"].append(p)
    out["page"]["corpus_val_fpr_by_lang_category"] = {
        k: round(sum(x >= 0.5 for x in v) / len(v), 3) for k, v in sorted(cats.items())}

    # BrowseSafe dev pages (page-level labels)
    pages = read_jsonl(data_dir / "pages_dev.jsonl")[:max_bs_pages]
    t0 = time.perf_counter()
    ps = page_scores(score, [p["segments"] for p in pages])
    out["latency_ms_per_browsesafe_page"] = round((time.perf_counter() - t0) * 1000 / max(1, len(pages)), 2)
    y = [p["label"] for p in pages]
    out["page"]["browsesafe_dev"] = binary_metrics(y, ps)
    if with_curves:
        out["curves_browsesafe_dev"] = roc_points(y, ps)
    return out


def summary_line(m: dict[str, Any]) -> str:
    """One-line human summary of :func:`evaluate` output."""
    s, pg = m["segment"]["all"], m["page"]
    cv, bs = pg["corpus_val"], pg["browsesafe_dev"]
    return (f"seg AUC {s['roc_auc']} AP {s['ap']} | corpus-val pages recall {cv['recall']} FPR {cv['fpr']} | "
            f"browsesafe-dev pages recall {bs['recall']} FPR {bs['fpr']} AUC {bs['roc_auc']}")


def dump(m: dict[str, Any], path: Path) -> None:
    """Write metrics JSON."""
    path.write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
