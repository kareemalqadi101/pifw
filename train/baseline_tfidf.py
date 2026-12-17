"""TF-IDF char n-gram + logistic regression baseline (Step 3.4): the bar the transformer has to beat.

Trains on the same rows as the transformer, evaluates with ``train.evaluate`` on dev only, and exports the model to
JSON so :class:`pifw.ml.TfidfClassifier` can run it with the standard library alone.

Run: ``python -m train.baseline_tfidf train/configs/tfidf_v3h_r0.yaml``.
"""
from __future__ import annotations

import argparse
import gzip
import json
import time
from pathlib import Path
from typing import Any

from pifw.ml import TfidfClassifier
from train.common import experiment_dir, load_config, source_counts, training_rows, write_json
from train.data import ROOT
from train.evaluate import evaluate, summary_line


def export(vectorizer: Any, clf: Any) -> dict[str, Any]:
    """Serialise a fitted ``TfidfVectorizer(analyzer="char_wb")`` + binary ``LogisticRegression``.

    Only features with a non-zero coefficient are scored, but *every* vocabulary feature contributes to the L2
    norm, so all are kept: ``{ngram: [idf, coef]}``.
    """
    if vectorizer.analyzer != "char_wb" or not vectorizer.lowercase or vectorizer.norm != "l2":
        raise ValueError("export supports analyzer='char_wb', lowercase=True, norm='l2' only")
    coef = clf.coef_[0]
    idf = vectorizer.idf_
    feats = {g: [round(float(idf[i]), 6), round(float(coef[i]), 6)] for g, i in vectorizer.vocabulary_.items()}
    return {"ngram_range": list(vectorizer.ngram_range), "sublinear_tf": bool(vectorizer.sublinear_tf),
            "intercept": float(clf.intercept_[0]), "features": feats}


def fit(rows: list[dict[str, Any]], cfg: dict[str, Any]) -> tuple[Any, Any]:
    """Fit vectorizer + classifier on ``rows``."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    vec = TfidfVectorizer(analyzer="char_wb", ngram_range=tuple(cfg["ngram_range"]), lowercase=True,
                          sublinear_tf=cfg.get("sublinear_tf", True), min_df=cfg.get("min_df", 2),
                          max_features=cfg.get("max_features"))
    x = vec.fit_transform([r["text"] for r in rows])
    clf = LogisticRegression(C=cfg.get("C", 4.0), class_weight=cfg.get("class_weight", "balanced"),
                             max_iter=cfg.get("max_iter", 2000), random_state=cfg.get("seed", 0))
    clf.fit(x, [r["label"] for r in rows])
    return vec, clf


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("config", type=Path)
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    rows = training_rows(cfg)
    t0 = time.perf_counter()
    vec, clf = fit(rows, cfg)
    train_s = time.perf_counter() - t0

    model_dir = ROOT / "models" / cfg["name"]
    model_dir.mkdir(parents=True, exist_ok=True)
    path = model_dir / "tfidf.json.gz"
    # mtime=0: gzip otherwise stores the write time, so an identical retrain would get a different file hash and
    # the model_sha256 pinned in configs/rules-tfidf.json could never confirm it
    with gzip.GzipFile(path, "wb", mtime=0) as gz:
        gz.write(json.dumps(export(vec, clf)).encode("utf-8"))

    # evaluate the *exported* stdlib model: that is what pifw would run
    model = TfidfClassifier(path)
    metrics = evaluate(model.predict_proba_batch, ROOT / cfg["data"])
    metrics["train"] = {"rows": len(rows), "by_source": source_counts(rows), "seconds": round(train_s, 1),
                        "vocab": len(vec.vocabulary_), "model_file_mb": round(path.stat().st_size / 2**20, 2)}
    d = experiment_dir(cfg)
    write_json(metrics, d / "metrics.json")
    print(summary_line(metrics))
    print(f"wrote {d} and {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
