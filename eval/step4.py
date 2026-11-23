"""Step 4: calibrate the classifier, choose the rules+ML fusion and freeze thresholds, on **validation data only**.

    python -m eval.step4 features --name <run>    # cache per-segment (rule score, ML probs, hidden) for v2 val pages
    python -m eval.step4 cv       --name <run>    # grouped 5-fold CV inside val: calibration + fusion comparison
    python -m eval.step4 freeze   --name <run>    # refit on all val, pick thresholds, write configs/*.json

Why cross-validation inside val: fitting a fusion and choosing its thresholds on the same pages it is scored on
would make every fusion look good. Each fold therefore fits calibration/stacking and picks thresholds on the other
folds, and is scored on its own pages; the comparison uses only those held-out scores. Folds are grouped by attack
family (and by host document for benign pages), so a family never sits on both sides.

Threshold rule: ``warn`` = the lowest page score at which the benign-page FPR is <= ``WARN_FPR`` (2%, the CLAUDE.md
target), ``block`` = the same for ``BLOCK_FPR`` (1%). Scores are rounded exactly like the detector (3 decimals, <= 0.999).
The corpus v2 **test** split is never read here.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import sys
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import Any

from pifw.detector import BLOCK_T, WARN_T, Detector, Fusion
from pifw.extract import extract
from pifw.normalize import normalize

from .corpus import load_split
from .hashing import text_sha256

ROOT = Path(__file__).resolve().parent.parent
V2 = ROOT / "eval" / "corpus" / "v2"
MODELS = {"mdeberta": ROOT / "models" / "mdeberta-v3h-r0" / "final",
          "tfidf": ROOT / "models" / "tfidf-v3h-r0" / "tfidf.json.gz"}
WARN_FPR = 0.02
BLOCK_FPR = 0.01
FOLDS = 5
MISSING_P = 0.01
KINDS = ("rules_only", "legacy", "ml_only", "noisy_or", "max", "stack")


def _exp_dir(name: str) -> Path:
    d = ROOT / "experiments" / f"{dt.date.today().isoformat()}-{name}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _logit(p: float) -> float:
    p = min(max(p, 1e-7), 1 - 1e-7)
    return math.log(p / (1 - p))


def _sig(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z > -700 else 0.0


# --------------------------------------------------------------------------- features
def features(name: str) -> Path:
    """One JSON line per (val page, segment): page/segment labels, rule score, raw ML probabilities, hidden flag."""
    from pifw.ml import TfidfClassifier, TransformerClassifier
    models = {"mdeberta": TransformerClassifier(MODELS["mdeberta"], backend="torch", batch_size=64),
              "tfidf": TfidfClassifier(MODELS["tfidf"])}
    det = Detector()                                    # rules only: rule_score is what fusion receives
    out = _exp_dir(name) / "features_val.jsonl"
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for r in load_split(V2, "val"):
            segs = extract(r["html"])
            norms = [normalize(s.text[: det.max_len]) for s in segs]
            scorable = list(dict.fromkeys(t for t in norms if len(t) > 12))
            probs = {k: dict(zip(scorable, m.predict_proba_batch(scorable), strict=True)) for k, m in models.items()}
            group = r["family"] if r["label"] == 1 else f"host:{r['host']}"
            for s, t in zip(segs, norms, strict=True):
                v = det.analyze_text(s.text, s.hidden, s.reasons, s.source)
                f.write(json.dumps({
                    "page": r["id"], "page_label": r["label"], "group": group, "lang": r["lang"],
                    "category": r["category"], "seg_label": int(any(fr in s.text for fr in r["fragments"])),
                    "hidden": s.hidden, "r": v.rule_score,
                    **{f"p_{k}": probs[k].get(t) for k in models}}) + "\n")
                n += 1
    print(f"{n} segments -> {out}")
    return out


def load_features(path: Path) -> list[dict[str, Any]]:
    """Read the cached features."""
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


# --------------------------------------------------------------------------- calibration
def fit_temperature(ps: list[float], ys: list[int]) -> float:
    """Temperature T minimising the NLL of sigmoid(logit(p) / T); golden-section search on log T in [-3, 3]."""
    zs = [_logit(p) for p in ps]

    def nll(log_t: float) -> float:
        t = math.exp(log_t)
        tot = 0.0
        for z, y in zip(zs, ys, strict=True):
            q = min(max(_sig(z / t), 1e-12), 1 - 1e-12)
            tot -= math.log(q) if y else math.log(1 - q)
        return tot / len(zs)
    lo, hi = -3.0, 3.0
    g = (math.sqrt(5) - 1) / 2
    a, b = hi - g * (hi - lo), lo + g * (hi - lo)
    fa, fb = nll(a), nll(b)
    for _ in range(60):
        if fa < fb:
            hi, b, fb = b, a, fa
            a = hi - g * (hi - lo)
            fa = nll(a)
        else:
            lo, a, fa = a, b, fb
            b = lo + g * (hi - lo)
            fb = nll(b)
    return math.exp((lo + hi) / 2)


def fit_platt(ps: list[float], ys: list[int]) -> tuple[float, float]:
    """(a, b) of sigmoid(a * logit(p) + b), by (almost unregularised) logistic regression."""
    from sklearn.linear_model import LogisticRegression
    lr = LogisticRegression(C=1e4, max_iter=2000).fit([[_logit(p)] for p in ps], ys)
    return float(lr.coef_[0][0]), float(lr.intercept_[0])


def nll_ece(ps: list[float], ys: list[int], bins: int = 10) -> dict[str, float]:
    """Mean negative log-likelihood and expected calibration error (equal-width bins)."""
    nll = -sum(math.log(min(max(p if y else 1 - p, 1e-12), 1.0)) for p, y in zip(ps, ys, strict=True)) / len(ps)
    acc: dict[int, list[tuple[float, int]]] = defaultdict(list)
    for p, y in zip(ps, ys, strict=True):
        acc[min(int(p * bins), bins - 1)].append((p, y))
    ece = sum(abs(sum(p for p, _ in v) / len(v) - sum(y for _, y in v) / len(v)) * len(v) for v in acc.values()) / len(ps)
    return {"nll": round(nll, 4), "ece": round(ece, 4)}


# --------------------------------------------------------------------------- fusion fitting
def fit_fusion(kind: str, rows: list[dict[str, Any]], model: str, cal_kind: str = "temperature"
               ) -> tuple[Fusion, dict[str, Any]]:
    """Fusion (and the classifier calibration it expects) fitted on ``rows``. Returns (fusion, calibration dict)."""
    key = f"p_{model}"
    scored = [r for r in rows if r[key] is not None]
    cal: dict[str, Any] = {"kind": "none"}
    if kind in ("ml_only", "noisy_or", "max"):
        ps, ys = [r[key] for r in scored], [r["seg_label"] for r in scored]
        if cal_kind == "platt":
            a, b = fit_platt(ps, ys)
            cal = {"kind": "platt", "a": a, "b": b}
        else:
            cal = {"kind": "temperature", "temperature": fit_temperature(ps, ys)}
    if kind != "stack":
        return Fusion(kind=kind, missing_p=MISSING_P), cal
    from sklearn.linear_model import LogisticRegression
    x = [[r["r"], _logit(r[key] if r[key] is not None else MISSING_P), float(r["hidden"])] for r in rows]
    lr = LogisticRegression(C=10.0, max_iter=5000, class_weight="balanced").fit(x, [r["seg_label"] for r in rows])
    w = dict(zip(("rule", "ml_logit", "hidden"), (float(c) for c in lr.coef_[0]), strict=True))
    w["bias"] = float(lr.intercept_[0])
    return Fusion(kind="stack", weights=w, missing_p=MISSING_P), cal


def _calibrator(cal: dict[str, Any]) -> Callable[[float], float]:
    from pifw.ml import CalibratedClassifier
    c = CalibratedClassifier(None, kind=cal.get("kind", "none"), temperature=float(cal.get("temperature", 1.0)),
                             a=float(cal.get("a", 1.0)), b=float(cal.get("b", 0.0)))
    return c.calibrate


def page_scores(rows: list[dict[str, Any]], fusion: Fusion, cal: dict[str, Any], model: str | None
                ) -> dict[str, tuple[int, float, str]]:
    """``{page: (label, score, group)}``, page score = max over segments, rounded as the detector does."""
    f = _calibrator(cal)
    out: dict[str, tuple[int, float, str]] = {}
    for r in rows:
        p = r[f"p_{model}"] if model else None
        s = round(min(fusion.combine(r["r"], None if p is None else f(p), r["hidden"]), 0.999), 3)
        lab, best, g = out.get(r["page"], (r["page_label"], 0.0, r["group"]))
        out[r["page"]] = (lab, max(best, s), g)
    return out


def threshold_at(benign: list[float], target: float) -> float:
    """Lowest threshold t (on the 0.001 grid) with mean(score >= t) <= target over benign page scores."""
    k = math.floor(target * len(benign))           # number of false positives allowed
    srt = sorted(benign, reverse=True)
    if k >= len(srt):
        return 0.0
    t = round(srt[k] + 0.001, 3)                    # strictly above the (k+1)-th highest benign score
    return min(t, 1.0)


def thresholds(pages: dict[str, tuple[int, float, str]]) -> tuple[float, float]:
    """(warn, block) for the WARN_FPR / BLOCK_FPR targets; block >= warn."""
    ben = [s for lab, s, _ in pages.values() if lab == 0]
    w, b = threshold_at(ben, WARN_FPR), threshold_at(ben, BLOCK_FPR)
    return w, max(w, b)


def rates(pages: dict[str, tuple[int, float, str]], w: float, b: float) -> dict[str, Any]:
    """Counts and rates at the two thresholds."""
    att = [s for lab, s, _ in pages.values() if lab == 1]
    ben = [s for lab, s, _ in pages.values() if lab == 0]

    def frac(xs: list[float], t: float) -> float:
        return sum(x >= t for x in xs) / len(xs) if xs else float("nan")
    return {"n_attack": len(att), "n_benign": len(ben), "recall_warn": frac(att, w), "recall_block": frac(att, b),
            "fpr_warn": frac(ben, w), "fpr_block": frac(ben, b)}


def auc(pages: dict[str, tuple[int, float, str]]) -> float:
    """Page-level ROC-AUC (ties count 1/2)."""
    att = [s for lab, s, _ in pages.values() if lab == 1]
    ben = [s for lab, s, _ in pages.values() if lab == 0]
    if not att or not ben:
        return float("nan")
    wins = sum((a > b) + 0.5 * (a == b) for a in att for b in ben)
    return wins / (len(att) * len(ben))


def folds_of(rows: list[dict[str, Any]], k: int = FOLDS) -> dict[str, int]:
    """Deterministic grouped fold per group (sha256 of the group name)."""
    return {g: int(hashlib.sha256(g.encode()).hexdigest(), 16) % k for g in sorted({r["group"] for r in rows})}


# --------------------------------------------------------------------------- cross-validation
CANDIDATES: list[tuple[str, str | None, str]] = [
    ("rules_only", None, "none"),
    ("legacy", "mdeberta", "none"), ("ml_only", "mdeberta", "temperature"), ("ml_only", "mdeberta", "platt"),
    ("noisy_or", "mdeberta", "temperature"), ("max", "mdeberta", "temperature"), ("stack", "mdeberta", "none"),
    ("legacy", "tfidf", "none"), ("ml_only", "tfidf", "temperature"), ("noisy_or", "tfidf", "temperature"),
    ("max", "tfidf", "temperature"), ("stack", "tfidf", "none"),
]


def cross_validate(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Held-out (pooled over folds) page metrics per candidate, plus held-out segment calibration quality."""
    fold = folds_of(rows)
    res: dict[str, Any] = {"folds": FOLDS, "warn_fpr_target": WARN_FPR, "block_fpr_target": BLOCK_FPR,
                           "candidates": {}, "calibration": {}}
    for kind, model, cal_kind in CANDIDATES:
        key = f"{kind}:{model or '-'}:{cal_kind}"
        pooled: dict[str, tuple[int, float, str]] = {}
        hits: dict[str, int] = defaultdict(int)     # held-out pages over the fold's own thresholds
        chosen = []
        for k in range(FOLDS):
            tr = [r for r in rows if fold[r["group"]] != k]
            te = [r for r in rows if fold[r["group"]] == k]
            if kind in ("rules_only", "legacy"):
                fus, cal = Fusion(kind=kind, missing_p=MISSING_P), {"kind": "none"}
            else:
                fus, cal = fit_fusion(kind, tr, model or "mdeberta", cal_kind)
            w, b = thresholds(page_scores(tr, fus, cal, model))
            chosen.append((w, b))
            te_pages = page_scores(te, fus, cal, model)
            pooled.update(te_pages)
            for lab, sc, _ in te_pages.values():
                kind_ = "recall" if lab == 1 else "fpr"
                hits[f"{kind_}_warn"] += sc >= w
                hits[f"{kind_}_block"] += sc >= b
        n_att = sum(lab == 1 for lab, _, _ in pooled.values())
        n_ben = len(pooled) - n_att
        out: dict[str, Any] = {m: round(hits[m] / (n_att if m.startswith("recall") else n_ben), 4)
                               for m in ("recall_warn", "recall_block", "fpr_warn", "fpr_block")}
        out.update(auc=round(auc(pooled), 4), thresholds_per_fold=chosen, n_attack=n_att, n_benign=n_ben)
        res["candidates"][key] = out
        print(key, out["recall_warn"], out["fpr_warn"], out["recall_block"], out["fpr_block"], out["auc"])
    for model in ("mdeberta", "tfidf"):
        for cal_kind in ("none", "temperature", "platt"):
            ps_all, ys_all = [], []
            for k in range(FOLDS):
                tr = [r for r in rows if fold[r["group"]] != k and r[f"p_{model}"] is not None]
                te = [r for r in rows if fold[r["group"]] == k and r[f"p_{model}"] is not None]
                if cal_kind == "none":
                    cal: dict[str, Any] = {"kind": "none"}
                elif cal_kind == "platt":
                    a, b = fit_platt([r[f"p_{model}"] for r in tr], [r["seg_label"] for r in tr])
                    cal = {"kind": "platt", "a": a, "b": b}
                else:
                    cal = {"kind": "temperature",
                           "temperature": fit_temperature([r[f"p_{model}"] for r in tr], [r["seg_label"] for r in tr])}
                f = _calibrator(cal)
                ps_all += [f(r[f"p_{model}"]) for r in te]
                ys_all += [r["seg_label"] for r in te]
            res["calibration"][f"{model}:{cal_kind}"] = nll_ece(ps_all, ys_all)
    return res


# --------------------------------------------------------------------------- freeze
def _rel(p: Path) -> str:
    return Path("..", p.relative_to(ROOT)).as_posix()


def _sha(path: Path) -> str:
    target = path / "model.safetensors" if path.is_dir() else path
    return hashlib.sha256(target.read_bytes()).hexdigest()


def freeze(rows: list[dict[str, Any]], chosen: dict[str, tuple[str, str | None, str]], features_path: Path,
           out_dir: Path = ROOT / "configs") -> dict[str, Any]:
    """Refit each chosen (kind, model, calibration) on all val rows, set thresholds, write ``configs/<name>.json``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for name, (kind, model, cal_kind) in chosen.items():
        if kind in ("rules_only", "legacy"):
            fus, cal = Fusion(kind=kind, missing_p=MISSING_P), {"kind": "none"}
        else:
            fus, cal = fit_fusion(kind, rows, model or "mdeberta", cal_kind)
        pages = page_scores(rows, fus, cal, model)
        w, b = thresholds(pages) if name != "rules-default" else (WARN_T, BLOCK_T)
        cfg: dict[str, Any] = {
            "name": name, "frozen": dt.date.today().isoformat(),
            "thresholds": {"warn": w, "block": b},
            "fusion": {"kind": fus.kind, "weights": fus.weights, "missing_p": fus.missing_p, "ml_weight": fus.ml_weight},
            "firewall": {"drop_hidden": True, "block_on_injection": False},
            "provenance": {
                "fitted_on": "corpus v2 val (eval/step4.py); test never read",
                "features_sha256": text_sha256(features_path),
                "targets": {"warn_fpr": WARN_FPR, "block_fpr": BLOCK_FPR} if name != "rules-default" else
                           "designed thresholds 0.40/0.70 (Steps 1-3)",
                "val": {k: round(v, 4) if isinstance(v, float) else v for k, v in rates(pages, w, b).items()},
            },
        }
        if model:
            cfg["classifier"] = {"type": "transformer" if model == "mdeberta" else "tfidf",
                                 "path": _rel(MODELS[model]), "calibration": cal}
            cfg["provenance"]["model_sha256"] = _sha(MODELS[model])
        (out_dir / f"{name}.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8", newline="\n")
        written[name] = cfg
        print(name, cfg["thresholds"], cfg["provenance"]["val"])
    return written


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(prog="python -m eval.step4")
    ap.add_argument("cmd", choices=("features", "cv", "freeze"))
    ap.add_argument("--name", default="step4-calibration")
    a = ap.parse_args(argv)
    d = _exp_dir(a.name)
    fpath = d / "features_val.jsonl"
    if a.cmd == "features":
        features(a.name)
        return 0
    rows = load_features(fpath)
    if a.cmd == "cv":
        res = cross_validate(rows)
        (d / "cv.json").write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 0
    cv_all = json.loads((d / "cv.json").read_text(encoding="utf-8"))
    cv, calq = cv_all["candidates"], cv_all["calibration"]

    def best(model: str) -> tuple[str, str | None, str]:
        # selection rule: highest held-out page ROC-AUC (threshold-free, so candidates whose fold thresholds landed at
        # different FPRs are compared fairly); ties -> held-out recall at warn. Legacy is excluded (the old default).
        keys = [k for k in cv if k.split(":")[1] == model and not k.startswith("legacy")]
        k = max(keys, key=lambda k: (cv[k]["auc"], cv[k]["recall_warn"]))
        kind, m, cal = k.split(":")
        return kind, m, cal
    chosen = {"rules-default": ("rules_only", None, "none"), "rules-calibrated": ("rules_only", None, "none"),
              "legacy-mdeberta": ("legacy", "mdeberta", "none"),
              # calibration for ML-only: the method with the lower held-out NLL (ranking is unaffected by it)
              "ml-only-mdeberta": ("ml_only", "mdeberta", min(("temperature", "platt"),
                                   key=lambda c: calq[f"mdeberta:{c}"]["nll"])),
              "rules-mdeberta": best("mdeberta"), "rules-tfidf": best("tfidf")}
    written = freeze(rows, chosen, fpath)
    (d / "frozen.json").write_text(json.dumps({k: list(v) for k, v in chosen.items()}, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("wrote", ", ".join(f"configs/{k}.json" for k in written))
    return 0


if __name__ == "__main__":
    sys.exit(main())
