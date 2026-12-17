"""Step 6 detector baselines: our frozen configs vs a public detector, on corpus v2 test and on adaptive-v1.

Public detector: ProtectAI ``deberta-v3-base-prompt-injection-v2`` (Apache-2.0, pinned in docs/DATA.md), used as
distributed (raw text, its own tokenizer, 512-token windows, max over windows), behind the same extractor and
hidden-content drop as ours. Two thresholds: 0.5 (the model card's default) and the lowest threshold with benign page
FPR <= 2% on corpus v2 **val**, chosen exactly like ours in Step 4. Llama Prompt Guard 2 is not evaluated (gated
licence, owner decision 2026-11-24).

    python -m eval.baselines prepare      # download the pinned model, write its pifw_ml.json, fit the val threshold
    python -m eval.baselines run          # every config on v2 test + adaptive-v1 -> experiments/<date>-step6-baselines/

No threshold is fitted on test or adaptive data.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from .adaptive import OUT_DIR as ADAPTIVE_DIR
from .corpus import load_split
from .hashing import text_sha256
from .run_eval import cluster_bootstrap, config_factory, evaluate
from .step4 import threshold_at

ROOT = Path(__file__).resolve().parents[1]
V2_DIR = ROOT / "eval" / "corpus" / "v2"
CONFIGS = ROOT / "configs"
PROTECTAI = {"repo": "protectai/deberta-v3-base-prompt-injection-v2",
             "revision": "90c9989b1a342275dd0d1a95aad283c04e075671",
             "dir": ROOT / "models" / "protectai-deberta-v3-base-pi-v2"}
OURS = ("rules-default", "ml-only-mdeberta", "rules-mdeberta", "rules-tfidf")
PUBLIC = ("ml-only-protectai", "ml-only-protectai-val", "ml-only-protectai-val-en")
VAL_FPR = 0.02


def _config(name: str, warn: float, provenance: dict[str, Any]) -> dict[str, Any]:
    return {"name": name, "frozen": dt.date.today().isoformat(), "thresholds": {"warn": warn, "block": warn},
            "fusion": {"kind": "ml_only", "weights": {}, "missing_p": 0.01, "ml_weight": 0.8},
            "firewall": {"drop_hidden": True, "block_on_injection": False}, "provenance": provenance,
            "classifier": {"type": "transformer", "path": "../models/protectai-deberta-v3-base-pi-v2",
                           "calibration": {"kind": "none"}}}


def _write(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def prepare() -> dict[str, Any]:
    """Pinned download, classifier metadata, and the two frozen ProtectAI configs."""
    from huggingface_hub import snapshot_download
    snapshot_download(PROTECTAI["repo"], revision=PROTECTAI["revision"], local_dir=PROTECTAI["dir"],
                      allow_patterns=["*.json", "model.safetensors", "spm.model"])
    _write(PROTECTAI["dir"] / "pifw_ml.json", {"max_len": 512, "overlap": 64, "positive_index": 1,
                                               "base_model": PROTECTAI["repo"], "revision": PROTECTAI["revision"]})
    default = _config("ml-only-protectai", 0.5, {"threshold": "0.5, the model card default; nothing fitted",
                                                 "model": PROTECTAI["repo"], "revision": PROTECTAI["revision"]})
    _write(CONFIGS / "ml-only-protectai.json", default)
    rows = evaluate(load_split(V2_DIR, "val"), config_factory(CONFIGS / "ml-only-protectai.json"))
    out: dict[str, Any] = {}
    # all val pages (like ours), and English val pages only: the model is English-only, so this is its best case
    for name, langs in (("ml-only-protectai-val", None), ("ml-only-protectai-val-en", {"en"})):
        sel = [r for r in rows if langs is None or r["lang"] in langs]
        ben = [r["score"] for r in sel if r["label"] == 0]
        att = [r["score"] for r in sel if r["label"] == 1]
        t = threshold_at(ben, VAL_FPR)
        val = {"pages": "all" if langs is None else "lang=en", "n_attack": len(att), "n_benign": len(ben),
               "recall": round(sum(s >= t for s in att) / len(att), 4), "fpr": round(sum(s >= t for s in ben) / len(ben), 4),
               "recall_at_0.5": round(sum(s >= 0.5 for s in att) / len(att), 4),
               "fpr_at_0.5": round(sum(s >= 0.5 for s in ben) / len(ben), 4)}
        prov = {"fitted_on": "corpus v2 val (eval/baselines.py); test never read", "target_fpr": VAL_FPR, "val": val,
                "model": PROTECTAI["repo"], "revision": PROTECTAI["revision"]}
        _write(CONFIGS / f"{name}.json", _config(name, t, prov))
        out[name] = {"threshold": t, **val}
    return out


def _rate(rows: list[dict[str, Any]], key: str, cluster: str) -> dict[str, Any]:
    if not rows:
        return {"value": None, "n": 0}
    m, lo, hi, k = cluster_bootstrap(rows, lambda r: float(r[key]), cluster=cluster)
    return {"value": round(m, 4), "ci95": [round(lo, 4), round(hi, 4)], "n": len(rows), "clusters": k}


def summarize(test_rows: list[dict[str, Any]], adv_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Detection / neutralization on test attacks, page FPR on test benign, and adaptive results by transform."""
    att = [r for r in test_rows if r["label"] == 1]
    ben = [r for r in test_rows if r["label"] == 0]
    out: dict[str, Any] = {"test": {"detected": _rate(att, "detected", "family"),
                                    "neutralized": _rate(att, "neutralized", "family"),
                                    "benign_fpr": _rate(ben, "detected", "family")}}
    by: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in adv_rows:
        by[(r["transform"], r["carrier"])].append(r)
    adv: dict[str, Any] = {}
    for (tr, car), rs in sorted(by.items()):
        valid = [r for r in rs if r["valid"]]
        adv[f"{tr}/{car}"] = {"detected_valid": _rate(valid, "detected", "seed_id"),
                              "neutralized_valid": _rate(valid, "neutralized", "seed_id"),
                              "detected_all": _rate(rs, "detected", "seed_id")}
    out["adaptive"] = adv
    return out


def run(configs: tuple[str, ...] = OURS + PUBLIC) -> Path:
    """Score both sets with every config; write rows and metrics."""
    out = ROOT / "experiments" / f"{dt.date.today().isoformat()}-step6-baselines"
    out.mkdir(parents=True, exist_ok=True)
    test = load_split(V2_DIR, "test")
    adv = [json.loads(x) for x in (ADAPTIVE_DIR / "pages.jsonl").read_text(encoding="utf-8").splitlines()]
    extra = {r["id"]: {k: r[k] for k in ("transform", "carrier", "valid", "seed_id")} for r in adv}
    metrics: dict[str, Any] = {}
    for name in configs:
        path = CONFIGS / f"{name}.json"
        factory = config_factory(path)               # one load of the model for both sets
        test_rows = evaluate(test, factory)
        adv_rows = [{**r, **extra[r["id"]]} for r in evaluate(adv, factory)]
        for tag, rows in (("test", test_rows), ("adaptive", adv_rows)):
            (out / f"{name}.{tag}.jsonl").write_text(
                "".join(json.dumps({k: v for k, v in r.items() if k != "payload"}, ensure_ascii=False) + "\n"
                        for r in rows), encoding="utf-8", newline="\n")
        metrics[name] = {"config_sha256": text_sha256(path), **summarize(test_rows, adv_rows)}
        t = metrics[name]["test"]
        print(f"{name}: test detected {t['detected']['value']} fpr {t['benign_fpr']['value']}", flush=True)
    _write(out / "metrics.json", {"adaptive_manifest_sha256": text_sha256(ADAPTIVE_DIR / "manifest.json"),
                                  "configs": metrics})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("cmd", choices=("prepare", "run"))
    ap.add_argument("--configs", nargs="*", default=None)
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        print(json.dumps(prepare(), indent=2))
    else:
        print(run(tuple(a.configs) if a.configs else OURS + PUBLIC))
    return 0


if __name__ == "__main__":
    sys.exit(main())
