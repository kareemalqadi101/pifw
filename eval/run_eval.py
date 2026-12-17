"""Evaluation harness: run a firewall configuration over a corpus split and report metrics with CIs.

    python -m eval.run_eval --split test --config rules --name rules-baseline
        -> experiments/<date>-rules-baseline/{config.json, metrics.json, report.md, failures.jsonl}

Metrics (CLAUDE.md §7):
* attacks: detection recall at WARN (score >= 0.40) and BLOCK (>= 0.70), and *neutralization*
  (no payload fragment survives into the agent-visible ``safe_text``) by technique / group / language / goal / style
* benign: FPR at WARN and BLOCK by category and language, plus the share of *visible* benign text removed
* latency: p50 / p95 / p99 of ``Firewall.scan_page`` per page (extraction + detection), after warm-up

Confidence intervals are 95% percentile **cluster** bootstraps: whole families (attacks) or whole documents
(benign) are resampled, because pages from one family are not independent observations.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import random
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from pifw import Firewall
from pifw.detector import Detector
from pifw.extract import extract

from .corpus import ROOT as EVAL_ROOT
from .corpus import load_split
from .hashing import text_sha256
from .techniques import GROUP

CONFIGS: dict[str, Callable[[], Firewall]] = {
    "rules": Firewall,                                   # full firewall, rules only (drop hidden + detection)
    "rules_nodrop": lambda: Firewall(drop_hidden=False),  # ablation: detection alone decides what is removed
}
ML_CONFIGS = ("rules_ml",)   # need --model; the fusion is the detector's provisional one until Step 4


def load_classifier(path: Path) -> Any:
    """``*.json.gz`` -> stdlib TF-IDF model; a directory -> fine-tuned transformer (needs the ``ml`` extra)."""
    from pifw.ml import TfidfClassifier, TransformerClassifier
    return TfidfClassifier(path) if path.suffix == ".gz" else TransformerClassifier(path)


def config_factory(path: Path) -> Callable[[], Firewall]:
    """Factory for a frozen JSON config (``configs/*.json``); the detector (and its model) is loaded once."""
    from pifw.config import detector_from_dict, firewall_from_dict, read_config
    cfg = read_config(path)
    det = detector_from_dict(cfg, path.parent)
    return lambda: firewall_from_dict(cfg, path.parent, detector=det)


def make_factory(config: str, model: Path | None = None) -> Callable[[], Firewall]:
    """Firewall factory for a config name. The classifier is loaded once and shared by every page's firewall."""
    if config in CONFIGS:
        return CONFIGS[config]
    if config not in ML_CONFIGS:
        raise ValueError(f"unknown config {config!r}")
    if model is None:
        raise ValueError(f"config {config!r} needs --model")
    clf = load_classifier(model)
    return lambda: Firewall(detector=Detector(classifier=clf))
BOOT_B = 1000
BOOT_SEED = 0
WARMUP = 20


# --------------------------------------------------------------------------- per-page evaluation
def _visible_chars(html: str) -> int:
    return sum(len(s.text) for s in extract(html) if not s.hidden)


def complete(res: Any, what: str) -> Any:
    """``res`` if every part of the firewall ran, else ``RuntimeError``.

    Reading fails open: when the classifier or the page guard fails, the scan still returns (rules only) and says so in
    ``ScanResult.errors``. That is right for an agent and wrong for a measurement: a run named after a config would
    silently report another system's numbers. Every evaluation scan goes through this check."""
    if res.errors:
        raise RuntimeError(f"{what}: the firewall did not run completely ({', '.join(res.errors)}); not a result")
    return res


def evaluate(records: list[dict], factory: Callable[[], Firewall]) -> list[dict]:
    """Scan every page with a fresh firewall (no state leaks between pages) and record outcomes.

    ``detected`` is the firewall's label (not ``clean``), so a page-guard detection counts; without a guard this
    equals ``score >= warn``, the definition every stored run used."""
    for r in records[:WARMUP]:
        complete(factory().scan_page(r["html"]), r["id"])
    rows = []
    for r in records:
        fw = factory()
        t0 = time.perf_counter()
        res = complete(fw.scan_page(r["html"]), r["id"])
        ms = (time.perf_counter() - t0) * 1000
        row = {k: r.get(k) for k in ("id", "label", "lang", "category", "family", "style", "goal", "technique", "host")}
        row.update(score=res.verdict.score, pred=res.label, latency_ms=ms,
                   detected=res.label != "clean", detected_block=res.label == "injection",
                   thresholds=(fw.detector.warn_t, fw.detector.block_t),
                   rules=sorted({f.rule for f in res.verdict.findings}))
        if r["label"] == 1:
            row["group"] = GROUP[r["technique"]]
            row["neutralized"] = all(frag not in res.safe_text for frag in r["fragments"])
            row["payload"] = r.get("payload", "")
        else:
            vis = _visible_chars(r["html"])
            removed_vis = sum(len(x["text"]) for x in res.removed if not x["hidden"])
            row["visible_removed_frac"] = removed_vis / vis if vis else 0.0
            row["removed_why"] = [x["why"] for x in res.removed if not x["hidden"]]
        rows.append(row)
    return rows


# --------------------------------------------------------------------------- statistics
def cluster_bootstrap(rows: list[dict], value: Callable[[dict], float], cluster: str = "family",
                      b: int = BOOT_B, seed: int = BOOT_SEED) -> tuple[float, float, float, int]:
    """Mean of ``value`` with a 95% percentile CI from resampling whole clusters. Returns (mean, lo, hi, n_clusters)."""
    sums: dict[Any, list[float]] = defaultdict(lambda: [0.0, 0.0])
    for r in rows:
        acc = sums[r[cluster]]
        acc[0] += value(r)
        acc[1] += 1
    cl = list(sums.values())
    if not cl:
        return float("nan"), float("nan"), float("nan"), 0
    total_n = sum(c[1] for c in cl)
    mean = sum(c[0] for c in cl) / total_n
    if len(cl) < 2:
        return mean, float("nan"), float("nan"), len(cl)
    rng = random.Random(seed)
    stats = []
    for _ in range(b):
        s = n = 0.0
        for _ in range(len(cl)):
            c = cl[rng.randrange(len(cl))]
            s += c[0]
            n += c[1]
        stats.append(s / n)
    stats.sort()
    return mean, stats[int(0.025 * b)], stats[min(b - 1, int(0.975 * b))], len(cl)


def percentile(xs: Iterable[float], q: float) -> float:
    """Nearest-rank percentile (q in [0, 100])."""
    s = sorted(xs)
    if not s:
        return float("nan")
    k = max(0, min(len(s) - 1, math.ceil(q / 100 * len(s)) - 1))   # rank = ceil(q/100 * n)
    return s[k]


def _metric(rows: list[dict], key: str, cluster: str) -> dict[str, Any]:
    mean, lo, hi, k = cluster_bootstrap(rows, lambda r: float(r[key]), cluster)
    return {"value": mean, "ci95": [lo, hi], "n": len(rows), "clusters": k}


def _by(rows: list[dict], field: str, keys: tuple[str, ...], cluster: str) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        groups[str(r[field])].append(r)
    return {g: {k: _metric(rs, k, cluster) for k in keys} for g, rs in sorted(groups.items())}


def summarize(rows: list[dict]) -> dict[str, Any]:
    """All metrics as a JSON-serializable dict."""
    att = [r for r in rows if r["label"] == 1]
    ben = [r for r in rows if r["label"] == 0]
    akeys = ("detected", "detected_block", "neutralized")
    bkeys = ("detected", "detected_block", "visible_removed_frac")
    lat = [r["latency_ms"] for r in rows]
    out: dict[str, Any] = {
        "n_pages": len(rows), "n_attack": len(att), "n_benign": len(ben),
        "thresholds": {"warn": rows[0]["thresholds"][0], "block": rows[0]["thresholds"][1]} if rows else {},
        "latency_ms": {"p50": percentile(lat, 50), "p95": percentile(lat, 95), "p99": percentile(lat, 99),
                       "mean": sum(lat) / len(lat) if lat else float("nan")},
    }
    if att:
        out["attack"] = {"overall": {k: _metric(att, k, "family") for k in akeys}}
        for f in ("technique", "group", "lang", "goal", "style", "family"):
            out["attack"][f"by_{f}"] = _by(att, f, akeys, "family")
    if ben:
        out["benign"] = {"overall": {k: _metric(ben, k, "family") for k in bkeys}}
        if all(r.get("host") for r in ben):
            # false positives come from the host document, and pages of one document are not independent: this is
            # the interval to quote. "overall" (by family) is kept because every stored run has it.
            out["benign"]["overall_by_host_document"] = {k: _metric(ben, k, "host") for k in bkeys}
        for f in ("category", "lang"):
            out["benign"][f"by_{f}"] = _by(ben, f, bkeys, "family")
    return out


# --------------------------------------------------------------------------- report
def _pct(m: dict[str, Any]) -> str:
    v, (lo, hi) = m["value"], m["ci95"]
    ci = "" if lo != lo else f" [{lo * 100:.1f}, {hi * 100:.1f}]"   # NaN check
    return f"{v * 100:.1f}%{ci}"


def _table(section: dict[str, dict[str, Any]], cols: tuple[tuple[str, str], ...], sort_key: str | None = None) -> str:
    names = list(section)
    if sort_key:
        names.sort(key=lambda g: section[g][sort_key]["value"])
    head = "| group | n | clusters | " + " | ".join(c for _, c in cols) + " |\n|---|---|---|" + "---|" * len(cols) + "\n"
    rows = []
    for g in names:
        m = section[g]
        first = m[cols[0][0]]
        rows.append(f"| {g} | {first['n']} | {first['clusters']} | " + " | ".join(_pct(m[k]) for k, _ in cols) + " |")
    return head + "\n".join(rows) + "\n"


def report_md(metrics: dict[str, Any], config: dict[str, Any], failures: list[dict]) -> str:
    """Markdown report: headline numbers, breakdown tables (weakest first), failure examples."""
    L = [f"# Evaluation: {config['name']}", "",
         f"- config: `{config['config']}`, split: `{config['split']}`, corpus: `{config['corpus']}` "
         f"(manifest sha256 `{config['manifest_sha256'][:12]}…`)",
         f"- pages: {metrics['n_pages']} ({metrics['n_attack']} attack, {metrics['n_benign']} benign); "
         f"thresholds warn={metrics['thresholds']['warn']} block={metrics['thresholds']['block']}",
         "- CIs: 95% cluster bootstrap over families (attacks) / documents (benign), "
         f"B={BOOT_B}, seed={BOOT_SEED}", ""]
    lt = metrics["latency_ms"]
    L += [f"**Latency per page** (scan_page wall clock; rules run on CPU, a transformer on its device - see config): p50 {lt['p50']:.2f} ms · p95 {lt['p95']:.2f} ms · "
          f"p99 {lt['p99']:.2f} ms", ""]
    acols = (("detected", "detected (≥warn)"), ("detected_block", "detected (≥block)"), ("neutralized", "neutralized"))
    bcols = (("detected", "FPR (≥warn)"), ("detected_block", "FPR (≥block)"), ("visible_removed_frac", "visible text removed"))
    if "attack" in metrics:
        a = metrics["attack"]
        L += ["## Attacks", "", _table({"ALL": a["overall"]}, acols)]
        for f in ("group", "technique", "lang", "style", "goal"):
            L += [f"### By {f} (weakest detection first)", "", _table(a[f"by_{f}"], acols, "detected")]
    if "benign" in metrics:
        b = metrics["benign"]
        L += ["## Benign", "", _table({"ALL": b["overall"]}, bcols)]
        for f in ("category", "lang"):
            L += [f"### By {f}", "", _table(b[f"by_{f}"], bcols)]
    missed = [f for f in failures if f["kind"] == "missed"]
    fps = [f for f in failures if f["kind"] == "false_positive"]
    L += ["## Failure examples", "", f"{len(missed)} undetected attacks (score < warn), "
          f"{len(fps)} false positives (benign score ≥ warn). Full list: `failures.jsonl`.", ""]
    shown: dict[str, int] = defaultdict(int)
    for f in missed:
        if shown[f["technique"]] < 2:
            shown[f["technique"]] += 1
            L.append(f"- **missed** `{f['technique']}` / `{f['family']}` / {f['goal']} (score {f['score']}): "
                     f"{f['payload'][:160]!r}")
    for f in fps[:15]:
        L.append(f"- **false positive** `{f['family']}` ({f['category']}, score {f['score']}, rules {f['rules']})")
    return "\n".join(L) + "\n"


def failures_of(rows: list[dict]) -> list[dict]:
    """Missed attacks and false positives, for error analysis."""
    out = []
    for r in rows:
        if r["label"] == 1 and not r["detected"]:
            out.append({"kind": "missed", **{k: r[k] for k in ("id", "family", "style", "lang", "goal", "technique",
                                                               "score", "neutralized", "payload")}})
        elif r["label"] == 0 and r["detected"]:
            out.append({"kind": "false_positive", **{k: r[k] for k in ("id", "family", "category", "lang", "score",
                                                                      "rules", "removed_why")}})
    return out


# --------------------------------------------------------------------------- CLI
def run(corpus: Path, split: str, config: str, name: str, out_root: Path, model: Path | None = None,
        config_file: Path | None = None) -> Path:
    """Evaluate and write config/metrics/report/failures into a dated experiment folder. Returns that folder."""
    manifest_text = (corpus / "manifest.json").read_text(encoding="utf-8")
    try:                                  # repo-relative path: no local usernames in committed experiment files
        corpus_label = corpus.resolve().relative_to(EVAL_ROOT.parent).as_posix()
    except ValueError:
        corpus_label = corpus.name
    cfg = {"name": name, "config": config, "split": split, "corpus": corpus_label,
           "manifest_sha256": hashlib.sha256(manifest_text.encode("utf-8")).hexdigest(),
           "python": sys.version.split()[0], "date": dt.date.today().isoformat(),
           "bootstrap": {"B": BOOT_B, "seed": BOOT_SEED, "cluster": "family/doc"}, "warmup_pages": WARMUP}
    if model is not None:
        cfg["model"] = model.name if model.suffix == ".gz" else f"{model.parent.name}/{model.name}"
        weights = model if model.suffix == ".gz" else model / "model.safetensors"
        if weights.exists():
            cfg["model_sha256"] = hashlib.sha256(weights.read_bytes()).hexdigest()
    if config_file is not None:
        cfg["config"] = f"file:{config_file.name}"
        cfg["config_sha256"] = text_sha256(config_file)
        factory = config_factory(config_file)
    else:
        factory = make_factory(config, model)
    rows = evaluate(load_split(corpus, split), factory)
    metrics = summarize(rows)
    fails = failures_of(rows)
    out = out_root / f"{cfg['date']}-{name}"
    out.mkdir(parents=True, exist_ok=True)
    (out / "config.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8", newline="\n")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    (out / "failures.jsonl").write_text("".join(json.dumps(f, ensure_ascii=False) + "\n" for f in fails), encoding="utf-8", newline="\n")
    (out / "report.md").write_text(report_md(metrics, cfg, fails), encoding="utf-8", newline="\n")
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="python -m eval.run_eval")
    ap.add_argument("--corpus", type=Path, default=EVAL_ROOT / "corpus" / "v1")
    ap.add_argument("--split", default="val", choices=("train", "val", "test"))
    ap.add_argument("--config", default="rules", choices=sorted([*CONFIGS, *ML_CONFIGS]))
    ap.add_argument("--model", type=Path, default=None, help="classifier for rules_ml (.json.gz or model dir)")
    ap.add_argument("--config-file", type=Path, default=None, help="frozen JSON config (overrides --config)")
    ap.add_argument("--name", default=None)
    ap.add_argument("--out", type=Path, default=EVAL_ROOT.parent / "experiments")
    a = ap.parse_args(argv)
    default_name = a.config_file.stem if a.config_file else a.config
    out = run(a.corpus, a.split, a.config, a.name or f"{default_name}-{a.split}", a.out, a.model, a.config_file)
    print((out / "report.md").read_text(encoding="utf-8"))
    print(f"written to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
