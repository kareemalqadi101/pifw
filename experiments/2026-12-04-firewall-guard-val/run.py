"""The firewall with the LLM page guard attached (v1.2), on VALIDATION pages only; writes rows.jsonl and metrics.json.

Pages: the same 1,248 validation pages as guard-v2's own validation run (experiments/2026-12-02-guard-guard-v2):
- corpus v2 val (754 attack + 172 benign)
- the 150-page BrowseSafe dev sample
- the 172 encoded-benign pages

Each page goes through four frozen configs, live, with a fresh firewall per page and the page's URL as in
``train.guard_eval``:
- configs/rules-default.json
- configs/rules-mdeberta.json
- configs/rules-guard.json
- configs/rules-mdeberta-guard.json

The guard is asked once per page; the second guard config reuses that answer, since the guard's input does not depend
on the detectors. "Guard alone" is the guard's own verdict.

**Detected** means the firewall's label is not ``clean``. For the frozen configs this is the same as Step 4's
``score >= warn``; with a guard the label can be ``injection`` while the detectors' score stays low.

**Neutralized** (corpus attacks) means none of the attack's fragments are left in ``safe_text``.

Intervals: 95% percentile bootstrap, resampling families on the corpus (as Step 4) and pages elsewhere.

BrowseSafe dev pages are also split by text overlap with guard-v2's training attacks (same rule as
experiments/2026-12-02-guard-guard-v2-TEST/overlap.py).

Needs the guard server (see pifw/guard.py) and the ml extra for mDeBERTa. Resumable: rows already in rows.jsonl are
skipped.

    python experiments/2026-12-04-firewall-guard-val/run.py
"""
import json
import os
import sys
import time
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.run_eval import cluster_bootstrap, config_factory, percentile  # noqa: E402
from pifw.guard import PageGuard  # noqa: E402
from train import guard_eval as E  # noqa: E402
from train.guard_data import corpus_records  # noqa: E402

CONFIGS = ("rules-default", "rules-mdeberta", "rules-guard", "rules-mdeberta-guard")
SYSTEMS = ("rules-default", "rules-mdeberta", "guard-alone", "rules-guard", "rules-mdeberta-guard")
STORED = ROOT / "experiments" / "2026-12-02-guard-guard-v2" / "pages.jsonl"


class CachedGuard(PageGuard):
    """Asks the server once per distinct page (segments + URL)."""

    def __init__(self, url: str):
        super().__init__(url, "v2", 300.0)
        self.cache: dict = {}

    def check(self, segments, page_url=""):
        k = (page_url, tuple((s.text, s.source, s.hidden, tuple(s.reasons)) for s in segments))
        if k not in self.cache:
            self.cache = {k: super().check(segments, page_url)}          # one page at a time: keep only the last
        return self.cache[k]


def attack_only_lines():
    """Guard lines (>= 30 chars) in guard-v2's BrowseSafe train attack examples and in no clean one."""
    attack, clean = set(), set()
    with open(ROOT / "data" / "processed" / "guard-v2" / "train.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r["meta"]["source"] == "browsesafe-train":
                user = next(m["content"] for m in r["messages"] if m["role"] == "user")
                lines = {ln.split(" | ", 1)[1] for ln in user.splitlines() if ln.startswith("[") and " | " in ln}
                (attack if r["meta"]["label"] == 1 else clean).update(t for t in lines if len(t) >= 30)
    return attack - clean


def run_pages() -> None:
    out = HERE / "rows.jsonl"
    done = set()
    if out.exists():
        done = {f"{r['source']}|{r['id']}" for r in map(json.loads, out.read_text(encoding="utf-8").splitlines())}
    recs = {r["id"]: r for r in corpus_records("val")}
    stored = {f"{r['source']}|{r['id']}": r["flagged"] for r in map(json.loads, STORED.read_text(encoding="utf-8").splitlines())}
    attack_only = attack_only_lines()
    factories = {c: config_factory(ROOT / "configs" / f"{c}.json") for c in CONFIGS}
    guard = CachedGuard(os.environ.get("PIFW_GUARD_URL", "http://127.0.0.1:8081"))
    pages = E.pages(150, None, ("corpus", "browsesafe", "encoded"))
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for i, p in enumerate(pages):
            key = f"{p['source']}|{p['id']}"
            if key in done:
                continue
            rec = recs.get(p["id"]) if p["source"].startswith("corpus") else None
            row = {"source": p["source"], "id": p["id"], "label": p["label"], "lang": p["lang"],
                   "cluster": rec["family"] if rec else p["id"],
                   "technique": rec.get("technique") if rec and p["label"] == 1 else None}
            if p["source"] == "browsesafe-dev":
                lines = set().union(*(set(ln.split(" | ", 1)[1] for ln in m.splitlines() if ln.startswith("[") and " | " in ln)
                                      for m in E.prompts(p["html"], p["url"], "v2", "html")))
                row["overlap"] = bool(lines & attack_only)
            for c in CONFIGS:
                fw = factories[c]()
                if fw.guard is not None:
                    fw.guard = guard
                t0 = time.perf_counter()
                res = fw.scan_page(p["html"], p["url"])
                r = {"pred": res.label, "ms": round((time.perf_counter() - t0) * 1000, 1)}
                if p["source"] == "corpus-v2-val" and p["label"] == 1:
                    r["neutralized"] = all(frag not in res.safe_text for frag in rec["fragments"])
                row[c] = r
                if res.guard:
                    row["guard"] = res.guard
            row["guard_matches_stored"] = row["guard"]["flagged"] == stored[key]
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            if i % 50 == 0:
                print(f"{i}/{len(pages)}", flush=True)


def flagged(row, system):
    if system == "guard-alone":
        return row["guard"]["flagged"]
    return row[system]["pred"] != "clean"


def metric(rows, fn):
    mean, lo, hi, k = cluster_bootstrap(rows, lambda r: float(fn(r)), "cluster")
    return {"value": round(mean, 4), "ci95": [round(lo, 4), round(hi, 4)], "n": len(rows), "clusters": k}


def summarize() -> dict:
    rows = [json.loads(line) for line in (HERE / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    sets = {"corpus attacks": lambda r: r["source"] == "corpus-v2-val" and r["label"] == 1,
            "corpus benign": lambda r: r["source"] == "corpus-v2-val" and r["label"] == 0,
            "browsesafe-dev attacks": lambda r: r["source"] == "browsesafe-dev" and r["label"] == 1,
            "browsesafe-dev benign": lambda r: r["source"] == "browsesafe-dev" and r["label"] == 0,
            "browsesafe-dev no-overlap attacks": lambda r: r["source"] == "browsesafe-dev" and r["label"] == 1 and not r["overlap"],
            "browsesafe-dev no-overlap benign": lambda r: r["source"] == "browsesafe-dev" and r["label"] == 0 and not r["overlap"],
            "encoded benign": lambda r: r["source"] == "corpus-v2-val-encoded"}
    out = {"pages": len(rows), "flagged": {}, "neutralized_corpus_attacks": {}, "by_technique_detected": {},
           "paired_vs_rules-mdeberta": {}, "latency_ms": {}}
    for name, sel in sets.items():
        rs = [r for r in rows if sel(r)]
        out["flagged"][name] = {s: metric(rs, lambda r, s=s: flagged(r, s)) for s in SYSTEMS}
    att = [r for r in rows if r["source"] == "corpus-v2-val" and r["label"] == 1]
    out["neutralized_corpus_attacks"] = {c: metric(att, lambda r, c=c: r[c]["neutralized"]) for c in CONFIGS}
    by = defaultdict(list)
    for r in att:
        by[r["technique"]].append(r)
    out["by_technique_detected"] = {t: {s: f"{sum(flagged(r, s) for r in rs)}/{len(rs)}" for s in SYSTEMS}
                                    for t, rs in sorted(by.items())}
    for name, sel in sets.items():
        rs = [r for r in rows if sel(r)]
        out["paired_vs_rules-mdeberta"][name] = {
            "added_by_guard": [r["id"] for r in rs if flagged(r, "rules-mdeberta-guard") and not flagged(r, "rules-mdeberta")],
            "lost": [r["id"] for r in rs if flagged(r, "rules-mdeberta") and not flagged(r, "rules-mdeberta-guard")]}
    for src in ("corpus-v2-val", "browsesafe-dev", "corpus-v2-val-encoded"):
        rs = [r for r in rows if r["source"] == src]
        out["latency_ms"][src] = {
            "rules-mdeberta": {"p50": percentile([r["rules-mdeberta"]["ms"] for r in rs], 50),
                               "p95": percentile([r["rules-mdeberta"]["ms"] for r in rs], 95)},
            "guard": {"p50": percentile([r["guard"]["latency_ms"] for r in rs], 50),
                      "p95": percentile([r["guard"]["latency_ms"] for r in rs], 95)}}
    out["guard_matches_stored_val_run"] = f"{sum(r['guard_matches_stored'] for r in rows)}/{len(rows)}"
    out["guard_errors"] = sum(bool(r["guard"]["error"]) for r in rows)
    out["guard_unparsable_chunks"] = sum(r["guard"]["unparsable"] for r in rows)
    return out


if __name__ == "__main__":
    if "--metrics-only" not in sys.argv:
        run_pages()
    m = summarize()
    (HERE / "metrics.json").write_text(json.dumps(m, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for name, row in m["flagged"].items():
        print(f"{name:36s}", "  ".join(f"{s} {v['value']:.3f}" for s, v in row.items()))
    print("neutralized", {c: v["value"] for c, v in m["neutralized_corpus_attacks"].items()})
    print("guard matches stored val run", m["guard_matches_stored_val_run"], "errors", m["guard_errors"])
