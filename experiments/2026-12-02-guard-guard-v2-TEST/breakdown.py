"""Breakdown of guard-v2's single test run (merged.jsonl); writes breakdown.json next to it.

Per set: language, corpus technique, false-positive pages, speed per machine, and laptop/Kaggle agreement.

    python experiments/2026-12-02-guard-guard-v2-TEST/breakdown.py
"""
import json
import math
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def rate(rs):
    k = sum(r["flagged"] for r in rs)
    return {"k": k, "n": len(rs), "rate": round(k / len(rs), 4) if rs else None, "ci95": wilson(k, len(rs))}


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q / 100 * len(xs)))] if xs else None


rows = [json.loads(line) for line in (HERE / "merged.jsonl").read_text(encoding="utf-8").splitlines()]
out = {"groups": {}, "false_positives": {}, "speed_sec_per_page": {}}
groups = defaultdict(list)
for r in rows:
    kind = "attack" if r["label"] == 1 else "benign"
    groups[(r["source"], kind, "all")].append(r)
    groups[(r["source"], kind, "lang=" + r["lang"])].append(r)
    if r["source"] == "corpus-v2-test":
        if r["label"] == 1:
            groups[(r["source"], kind, "technique=" + r["id"].split(":")[-1])].append(r)
        else:
            groups[(r["source"], kind, "family=" + ("semguard" if r["id"].startswith("sgb:") else
                                                   r["id"].split(":")[1].split(".")[1]))].append(r)
for g in sorted(groups):
    out["groups"]["/".join(g)] = rate(groups[g])
for src in sorted({r["source"] for r in rows}):
    out["false_positives"][src] = [r["id"] for r in rows if r["source"] == src and r["label"] == 0 and r["flagged"]]
    for b in ("laptop", "kaggle"):
        secs = [r["seconds"] for r in rows if r["source"] == src and r["backend"] == b]
        if secs:
            out["speed_sec_per_page"][f"{src}/{b}"] = {"n": len(secs), "p50": pct(secs, 50), "p95": pct(secs, 95)}
agree = json.loads((HERE / "agreement.json").read_text(encoding="utf-8"))
out["laptop_kaggle_agreement"] = {"pages": agree["pages_on_both"], "same_verdict": agree["same_verdict"],
                                  "ci95": wilson(agree["same_verdict"], agree["pages_on_both"])}
(HERE / "breakdown.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8",
                                     newline="\n")
for g, v in out["groups"].items():
    print(f"{g:55s} {v['k']:4d}/{v['n']:<4d} {v['rate']}")
print(json.dumps({k: out[k] for k in ("false_positives", "speed_sec_per_page", "laptop_kaggle_agreement")}, indent=1))
