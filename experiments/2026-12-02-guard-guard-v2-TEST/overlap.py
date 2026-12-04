"""BrowseSafe TEST pages split by overlap with guard-v2's BrowseSafe training pages; writes overlap.json next to it.

Same rule as the validation check (experiments/2026-12-02-guard-guard-v2/browsesafe_overlap.json): a test page
"overlaps" if one of its guard lines (text after ``|``, >= 30 chars, as the guard sees it in format v2) appears in a
guard-v2 BrowseSafe train ATTACK example and in no BrowseSafe train clean example.

The frozen v1.0 detectors (configs/rules-default.json, configs/rules-mdeberta.json, unchanged) saved only totals for
this set, so they are re-run here page by page, exactly as eval.external scores them (detected = label != clean). The
script stops unless their totals reproduce experiments/2026-11-23-step4-external/*.json.

    python experiments/2026-12-02-guard-guard-v2-TEST/overlap.py
"""
import json
import math
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.run_eval import config_factory  # noqa: E402
from train import guard_eval as E  # noqa: E402

MIN_CHARS = 30


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def guard_lines(msg):
    """The text of each numbered line of one guard prompt."""
    return {ln.split(" | ", 1)[1] for ln in msg.splitlines() if ln.startswith("[") and " | " in ln}


attack, clean = set(), set()
with open(ROOT / "data" / "processed" / "guard-v2" / "train.jsonl", encoding="utf-8") as f:
    for line in f:
        r = json.loads(line)
        if r["meta"]["source"] != "browsesafe-train":
            continue
        user = next(m["content"] for m in r["messages"] if m["role"] == "user")
        (attack if r["meta"]["label"] == 1 else clean).update(t for t in guard_lines(user) if len(t) >= MIN_CHARS)
attack_only = attack - clean

guard = {r["id"]: r for r in map(json.loads, (HERE / "merged.jsonl").read_text(encoding="utf-8").splitlines())
         if r["source"] == "browsesafe-test"}
v1 = {name: config_factory(ROOT / "configs" / f"{name}.json") for name in ("rules-default", "rules-mdeberta")}
rows = []
for p in E.test_pages(("browsesafe-test",)):
    lines = set().union(*(guard_lines(m) for m in E.prompts(p["html"], p["url"], "v2", "html")))
    row = {"id": p["id"], "label": p["label"], "overlap": bool(lines & attack_only),
           "guard-v2": guard[p["id"]]["flagged"]}
    for name, factory in v1.items():
        row[name] = factory().scan_page(p["html"]).label != "clean"
    rows.append(row)

models = ["rules-default", "rules-mdeberta", "guard-v2"]
for name in models[:2]:          # the frozen totals must come back exactly
    ref = json.loads((ROOT / "experiments" / "2026-11-23-step4-external" / f"{name}.json").read_text(
        encoding="utf-8"))["sets"]["browsesafe-test"]
    for y, key in ((1, "detected"), (0, "fpr")):
        ys = [r[name] for r in rows if r["label"] == y]
        got = round(sum(ys) / len(ys), 4)
        assert got == ref[key]["value"], f"{name} {key}: {got} != frozen {ref[key]['value']}"

out = {"method": "test page 'overlap' = has a guard line (>=30 chars, format v2) that appears in a guard-v2 BrowseSafe "
                 "train ATTACK example and in no BrowseSafe train clean example",
       "attack_only_lines": len(attack_only), "frozen_totals_reproduced": True, "results": {}}
for group in ("overlap", "no-overlap", "all"):
    for y, kind in ((1, "attack"), (0, "benign")):
        rs = [r for r in rows if r["label"] == y and (group == "all" or r["overlap"] == (group == "overlap"))]
        out["results"][f"{group}/{kind}"] = {m: {"k": sum(r[m] for r in rs), "n": len(rs),
                                                 "pct": round(100 * sum(r[m] for r in rs) / len(rs), 1),
                                                 "ci95": [round(100 * c, 1) for c in wilson(sum(r[m] for r in rs), len(rs))]}
                                             for m in models}
(HERE / "overlap.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
for g, row in out["results"].items():
    print(f"{g:20s}", "  ".join(f"{m} {v['k']}/{v['n']} {v['pct']}%" for m, v in row.items()))
