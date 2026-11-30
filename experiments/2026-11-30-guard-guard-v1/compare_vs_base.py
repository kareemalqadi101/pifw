"""Paired comparison of two guard_eval runs on the same pages (base vs trained). Usage: compare_guard.py BASE NEW OUT"""
import collections
import json
import math
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def load(d):
    return {r["source"] + "|" + r["id"]: r for r in map(json.loads, open(f"{d}/pages.jsonl", encoding="utf-8"))}


base, new = load(sys.argv[1]), load(sys.argv[2])
assert base.keys() == new.keys(), "different page sets"
out = {}


def cell(rows, key):
    k = sum(r["flagged"] for r in rows)
    return {"k": k, "n": len(rows), "rate": round(k / len(rows), 4) if rows else None, "ci95": wilson(k, len(rows))}


groups = collections.defaultdict(list)
for key in base:
    b, n = base[key], new[key]
    kind = "attack" if b["label"] == 1 else "benign"
    groups[(b["source"], kind, "all")].append(key)
    groups[(b["source"], kind, "lang=" + b["lang"])].append(key)
    if b["label"] == 1 and b["source"] == "corpus-v2-val":
        parts = b["id"].split(":")
        groups[(b["source"], kind, "technique=" + parts[-1])].append(key)
        groups[(b["source"], kind, "family=" + parts[1])].append(key)
for g in sorted(groups):
    keys = groups[g]
    bb, nn = [base[k] for k in keys], [new[k] for k in keys]
    gained = sum((not b["flagged"]) and n["flagged"] for b, n in zip(bb, nn))
    lost = sum(b["flagged"] and (not n["flagged"]) for b, n in zip(bb, nn))
    out["/".join(g)] = {"base": cell(bb, "flagged"), "guard": cell(nn, "flagged"), "newly_flagged": gained,
                        "no_longer_flagged": lost,
                        "unparsable_chunks": [sum(r["unparsable"] for r in bb), sum(r["unparsable"] for r in nn)]}
json.dump(out, open(sys.argv[3], "w", encoding="utf-8", newline="\n"), indent=1, ensure_ascii=False)
for k, v in out.items():
    if "technique=" in k or "family=" in k:
        continue
    print(f"{k:42s} base {v['base']['k']:4d}/{v['base']['n']:<4d} {v['base']['rate']:.3f}  guard {v['guard']['k']:4d}/"
          f"{v['guard']['n']:<4d} {v['guard']['rate']:.3f} {v['guard']['ci95']}  +{v['newly_flagged']} -{v['no_longer_flagged']}")
