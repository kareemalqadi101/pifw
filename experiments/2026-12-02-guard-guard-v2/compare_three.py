"""Untrained 4B vs guard-v1 vs guard-v2 on the same validation pages (paired). Writes compare_three.json next to it.

    python experiments/2026-12-02-guard-guard-v2/compare_three.py
"""
import json
import math
import random
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from train.data import SEED  # noqa: E402
from train.guard_data import add_encoded, corpus_records, decoded_hint  # noqa: E402

E = ROOT / "experiments"
RUNS = {"base": ["2026-11-30-guard-base-4b-zeroshot", "2026-11-30-guard-base-4b-encoded"],
        "guard-v1": ["2026-11-30-guard-guard-v1", "2026-11-30-guard-guard-v1-encoded"],
        "guard-v2": ["2026-12-02-guard-guard-v2"]}


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def load(dirs):
    out = {}
    for d in dirs:
        with open(E / d / "pages.jsonl", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                out[r["source"] + "|" + r["id"]] = r
    return out


def encoded_kinds():
    """The value each encoded-benign val page got (replays guard_eval's fixed seed)."""
    rng, kind = random.Random(f"{SEED}:encoded-eval"), {}
    for r in corpus_records("val"):
        if int(r["label"]) == 0:
            _, value = add_encoded(r["html"], rng, r["lang"])
            enc = "hex" if re.fullmatch(r"[0-9a-f]+", value) else "base64"
            kind[r["id"]] = enc + ("-text" if decoded_hint(value) else "-opaque")
    return kind


runs = {name: load(dirs) for name, dirs in RUNS.items()}
keys = set.intersection(*(set(r) for r in runs.values()))
for name, r in runs.items():
    assert set(r) == keys, f"{name} has a different page set"
kinds = encoded_kinds()
groups = defaultdict(list)
for k in keys:
    r = runs["base"][k]
    kind = "attack" if r["label"] == 1 else "benign"
    groups[(r["source"], kind, "all")].append(k)
    groups[(r["source"], kind, "lang=" + r["lang"])].append(k)
    if r["source"] == "corpus-v2-val" and r["label"] == 1:
        groups[(r["source"], kind, "technique=" + r["id"].split(":")[-1])].append(k)
    if r["source"] == "corpus-v2-val-encoded":
        groups[(r["source"], kind, "value=" + kinds[r["id"]])].append(k)
out = {}
for g in sorted(groups):
    ks = groups[g]
    row = {}
    for name, r in runs.items():
        hits = sum(r[k]["flagged"] for k in ks)
        row[name] = {"k": hits, "n": len(ks), "rate": round(hits / len(ks), 4), "ci95": wilson(hits, len(ks))}
    row["v1_to_v2"] = {"newly_flagged": sum((not runs["guard-v1"][k]["flagged"]) and runs["guard-v2"][k]["flagged"] for k in ks),
                       "no_longer_flagged": sum(runs["guard-v1"][k]["flagged"] and not runs["guard-v2"][k]["flagged"] for k in ks)}
    row["unparsable_chunks"] = {name: sum(r[k]["unparsable"] for k in ks) for name, r in runs.items()}
    out["/".join(g)] = row
(HERE / "compare_three.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
for g, row in out.items():
    if "technique=" in g:
        continue
    cells = "  ".join(f"{n} {row[n]['k']:3d}/{row[n]['n']:<3d} {row[n]['rate']:.3f}" for n in RUNS)
    print(f"{g:44s} {cells}  v1->v2 +{row['v1_to_v2']['newly_flagged']} -{row['v1_to_v2']['no_longer_flagged']}")
