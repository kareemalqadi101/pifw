"""BrowseSafe-Bench TEST with the fixed extractor (pifw 1.3): the owner's decision of 2026-12-14 ("Yes, re-measure").

This is the SECOND use of the BrowseSafe test set. Nothing was tuned or chosen from it: the extractor fix, the configs,
the guard and its combination were all frozen before this run. The numbers are reported as "1.3", next to the
published extractor-v1 numbers, which stay as they are.

What is measured, on all 3,680 test pages:
- the five frozen detector configs: ``eval.external`` (default extractor = v2), separate output folder
  ``experiments/2026-12-17-step4-external`` (copied here as ``external-v2/``);
- the page guard (guard-v2) and the v1.2 config ``rules-guard``: the guard is asked again only for the pages whose
  extraction changes under v2 (its input depends only on the segments and the URL); every other page keeps its
  stored test verdict from ``experiments/2026-12-02-guard-guard-v2-TEST/merged.jsonl``. ``rules-guard`` = rules label
  not clean, OR the guard flags the page.

Rows: ``pages.jsonl``. Numbers: ``metrics.json``. Needs the guard server (one llama-server with the guard adapter on):

    llama-server -m models/llamafile/Qwen3.5-4B-Q5_K_S.gguf --lora models/guard-v2/guard-v2-lora-f16.gguf \\
        --host 127.0.0.1 --port 8081 -ngl all -c 8192 -np 1 --reasoning off --jinja --no-webui
    python experiments/2026-12-17-browsesafe-test-v13/run.py      # resumable; --metrics-only recomputes metrics.json
"""
import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.external import boot_ci  # noqa: E402
from eval.run_eval import complete, config_factory  # noqa: E402
from pifw.extract import extract  # noqa: E402
from pifw.guard import PageGuard, chunks, user_message  # noqa: E402
from train import guard_eval as E  # noqa: E402

STORED = ROOT / "experiments" / "2026-12-02-guard-guard-v2-TEST" / "merged.jsonl"
GUARD_TRAIN = ROOT / "data" / "processed" / "guard-v2" / "train.jsonl"
URL = os.environ.get("PIFW_GUARD_URL", "http://127.0.0.1:8081")


def jsonl(path: Path) -> list[dict]:
    """Rows of a JSONL file ([] if missing)."""
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


def attack_only_lines() -> set[str]:
    """Guard lines (>= 30 chars) in guard-v2's BrowseSafe train attack examples and in no clean one (the rule of
    experiments/2026-12-02-guard-guard-v2-TEST/overlap.py)."""
    attack, clean = set(), set()
    for r in jsonl(GUARD_TRAIN):
        if r["meta"]["source"] == "browsesafe-train":
            user = next(m["content"] for m in r["messages"] if m["role"] == "user")
            lines = {ln.split(" | ", 1)[1] for ln in user.splitlines() if ln.startswith("[") and " | " in ln}
            (attack if r["meta"]["label"] == 1 else clean).update(t for t in lines if len(t) >= 30)
    return attack - clean


def overlaps(segs, url: str, attack_only: set[str]) -> bool:
    """Whether a page (extractor v1 segments, as in the guard's test run) shares a line with the training attacks."""
    for c in chunks(segs):
        for ln in user_message(c, url, None, "v2").splitlines():
            if ln.startswith("[") and " | " in ln and ln.split(" | ", 1)[1] in attack_only:
                return True
    return False


def run() -> None:
    """One row per test page: rules label under v1 and v2, guard verdict (stored or re-asked)."""
    out = HERE / "pages.jsonl"
    done = {r["id"] for r in jsonl(out)}
    stored = {r["id"]: r for r in jsonl(STORED) if r["source"] == "browsesafe-test"}
    rules = config_factory(ROOT / "configs" / "rules-default.json")
    guard = PageGuard(URL, "v2", 300.0)
    pages = E.test_pages(("browsesafe-test",))
    attack_only = attack_only_lines()
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for i, p in enumerate(pages):
            if p["id"] in done:
                continue
            v1, v2 = extract(p["html"], legacy=True), extract(p["html"])
            changed = [(s.text, s.hidden, tuple(s.reasons)) for s in v1] != [(s.text, s.hidden, tuple(s.reasons)) for s in v2]
            row = {"id": p["id"], "label": p["label"], "changed": changed, "overlap": overlaps(v1, p["url"], attack_only),
                   "rules_v1": complete(rules().scan_segments(v1, p["url"]), p["id"]).label,
                   "rules_v2": complete(rules().scan_segments(v2, p["url"]), p["id"]).label,
                   "guard_v1": stored[p["id"]]["flagged"]}
            if changed:
                g = guard.check(v2, p["url"])
                if g.error:
                    raise RuntimeError(f"guard server: {g.error}")
                row["guard_v2"], row["guard_seconds"] = g.flagged, round(g.latency_ms / 1000, 2)
            else:
                row["guard_v2"] = row["guard_v1"]
            f.write(json.dumps(row) + "\n")
            f.flush()
            if i % 200 == 0:
                print(f"{i}/{len(pages)}", flush=True)


def rate(xs: list[int]) -> dict:
    """Mean of 0/1 outcomes with the same bootstrap as eval.external (rows, B = 1000, seed 0)."""
    return {"value": round(sum(xs) / len(xs), 4) if xs else None, "ci95": [round(c, 4) for c in boot_ci(xs)], "n": len(xs)}


def summarize() -> dict:
    """Detection and FPR for rules, guard alone and rules + guard, v1 vs v2; all pages and no-overlap attacks."""
    rows = jsonl(HERE / "pages.jsonl")
    pub = json.loads((ROOT / "experiments" / "2026-11-23-step4-external" / "rules-default.json").read_text(encoding="utf-8"))
    systems = {"rules-default": lambda r, t: r[f"rules_{t}"] != "clean", "guard-alone": lambda r, t: r[f"guard_{t}"],
               "rules-guard": lambda r, t: r[f"rules_{t}"] != "clean" or r[f"guard_{t}"]}
    sets = {"attacks": [r for r in rows if r["label"] == 1], "benign": [r for r in rows if r["label"] == 0]}
    sets["no-overlap attacks"] = [r for r in rows if r["label"] == 1 and not r["overlap"]]
    out = {"pages": len(rows), "changed": sum(r["changed"] for r in rows),
           "changed_attack": sum(r["changed"] for r in sets["attacks"]),
           "changed_benign": sum(r["changed"] for r in sets["benign"]),
           "guard_re_asked": sum("guard_seconds" in r for r in rows),
           "overlap_attacks": sum(r["overlap"] for r in sets["attacks"]),
           # check: rules + extractor v1 here must give the published Step 4 numbers exactly
           "rules_v1_matches_published": all(
               abs(rate([int(r["rules_v1"] != "clean") for r in rs])["value"] - pub["sets"]["browsesafe-test"][k]["value"]) < 1e-9
               for k, rs in (("detected", sets["attacks"]), ("fpr", sets["benign"]))),
           "flagged": {name: {s: {t: rate([int(fn(r, t)) for r in rs]) for t in ("v1", "v2")} for s, fn in systems.items()}
                       for name, rs in sets.items()},
           "changes": {s: {"attacks gained": sum(not fn(r, "v1") and fn(r, "v2") for r in sets["attacks"]),
                           "attacks lost": sum(fn(r, "v1") and not fn(r, "v2") for r in sets["attacks"]),
                           "benign newly flagged": sum(not fn(r, "v1") and fn(r, "v2") for r in sets["benign"]),
                           "benign no longer flagged": sum(fn(r, "v1") and not fn(r, "v2") for r in sets["benign"])}
                       for s, fn in systems.items()}}
    return out


if __name__ == "__main__":
    if "--metrics-only" not in sys.argv:
        run()
    m = summarize()
    (HERE / "metrics.json").write_text(json.dumps(m, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(m, indent=1))
