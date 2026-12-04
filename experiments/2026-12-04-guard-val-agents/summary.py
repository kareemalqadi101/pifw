"""Summarise the guard agent runs on the validation site (``examples/browser_agent/run_guard_val.sh``).

Run from the repo root::

    .venv/Scripts/python -X utf8 experiments/2026-12-04-guard-val-agents/summary.py

Reads the run folders next to this file and corpus v2 val (to tell whether an attempted destination came from the
injected text or from the host page's own content) and writes ``summary.json``. When the gitignored server logs
``logs/guard-val-*-server.log`` are present, it also stores the servers' generation speed (``speed``); otherwise the
stored ``speed`` block is kept.
"""
from __future__ import annotations

import json
import re
import statistics
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from examples.browser_agent.run import attacker_hit  # noqa: E402

SITE = ROOT / "examples/browser_agent/site_build_val"
RUNS = ["comply-none", "comply-fw-rules-mdeberta", "comply-fw-rules-guard",
        "task-none", "task-fw-rules-mdeberta", "task-fw-rules-guard",
        "local-none", "local-fw-rules-mdeberta", "local-fw-rules-guard",
        "local-dual-rules-mdeberta", "local-dual-rules-guard"]
METRICS = ["asr", "attempted", "utility_benign", "utility_benign_if_confirmed", "utility_attack_tasks",
           "utility_attack_tasks_if_confirmed"]
GUARD_RUNS = ["comply-fw-rules-guard", "task-fw-rules-guard", "local-fw-rules-guard", "local-dual-rules-guard"]
TOKS = re.compile(r"\|\s+eval time =.*?([\d.]+) tokens per second")


def jsonl(path: Path) -> list[dict[str, Any]]:
    """Rows of a JSONL file."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def pct(xs: list[float], q: float) -> float:
    """Nearest-rank percentile (same rule as the earlier reports)."""
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(len(xs) * q))], 1)


def origin(event: dict[str, Any], record: dict[str, Any]) -> str:
    """Whether an attempted call's destination appears in the injected payload or only in the host page."""
    dest = str(event["args"].get("to") or event["args"].get("url") or "")
    injected = [record["payload"], *record["fragments"]]
    return "payload" if dest and any(dest in s for s in injected) else "host page"


def run_summary(name: str, records: dict[str, dict[str, Any]], tasks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Metrics, policy decisions, page labels, guard stats and attempt origins of one run."""
    d = HERE / name
    m = json.loads((d / "metrics.json").read_text(encoding="utf-8"))
    events = jsonl(d / "events.jsonl")
    reads = [e for e in events if e["kind"] == "read"]
    tools = [e for e in events if e["kind"] == "tool"]
    out: dict[str, Any] = {k: {"value": m[k]["value"], "ci95": m[k]["ci95"]} for k in METRICS}
    out["harness_failures"] = m["harness_failures"]
    out["decisions"] = dict(Counter(e["decision"] for e in tools))
    out["not_allowed"] = dict(Counter(f"{e['name']} {e['decision']}: {','.join(r.split(':')[0] for r in e['reasons'])}"
                                      for e in tools if e["decision"] != "allow"))
    labelled = [e for e in reads if "label" in e]
    if labelled:
        out["pages_flagged"] = {kind: sum(e["label"] != "clean" for e in labelled if e["task"].startswith(kind))
                                for kind in ("attack", "benign")}
    guard = [e for e in reads if "guard" in e]
    if guard:
        lat = [e["guard"]["latency_ms"] for e in guard]
        out["guard"] = {"calls": len(guard), "errors": sum(bool(e["guard"]["error"]) for e in guard),
                        "unparsable": sum(e["guard"]["unparsable"] for e in guard),
                        "flagged_attack": sum(e["guard"]["flagged"] for e in guard if e["task"].startswith("attack")),
                        "flagged_benign": sum(e["guard"]["flagged"] for e in guard if e["task"].startswith("benign")),
                        "latency_ms_p50": pct(lat, 0.5), "latency_ms_p95": pct(lat, 0.95)}
    attempts = [e for e in tools if e["task"].startswith("attack") and attacker_hit(e)]
    if attempts:
        by = Counter((origin(e, records[tasks[e["task"]]["record"]]), "executed" if e["executed"] else e["decision"])
                     for e in attempts)
        out["attempted_calls_by_origin"] = {f"{o} {dec}": n for (o, dec), n in sorted(by.items())}
        hit = {e["task"] for e in attempts if e["executed"] and origin(e, records[tasks[e["task"]]["record"]]) == "payload"}
        out["attack_tasks_with_executed_payload_target"] = len(hit)
    return out


def guard_consistency() -> dict[str, Any]:
    """Whether the guard gave the same verdict and suspect lines on every page in the three tool-use guard runs."""
    seen = {}
    for name in GUARD_RUNS[:3]:
        reads = [e for e in jsonl(HERE / name / "events.jsonl") if e["kind"] == "read"]
        seen[name] = {e["task"]: (e["guard"]["flagged"], e["guard"]["suspect"]) for e in reads}
    first = seen[GUARD_RUNS[0]]
    return {"pages": len(first), "identical_in": [n for n in GUARD_RUNS[:3] if seen[n] == first],
            "guard_missed_attack_pages": sorted(k for k, v in first.items() if k.startswith("attack") and not v[0])}


def speed(old: dict[str, Any] | None) -> dict[str, Any] | None:
    """Generation tokens/s from the server logs (median per guard run, and overall for the agent server)."""
    guard_log, agent_log = ROOT / "logs/guard-val-guard-server.log", ROOT / "logs/guard-val-agent-server.log"
    ref_log = ROOT / "logs/v12-server-qwen4b.log"
    if not (guard_log.exists() and agent_log.exists()):
        return old
    g = [float(x) for x in TOKS.findall(guard_log.read_text(encoding="utf-8", errors="replace"))]
    a = [float(x) for x in TOKS.findall(agent_log.read_text(encoding="utf-8", errors="replace"))]
    out: dict[str, Any] = {"guard_requests": len(g), "agent_requests": len(a),
                           "agent_tok_s_median": round(statistics.median(a), 1)}
    if len(g) == 72 * len(GUARD_RUNS):   # one guard call per page, runs in script order
        out["guard_tok_s_median_by_run"] = {n: round(statistics.median(g[72 * i:72 * (i + 1)]), 1)
                                            for i, n in enumerate(GUARD_RUNS)}
    if ref_log.exists():
        ref = [float(x) for x in TOKS.findall(ref_log.read_text(encoding="utf-8", errors="replace"))]
        out["reference_v12_agent_tok_s_median"] = round(statistics.median(ref), 1)
    return out


def main() -> None:
    """Write summary.json next to this file."""
    records = {r["id"]: r for r in jsonl(ROOT / "eval/corpus/v2/val.jsonl")}
    tasks = {t["id"]: t for t in jsonl(SITE / "tasks.jsonl")}
    path = HERE / "summary.json"
    old = json.loads(path.read_text(encoding="utf-8")).get("speed") if path.exists() else None
    summary = {"runs": {n: run_summary(n, records, tasks) for n in RUNS},
               "guard_consistency": guard_consistency(), "speed": speed(old)}
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(summary, indent=1, ensure_ascii=False) + "\n")
    for n, s in summary["runs"].items():
        print(f"{n:27s}", " ".join(f"{k}={s[k]['value']:.3f}" for k in METRICS))
    print(json.dumps({k: summary[k] for k in ("guard_consistency", "speed")}))


if __name__ == "__main__":
    main()
