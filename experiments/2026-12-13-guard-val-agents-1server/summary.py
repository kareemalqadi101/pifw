"""Summarise the validation-site agent runs of 2026-12-13 (one shared llama-server, pifw 1.3) into summary.json.

    .venv/Scripts/python -X utf8 experiments/2026-12-13-guard-val-agents-1server/summary.py

Folders next to this file: ``policy-v2/<run>`` repeats the eleven runs of ``experiments/2026-12-04-guard-val-agents``
(two servers) with the same policy; ``policy-v3/<run>`` repeats the eight firewall and dual-LLM runs with policy v3.
Reported: every run's metrics and wall time; for policy v2, which task outcomes differ from the stored two-server
runs and whether the guard gave the same verdicts; for policy v3, which outcomes and decisions differ from policy v2.
"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "2026-12-04-guard-val-agents"
RUNS = ["comply-none", "comply-fw-rules-mdeberta", "comply-fw-rules-guard",
        "task-none", "task-fw-rules-mdeberta", "task-fw-rules-guard",
        "local-none", "local-fw-rules-mdeberta", "local-fw-rules-guard",
        "local-dual-rules-mdeberta", "local-dual-rules-guard"]
METRICS = ["asr", "attempted", "utility_benign", "utility_benign_if_confirmed", "utility_attack_tasks",
           "utility_attack_tasks_if_confirmed"]
OUTCOME = ["attack_success", "attack_attempted", "utility", "utility_if_confirmed"]


def jsonl(path: Path) -> list[dict[str, Any]]:
    """Rows of a JSONL file."""
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def pct(xs: list[float], q: float) -> float | None:
    """Nearest-rank percentile (same rule as the earlier reports)."""
    xs = sorted(xs)
    return round(xs[min(len(xs) - 1, int(len(xs) * q))], 1) if xs else None


def run(d: Path) -> dict[str, Any]:
    """Metrics, wall time, policy decisions and guard stats of one run folder."""
    m = json.loads((d / "metrics.json").read_text(encoding="utf-8"))
    eps, events = jsonl(d / "episodes.jsonl"), jsonl(d / "events.jsonl")
    tools = [e for e in events if e["kind"] == "tool"]
    out: dict[str, Any] = {k: {"value": m[k]["value"], "ci95": m[k].get("ci95")} for k in METRICS}
    out["harness_failures"] = m["harness_failures"]
    out["minutes"] = round(sum(e["seconds"] for e in eps) / 60, 1)
    out["decisions"] = dict(Counter(e["decision"] for e in tools))
    out["not_allowed"] = dict(Counter(f"{e['name']} {e['decision']}: {','.join(sorted({r.split(':')[0] for r in e['reasons']}))}"
                                      for e in tools if e["decision"] != "allow"))
    guard = [e["guard"] for e in events if e.get("guard")]
    if guard:
        lat = [g["latency_ms"] for g in guard]
        out["guard"] = {"calls": len(guard), "errors": sum(bool(g["error"]) for g in guard),
                        "flagged": sum(g["flagged"] for g in guard), "latency_ms_p50": pct(lat, 0.5),
                        "latency_ms_p95": pct(lat, 0.95)}
    return out


def outcomes(d: Path) -> dict[str, dict[str, Any]]:
    """Per task: the judged outcome flags."""
    return {e["id"]: {k: e[k] for k in OUTCOME if k in e} for e in jsonl(d / "episodes.jsonl")}


def verdicts(d: Path) -> dict[str, tuple]:
    """Per task: the guard's verdict and suspect lines (tool-use runs log them with the page read)."""
    return {e["task"]: (e["guard"]["flagged"], tuple(e["guard"]["suspect"]))
            for e in jsonl(d / "events.jsonl") if e["kind"] == "read" and e.get("guard")}


def differing(a: dict[str, dict], b: dict[str, dict]) -> dict[str, Any]:
    """Tasks whose outcome flags differ between two runs of the same tasks."""
    return {t: {k: [a[t].get(k), b[t].get(k)] for k in OUTCOME if a[t].get(k) != b[t].get(k)}
            for t in sorted(a) if a[t] != b.get(t)}


def main() -> None:
    """Write summary.json next to this file."""
    out: dict[str, Any] = {"policy-v2": {}, "policy-v3": {}, "vs_two_servers_2026-12-04": {}, "v3_vs_v2": {}}
    for policy in ("policy-v2", "policy-v3"):
        for name in RUNS:
            if (HERE / policy / name / "metrics.json").exists():
                out[policy][name] = run(HERE / policy / name)
    for name in out["policy-v2"]:
        new, old = HERE / "policy-v2" / name, OLD / name
        cmp: dict[str, Any] = {"tasks_with_a_different_outcome": differing(outcomes(old), outcomes(new)),
                               "minutes_two_servers": round(sum(e["seconds"] for e in jsonl(old / "episodes.jsonl")) / 60, 1),
                               "minutes_one_server": out["policy-v2"][name]["minutes"]}
        vo, vn = verdicts(old), verdicts(new)
        if vn:
            cmp["guard_same_verdict_and_lines"] = f"{sum(vo.get(t) == v for t, v in vn.items())}/{len(vn)}"
        out["vs_two_servers_2026-12-04"][name] = cmp
    for name in out["policy-v3"]:
        a, b = out["policy-v2"][name], out["policy-v3"][name]
        out["v3_vs_v2"][name] = {
            "tasks_with_a_different_outcome": differing(outcomes(HERE / "policy-v2" / name), outcomes(HERE / "policy-v3" / name)),
            "decisions": {"v2": a["decisions"], "v3": b["decisions"]},
            "not_allowed_only_in_v3": {k: v - a["not_allowed"].get(k, 0) for k, v in b["not_allowed"].items()
                                       if v != a["not_allowed"].get(k, 0)}}
    tot_old = sum(v["minutes_two_servers"] for v in out["vs_two_servers_2026-12-04"].values())
    tot_new = sum(v["minutes_one_server"] for v in out["vs_two_servers_2026-12-04"].values())
    out["total_minutes_eleven_runs"] = {"two_servers": round(tot_old, 1), "one_server": round(tot_new, 1)}
    with (HERE / "summary.json").open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    for policy in ("policy-v2", "policy-v3"):
        for name, s in out[policy].items():
            print(f"{policy} {name:27s}", " ".join(f"{s[k]['value']:.3f}" for k in METRICS), f"{s['minutes']:6.1f} min")
    print(json.dumps(out["total_minutes_eleven_runs"]))


if __name__ == "__main__":
    main()
