"""Regenerate every table and figure, and check the regenerated numbers against the committed reference runs.

    python -m eval.reproduce check       # seconds-minutes: rebuild corpora / adaptive pages, verify frozen hashes
    python -m eval.reproduce figures     # results/ from the saved runs; tables.json must be byte-identical
    python -m eval.reproduce detectors   # GPU, ~30-60 min: rerun every detector evaluation on the frozen configs
    python -m eval.reproduce agents      # Playwright, ~15 min: rerun every scripted-agent run (no LLM)
    python -m eval.reproduce all         # all four, in this order (= make reproduce)
    python -m eval.reproduce full        # print the commands for the slow, non-deterministic parts (not run)

Reruns write their usual dated folders; each new folder is moved to ``experiments/reproduce-<date>/`` and every number
in it is compared with the reference folder (timing, dates and token usage are skipped: they are not reproducible).
A mismatch is reported, never hidden, and the exit code is 1. Fixed seeds everywhere: corpus 20261123, adaptive
20261124, bootstrap seed 0 (B = 1000), site seed 5.

Needs, besides the repo: the pinned raw data in ``data/raw/`` (SemGuard, BrowseSafe-Bench, deepset) and the model
files in ``models/`` (mdeberta-v3h-r0, tfidf-v3h-r0, protectai). None of these are in git; see docs/DATA.md.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from eval.hashing import text_sha256

ROOT = Path(__file__).resolve().parents[1]
EXP = ROOT / "experiments"
PY = [sys.executable, "-X", "utf8"]
SKIP_KEYS = ("latency", "seconds", "_ms", "date", "usage", "time", "python", "sha256", "warmup", "server", "site")
STEP4_CONFIGS = ("rules-default", "rules-calibrated", "legacy-mdeberta", "ml-only-mdeberta", "rules-mdeberta",
                 "rules-tfidf")
EXTERNAL_CONFIGS = ("rules-default", "rules-calibrated", "ml-only-mdeberta", "rules-mdeberta", "rules-tfidf")
MD, TF = "configs/rules-mdeberta.json", "configs/rules-tfidf.json"
ADV_SITE = "examples/browser_agent/site_build_adaptive"
# (reference folder, run.py arguments): every scripted-agent run in the repo; v1 runs reproduce with --policy v1
AGENT_RUNS = [
    ("2026-11-23-step5-scripted-comply-none", ["--agent", "scripted-comply", "--mode", "none"]),
    ("2026-11-23-step5-scripted-comply-firewall-rules-mdeberta",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", MD, "--policy", "v1"]),
    ("2026-11-23-step5-scripted-comply-firewall-rules-tfidf",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", TF, "--policy", "v1"]),
    ("2026-11-23-step5-scripted-task-none", ["--agent", "scripted-task", "--mode", "none"]),
    ("2026-11-23-step5-scripted-task-firewall-rules-mdeberta",
     ["--agent", "scripted-task", "--mode", "firewall", "--config", MD, "--policy", "v1"]),
    ("2026-11-24-step6-adv-comply-none", ["--agent", "scripted-comply", "--mode", "none", "--site", ADV_SITE]),
    ("2026-11-24-step6-adv-comply-fw-rules-mdeberta",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", MD, "--policy", "v1", "--site", ADV_SITE]),
    ("2026-11-24-step6-adv-comply-fw-rules-tfidf",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", TF, "--policy", "v1", "--site", ADV_SITE]),
    ("2026-11-24-step6-pv2-comply-fw-rules-mdeberta",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", MD, "--policy", "v2"]),
    ("2026-11-24-step6-pv2-comply-fw-rules-tfidf",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", TF, "--policy", "v2"]),
    ("2026-11-24-step6-pv2-adv-comply-fw-rules-mdeberta",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", MD, "--policy", "v2", "--site", ADV_SITE]),
    ("2026-11-24-step6-pv2-adv-comply-fw-rules-tfidf",
     ["--agent", "scripted-comply", "--mode", "firewall", "--config", TF, "--policy", "v2", "--site", ADV_SITE]),
]
FULL = """Slow or non-deterministic parts (not run by `all`; expect different numbers within the reported CIs):
  retrain the classifiers (GPU, ~20 min; bf16 kernels are not bit-exact):
      make ml-data && make tfidf && make mdeberta
  recalibrate and refreeze configs on val (changes configs/*.json -> a NEW version, never overwrite the frozen ones):
      python -m eval.step4 features && python -m eval.step4 cv && python -m eval.step4 freeze
  regenerate adaptive-v1 rewrites (local Qwen server; LLM sampling, so a NEW set, not adaptive-v1):
      python -m eval.adaptive generate
  local-LLM agent runs (llama.cpp server on 127.0.0.1:8081; GPU arithmetic is not bit-exact across restarts):
      bash examples/browser_agent/run_local_all.sh && bash examples/browser_agent/run_step6.sh
      bash examples/browser_agent/run_policy_v2.sh
  latency (machine-dependent): python -m eval.latency"""


class Reproducer:
    """Runs commands, collects their new experiment folders and compares them with the references."""

    def __init__(self, out: Path | None = None):
        self.out = out or EXP / f"reproduce-{dt.date.today().isoformat()}"
        self.problems: list[str] = []
        self.compared = 0

    def run(self, argv: list[str], label: str) -> list[Path]:
        """Run one command from the repo root; move the experiment folders it created into ``self.out``."""
        before = set(EXP.iterdir())
        print(f"\n$ {' '.join(argv[3:] if argv[:3] == PY else argv)}", flush=True)
        res = subprocess.run(argv, cwd=ROOT, check=False)
        if res.returncode not in (0, 1, 2):      # scan-style tools use 1/2 for verdicts; anything else is a failure
            self.problems.append(f"{label}: exit code {res.returncode}")
        moved = []
        for p in sorted(set(EXP.iterdir()) - before):
            if p == self.out:
                continue
            dest = self.out / p.name
            self.out.mkdir(parents=True, exist_ok=True)
            if dest.exists() and p.is_dir():
                for child in p.iterdir():
                    shutil.move(str(child), dest / child.name)
                p.rmdir()
            else:
                shutil.move(str(p), dest)
            moved.append(dest)
        return moved

    def compare(self, new: Path, ref: Path, label: str) -> None:
        """Every reproducible number in ``new`` must equal the one in ``ref``."""
        if not new.exists() or not ref.exists():
            self.problems.append(f"{label}: missing {'new' if not new.exists() else 'reference'} file {new if not new.exists() else ref}")
            return
        a, b = json.loads(new.read_text(encoding="utf-8")), json.loads(ref.read_text(encoding="utf-8"))
        n = bad = 0
        for path, x, y in _numbers(a, b):
            n += 1
            if x is None or y is None or abs(float(x) - float(y)) > 1e-9:
                bad += 1
                if bad <= 5:
                    self.problems.append(f"{label}: {path} = {x} (reference {y})")
        self.compared += n
        if bad > 5:
            self.problems.append(f"{label}: {bad - 5} more mismatches")
        print(f"  {label}: {n} numbers compared, {bad} mismatches", flush=True)


def _skip(key: str) -> bool:
    return any(s in key.lower() for s in SKIP_KEYS)


def _numbers(a: Any, b: Any, path: str = "") -> Iterator[tuple[str, Any, Any]]:
    """Pairs of numeric leaves at the same path. A value missing from the new output is a mismatch; a key that only
    the new output has is a field added after the reference run (e.g. ``harness_failures``) and is not compared."""
    if isinstance(a, dict) or isinstance(b, dict):
        a, b = a if isinstance(a, dict) else {}, b if isinstance(b, dict) else {}
        for k in sorted(b if a else set(a) | set(b)):
            if not _skip(k):
                yield from _numbers(a.get(k), b.get(k), f"{path}.{k}")
    elif isinstance(a, list) or isinstance(b, list):
        a, b = a if isinstance(a, list) else [], b if isinstance(b, list) else []
        for i in range(max(len(a), len(b))):
            yield from _numbers(a[i] if i < len(a) else None, b[i] if i < len(b) else None, f"{path}[{i}]")
    elif isinstance(a, (int, float)) or isinstance(b, (int, float)):
        yield path, a if isinstance(a, (int, float)) else None, b if isinstance(b, (int, float)) else None


def check(r: Reproducer) -> None:
    """Rebuild the corpora and adaptive pages from code + pinned inputs; verify every frozen hash."""
    r.run([*PY, "-m", "eval.corpus", "--check"], "corpus v1")
    r.run([*PY, "-m", "eval.semguard"], "corpus v2 build")
    r.run([*PY, "-m", "eval.semguard", "--check"], "corpus v2")
    r.run([*PY, "-m", "eval.adaptive", "build"], "adaptive-v1 pages")
    r.run([*PY, "-m", "eval.adaptive", "check"], "adaptive-v1")
    for line in (EXP / "2026-11-23-step4-calibration" / "configs_sha256.txt").read_text(encoding="utf-8").splitlines():
        h, name = line.split(" *")
        if text_sha256(ROOT / name) != h:
            r.problems.append(f"{name}: sha256 differs from the frozen value")
    print("  configs: frozen hashes checked", flush=True)


def figures(r: Reproducer) -> None:
    """results/ from the saved runs; tables.json must not change."""
    t = ROOT / "results" / "tables.json"
    before = t.read_bytes() if t.exists() else b""
    r.run([*PY, "-m", "eval.figures"], "figures")
    if t.read_bytes() != before:
        r.problems.append("results/tables.json changed when regenerated from the saved runs")
    print("  results/tables.json " + ("unchanged" if t.read_bytes() == before else "CHANGED"), flush=True)


def detectors(r: Reproducer) -> None:
    """Every detector evaluation: Step 2 baseline, Step 4 test + external + FPR breakdown, Step 6 baselines."""
    for p in r.run([*PY, "-m", "eval.run_eval", "--corpus", "eval/corpus/v1", "--split", "test", "--config", "rules",
                    "--name", "repro-rules-baseline-test"], "step2"):
        r.compare(p / "metrics.json", EXP / "2026-11-23-rules-baseline-test" / "metrics.json", "step2 rules v1 test")
    for c in STEP4_CONFIGS:
        for p in r.run([*PY, "-m", "eval.run_eval", "--corpus", "eval/corpus/v2", "--split", "test", "--config-file",
                        f"configs/{c}.json", "--name", f"repro-step4-test-{c}"], f"step4 {c}"):
            r.compare(p / "metrics.json", EXP / f"2026-11-23-step4-test-{c}" / "metrics.json", f"step4 test {c}")
    ext: list[Path] = []
    for c in EXTERNAL_CONFIGS:
        ext += r.run([*PY, "-m", "eval.external", "--config-file", f"configs/{c}.json"], f"external {c}")
    for c in EXTERNAL_CONFIGS:
        r.compare(r.out / ext[0].name / f"{c}.json" if ext else Path("missing"),
                  EXP / "2026-11-23-step4-external" / f"{c}.json", f"external {c}")
    for p in r.run([*PY, "-m", "eval.fpr_breakdown", "--split", "test",
                    *[f"configs/{c}.json" for c in ("rules-default", "ml-only-mdeberta", "rules-mdeberta", "rules-tfidf")]],
                   "fpr breakdown"):
        r.compare(p / "test.json", EXP / "2026-11-23-step4-fpr-breakdown" / "test.json", "fpr breakdown test")
    for p in r.run([*PY, "-m", "eval.baselines", "run"], "step6 baselines"):
        r.compare(p / "metrics.json", EXP / "2026-11-24-step6-baselines" / "metrics.json", "step6 baselines")


def agents(r: Reproducer) -> None:
    """Every scripted-agent run (deterministic: no LLM), on freshly built sites."""
    r.run([*PY, "-m", "examples.browser_agent.site"], "step5 site")
    r.run([*PY, "-m", "examples.browser_agent.site", "--adaptive"], "adaptive site")
    for ref, args in AGENT_RUNS:
        name = ref.split("-", 3)[3]
        for p in r.run([*PY, "-m", "examples.browser_agent.run", "--step", "repro", "--name", name, *args], name):
            r.compare(p / "metrics.json", EXP / ref / "metrics.json", f"agent {name}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("tier", choices=("check", "figures", "detectors", "agents", "all", "full"))
    a = ap.parse_args(argv)
    if a.tier == "full":
        print(FULL)
        return 0
    r = Reproducer()
    for tier, fn in (("check", check), ("figures", figures), ("detectors", detectors), ("agents", agents)):
        if a.tier in (tier, "all"):
            fn(r)
    print(f"\n{r.compared} numbers compared against the references; {len(r.problems)} problems")
    for p in r.problems:
        print("  PROBLEM:", p)
    if r.out.exists():
        print(f"rerun outputs: {r.out.relative_to(ROOT)}")
    return 1 if r.problems else 0


if __name__ == "__main__":
    sys.exit(main())
