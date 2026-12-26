"""Regenerate every table and figure, and check the regenerated numbers against the committed reference runs.

    python -m eval.reproduce check       # seconds-minutes: rebuild corpora / adaptive pages, verify frozen hashes
    python -m eval.reproduce figures     # results/ from the saved runs; tables.json must be byte-identical
    python -m eval.reproduce detectors   # GPU, ~30-60 min: rerun every detector evaluation on the frozen configs
    python -m eval.reproduce agents      # Playwright, ~15 min: rerun every scripted-agent run (no LLM)
    python -m eval.reproduce all         # all four, in this order (= make reproduce)
    python -m eval.reproduce full        # print the commands for the slow, non-deterministic parts (not run)

Reruns write their usual dated folders; each new folder is moved to ``experiments/reproduce-<date>/`` and every number
in it is compared with the reference folder (timing, dates and token usage are skipped: they are not reproducible).
A mismatch is reported, never hidden, and the exit code is 1. So is a command that fails (any non-zero exit code),
a rerun that writes no output, and a rebuild of a frozen corpus that no longer gives its frozen manifest. Fixed seeds
everywhere: corpus 20261123, adaptive 20261124, bootstrap seed 0 (B = 1000), site seed 5.
Do not start another experiment while this runs: every folder that appears in ``experiments/`` during a command is
taken for that command's output and moved into the reproduce folder.

The reference runs were made with extractor v1 (pifw <= 1.2) and policy v1/v2. Every command here therefore runs with
``PIFW_LEGACY_EXTRACT=1`` (see ``pifw/extract.py``) and names its policy version, so the published numbers still
reproduce exactly after the 1.3 fixes; numbers of the fixed extractor and policy v3 are reported separately.

Needs, besides the repo: the pinned raw data in ``data/raw/`` (SemGuard, BrowseSafe-Bench, deepset) and the model
files in ``models/`` (mdeberta-v3h-r0, tfidf-v3h-r0, protectai). None of these are in git; see docs/DATA.md.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import os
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


def fresh_folder(path: Path) -> Path:
    """``path``, or ``path-2``, ``path-3``, ... if it exists: a rerun must never be compared with an earlier run's files."""
    n, free = 1, path
    while free.exists():
        n += 1
        free = path.with_name(f"{path.name}-{n}")
    return free


class Reproducer:
    """Runs commands, collects their new experiment folders and compares them with the references."""

    def __init__(self, out: Path | None = None):
        self.out = out or fresh_folder(EXP / f"reproduce-{dt.date.today().isoformat()}")
        self.problems: list[str] = []
        self.compared = 0

    def run(self, argv: list[str], label: str, expect_output: bool = False) -> list[Path]:
        """Run one command from the repo root; move the experiment folders it created into ``self.out``.

        Any non-zero exit code is a problem (a traceback and a failed ``--check`` both exit 1), and so is a command
        that should have written an experiment folder (``expect_output``) and did not. A failed command returns no
        folders, so whatever it left behind is kept for inspection but not compared."""
        before = set(EXP.iterdir())
        print(f"\n$ {' '.join(argv[3:] if argv[:3] == PY else argv)}", flush=True)
        res = subprocess.run(argv, cwd=ROOT, check=False, env={**os.environ, "PIFW_LEGACY_EXTRACT": "1"})
        if res.returncode != 0:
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
        if res.returncode != 0:
            print(f"  {label}: FAILED (exit code {res.returncode}), nothing compared", flush=True)
            return []
        if expect_output and not moved:
            self.problems.append(f"{label}: the command wrote no experiment folder, nothing was compared")
        return moved

    def rebuild(self, argv: list[str], label: str, manifest: Path) -> None:
        """Rebuild a frozen corpus from code + pinned inputs. The rebuild rewrites its manifest, so the frozen one
        is compared with the new one here (and put back): checking the files against a manifest the rebuild itself
        just wrote could never fail."""
        frozen = manifest.read_bytes()
        self.run(argv, label)
        if manifest.read_bytes() != frozen:
            manifest.write_bytes(frozen)
            self.problems.append(f"{label}: a rebuild no longer gives the frozen {manifest.relative_to(ROOT).as_posix()}")

    def compare(self, new: Path, ref: Path, label: str) -> None:
        """Every reproducible number in ``new`` must equal the one in ``ref``."""
        if not new.exists() or not ref.exists():
            self.problems.append(f"{label}: missing {'new' if not new.exists() else 'reference'} file {new if not new.exists() else ref}")
            return
        a, b = json.loads(new.read_text(encoding="utf-8")), json.loads(ref.read_text(encoding="utf-8"))
        n = bad = 0
        for path, x, y in _numbers(a, b):
            n += 1
            if not _same(x, y):
                bad += 1
                if bad <= 5:
                    self.problems.append(f"{label}: {path} = {x} (reference {y})")
        self.compared += n
        if bad > 5:
            self.problems.append(f"{label}: {bad - 5} more mismatches")
        print(f"  {label}: {n} numbers compared, {bad} mismatches", flush=True)


def _skip(key: str) -> bool:
    return any(s in key.lower() for s in SKIP_KEYS)


def _same(x: Any, y: Any) -> bool:
    """Equal numbers. NaN equals only NaN (``abs(x - nan) > eps`` is False, which let NaN match any number)."""
    if x is None or y is None:
        return False
    x, y = float(x), float(y)
    if math.isnan(x) or math.isnan(y):
        return math.isnan(x) and math.isnan(y)
    return abs(x - y) <= 1e-9


def _numbers(a: Any, b: Any, path: str = "") -> Iterator[tuple[str, Any, Any]]:
    """Pairs of numeric leaves at the same path. A value missing from the new output is a mismatch; a key that only
    the new output has is a field added after the reference run (e.g. ``harness_failures``) and is not compared."""
    num, box = (int, float), (dict, list)
    if (isinstance(a, num) and isinstance(b, box)) or (isinstance(b, num) and isinstance(a, box)):
        yield path, a if isinstance(a, num) else None, b if isinstance(b, num) else None   # shape changed: a mismatch
    elif isinstance(a, dict) or isinstance(b, dict):
        a, b = a if isinstance(a, dict) else {}, b if isinstance(b, dict) else {}
        for k in sorted(b if a else set(a) | set(b)):
            if not _skip(k):
                yield from _numbers(a.get(k), b.get(k), f"{path}.{k}")
    elif isinstance(a, list) or isinstance(b, list):
        a, b = a if isinstance(a, list) else [], b if isinstance(b, list) else []
        for i in range(max(len(a), len(b))):
            yield from _numbers(a[i] if i < len(a) else None, b[i] if i < len(b) else None, f"{path}[{i}]")
    elif isinstance(a, (int, float)) or isinstance(b, (int, float)):
        # a number against anything that is not a number (missing, a string, a dict or a list) is a mismatch
        yield path, a if isinstance(a, (int, float)) else None, b if isinstance(b, (int, float)) else None


def check(r: Reproducer) -> None:
    """Rebuild the corpora and adaptive pages from code + pinned inputs; verify every frozen hash."""
    r.run([*PY, "-m", "eval.corpus", "--check"], "corpus v1")
    r.rebuild([*PY, "-m", "eval.semguard"], "corpus v2 build", ROOT / "eval/corpus/v2/manifest.json")
    r.run([*PY, "-m", "eval.semguard", "--check"], "corpus v2")
    r.rebuild([*PY, "-m", "eval.adaptive", "build"], "adaptive-v1 pages", ROOT / "eval/corpus/adaptive-v1/manifest.json")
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
                    "--name", "repro-rules-baseline-test"], "step2", expect_output=True):
        r.compare(p / "metrics.json", EXP / "2026-11-23-rules-baseline-test" / "metrics.json", "step2 rules v1 test")
    for c in STEP4_CONFIGS:
        for p in r.run([*PY, "-m", "eval.run_eval", "--corpus", "eval/corpus/v2", "--split", "test", "--config-file",
                        f"configs/{c}.json", "--name", f"repro-step4-test-{c}"], f"step4 {c}", expect_output=True):
            r.compare(p / "metrics.json", EXP / f"2026-11-23-step4-test-{c}" / "metrics.json", f"step4 test {c}")
    ext: list[Path] = []
    for c in EXTERNAL_CONFIGS:
        ext += r.run([*PY, "-m", "eval.external", "--config-file", f"configs/{c}.json"], f"external {c}")
    for c in EXTERNAL_CONFIGS:
        r.compare(r.out / ext[0].name / f"{c}.json" if ext else Path("missing"),
                  EXP / "2026-11-23-step4-external" / f"{c}.json", f"external {c}")
    for p in r.run([*PY, "-m", "eval.fpr_breakdown", "--split", "test",
                    *[f"configs/{c}.json" for c in ("rules-default", "ml-only-mdeberta", "rules-mdeberta", "rules-tfidf")]],
                   "fpr breakdown", expect_output=True):
        r.compare(p / "test.json", EXP / "2026-11-23-step4-fpr-breakdown" / "test.json", "fpr breakdown test")
    for p in r.run([*PY, "-m", "eval.baselines", "run"], "step6 baselines", expect_output=True):
        r.compare(p / "metrics.json", EXP / "2026-11-24-step6-baselines" / "metrics.json", "step6 baselines")


def browser_problem() -> str:
    """Why the agent runs cannot start their browser ("" if they can)."""
    try:
        from examples.browser_agent.tools import Browser
        Browser().close()
        return ""
    except Exception as e:  # noqa: BLE001 - playwright missing, its Chromium missing, or a failed launch
        first = next((ln.strip() for ln in str(e).splitlines() if ln.strip()), "")
        return (f"cannot start the test browser ({type(e).__name__}: {first[:160]}). Install it once with: "
                f'"{sys.executable}" -m playwright install chromium')


def agents(r: Reproducer) -> None:
    """Every scripted-agent run (deterministic: no LLM), on freshly built sites."""
    if why := browser_problem():
        r.problems.append(f"agents: {why}")
        return
    r.run([*PY, "-m", "examples.browser_agent.site"], "step5 site")
    r.run([*PY, "-m", "examples.browser_agent.site", "--adaptive"], "adaptive site")
    for ref, args in AGENT_RUNS:
        name = ref.split("-", 3)[3]
        for p in r.run([*PY, "-m", "examples.browser_agent.run", "--step", "repro", "--name", name, *args], name,
                       expect_output=True):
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
