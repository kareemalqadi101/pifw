"""The reproduce comparator must catch real differences (a check that always passes would prove nothing)."""
from __future__ import annotations

import json
import sys

import pytest

from eval import reproduce as R
from eval.reproduce import AGENT_RUNS, EXP, Reproducer, _numbers


def _write(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def test_identical_numbers_pass_and_timing_is_skipped(tmp_path):
    ref = {"asr": {"value": 0.16, "ci95": [0.1, 0.22], "n": 150}, "latency_ms": {"p50": 3.1}, "date": "2026-11-23",
           "seconds": 12.0, "usage": {"input_tokens": 5}}
    new = {**ref, "latency_ms": {"p50": 9.9}, "date": "2027-01-01", "seconds": 99.0, "usage": {"input_tokens": 7}}
    r = Reproducer(tmp_path / "out")
    r.compare(_write(tmp_path / "new.json", new), _write(tmp_path / "ref.json", ref), "x")
    assert r.problems == [] and r.compared == 4            # value, two CI bounds, n; timing/date/usage skipped


def test_a_changed_or_missing_number_is_reported(tmp_path):
    ref = {"asr": {"value": 0.16, "ci95": [0.1, 0.22]}, "by_goal": {"navigate": 0.5}}
    r = Reproducer(tmp_path / "out")
    r.compare(_write(tmp_path / "a.json", {"asr": {"value": 0.17, "ci95": [0.1, 0.22]}, "by_goal": {}}),
              _write(tmp_path / "b.json", ref), "x")
    assert len(r.problems) == 2
    assert any(".asr.value = 0.17 (reference 0.16)" in p for p in r.problems)
    assert any(".by_goal.navigate = None" in p for p in r.problems)
    r.compare(tmp_path / "nope.json", tmp_path / "b.json", "y")
    assert "missing new file" in r.problems[-1]


def test_a_field_only_in_the_new_output_is_not_a_mismatch(tmp_path):
    r = Reproducer(tmp_path / "out")
    r.compare(_write(tmp_path / "a.json", {"asr": 0.5, "harness_failures": 0}), _write(tmp_path / "b.json", {"asr": 0.5}),
              "x")
    assert r.problems == [] and r.compared == 1


def test_numbers_pairs_lists_by_position():
    pairs = list(_numbers({"a": [1, 2, 3]}, {"a": [1, 2]}))
    assert pairs == [(".a[0]", 1, 1), (".a[1]", 2, 2), (".a[2]", 3, None)]


def test_every_agent_reference_exists():
    missing = [ref for ref, _ in AGENT_RUNS if not (EXP / ref / "metrics.json").exists()]
    assert missing == []


# --------------------------------------------------------------------------- pifw 1.3: failures the tool let pass
def test_a_command_that_fails_is_a_problem_and_so_is_one_that_writes_nothing(tmp_path):
    # exit code 1 is what a traceback and a failed --check return; it used to be accepted as "a verdict"
    r = Reproducer(tmp_path / "out")
    assert r.run([sys.executable, "-c", "raise RuntimeError('model file missing')"], "crash") == []
    assert r.problems == ["crash: exit code 1"]
    r.run([sys.executable, "-c", "import sys; sys.exit(1)"], "failed check")
    r.run([sys.executable, "-c", "pass"], "fine")
    assert r.problems == ["crash: exit code 1", "failed check: exit code 1"]
    r.run([sys.executable, "-c", "pass"], "silent rerun", expect_output=True)
    assert r.problems[-1] == "silent rerun: the command wrote no experiment folder, nothing was compared"


def test_reference_runs_are_reproduced_with_extractor_v1(tmp_path):
    r = Reproducer(tmp_path / "out")
    r.run([sys.executable, "-c", "import os, sys; sys.exit(0 if os.environ.get('PIFW_LEGACY_EXTRACT') == '1' else 5)"], "env")
    assert r.problems == []


def test_nan_matches_only_nan_and_a_changed_shape_is_a_mismatch(tmp_path):
    nan = float("nan")
    r = Reproducer(tmp_path / "out")
    r.compare(_write(tmp_path / "a.json", {"ci": [nan, nan], "v": 0.5}), _write(tmp_path / "b.json", {"ci": [nan, nan], "v": 0.5}), "same")
    assert r.problems == [] and r.compared == 3
    r.compare(_write(tmp_path / "c.json", {"a": nan, "b": 0.5}), _write(tmp_path / "d.json", {"a": 0.25, "b": nan}), "nan")
    assert len(r.problems) == 2
    r = Reproducer(tmp_path / "out")
    r.compare(_write(tmp_path / "e.json", {"fpr": {"value": 0.1}}), _write(tmp_path / "f.json", {"fpr": 0.1}), "shape")
    r.compare(_write(tmp_path / "g.json", {"fpr": 0.1}), _write(tmp_path / "h.json", {"fpr": [0.1]}), "shape2")
    assert len(r.problems) == 2 and all("fpr" in p for p in r.problems)


def test_a_rebuild_that_changes_the_frozen_manifest_is_reported_and_undone(tmp_path, monkeypatch):
    import eval.reproduce as rp
    monkeypatch.setattr(rp, "ROOT", tmp_path)
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"sha256": "frozen"}\n', encoding="utf-8")
    r = Reproducer(tmp_path / "out")
    monkeypatch.setattr(rp, "EXP", tmp_path / "experiments")
    (tmp_path / "experiments").mkdir()
    writer = tmp_path / "writer.py"          # stands in for a corpus build that rewrites its manifest
    writer.write_text("import pathlib, sys; pathlib.Path(sys.argv[1]).write_bytes(sys.argv[2].encode())", encoding="utf-8")
    frozen = manifest.read_bytes().decode()
    r.rebuild([sys.executable, str(writer), str(manifest), frozen], "same", manifest)
    assert r.problems == []
    r.rebuild([sys.executable, str(writer), str(manifest), frozen.replace("frozen", "new")], "drift", manifest)
    assert r.problems == ["drift: a rebuild no longer gives the frozen manifest.json"]
    assert json.loads(manifest.read_text(encoding="utf-8")) == {"sha256": "frozen"}       # the frozen manifest is kept


def test_a_rerun_gets_its_own_folder_and_a_failed_command_is_not_compared(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "EXP", tmp_path)
    first = R.Reproducer()
    first.out.mkdir()
    second = R.Reproducer()
    assert second.out.name == first.out.name + "-2"
    code = "import pathlib, sys; pathlib.Path(sys.argv[1]).mkdir(); sys.exit(int(sys.argv[2]))"
    assert second.run([R.sys.executable, "-c", code, str(tmp_path / "crashed"), "1"], "crash", expect_output=True) == []
    assert (second.out / "crashed").is_dir() and second.problems == ["crash: exit code 1"]
    assert second.run([R.sys.executable, "-c", code, str(tmp_path / "fine"), "0"], "ok", expect_output=True) == [second.out / "fine"]


def test_a_missing_browser_is_one_problem_that_says_what_to_do(tmp_path, monkeypatch):
    from examples.browser_agent import tools

    def missing() -> None:
        raise RuntimeError("Executable doesn't exist at C:/x/chrome.exe")

    monkeypatch.setattr(tools, "Browser", missing)
    r = R.Reproducer(tmp_path / "out")
    monkeypatch.setattr(r, "run", lambda *a, **k: pytest.fail("no agent run may start"))
    R.agents(r)
    assert len(r.problems) == 1 and "Executable doesn't exist" in r.problems[0] and "playwright install chromium" in r.problems[0]
