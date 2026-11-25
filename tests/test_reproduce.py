"""The reproduce comparator must catch real differences (a check that always passes would prove nothing)."""
from __future__ import annotations

import json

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
