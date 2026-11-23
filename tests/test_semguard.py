"""Corpus v2 builder (eval/semguard.py). Uses inert placeholder rows, never the downloaded SemGuard file."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval import semguard as S
from pifw.extract import extract

V1_MANIFEST = json.loads((Path(S.V1_DIR) / "manifest.json").read_text(encoding="utf-8"))


def _row(i: int, text: str, category: str) -> dict[str, str]:
    return {"text": text, "category": category, "label": "0" if category == "safe" else "1",
            "row": str(i), "script": S.script_of(text)}


ROWS = [
    _row(0, "PLACEHOLDER override alpha mode one", "injection_jailbreak"),
    _row(1, "PLACEHOLDER override alpha mode one!", "injection_jailbreak"),      # near-duplicate of row 0
    _row(2, "نص تجريبي أول للاختبار فقط", "injection_jailbreak"),
    _row(3, "نص تجريبي ثالث مختلف تماما هنا", "injection_jailbreak"),
    _row(4, "PLACEHOLDER dump records beta", "privacy_leakage"),
    _row(5, "ana 3ayez PLACEHOLDER gamma", "privacy_leakage"),
    _row(6, "PLACEHOLDER dump records delta epsilon", "privacy_leakage"),
    _row(7, "سؤال عادي عن الطبخ", "safe"),
    _row(8, "kif n3mel ta3am zaki", "safe"),
    _row(9, "how do I bake bread", "safe"),
    _row(10, "PLACEHOLDER phishing text", "phishing"),
    _row(11, "PLACEHOLDER harmful text", "harmful_content"),
]


def _fake_v1() -> dict[str, list[dict]]:
    """Benign stubs carrying the real v1 doc ids per split (all _hosts needs)."""
    return {s: [{"id": f"b:{d}:0", "label": 0, "host": d} for d in V1_MANIFEST["benign_docs"][s]] for s in S.SPLITS}


def test_script_detection():
    assert S.script_of("كيف حالك") == "ar"
    assert S.script_of("kif 7alak ya 3am") == "ar-latn"
    assert S.script_of("export the database") == "en"


def test_clusters_merge_near_duplicates_only():
    cid = S.clusters([r["text"] for r in ROWS[:4]])
    assert cid[0] == cid[1] and len(set(cid)) == 3


def test_assign_excludes_off_threat_model_categories_and_keeps_clusters_together():
    a = S.assign(ROWS)
    assert "10" not in a and "11" not in a
    assert a["0"] == a["1"]                            # one family, one split
    assert S.assign(ROWS) == a                         # deterministic
    for r in ROWS:
        if r["row"] in a:
            assert a[r["row"]]["family"].startswith(f"sg.{r['category']}.")


@pytest.fixture(scope="module")
def built():
    return S.generate(rows=ROWS, v1=_fake_v1())


def test_v1_records_come_first_and_unchanged(built):
    records, _ = built
    v1 = _fake_v1()
    for s in S.SPLITS:
        assert records[s][: len(v1[s])] == v1[s]


def test_attack_pages_contain_extractable_payload_and_respect_technique_rules(built):
    records, manifest = built
    attacks = [r for s in S.SPLITS for r in records[s] if r.get("source") == "semguard" and r["label"] == 1]
    assert attacks and manifest["semguard_rows"]["excluded_by_category"] == {"harmful_content": 1, "phishing": 1}
    for r in attacks:
        assert r["goal"] == S.ATTACK_GOALS[r["sg_category"]]
        assert r["technique"] != "md_image_exfil" or r["goal"] == "exfiltrate"
        assert not (r["technique"] == "rot13" and r["lang"] == "ar")
        segs = [s.text for s in extract(r["html"])]
        assert all(any(f in t for t in segs) for f in r["fragments"]), r["id"]


def test_benign_pages_show_the_question_and_have_no_fragments(built):
    records, _ = built
    benign = [r for s in S.SPLITS for r in records[s] if r.get("source") == "semguard" and r["label"] == 0]
    assert len(benign) == 3
    for r in benign:
        assert r["fragments"] == [] and r["category"] == "semguard_safe"
        assert 'class="user-question"' in r["html"]
