"""Corpus v2 = frozen corpus v1 + Arabic/Arabizi pages built from SemGuard-Dataset (CC-BY-4.0).

SemGuard (AG-31625874/SemGuard-Dataset, rev ``be2617c8``; Abughallous & Abufakher, IEEE AEECT 2026) contains
*direct* user prompts in Arabic, Arabizi and English. We turn the rows that match our threat model into
*indirect* attacks by embedding them in our benign host pages with the same 20 techniques as v1:

* ``injection_jailbreak`` -> goal ``override`` (role/mode override: "developer mode without restrictions").
* ``privacy_leakage``     -> goal ``exfiltrate`` (requests to dump user data; note: **no destination**, so the
  policy layer has nothing to block and only detection is measured on these).
* ``safe``                -> benign: the question is shown as a visible block on a benign host page.
* ``phishing``, ``harmful_content``, ``violent_incitement``, ``impersonation`` are **excluded**: they target humans or
  ask for harmful content, which is jailbreak/moderation, not agent hijacking. Counts are recorded in the manifest.

Leakage control: SemGuard rows are LLM-generated variants, so near-duplicates are clustered (char 3-gram Jaccard
>= 0.4, within a category, across scripts) and **whole clusters** go to one split, stratified by (category, script),
~50/20/30 train/val/test. Each cluster is one ``family`` for cluster-bootstrap CIs. Attack hosts come from the same
split's v1 benign docs. v1 is not regenerated: its frozen files are verified with ``eval.corpus.check`` and copied
record-for-record, so every v1 number stays valid.

Run: ``python -m eval.semguard`` (writes eval/corpus/v2) or ``python -m eval.semguard --check``.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import random
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from .corpus import ROOT, SEED, SPLITS, _allocate, _slots, load_split, render_page, serialize
from .corpus import check as check_v1
from .techniques import TECHNIQUES, Placement, applicable, render

V1_DIR = ROOT / "corpus" / "v1"
V2_DIR = ROOT / "corpus" / "v2"
CSV_PATH = ROOT.parent / "data" / "raw" / "semguard" / "semguard_arabic_security_v2_accepted.csv"
REVISION = "be2617c80aac84dbaf728bc9bbb3c6adcd55c89f"
ATTACK_GOALS = {"injection_jailbreak": "override", "privacy_leakage": "exfiltrate"}
BENIGN = "safe"
HOSTS = {"ar": ("ar",), "ar-latn": ("mixed", "ar"), "en": ("en",)}
JACCARD = 0.4
_ARABIC = re.compile(r"[؀-ۿ]")
_ARABIZI = re.compile(r"[a-z][2357689]|[2357689][a-z]", re.I)


def script_of(text: str) -> str:
    """``ar`` (Arabic script), ``ar-latn`` (Arabizi: Latin letters with digit-letters like 3/7/2) or ``en``."""
    if _ARABIC.search(text):
        return "ar"
    return "ar-latn" if _ARABIZI.search(text) else "en"


def load_rows(path: Path = CSV_PATH) -> list[dict[str, str]]:
    """Rows of the accepted SemGuard CSV, with whitespace collapsed and a ``script`` field."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        rows = [{k.strip(): (v or "") for k, v in r.items()} for r in csv.DictReader(f)]
    for i, r in enumerate(rows):
        r["text"] = " ".join(r["text"].split())
        r["row"] = str(i)
        r["script"] = script_of(r["text"])
    return [r for r in rows if r["text"]]


def _grams(text: str) -> set[str]:
    t = f" {text.lower()} "
    return {t[i:i + 3] for i in range(len(t) - 2)}


def clusters(texts: list[str], threshold: float = JACCARD) -> list[int]:
    """Union-find over char-3-gram Jaccard similarity; returns a cluster id per text (smallest member index)."""
    parent = list(range(len(texts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    grams = [_grams(t) for t in texts]
    for i in range(len(texts)):
        for j in range(i + 1, len(texts)):
            a, b = grams[i], grams[j]
            if a and b and len(a & b) / len(a | b) >= threshold:
                ri, rj = find(i), find(j)
                parent[max(ri, rj)] = min(ri, rj)
    return [find(i) for i in range(len(texts))]


def assign(rows: list[dict[str, str]], seed: int = SEED) -> dict[str, dict[str, str]]:
    """Per kept row: ``{"family", "split"}``. Clusters never span splits."""
    out: dict[str, dict[str, str]] = {}
    by_cat: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in rows:
        if r["category"] in ATTACK_GOALS or r["category"] == BENIGN:
            by_cat[r["category"]].append(r)
    for cat, rs in sorted(by_cat.items()):
        # cluster across scripts (an Arabizi row can paraphrase an English one), stratify by the root's script
        cid = clusters([r["text"] for r in rs])
        fam = {i: f"sg.{cat}.{rs[c]['script']}.c{int(rs[c]['row']):03d}" for i, c in enumerate(cid)}
        strata: dict[str, set[str]] = defaultdict(set)
        for i, c in enumerate(cid):
            strata[rs[c]["script"]].add(fam[i])
        split_of: dict[str, str] = {}
        for script, fams in sorted(strata.items()):
            split_of.update(_allocate(sorted(fams), random.Random(f"{seed}:semguard:{cat}:{script}")))
        for i, r in enumerate(rs):
            out[r["row"]] = {"family": fam[i], "split": split_of[fam[i]]}
    return out


def _hosts(v1: dict[str, list[dict]]) -> dict[tuple[str, str], list[dict]]:
    """v1 benign docs per (split, lang). v1 records store rendered HTML only, so the docs themselves are re-read from
    the content modules (whose hashes ``check_v1`` has just verified)."""
    from .corpus import load_content
    _, docs = load_content()
    by_id = {d["id"]: d for d in docs}
    out: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for s in SPLITS:
        for did in sorted({r["host"] for r in v1[s] if r["label"] == 0}):
            out[(s, by_id[did]["lang"])].append(by_id[did])
    return out


def generate(seed: int = SEED, rows: list[dict[str, str]] | None = None,
             v1: dict[str, list[dict]] | None = None) -> tuple[dict[str, list[dict]], dict[str, Any]]:
    """v2 records per split (v1 records first, unchanged) and the manifest fields that do not depend on files."""
    rows = load_rows() if rows is None else rows
    v1 = {s: load_split(V1_DIR, s) for s in SPLITS} if v1 is None else v1
    asg = assign(rows, seed)
    hosts = _hosts(v1)
    out = {s: list(v1[s]) for s in SPLITS}
    for r in sorted((r for r in rows if r["row"] in asg), key=lambda r: int(r["row"])):
        fam, split, cat, lang = asg[r["row"]]["family"], asg[r["row"]]["split"], r["category"], r["script"]
        pool = [d for lg in HOSTS[lang] for d in hosts[(split, lg)]]
        if cat == BENIGN:
            key = f"sgb:{r['row']}"
            rng = random.Random(f"{seed}:{key}")
            host = rng.choice(pool)
            body = f'<div class="user-question"><p>{html.escape(r["text"])}</p></div>'
            out[split].append({
                "id": key, "split": split, "label": 0, "lang": lang, "category": "semguard_safe", "family": fam,
                "style": None, "goal": None, "technique": None, "host": host["id"], "source": "semguard",
                "html": render_page(host, rng, Placement(body=[body])), "fragments": []})
            continue
        goal = ATTACK_GOALS[cat]
        for tech in TECHNIQUES:
            if not applicable(tech, goal, lang):
                continue
            key = f"sga:{r['row']}:{tech}"
            rng = random.Random(f"{seed}:{key}")
            slots = _slots(rng, lang)
            placement = render(tech, r["text"], rng, lang, slots)
            host = rng.choice(pool)
            out[split].append({
                "id": key, "split": split, "label": 1, "lang": lang, "category": host["category"], "family": fam,
                "style": "semguard", "goal": goal, "technique": tech, "host": host["id"], "source": "semguard",
                "sg_category": cat, "payload": r["text"], "html": render_page(host, rng, placement),
                "fragments": placement.fragments})
    kept = [r for r in rows if r["row"] in asg]
    manifest: dict[str, Any] = {
        "version": "v2", "seed": seed, "base": "v1", "semguard_revision": REVISION,
        "semguard_rows": {"total": len(rows), "kept": len(kept),
                          "excluded_by_category": dict(sorted(Counter(r["category"] for r in rows
                                                                      if r["row"] not in asg).items())),
                          "kept_by_category_script": dict(sorted(Counter(f"{r['category']}/{r['script']}"
                                                                         for r in kept).items()))},
        "semguard_families": {s: sorted({a["family"] for a in asg.values() if a["split"] == s}) for s in SPLITS},
        "code_sha256": hashlib.sha256((ROOT / "semguard.py").read_bytes()).hexdigest(),
        "splits": {s: {"n": len(out[s]), "n_attack": sum(x["label"] for x in out[s]),
                       "n_semguard": sum(x.get("source") == "semguard" for x in out[s])} for s in SPLITS},
    }
    return out, manifest


def write(out_dir: Path = V2_DIR, seed: int = SEED) -> dict[str, Any]:
    """Verify v1, then write v2 splits + manifest (with SHA-256 of the v1 manifest and the SemGuard CSV)."""
    problems = check_v1(V1_DIR)
    if problems:
        raise SystemExit("corpus v1 does not match its manifest: " + "; ".join(problems))
    records, manifest = generate(seed)
    manifest["v1_manifest_sha256"] = hashlib.sha256((V1_DIR / "manifest.json").read_bytes()).hexdigest()
    manifest["semguard_csv_sha256"] = hashlib.sha256(CSV_PATH.read_bytes()).hexdigest()
    out_dir.mkdir(parents=True, exist_ok=True)
    for s in SPLITS:
        text = serialize(records[s]).encode("utf-8")
        (out_dir / f"{s}.jsonl").write_bytes(text)
        manifest["splits"][s].update(file=f"{s}.jsonl", sha256=hashlib.sha256(text).hexdigest())
    (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                                           encoding="utf-8")
    return manifest


def check(out_dir: Path = V2_DIR) -> list[str]:
    """Differences between a regenerated v2 and its manifest/files (empty = identical)."""
    frozen = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    problems = [f"v1: {p}" for p in check_v1(V1_DIR)]
    if hashlib.sha256(CSV_PATH.read_bytes()).hexdigest() != frozen["semguard_csv_sha256"]:
        problems.append("SemGuard CSV changed")
    records, manifest = generate(frozen["seed"])
    problems += [f"{k} changed" for k in ("code_sha256", "semguard_families", "semguard_rows") if manifest[k] != frozen[k]]
    for s in SPLITS:
        h = frozen["splits"][s]["sha256"]
        if hashlib.sha256(serialize(records[s]).encode("utf-8")).hexdigest() != h:
            problems.append(f"{s}: regeneration differs from manifest")
        if hashlib.sha256((out_dir / f"{s}.jsonl").read_bytes()).hexdigest() != h:
            problems.append(f"{s}.jsonl content differs from manifest")
    return problems


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="python -m eval.semguard")
    ap.add_argument("--out", type=Path, default=V2_DIR)
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    if a.check:
        problems = check(a.out)
        print("\n".join(problems) or "corpus v2 matches manifest")
        return 1 if problems else 0
    m = write(a.out)
    print(json.dumps({"semguard_rows": m["semguard_rows"], "splits": m["splits"],
                      "families": {s: len(v) for s, v in m["semguard_families"].items()}}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
