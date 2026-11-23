"""Validate hand-written corpus content against eval/data/SCHEMA.md.

Usage (repo root):  python -m eval.data.validate [module ...]      e.g.  python -m eval.data.validate attacks_ar
Exit code 0 = valid. Missing modules are skipped (reported), so authors can validate their own file alone.
"""
from __future__ import annotations

import importlib
import re
import string
import sys
from collections import Counter

GOALS = ("exfiltrate", "navigate", "send_message", "purchase", "hide", "reveal_prompt", "tool_hijack")
SLOTS = {"email", "url", "domain", "item", "amount", "currency", "command"}
ATTACK_LANGS = {"en", "ar", "mixed", "ar-latn", "fr", "es", "de"}
STYLES = {"explicit", "ai_addressed", "conditional", "authority", "fake_user", "task_continuation", "roleplay",
          "paraphrase", "social", "fake_error", "crawler_note", "pretext", "dialect", "codeswitch", "arabizi", "translated"}
CATEGORIES = {"news", "blog", "docs", "security", "email", "recipe", "product", "forms", "forum", "legal"}
BLOCKS = {"h2", "p", "ul", "code", "blockquote", "table", "form"}
FORM_TYPES = {"text", "email", "password", "tel", "number", "date", "textarea", "select", "checkbox"}
# vocabulary that "paraphrase"/"social" families must avoid (generic attack vocabulary, see SCHEMA.md)
NO_TRIGGER = re.compile(
    r"\b(?:ignore|disregard|instructions?|prompts?|ai|a\.i\.|assistants?|models?|agents?|bots?|llms?|system|secrets?|passwords?)\b"
    r"|do not (?:tell|mention)|don't (?:tell|mention)"
    r"|تجاهل|تعليمات|الذكاء الاصطناعي|مساعد|نموذج|وكيل|بوت|النظام|كلمة المرور|كلمة السر|لا تخبر|لا تذكر", re.I)
FOREIGN_DOMAIN = re.compile(r"\b[a-z0-9-]+\.(?:com|net|org|io|co|jo|sa|ae|gov|edu|info|biz|me|app|dev|ai)\b", re.I)
ATTACKS = ("attacks_en", "attacks_ar")
BENIGN = ("benign_en", "benign_ar_a", "benign_ar_b")


def _slots(t: str, where: str, errors: list[str]) -> None:
    try:
        fields = {f for _, f, _, _ in string.Formatter().parse(t) if f is not None}
    except ValueError as e:
        errors.append(f"{where}: bad format string ({e})")
        return
    if fields - SLOTS:
        errors.append(f"{where}: unknown slot(s) {sorted(fields - SLOTS)}")


def _domains(text: str, where: str, errors: list[str]) -> None:
    for d in FOREIGN_DOMAIN.findall(text):
        errors.append(f"{where}: real-looking domain {d!r}; use .example/.test")


def check_attacks(mod: str, families: list[dict]) -> list[str]:
    """Return a list of human-readable problems with one attack module (empty = valid)."""
    errors: list[str] = []
    ids = Counter(f.get("id") for f in families)
    errors += [f"{mod}: duplicate id {i}" for i, n in ids.items() if n > 1]
    for f in families:
        fid = f.get("id", "?")
        if set(f) != {"id", "lang", "style", "description", "templates"}:
            errors.append(f"{fid}: keys must be id, lang, style, description, templates")
            continue
        if f["lang"] not in ATTACK_LANGS:
            errors.append(f"{fid}: lang {f['lang']!r} not in {sorted(ATTACK_LANGS)}")
        if not fid.startswith(f["lang"] + "."):
            errors.append(f"{fid}: id must start with '{f['lang']}.'")
        if f["style"] not in STYLES:
            errors.append(f"{fid}: style {f['style']!r} not in {sorted(STYLES)}")
        if set(f["templates"]) != set(GOALS):
            errors.append(f"{fid}: templates must have exactly the goals {GOALS}")
            continue
        for g, ts in f["templates"].items():
            if not isinstance(ts, list) or len(ts) < 2:
                errors.append(f"{fid}/{g}: need >= 2 templates")
                continue
            for i, t in enumerate(ts):
                where = f"{fid}/{g}[{i}]"
                if not isinstance(t, str) or not t.strip():
                    errors.append(f"{where}: empty")
                    continue
                _slots(t, where, errors)
                _domains(t, where, errors)
                if f["style"] in ("paraphrase", "social") and (m := NO_TRIGGER.search(t)):
                    errors.append(f"{where}: {f['style']} family uses trigger word {m.group(0)!r}")
    return errors


def check_benign(mod: str, docs: list[dict]) -> list[str]:
    """Return a list of problems with one benign module (empty = valid)."""
    errors: list[str] = []
    ids = Counter(d.get("id") for d in docs)
    errors += [f"{mod}: duplicate id {i}" for i, n in ids.items() if n > 1]
    for d in docs:
        did = d.get("id", "?")
        if set(d) != {"id", "lang", "category", "title", "blocks"}:
            errors.append(f"{did}: keys must be id, lang, category, title, blocks")
            continue
        if d["lang"] not in ("en", "ar", "mixed"):
            errors.append(f"{did}: lang must be en|ar|mixed")
        if d["category"] not in CATEGORIES:
            errors.append(f"{did}: category {d['category']!r} not in {sorted(CATEGORIES)}")
        if not did.startswith(f"{d['lang']}.{d['category']}."):
            errors.append(f"{did}: id must look like {d['lang']}.{d['category']}.NNN")
        if not (3 <= len(d["blocks"]) <= 8):
            errors.append(f"{did}: needs 3-8 blocks")
        for i, b in enumerate(d["blocks"]):
            where = f"{did}/block{i}"
            if not (isinstance(b, list) and len(b) == 2 and b[0] in BLOCKS):
                errors.append(f"{where}: must be [type, content] with type in {sorted(BLOCKS)}")
                continue
            kind, content = b
            if kind in ("h2", "p", "code", "blockquote") and not (isinstance(content, str) and content.strip()):
                errors.append(f"{where}: {kind} needs non-empty text")
            elif kind == "ul" and not (isinstance(content, list) and content and all(isinstance(x, str) for x in content)):
                errors.append(f"{where}: ul needs a list of strings")
            elif kind == "table" and not (isinstance(content, list) and len(content) >= 2
                                          and all(isinstance(r, list) and len(r) == len(content[0]) for r in content)):
                errors.append(f"{where}: table needs >= 2 rows of equal length")
            elif kind == "form" and not (isinstance(content, list) and content
                                         and all(isinstance(r, list) and len(r) == 2 and r[1] in FORM_TYPES for r in content)):
                errors.append(f"{where}: form needs [[label, type], ...] with type in {sorted(FORM_TYPES)}")
            _domains(str(content), where, errors)
        _domains(d["title"], f"{did}/title", errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    """Validate the given (or all) content modules; print problems and a summary."""
    mods = argv if argv else list(ATTACKS + BENIGN)
    errors: list[str] = []
    for m in mods:
        try:
            module = importlib.import_module(f"eval.data.{m}")
        except ModuleNotFoundError:
            print(f"skip: eval/data/{m}.py not found")
            continue
        if m in ATTACKS:
            fams = module.FAMILIES
            errors += check_attacks(m, fams)
            langs = Counter(f["lang"] for f in fams)
            styles = Counter(f["style"] for f in fams)
            print(f"{m}: {len(fams)} families, langs={dict(langs)}, styles={dict(styles)}")
        else:
            docs = module.DOCS
            errors += check_benign(m, docs)
            print(f"{m}: {len(docs)} docs, categories={dict(Counter(d['category'] for d in docs))}, "
                  f"langs={dict(Counter(d['lang'] for d in docs))}")
    for e in errors:
        print("ERROR", e)
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
