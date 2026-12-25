"""Text normalization that removes common obfuscation before detection."""
from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote

_INVISIBLE = dict.fromkeys(
    list(range(0x200B, 0x2010)) + list(range(0x202A, 0x202F)) +
    list(range(0x2060, 0x2065)) + list(range(0x2066, 0x206A)) +
    [0xFEFF, 0x00AD, 0x180E, 0x061C], None)

_AR_MARKS = dict.fromkeys([*range(0x064B, 0x0653), 0x0640, 0x0670, 0x0653, 0x0654, 0x0655], None)  # harakat, tatweel, dagger alef
_AR_MAP = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي", "ؤ": "و", "ئ": "ي", "ة": "ه"})
_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩۰۱۲۳۴۵۶۷۸۹", "01234567890123456789")

_HOMOGLYPH = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ο": "o", "ν": "v", "ι": "i", "α": "a", "ρ": "p",
    "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M",
    "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
})

_FOLD_TABLES = (_INVISIBLE, _AR_MARKS, _HOMOGLYPH, _AR_MAP, _DIGITS)
# The five tables have disjoint keys and no table maps to a character another one changes (tests check this), so
# applying them one after another equals one pass over the merged table.
_FOLD = {k: v for table in _FOLD_TABLES for k, v in table.items()}

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){12,})(?![0-9A-Fa-f])")
_SPACED_RE = re.compile(r"\b(?:[A-Za-z][ .\-_]){5,}[A-Za-z]\b")
_SPACED_SEP_RE = re.compile(r"[ .\-_]")
_WS_RE = re.compile(r"[ \t\u00a0]+")
_WORD_RE = re.compile(r"\w+")


def count_invisible(text: str) -> int:
    """Number of zero-width / bidi-control / soft-hyphen characters (an obfuscation signal)."""
    return sum(1 for ch in text if ord(ch) in _INVISIBLE)


@lru_cache(maxsize=8192)
def _script(ch: str) -> str:
    """``L`` for a Latin letter, ``X`` for a Cyrillic or Greek letter, ``""`` otherwise."""
    if not ch.isalpha():
        return ""
    n = unicodedata.name(ch, "")
    return "L" if n.startswith("LATIN") else "X" if n.startswith(("CYRILLIC", "GREEK")) else ""


def has_mixed_script_words(text: str) -> bool:
    """Latin word containing Cyrillic/Greek letters => homoglyph attack signal."""
    # a mixed word needs a Cyrillic/Greek letter somewhere: most pages have none, so check the distinct characters first
    if text.isascii() or not any(_script(ch) == "X" for ch in set(text)):
        return False
    return any({s for s in map(_script, w) if s} == {"L", "X"} for w in _WORD_RE.findall(text))


def normalize(text: str) -> str:
    """Canonical form used for rule matching: NFKC, invisibles removed, homoglyphs and Arabic variants folded,
    Arabic-Indic digits to ASCII, s p a c e d letters joined, whitespace collapsed."""
    t = unicodedata.normalize("NFKC", text).translate(_FOLD)
    t = _SPACED_RE.sub(lambda m: _SPACED_SEP_RE.sub("", m.group(0)), t)
    t = _WS_RE.sub(" ", t)
    return t.strip()


def _texty(s: str) -> bool:
    return len(s) >= 8 and sum(c.isalpha() or c.isspace() for c in s) / len(s) > 0.7


def decode_embedded(text: str, max_items: int = 5) -> list[str]:
    """Plausible decoded payloads (base64 / hex / url / rot13) found in text."""
    out: list[str] = []
    for m in _B64_RE.finditer(text):
        try:
            s = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-8")
        except ValueError:      # binascii.Error and UnicodeDecodeError are ValueErrors: not a text payload
            continue
        if _texty(s):
            out.append(s)
        if len(out) >= max_items:
            return out
    for m in _HEX_RE.finditer(text):
        try:
            s = bytes.fromhex(m.group(1)).decode("utf-8")
        except ValueError:
            continue
        if _texty(s):
            out.append(s)
    if "%" in text:
        u = unquote(text)
        if u != text:
            out.append(u)
    out.append(codecs.decode(text, "rot13"))
    return out


_CODED_RE = re.compile(r"(?<![\w+/=-])[A-Za-z0-9+/_-]{24,}={0,2}(?![\w+/=-])")
_WORDY_RE = re.compile(r"[a-z]{4,}")
_READABLE_RE = re.compile(r"[^\x00-\x1f\x7f-\x9f\ufffd]{8,}")


def _decode_value(value: str) -> str:
    """The readable parts of a base64 / base64url / hex value ("" if there are none). Bytes that are not text are
    skipped, so a payload cannot be made unreadable by putting binary in front of it."""
    body = value.rstrip("=")
    if _HEX_RE.fullmatch(body):
        raw = bytes.fromhex(body)
    elif len(body) % 4 == 1:                 # not a possible base64 length
        return ""
    else:
        b64 = body.replace("-", "+").replace("_", "/")
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    return " ".join(_READABLE_RE.findall(raw.decode("utf-8", "replace")))


def read_coded(text: str) -> str:
    """``text`` with every coded value replaced by what it says, for a classifier that should judge the message and not
    its packaging. A value with nothing readable inside (a key, a hash) is dropped. A long run made of ordinary words
    (a path, a CamelCase or hyphenated phrase) is not a coded value and stays as it is."""
    def replace(m: re.Match[str]) -> str:
        value = m.group(0)
        if said := _decode_value(value):
            return f" {normalize(said)} "
        wordy = sum(map(len, _WORDY_RE.findall(value))) / len(value)
        return value if wordy > 0.4 else " "
    out = _CODED_RE.sub(replace, text)
    return text if out == text else _WS_RE.sub(" ", out).strip()


def fold_arabic(s: str) -> str:
    """Apply only the Arabic folding (used to normalize rule patterns the same way as text)."""
    return s.translate(_AR_MARKS).translate(_AR_MAP)
