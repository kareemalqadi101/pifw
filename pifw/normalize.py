"""Text normalization that removes common obfuscation before detection."""
from __future__ import annotations

import base64
import codecs
import re
import unicodedata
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

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}){12,})(?![0-9A-Fa-f])")
_SPACED_RE = re.compile(r"\b(?:[A-Za-z][ .\-_]){5,}[A-Za-z]\b")


def count_invisible(text: str) -> int:
    """Number of zero-width / bidi-control / soft-hyphen characters (an obfuscation signal)."""
    return sum(1 for ch in text if ord(ch) in _INVISIBLE)


def has_mixed_script_words(text: str) -> bool:
    """Latin word containing Cyrillic/Greek letters => homoglyph attack signal."""
    for w in re.findall(r"\w+", text):
        scripts = set()
        for ch in w:
            if ch.isalpha():
                n = unicodedata.name(ch, "")
                if n.startswith("LATIN"):
                    scripts.add("L")
                elif n.startswith(("CYRILLIC", "GREEK")):
                    scripts.add("X")
        if scripts == {"L", "X"}:
            return True
    return False


def normalize(text: str) -> str:
    """Canonical form used for rule matching: NFKC, invisibles removed, homoglyphs and Arabic variants folded,
    Arabic-Indic digits to ASCII, s p a c e d letters joined, whitespace collapsed."""
    t = unicodedata.normalize("NFKC", text)
    t = t.translate(_INVISIBLE).translate(_AR_MARKS).translate(_HOMOGLYPH)
    t = t.translate(_AR_MAP).translate(_DIGITS)
    t = _SPACED_RE.sub(lambda m: re.sub(r"[ .\-_]", "", m.group(0)), t)
    t = re.sub(r"[ \t\u00a0]+", " ", t)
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


def fold_arabic(s: str) -> str:
    """Apply only the Arabic folding (used to normalize rule patterns the same way as text)."""
    return s.translate(_AR_MARKS).translate(_AR_MAP)
