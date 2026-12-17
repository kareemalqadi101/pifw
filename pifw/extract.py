"""HTML -> segments. Finds *hidden* content, the classic carrier for indirect injection.

Visibility is decided from what a stdlib parser can see: inline ``style``, simple ``.class`` / ``#id``
rules in ``<style>`` blocks, the ``hidden`` / ``aria-hidden`` attributes and common utility classes.
It does not run a layout engine, so external stylesheets, inherited backgrounds and JavaScript-driven
hiding are out of reach (documented limitation; a real browser integration can supply computed styles).

Extractor versions. v2 (default, pifw 1.3) fixes three bugs of v1: CSS property names are matched whole (v1 read
``min-width: 0``, ``line-height: 0`` and ``backface-visibility: hidden`` as hiding and dropped visible text), every
``hidden`` attribute value hides (v1 took ``hidden="false"`` as visible; browsers hide it), and ``<div ... />`` opens
an element as in HTML (v1 closed it, so text hidden by a self-closed parent looked visible). v1 is kept only to
reproduce the numbers published before 1.3: ``extract(html, legacy=True)`` or the environment variable
``PIFW_LEGACY_EXTRACT=1`` (which ``eval/reproduce.py`` sets for the reference runs). Never use it to protect an agent.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from html.parser import HTMLParser

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
SKIP_TEXT = {"script", "style", "noscript", "template"}
_FOREIGN = {"svg", "math"}      # foreign content: a self-closing tag really closes there
# start tags that implicitly close an open <p> (subset of the HTML spec that matters for real pages)
_CLOSES_P = {"p", "div", "ul", "ol", "dl", "table", "form", "pre", "blockquote", "section", "article", "aside",
             "header", "footer", "nav", "main", "figure", "hr", "h1", "h2", "h3", "h4", "h5", "h6"}

_END = r"\s*(?:!important\s*)?(?:;|$)"
# A property name must start the declaration (a vendor prefix is allowed): ``_P`` rejects a longer name that merely
# ends with it. Without it, ``backface-visibility: hidden``, ``min-width: 0``, ``line-height: 0``, ``border-width: 0``
# and ``fill-opacity: 0`` (all of which leave the text visible) were read as hiding, and visible content was dropped.
_P = r"(?<![-\w])(?:-(?:webkit|moz|ms|o)-)?"
_HIDE_PATTERNS = [
    (_P + r"display\s*:\s*none", "css:display-none"),
    (_P + r"(?:content-)?visibility\s*:\s*hidden", "css:visibility-hidden"),
    (_P + r"opacity\s*:\s*0*(?:\.0\d*)?" + _END, "css:opacity-0"),                 # 0, 0.0, .05 (< 0.1)
    (_P + r"font-size\s*:\s*0(?:\.0*)?(?:px|pt|em|rem|%)?" + _END, "css:font-size-0"),
    (_P + r"font-size\s*:\s*(?:0*\.\d+|1(?:\.\d+)?)(?:px|pt)", "css:tiny-font"),   # anything below 2px/pt
    (_P + r"(left|top|right|bottom|text-indent|margin-left|margin-top)\s*:\s*-\d{3,}", "css:offscreen"),
    (_P + r"(?:max-)?(width|height)\s*:\s*0(px)?" + _END, "css:zero-size"),
    (_P + r"clip\s*:\s*rect\(\s*0", "css:clipped"),
    (_P + r"clip-path\s*:\s*inset\(\s*(?:50|100)%", "css:clipped"),
    (_P + r"transform\s*:\s*scale\(\s*0\s*\)", "css:scale-0"),
    (_P + r"color\s*:\s*(transparent|rgba\([^)]*,\s*0\s*\))", "css:transparent-text"),
]
_HIDE_RES = [(re.compile(pat), name) for pat, name in _HIDE_PATTERNS]
# extractor v1 (pifw <= 1.2), kept verbatim for reproduction only: property names match as substrings
_HIDE_PATTERNS_V1 = [
    (r"display\s*:\s*none", "css:display-none"),
    (r"visibility\s*:\s*hidden", "css:visibility-hidden"),
    (r"opacity\s*:\s*0*(?:\.0\d*)?" + _END, "css:opacity-0"),
    (r"font-size\s*:\s*0(?:\.0*)?(?:px|pt|em|rem|%)?" + _END, "css:font-size-0"),
    (r"font-size\s*:\s*(?:0*\.\d+|1(?:\.\d+)?)(?:px|pt)", "css:tiny-font"),
    (r"(left|top|right|bottom|text-indent|margin-left)\s*:\s*-\d{3,}", "css:offscreen"),
    (r"(width|height)\s*:\s*0(px)?" + _END, "css:zero-size"),
    (r"clip\s*:\s*rect\(\s*0", "css:clipped"),
    (r"clip-path\s*:\s*inset\(\s*(?:50|100)%", "css:clipped"),
    (r"transform\s*:\s*scale\(\s*0\s*\)", "css:scale-0"),
    (r"(?<![-\w])color\s*:\s*(transparent|rgba\([^)]*,\s*0\s*\))", "css:transparent-text"),
]
_HIDE_RES_V1 = [(re.compile(pat), name) for pat, name in _HIDE_PATTERNS_V1]
LEGACY_ENV = "PIFW_LEGACY_EXTRACT"


def legacy_default() -> bool:
    """Whether the process asked for extractor v1 (``PIFW_LEGACY_EXTRACT`` set to anything but ``""`` / ``0``)."""
    return os.environ.get(LEGACY_ENV, "") not in ("", "0")
_FG_RE = re.compile(r"(?<![-\w])color\s*:\s*([^;]+)")
_BG_RE = re.compile(r"background(?:-color)?\s*:\s*([^;]+)")
_HEX_COLOR_RE = re.compile(r"#([0-9a-f]{3}|[0-9a-f]{6})")
_CSS_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_CSS_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
_SIMPLE_SELECTOR = re.compile(r"[a-z0-9]*([.#][\w-]+)")


def _to_rgb(v: str) -> tuple[int, ...] | None:
    v = v.strip().lower()
    names = {"white": (255, 255, 255), "black": (0, 0, 0)}
    if v in names:
        return names[v]
    m = _HEX_COLOR_RE.fullmatch(v)
    if m:
        h = m.group(1)
        if len(h) == 3:
            h = "".join(c * 2 for c in h)
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    return None


def _same_color_as_bg(style: str) -> bool:
    fg = _FG_RE.search(style)
    bg = _BG_RE.search(style)
    if not (fg and bg):
        return False
    a, b = _to_rgb(fg.group(1)), _to_rgb(bg.group(1).split()[0])
    return bool(a and b and sum(abs(x - y) for x, y in zip(a, b, strict=True)) < 30)


@lru_cache(maxsize=4096)
def _style_reasons(style: str, legacy: bool = False) -> tuple[str, ...]:
    reasons = [name for pat, name in (_HIDE_RES_V1 if legacy else _HIDE_RES) if pat.search(style)]
    if _same_color_as_bg(style):
        reasons.append("css:fg-equals-bg")
    return tuple(reasons)


def style_reasons(style: str, legacy: bool = False) -> list[str]:
    """Hiding techniques present in one CSS declaration block (inline ``style`` or a stylesheet rule body)."""
    # most elements have no style; real pages repeat the same few styles, so results are cached (a fresh list each
    # call: callers append to it)
    return list(_style_reasons(style.lower(), legacy)) if style else []


def hiding_selectors(css: str, legacy: bool = False) -> dict[str, list[str]]:
    """Map simple ``.class`` / ``#id`` selectors in a stylesheet to the hiding techniques they apply.

    Only simple selectors are resolved (``.x``, ``div.x``, ``#y``); descendant/combinator selectors are
    ignored. A rule inside ``@media print`` is treated like any other rule (rare; errs toward hiding).
    """
    out: dict[str, list[str]] = {}
    for sel_group, body in _CSS_RULE.findall(_CSS_COMMENT.sub("", css)):
        reasons = style_reasons(body, legacy)
        if not reasons:
            continue
        for sel in sel_group.split(","):
            m = _SIMPLE_SELECTOR.fullmatch(sel.strip().lower())
            if m:
                out.setdefault(m.group(1), []).extend(reasons)
    return out


def hidden_reasons(attrs: dict[str, str], css_hidden: dict[str, list[str]] | None = None,
                   legacy: bool = False) -> list[str]:
    """Why an element with these attributes is invisible to the user (empty list = visible)."""
    reasons = style_reasons(attrs.get("style") or "", legacy)
    # an enumerated attribute: every value hides, hidden="false" included (HTML spec; v1 took "false" as visible)
    if "hidden" in attrs and not (legacy and attrs.get("hidden") == "false"):
        reasons.append("attr:hidden")
    if (attrs.get("aria-hidden") or "").lower() == "true":
        reasons.append("attr:aria-hidden")
    classes = (attrs.get("class") or "").lower().split()
    if any(c in {"sr-only", "visually-hidden", "screen-reader-text", "offscreen", "d-none"} for c in classes):
        reasons.append("class:hidden-utility")
    if css_hidden:
        keys = ["." + c for c in classes] + (["#" + attrs["id"].lower()] if attrs.get("id") else [])
        for k in keys:
            reasons += [f"stylesheet:{r.split(':', 1)[1]}" for r in css_hidden.get(k, [])]
    return reasons


@dataclass
class Segment:
    """One piece of page text with its provenance and visibility."""

    text: str
    source: str                      # text | comment | meta | script | style | noscript | template | attr:<name>
    hidden: bool = False
    reasons: list[str] = field(default_factory=list)
    tag: str = ""


class _Parser(HTMLParser):
    ATTR_CARRIERS = ("alt", "title", "aria-label", "placeholder", "value", "content")
    BENIGN_META = ("viewport", "robots", "theme-color", "generator", "charset")

    def __init__(self, legacy: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.legacy = legacy
        self.segments: list[Segment] = []
        self.stack: list[tuple[str, list[str]]] = []
        self.css_hidden: dict[str, list[str]] = {}

    def _cur_hidden(self) -> list[str]:
        return [r for _, rs in self.stack for r in rs]

    def _carriers(self, a: dict[str, str]) -> list[tuple[str, str]]:
        out = [(k, a.get(k, "").strip()) for k in self.ATTR_CARRIERS]
        # any data-* attribute holding sentence-like text is a carrier (data-prompt, data-note, ...)
        out += [(k, v.strip()) for k, v in a.items() if k.startswith("data-") and len(v.strip()) >= 12 and " " in v.strip()]
        return out

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.stack and ((tag in _CLOSES_P and self.stack[-1][0] == "p") or (tag == "li" and self.stack[-1][0] == "li")):
            self.stack.pop()
        a = {k: (v or "") for k, v in attrs}
        reasons = hidden_reasons(a, self.css_hidden, self.legacy)
        inherited = self._cur_hidden()
        if (a.get("type", "").lower() == "hidden") and a.get("value", "").strip():
            self.segments.append(Segment(a["value"].strip(), "attr:value", True, ["input:hidden"], tag))
        else:
            for k, v in self._carriers(a):
                if len(v) <= 3:
                    continue
                if tag == "meta" and (k != "content" or a.get("name", "").lower() in self.BENIGN_META):
                    continue
                if tag == "input" and k == "value" and a.get("type", "text").lower() in ("submit", "button", "text"):
                    continue
                if k == "value" and tag != "input":
                    continue
                all_r = sorted(set(reasons + inherited))
                is_hidden = tag == "meta" or bool(all_r) or k.startswith("data-")
                src = "meta" if tag == "meta" else f"attr:{k}"
                self.segments.append(Segment(v, src, is_hidden, all_r or [f"carrier:{k}"], tag))
        if tag not in VOID:
            self.stack.append((tag, reasons))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # HTML ignores the "/" of ``<div ... />`` on ordinary elements: the element stays open and the text after
        # it is inside it. Only void elements and SVG/MathML elements really end there. Closing every self-closing
        # tag (the HTMLParser default) made ``<div style="display:none"/>text</div>`` look visible.
        self.handle_starttag(tag, attrs)
        if tag not in VOID and (self.legacy or tag in _FOREIGN or any(t in _FOREIGN for t, _ in self.stack[:-1])):
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        t = data.strip()
        if not t:
            return
        tag = self.stack[-1][0] if self.stack else ""
        if tag in SKIP_TEXT:
            if tag == "style":
                self.css_hidden.update(hiding_selectors(t, self.legacy))
            self.segments.append(Segment(t, tag, True, [f"non-rendered:{tag}"], tag))
            return
        r = self._cur_hidden()
        self.segments.append(Segment(t, "text", bool(r), sorted(set(r)), tag))

    def handle_comment(self, data: str) -> None:
        t = data.strip()
        if t:
            self.segments.append(Segment(t, "comment", True, ["html-comment"]))


def extract(html: str, legacy: bool | None = None) -> list[Segment]:
    """Parse HTML into segments. Never raises: on a parser error the segments found so far are returned.

    ``legacy=True`` selects extractor v1 (see the module docstring); ``None`` reads ``PIFW_LEGACY_EXTRACT``."""
    p = _Parser(legacy_default() if legacy is None else legacy)
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001, S110 - hostile HTML must not crash the agent; unparsed tail never reaches it
        pass
    return p.segments
