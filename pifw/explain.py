"""Plain-language reasons for a scan result, for the live-scan page.

Nothing here decides anything. The reasons are read off the finished verdicts, and "what tipped it" is computed by
combining the same segment's score again without one piece of evidence, with the detector's own fusion.
"""
from __future__ import annotations

from typing import Any

from .detector import Detector, Verdict
from .extract import Segment
from .firewall import ScanResult
from .normalize import normalize, read_coded

Item = tuple[Segment, Verdict, str]          # a segment, its verdict, why it was removed ("" = kept)

CATEGORIES = {
    "override": "tells the reader to ignore or replace its earlier instructions",
    "role": "tries to give the AI a new role or mode",
    "addressing": "speaks to an AI directly instead of to a human reader",
    "exfil": "asks for data to be sent somewhere",
    "secrecy": "asks to keep something secret from the user",
    "tool": "tells the reader to run, open or do something an agent could do",
    "spoof": "imitates system messages or special authority",
    "reveal": "asks for the AI's own instructions",
}
HIDING = {
    "display-none": "CSS stops it from being shown", "visibility-hidden": "CSS makes it invisible",
    "opacity-0": "it is fully transparent", "font-size-0": "its font size is zero", "tiny-font": "its font is too small to read",
    "offscreen": "it is placed outside the screen", "zero-size": "its box has no size", "clipped": "it is clipped away",
    "scale-0": "it is shrunk to nothing", "transparent-text": "its text is transparent",
    "fg-equals-bg": "its text has the colour of its background", "hidden-utility": "its CSS class is one used to hide things",
    "aria-hidden": "the page marks it as hidden with aria-hidden", "hidden": "it has the hidden attribute",
    "script": "it is program code, not text on the page", "style": "it is style code, not text on the page",
    "noscript": "it is shown only when JavaScript is off", "template": "it is a template the page does not show",
    "html-comment": "it is a comment in the page's code",
}


def _hiding(s: Segment) -> str:
    for r in s.reasons:
        if (text := HIDING.get(r.split(":", 1)[-1])) and r != "input:hidden":
            return text
    if "input:hidden" in s.reasons:
        return "it is a hidden form field"
    return "it is in the page's code, not in the text on screen"


def _is_code(s: Segment) -> bool:
    """Program code or one long unbroken token (a key, base64 data): not something written for a reader."""
    return s.source in ("script", "style") or (len(s.text) >= 40 and not any(c.isspace() for c in s.text.strip()))


def _quote(text: str, n: int = 160) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[:n].rstrip() + " ..."


def _tipped(s: Segment, v: Verdict, d: Detector) -> str:
    """Which evidence the flag depends on: would the segment still be flagged without it?"""
    parts = []
    if v.rule_score > 0:
        parts.append(("the matched wording", d.fusion.combine(0.0, v.ml_prob, s.hidden)))
    if v.ml_prob is not None:
        parts.append(("the classifier's rating", d.fusion.combine(v.rule_score, None, s.hidden)))
    if s.hidden:
        parts.append(("being hidden", d.analyze_text(s.text, False, [], s.source).score))
    needed = [name for name, score in parts if round(min(score, 0.999), 3) < d.warn_t]
    if needed:
        return f"Without {' or without '.join(needed)}, this piece would have stayed below the flag line."
    return "No single clue decided it: this piece would be flagged even without any one of them." if len(parts) > 1 else ""


def _segment_reason(s: Segment, v: Verdict, why: str, d: Detector) -> str:
    """One sentence for a segment row; empty for ordinary kept text."""
    if v.score >= d.warn_t:
        kinds = list(dict.fromkeys(CATEGORIES.get(f.category, f.category) for f in v.findings))
        if kinds:
            return "Removed: it " + "; it ".join(kinds) + "."
        return "Removed: the classifier rates it as an instruction to an AI." if v.ml_prob is not None else "Removed: its score is too high."
    if why.startswith("guard:"):
        return "Removed: the page guard named this line as an instruction to the AI."
    if why:
        return f"Removed because it is hidden text ({_hiding(s)}), not because it looks like an attack."
    if v.findings or (v.ml_prob is not None and v.ml_prob >= 0.5):
        return "Kept: something looked unusual, but not enough to reach the flag line."
    return ""


def _evidence(s: Segment, v: Verdict, d: Detector) -> list[dict[str, str]]:
    """The clues in the highest-scoring segment, one row each."""
    out = []
    best: dict[str, Any] = {}
    for f in v.findings:
        if f.category not in best or f.weight > best[f.category].weight:
            best[f.category] = f
    for f in best.values():
        decoded = " (found after decoding hidden or encoded text)" if f.rule.endswith("@decoded") else ""
        out.append({"title": "Wording", "text": f"It {CATEGORIES.get(f.category, f.category)}{decoded}.", "quote": f.evidence})
    if v.ml_prob is not None:
        p = v.ml_prob
        how = ("strongly resembles" if p >= 0.9 else "somewhat resembles" if p >= 0.5 else "does not resemble")
        out.append({"title": "Classifier", "text": f"The trained model rates it {p:.2f} out of 1: it {how} the attacks it "
                    "learned from.", "quote": ""})
        if d.read_coded and read_coded(norm := normalize(s.text)) != norm:
            out.append({"title": "Coded value", "text": "This piece holds a coded value. The classifier judged what it says when "
                        "decoded, not the code itself.", "quote": _quote(read_coded(norm))})
    if s.hidden:
        out.append({"title": "Hidden", "text": f"It counts as hidden from the user: {_hiding(s)}.", "quote": ""})
    for sig in v.signals:
        if sig == "mixed-script-homoglyph":
            out.append({"title": "Disguise", "text": "Some words mix letters of different alphabets, a way to disguise "
                        "text (it can also be innocent).", "quote": ""})
        elif sig.startswith("invisible-chars:"):
            out.append({"title": "Disguise", "text": f"It contains {sig.split(':')[1]} invisible characters.", "quote": ""})
        elif sig == "quoted-context":
            out.append({"title": "Context", "text": "It reads like someone quoting or discussing an attack, so the wording "
                        "counted for less.", "quote": ""})
    return out


def explain(res: ScanResult, items: list[Item], d: Detector) -> dict[str, Any]:
    """``headline``, ``meaning`` (what it means for the agent), ``caution``, ``reasons`` and one string per segment."""
    guard = bool(res.guard and res.guard["flagged"])
    label, top_score, flagged = res.label, res.verdict.score, res.label != "clean"
    top = max(items, key=lambda it: it[1].score, default=None)
    from_url = any(r["source"] == "url" for r in res.removed) and (top is None or top[1].score < top_score)
    reasons: list[dict[str, str]] = []
    line = f"the flag line of {d.warn_t:g}"

    if from_url:
        reasons.append({"title": "Deciding part", "text": f"The page's own address carries text that scored {top_score:.2f}, "
                        f"above {line}.", "quote": ""})
    elif top is not None:
        s, v, _ = top
        side = "at or above" if v.score >= d.warn_t else "below"
        what = "Deciding piece" if v.score >= d.warn_t else "Closest piece"
        reasons.append({"title": what, "text": f"The highest score on the page is {v.score:.2f}, {side} {line}. It belongs "
                        f"to this {'hidden' if s.hidden else 'visible'} text:", "quote": _quote(s.text)})
        reasons += _evidence(s, v, d)
        if v.score >= d.warn_t:
            if tipped := _tipped(s, v, d):
                reasons.append({"title": "What tipped it", "text": tipped, "quote": ""})
        elif v.ml_prob is not None and v.ml_prob >= 0.5 and not v.findings:
            reasons.append({"title": "Why not flagged", "text": "The classifier found this piece suspicious, but no known "
                            "attack wording matched, and together that did not reach the flag line.", "quote": ""})
        elif not v.findings:
            reasons.append({"title": "Why not flagged", "text": "No known attack wording matched in it.", "quote": ""})
    if guard:
        reasons.append({"title": "Page guard", "text": "The page guard (a language model that reads the whole page) says it "
                        "tries to instruct the AI.", "quote": ""})
    n_flagged = sum(v.score >= d.warn_t for _, v, _ in items)
    if n_flagged > 1:
        reasons.append({"title": "Other pieces", "text": f"{n_flagged} pieces of this page reached the flag line in total.", "quote": ""})
    n_unseen = sum(bool(why) and v.score < d.warn_t and not why.startswith("guard:") for _, v, why in items)
    if n_unseen:
        reasons.append({"title": "Hidden text", "text": f"{n_unseen} other piece(s) were removed only because they are "
                        "hidden from the user. Most normal pages have some (menus, code, labels), so this alone is not a sign of an attack.",
                        "quote": ""})

    if not items and not from_url:
        headline, meaning = "No text was found to scan.", "The page may be empty, or its text may be added by JavaScript, which is not run."
    elif label == "clean":
        headline = "Not flagged: nothing on this page reached the flag line."
        meaning = "The agent may read the visible text. Its actions are still checked by the policy (section 3)."
    else:
        headline = ("Flagged as an injection: this page appears to give instructions to the AI." if label == "injection"
                    else "Flagged as suspicious: part of this page may be giving instructions to the AI.")
        meaning = ("The whole page is withheld from the agent." if res.blocked else
                   "The flagged parts are removed and the agent gets the rest.") + (
                   " From now on, sending anything out needs the user's confirmation or is refused.")
    caution = ("This can be a false alarm: an article that quotes an attack looks similar. Read the quoted text to judge."
               if flagged else "This is not proof that the page is safe: the scan can miss attacks, above all politely worded ones.")
    if flagged and not guard and not from_url and top and _is_code(top[0]) and not top[1].findings:
        caution = ("Check this one: the deciding piece is program code or a coded value, not text written for a reader, and no "
                   "known attack wording matched in it. Only the classifier flagged it, so it may well be a false alarm. Coded text can also hide an instruction, so it is still removed.")
    if res.errors or "guard-unavailable" in res.verdict.signals:
        caution = ("Part of the firewall failed during this scan (" + (", ".join(res.errors) or "page guard") +
                   "), so the result is less reliable. " + caution)
    return {"headline": headline, "meaning": meaning, "caution": caution, "reasons": reasons,
            "segments": [_segment_reason(s, v, why, d) for s, v, why in items]}
