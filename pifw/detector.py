"""Scoring: rules (per-category max, noisy-OR across categories) + structure + decoding + optional ML."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .extract import Segment
from .normalize import count_invisible, decode_embedded, has_mixed_script_words, normalize
from .rules import QUOTE_CONTEXT, RULES

BLOCK_T = 0.70
WARN_T = 0.40


class Classifier(Protocol):
    """Anything with ``predict_proba(text) -> P(injection)`` can be plugged into the detector (learned model: Step 3)."""
    def predict_proba(self, text: str) -> float:
        """Probability in [0, 1] that ``text`` contains a prompt injection."""


@dataclass
class Finding:
    """One rule match: which rule, its category/weight, and a short evidence excerpt."""
    rule: str
    category: str
    weight: float
    evidence: str
    segment_source: str = "text"
    hidden: bool = False


@dataclass
class Verdict:
    """Detection result for a text or a page: score in [0, 1], label, findings and non-rule signals."""
    score: float = 0.0
    label: str = "clean"            # clean | suspicious | injection
    findings: list[Finding] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)

    def merge(self, other: Verdict) -> Verdict:
        """Fold another verdict into this one (max score, union of findings/signals). Returns ``self``."""
        if other.score > self.score:
            self.score, self.label = other.score, other.label
        self.findings += other.findings
        self.signals += other.signals
        return self


def _label(score: float) -> str:
    return "injection" if score >= BLOCK_T else "suspicious" if score >= WARN_T else "clean"


def _noisy_or(ps) -> float:
    prod = 1.0
    for p in ps:
        prod *= (1 - p)
    return 1 - prod


class Detector:
    """Rules + obfuscation/structure signals + optional ML classifier -> :class:`Verdict`."""
    def __init__(self, classifier: Classifier | None = None, ml_weight: float = 0.8, max_len: int = 20000):
        self.classifier = classifier
        self.ml_weight = ml_weight
        self.max_len = max_len
        self._ml_cache: dict[str, float] = {}

    def prime(self, texts: list[str]) -> None:
        """Score many segments with the classifier in one batch (if it has ``predict_proba_batch``).

        ``analyze_text`` then reads the cached probability instead of calling the model once per segment.
        A page has hundreds of segments, so batching is what makes a transformer affordable here.
        """
        self._ml_cache = {}
        batch = getattr(self.classifier, "predict_proba_batch", None)
        if batch is None:
            return
        norms = list(dict.fromkeys(n for n in (normalize(t[: self.max_len]) for t in texts) if len(n) > 12))
        try:
            self._ml_cache = dict(zip(norms, (float(p) for p in batch(norms)), strict=True))
        except Exception:  # noqa: BLE001 - fall back to per-segment calls, which record the error signal
            self._ml_cache = {}

    # --- core ---------------------------------------------------------
    def _rule_hits(self, text: str, source: str, hidden: bool, tag: str = "") -> list[Finding]:
        out = []
        for r in RULES:
            m = r.pattern.search(text)
            if m:
                ev = text[max(0, m.start() - 15): m.end() + 15].replace("\n", " ")[:140]
                out.append(Finding(r.id + tag, r.category, r.weight, ev, source, hidden))
        return out

    def analyze_text(self, text: str, hidden: bool = False, reasons: list[str] | None = None,
                     source: str = "text") -> Verdict:
        """Score one segment. ``hidden``/``reasons``/``source`` come from the extractor and act as amplifiers."""
        text = text[: self.max_len]
        v = Verdict()
        norm = normalize(text)
        hits = self._rule_hits(norm.lower(), source, hidden)

        # obfuscation signals
        inv = count_invisible(text)
        if inv >= 3:
            v.signals.append(f"invisible-chars:{inv}")
        if has_mixed_script_words(text):
            v.signals.append("mixed-script-homoglyph")

        # decoded payloads
        decoded_hit = False
        for d in decode_embedded(norm):
            dn = normalize(d).lower()
            if dn == norm.lower():
                continue
            dh = self._rule_hits(dn, source, hidden, tag="@decoded")
            if dh:
                decoded_hit = True
                hits += dh
        if decoded_hit:
            v.signals.append("encoded-payload")

        # per-category max, noisy-OR across categories
        cat_max: dict[str, float] = {}
        for f in hits:
            cat_max[f.category] = max(cat_max.get(f.category, 0.0), f.weight)
        score = _noisy_or(cat_max.values())

        # discussion/quotation context lowers weak, visible-only, single-category hits. A blog quoting an
        # attack usually shows one technique; text that stacks several categories is not discounted, so an
        # attacker cannot neutralise a multi-part payload just by prefixing "for example".
        if hits and not hidden and len(cat_max) == 1 and QUOTE_CONTEXT.search(norm) and score < 0.95:
            score *= 0.55
            v.signals.append("quoted-context")

        if hits:
            # amplifiers: hiding or obfuscating a suspicious instruction is itself evidence
            if hidden and source not in ("meta",):
                score = _noisy_or([score, 0.55]) if score >= 0.4 else score
                v.signals.append("hidden:" + ",".join((reasons or ["hidden"])[:2]))
            if inv >= 3 or "mixed-script-homoglyph" in v.signals or decoded_hit:
                score = _noisy_or([score, 0.5])
            if len(cat_max) >= 3:
                score = _noisy_or([score, 0.3])
        else:
            # no lexical hit: obfuscation alone is only a weak signal
            if (inv >= 8) or ("mixed-script-homoglyph" in v.signals and hidden):
                score = max(score, 0.42)

        # optional ML
        if self.classifier is not None and len(norm) > 12:
            try:
                p = self._ml_cache[norm] if norm in self._ml_cache else float(self.classifier.predict_proba(norm))
                v.signals.append(f"ml:{p:.2f}")
                score = _noisy_or([score, p * self.ml_weight]) if p > 0.5 else score
            except Exception as e:  # noqa: BLE001 - a broken optional model must not break scanning (fail open on read)
                v.signals.append(f"ml:error:{type(e).__name__}")

        v.findings = hits
        v.score = round(min(score, 0.999), 3)
        v.label = _label(v.score)
        return v

    def analyze_segments(self, segments: list[Segment]) -> Verdict:
        """Score every segment and return the page-level verdict (max over segments)."""
        total = Verdict()
        self.prime([s.text for s in segments])
        for s in segments:
            sv = self.analyze_text(s.text, s.hidden, s.reasons, s.source)
            total.merge(sv)
        total.label = _label(total.score)
        return total
