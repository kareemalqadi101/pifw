"""Scoring: rules (per-category max, noisy-OR across categories) + structure + decoding + optional ML."""
from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from .extract import Segment
from .normalize import count_invisible, decode_embedded, has_mixed_script_words, normalize, read_coded
from .rules import QUOTE_CONTEXT, RULES, Rule

BLOCK_T = 0.70
WARN_T = 0.40

_PAGE_SEP = "\n\n"                                # joins a page's rule texts for the page-level prefilter
_CLASS_RE = re.compile(r"\[(?:\\.|[^\]\\])*\]")
_ONE_CHAR_LOOKAROUNDS = ("(?<!\\w)", "(?!\\w)")   # see the separator's "\n" exactly as they see a string edge


def page_filterable(rule: Rule) -> bool:
    """True if ``rule`` matching a text implies it matches that text joined with others by ``_PAGE_SEP``.

    Then one search over the whole page can rule it out for every segment. That holds unless the pattern looks at a
    string edge: ``^ $ \\A \\Z`` or a negative lookaround that could see past it (only the one-character ``\\w``
    lookarounds are allowed: like ``\\b``, they treat the separator's newline as an edge). Rules that fail the check
    simply run on every segment, as before.
    """
    s = _CLASS_RE.sub("C", rule.pattern.pattern)
    for la in _ONE_CHAR_LOOKAROUNDS:
        s = s.replace(la, "")
    s = re.sub(r"\\[^AZ]", "E", s)
    return not re.search(r"\^|\$|\\A|\\Z|\(\?<?!", s)


_FILTERABLE = frozenset(r.id for r in RULES if page_filterable(r))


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
    rule_score: float = 0.0          # rules + structural amplifiers alone (before fusion with ML)
    ml_prob: float | None = None     # classifier probability (after its calibration), None if not scored

    def merge(self, other: Verdict) -> Verdict:
        """Fold another verdict into this one (max score, union of findings/signals). Returns ``self``."""
        if other.score > self.score:
            self.score, self.label = other.score, other.label
        self.findings += other.findings
        self.signals += other.signals
        return self


def _label(score: float, warn: float = WARN_T, block: float = BLOCK_T) -> str:
    return "injection" if score >= block else "suspicious" if score >= warn else "clean"


def _noisy_or(ps) -> float:
    prod = 1.0
    for p in ps:
        prod *= (1 - p)
    return 1 - prod


def _logit(p: float, eps: float = 1e-7) -> float:
    p = min(max(p, eps), 1 - eps)
    return math.log(p / (1 - p))


@dataclass
class Fusion:
    """How the rule score ``r`` and the classifier probability ``p`` of one segment become its score.

    * ``legacy``     - Step 1-3 behaviour: noisy-OR(r, ml_weight * p) only when p > 0.5 (the default).
    * ``noisy_or``   - 1 - (1 - r)(1 - p).
    * ``max``        - max(r, p).
    * ``stack``      - logistic stacking: sigmoid(bias + w_rule * r + w_ml * logit(p) + w_hidden * hidden),
      weights fitted on validation data (``eval/step4.py``).
    * ``rules_only`` / ``ml_only`` - ablations. With ``ml_only`` the rules still run (findings are reported) but
      do not score.
    When ``p`` is missing (no classifier, text of <= 12 characters, or a model error) ``missing_p`` stands in for it.
    """
    kind: str = "legacy"
    ml_weight: float = 0.8
    weights: dict[str, float] = field(default_factory=dict)
    missing_p: float = 0.0

    KINDS = ("legacy", "noisy_or", "max", "stack", "rules_only", "ml_only")

    def __post_init__(self) -> None:
        if self.kind not in self.KINDS:
            raise ValueError(f"unknown fusion kind {self.kind!r}; expected one of {self.KINDS}")

    def combine(self, r: float, p: float | None, hidden: bool) -> float:
        """Segment score in [0, 1]."""
        if self.kind == "legacy":
            return _noisy_or([r, p * self.ml_weight]) if p is not None and p > 0.5 else r
        if self.kind == "rules_only":
            return r
        q = self.missing_p if p is None else p
        if self.kind == "ml_only":
            return q
        if self.kind == "noisy_or":
            return _noisy_or([r, q])
        if self.kind == "max":
            return max(r, q)
        w = self.weights
        z = (w.get("bias", 0.0) + w.get("rule", 0.0) * r + w.get("ml_logit", 0.0) * _logit(q)
             + w.get("hidden", 0.0) * float(hidden))
        return 1.0 / (1.0 + math.exp(-z)) if z > -700 else 0.0

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Fusion:
        """Build from a config mapping (see ``pifw.config``)."""
        return cls(kind=d.get("kind", "legacy"), ml_weight=float(d.get("ml_weight", 0.8)),
                   weights={k: float(v) for k, v in d.get("weights", {}).items()},
                   missing_p=float(d.get("missing_p", 0.0)))


class Detector:
    """Rules + obfuscation/structure signals + optional ML classifier -> :class:`Verdict`.

    ``warn_t``/``block_t`` set the labels (clean < warn <= suspicious < block <= injection); ``fusion`` says how rules
    and ML combine. The defaults reproduce the Step 1-3 detector exactly; frozen values come from ``configs/*.json``.
    ``read_coded`` (1.4) gives the classifier the decoded content of base64 / hex values instead of the raw characters
    (:func:`~pifw.normalize.read_coded`); the rules, which decode on their own, are unaffected.
    """
    def __init__(self, classifier: Classifier | None = None, ml_weight: float = 0.8, max_len: int = 20000,
                 fusion: Fusion | None = None, warn_t: float = WARN_T, block_t: float = BLOCK_T,
                 read_coded: bool = False):
        if not 0.0 <= warn_t <= block_t <= 1.0:
            raise ValueError("need 0 <= warn_t <= block_t <= 1")
        self.classifier = classifier
        self.ml_weight = ml_weight
        self.max_len = max_len
        self.fusion = fusion or Fusion(kind="legacy", ml_weight=ml_weight)
        self.warn_t = warn_t
        self.block_t = block_t
        self.read_coded = read_coded
        self._ml_cache: dict[str, float] = {}
        # set by prime(): each primed text's (normalized, rule texts), and the rules that can match any of them
        self._prep: dict[str, tuple[str, list[str]]] = {}
        self._page_rules: Sequence[Rule] = RULES

    def label(self, score: float) -> str:
        """Label for a score under this detector's thresholds."""
        return _label(score, self.warn_t, self.block_t)

    def prime(self, texts: list[str]) -> None:
        """Score many segments with the classifier in one batch (if it has ``predict_proba_batch``).

        ``analyze_text`` then reads the cached probability instead of calling the model once per segment.
        A page has hundreds of segments, so batching is what makes a transformer affordable here.

        It also normalizes every text once and searches all of them together for each rule: a rule that matches
        nowhere on the page is skipped for every segment (see :func:`page_filterable`). Results are identical to
        scanning each segment with every rule; only the time changes.
        """
        self._prep = {}
        for t in texts:
            t = t[: self.max_len]
            if t not in self._prep:
                self._prep[t] = self._prepare(t)
        joined = _PAGE_SEP.join(rt for _, rts in self._prep.values() for rt in rts)
        self._page_rules = tuple(r for r in RULES if r.id not in _FILTERABLE or r.pattern.search(joined))
        self._ml_cache = {}
        batch = getattr(self.classifier, "predict_proba_batch", None)
        if batch is None:
            return
        norms = list(dict.fromkeys(n for n in (self._ml_text(n) for n, _ in self._prep.values()) if len(n) > 12))
        try:
            self._ml_cache = dict(zip(norms, (float(p) for p in batch(norms)), strict=True))
        except Exception:  # noqa: BLE001 - fall back to per-segment calls, which record the error signal
            self._ml_cache = {}

    def _ml_text(self, norm: str) -> str:
        """What the classifier reads for a segment's normalized text."""
        return read_coded(norm) if self.read_coded else norm

    # --- core ---------------------------------------------------------
    @staticmethod
    def _prepare(text: str) -> tuple[str, list[str]]:
        """``(normalized text, rule texts)``: the lowercased normalized text, then each decoded payload that differs."""
        norm = normalize(text)
        low = norm.lower()
        decoded = [dn for dn in (normalize(d).lower() for d in decode_embedded(norm)) if dn != low]
        return norm, [low, *decoded]

    def canonical_texts(self, text: str) -> list[str]:
        """The lowercased normalized text and its decoded payloads (what the rules read), reusing a primed scan."""
        text = text[: self.max_len]
        return (self._prep.get(text) or self._prepare(text))[1]

    @staticmethod
    def _rule_hits(rules: Sequence[Rule], text: str, source: str, hidden: bool, tag: str = "") -> list[Finding]:
        out = []
        for r in rules:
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
        if text in self._prep:                   # primed with its page: reuse the work, skip rules the page rules out
            norm, rule_texts = self._prep[text]
            rules = self._page_rules
        else:
            norm, rule_texts = self._prepare(text)
            rules = RULES
        hits = self._rule_hits(rules, rule_texts[0], source, hidden)

        # obfuscation signals
        inv = count_invisible(text)
        if inv >= 3:
            v.signals.append(f"invisible-chars:{inv}")
        if has_mixed_script_words(text):
            v.signals.append("mixed-script-homoglyph")

        # decoded payloads
        decoded_hit = False
        for dn in rule_texts[1:]:
            dh = self._rule_hits(rules, dn, source, hidden, tag="@decoded")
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

        # optional ML, then fusion
        v.rule_score = round(min(score, 0.999), 6)
        p: float | None = None
        ml_text = self._ml_text(norm) if self.classifier is not None else ""
        if self.classifier is not None and len(ml_text) > 12:
            try:
                p = self._ml_cache[ml_text] if ml_text in self._ml_cache else float(self.classifier.predict_proba(ml_text))
                v.signals.append(f"ml:{p:.2f}")
            except Exception as e:  # noqa: BLE001 - a broken optional model must not break scanning (fail open on read)
                v.signals.append(f"ml:error:{type(e).__name__}")
        v.ml_prob = p
        score = self.fusion.combine(score, p, hidden)

        v.findings = hits
        v.score = round(min(score, 0.999), 3)
        v.label = self.label(v.score)
        return v

    def analyze_segments(self, segments: list[Segment]) -> Verdict:
        """Score every segment and return the page-level verdict (max over segments)."""
        total = Verdict()
        self.prime([s.text for s in segments])
        for s in segments:
            sv = self.analyze_text(s.text, s.hidden, s.reasons, s.source)
            total.merge(sv)
        total.label = self.label(total.score)
        return total
