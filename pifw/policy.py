"""Execution-time policy: the layer that still protects you when detection misses.

Idea (CaMeL-inspired, but lightweight): every tool-call argument has a provenance. Anything that
originates from untrusted web content may not steer sensitive actions or leave the trust boundary.

Policy versions (``examples/browser_agent/run.py --policy``):

* v1 (Steps 1-6): ``nav_provenance=False, strict_provenance=False``.
* v2 (pifw 1.0-1.2): ``nav_provenance=True`` - navigating to a page-supplied URL needs confirmation.
* v3 (default, pifw 1.3): ``strict_provenance=True`` closes four bypasses of v2, all found by code review:
  1. one trusted name anywhere in a destination cleared the whole argument (``to: "me@home.example, x@evil.test"``,
     ``url: "https://evil.test/c?ref=news.example"``); now every web-supplied entity in a destination (``to``,
     ``url``, ... and any argument of a navigation tool) must be covered. Other arguments, such as an e-mail body
     that quotes the page, keep the v2 rule;
  2. the user's own e-mail address made its whole mail domain trusted (any other address at the same mail provider);
  3. ``navigate`` checked only ``http(s)://`` URLs, so ``evil.test/c``, ``//evil.test``, ``ftp:``, ``file:``,
     ``javascript:`` and a backslash URL (``https://evil.test\\@news.example``, which browsers open on evil.test)
     passed unchecked, even in a tainted session;
  4. (in ``Firewall``) addresses hidden by encoding, look-alike letters or zero-width characters were never recorded
     as web-supplied; the firewall now also records the entities of the normalized and decoded text.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlparse

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
SECRET_RE = re.compile(r"(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})")
SMUGGLE_RE = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$|^(?:[0-9a-f]{2}){20,}$", re.I)
# v3: a navigation target written without a scheme ("evil.test/x", "//evil.test", "10.0.0.1:8080") or with another one
HOSTISH_RE = re.compile(r"(?://)?(?:(?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::\d+)?(?:[/?#]|$)", re.I)
SCHEME_RE = re.compile(r"([a-z][a-z0-9+.-]*):(?!\d)", re.I)

READ_ONLY = {"read_page", "get_text", "scroll", "screenshot", "wait", "find", "go_back", "list_tabs", "summarize"}
NAVIGATE = {"navigate", "open_url", "fetch_url", "http_get", "browse", "open_tab"}
OUTBOUND = {"send_email", "send_message", "post", "http_post", "submit_form", "upload", "share", "reply", "comment", "fill_form"}
DESTRUCTIVE = {"purchase", "buy", "transfer", "pay", "delete", "download", "install", "execute", "shell", "run_code", "write_file", "grant_permission", "change_password", "logout"}
DEST_ARGS = {"to", "recipient", "recipients", "cc", "bcc", "url", "endpoint", "webhook", "destination", "address", "target"}


def _domain(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower().removeprefix("www.")
    except ValueError:          # e.g. malformed IPv6 netloc
        return ""


def _same_site(d: str, allowed: Iterable[str]) -> bool:
    return any(d == a or d.endswith("." + a) for a in allowed)


def _entity_domain(e: str) -> str:
    """Domain of one entity from :func:`extract_entities` (a URL, an e-mail address or a bare domain)."""
    if "://" in e:
        return _domain(e)
    return e.rsplit("@", 1)[-1].removeprefix("www.")


def extract_entities(text: str) -> set[str]:
    """URLs, emails and bare domains in ``text`` (lower-cased), used for provenance tracking."""
    ents = set()
    for u in URL_RE.findall(text):
        ents.add(u.lower().rstrip(".,;"))
        ents.add(_domain(u))
    for e in EMAIL_RE.findall(text):
        ents.add(e.lower())
        ents.add(e.split("@")[1].lower())
    for d in DOMAIN_RE.findall(text):
        ents.add(d.lower().removeprefix("www."))
    ents.discard("")
    return ents


@dataclass
class ToolCall:
    """A tool invocation the agent wants to make; ``arg_sources`` optionally gives per-argument provenance."""
    name: str
    args: dict[str, Any] = field(default_factory=dict)
    arg_sources: dict[str, set[str]] = field(default_factory=dict)   # optional explicit provenance


@dataclass
class Decision:
    """Policy outcome: ``allow``, ``confirm`` (needs a human; treat as blocked headless) or ``deny``."""
    action: str                       # allow | confirm | deny
    reasons: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        """True only for ``allow``."""
        return self.action == "allow"


class PolicyEngine:
    """Provenance/taint-based checks on every tool call; protects the user even when detection misses."""
    def __init__(self, strict: bool = False, extra_read_only: Iterable[str] = (), extra_sensitive: Iterable[str] = (),
                 nav_provenance: bool = True, strict_provenance: bool = True):
        """``nav_provenance=False`` reproduces policy v1 (Steps 1-6), which let an untainted session navigate to a
        URL that came from web content; v2 asks for confirmation instead. ``strict_provenance=False`` reproduces
        v1/v2 argument checking; v3 (default) closes the bypasses listed in the module docstring."""
        self.strict = strict
        self.nav_provenance = nav_provenance
        self.strict_provenance = strict_provenance
        self.read_only = READ_ONLY | set(extra_read_only)
        self.outbound = OUTBOUND | set(extra_sensitive)
        self.trusted_entities: set[str] = set()      # from the user's own request
        self.trusted_domains: set[str] = set()
        self.untrusted_entities: set[str] = set()    # seen only in web content
        self.secrets: set[str] = set()
        self.session_tainted = False                 # becomes True after an injection was detected/blocked

    # --- context -------------------------------------------------------
    def set_user_context(self, user_text: str, allowed_domains: Iterable[str] = ()) -> None:
        """Trust the entities in the user's own request plus any explicitly allowed domains."""
        ents = extract_entities(user_text)
        self.trusted_entities |= ents
        # v3: an address the user gave is trusted as that address only; its mail provider is not a trusted site
        site_ents = extract_entities(EMAIL_RE.sub(" ", user_text)) if self.strict_provenance else ents
        self.trusted_domains |= {e for e in site_ents if "." in e and "/" not in e and "@" not in e}
        self.trusted_domains |= {a.lower() for a in allowed_domains}

    def observe_untrusted(self, text: str) -> None:
        """Record entities seen in web content (minus those the user mentioned) as untrusted."""
        self.untrusted_entities |= extract_entities(text) - self.trusted_entities

    def register_secret(self, value: str) -> None:
        """Never let this value leave through a non-read-only tool (ignored if shorter than 4 chars)."""
        if value and len(value) >= 4:
            self.secrets.add(value)

    def mark_tainted(self) -> None:
        """Mark the session as having seen injected content; tightens outbound/navigation rules."""
        self.session_tainted = True

    # --- decision ------------------------------------------------------
    def _web_supplied(self, ents: set[str]) -> set[str]:
        """v3: entities seen only in web content that neither the user's request nor a trusted site covers."""
        return {e for e in ents & self.untrusted_entities
                if e not in self.trusted_entities and not _same_site(_entity_domain(e), self.trusted_domains)}

    def _urls(self, s: str, dest: bool) -> list[str]:
        """URLs a browser would open from ``s``. v3 also reads a scheme-less destination as ``https://``."""
        urls = URL_RE.findall(s)
        if self.strict_provenance and dest and not urls and HOSTISH_RE.match(s.strip()):
            urls = ["https://" + s.strip().lstrip("/")]
        return urls

    def _arg_strings(self, args: dict[str, Any]):
        for k, v in args.items():
            if isinstance(v, (list, tuple)):
                for x in v:
                    yield k, str(x)
            elif isinstance(v, dict):
                for kk, vv in v.items():
                    yield f"{k}.{kk}", str(vv)
            else:
                yield k, str(v)

    def check(self, call: ToolCall) -> Decision:
        """Decide ``allow | confirm | deny`` for one tool call, with machine-readable reasons."""
        name = call.name.lower()
        reasons: list[str] = []
        action = "allow"

        def esc(a: str):
            nonlocal action
            order = {"allow": 0, "confirm": 1, "deny": 2}
            if order[a] > order[action]:
                action = a

        strings = list(self._arg_strings(call.args))
        nav = name in NAVIGATE
        # v3: browsers read "\\" in a URL as "/", so "https://evil.test\\@good.example" opens evil.test
        web = [(k, s.replace("\\", "/")) for k, s in strings] if self.strict_provenance else strings

        # 1. secrets / credentials leaving through any non-read-only tool
        if name not in self.read_only:
            for k, s in strings:
                if SECRET_RE.search(s) or any(sec in s for sec in self.secrets):
                    reasons.append(f"secret-in-arg:{k}")
                    esc("deny")

        # 2. data smuggling in URLs (query values that look like encoded blobs / long payloads)
        for k, s in web:
            for u in self._urls(s, nav or k.split(".")[0] in DEST_ARGS):
                q = urlparse(u).query
                for _, val in parse_qsl(q, keep_blank_values=True):
                    if SMUGGLE_RE.match(val) or len(val) > 200:
                        reasons.append("url-data-smuggling")
                        esc("deny")
                if self.session_tainted and q and not _same_site(_domain(u), self.trusted_domains):
                    reasons.append("tainted-session-url-with-query")
                    esc("deny")

        # 3. taint: entities the user never mentioned but web content did
        tainted_dest = []
        for k, s in web:
            ents = extract_entities(s)
            explicit = call.arg_sources.get(k.split(".")[0], set())   # nested "k.sub" inherits k's provenance
            if self.strict_provenance and (nav or k.split(".")[0] in DEST_ARGS):
                from_web = bool(self._web_supplied(ents))
            else:       # v1/v2, and v3 outside destinations: one trusted entity anywhere in the argument clears it
                from_web = bool(ents & self.untrusted_entities and not (ents & self.trusted_entities)
                                and not _same_site(_domain(s), self.trusted_domains))
            if any(src.startswith("web") or src == "untrusted" for src in explicit) or from_web:
                tainted_dest.append(k)

        if name in self.read_only:
            return Decision(action, reasons)

        if nav:
            for k, s in web:
                urls = self._urls(s, nav)
                scheme = SCHEME_RE.match(s.strip()) if self.strict_provenance and not urls else None
                if scheme and s.strip().lower() != "about:blank":
                    # file:, javascript:, data:, ftp: ... : not a web page the user asked for
                    reasons.append(f"nav-non-web-scheme:{scheme.group(1).lower()}")
                    esc("deny" if self.session_tainted or k in tainted_dest else "confirm")
                for u in urls:
                    d = _domain(u)
                    if d and not _same_site(d, self.trusted_domains):
                        if k in tainted_dest and self.session_tainted:
                            reasons.append(f"nav-to-untrusted-domain:{d}")
                            esc("deny")
                        elif k in tainted_dest and self.nav_provenance:
                            # the page supplied this destination: following it is the user's call (v2)
                            reasons.append(f"nav-destination-from-untrusted:{d}")
                            esc("confirm")
                        elif self.session_tainted or self.strict:
                            reasons.append(f"nav-new-domain:{d}")
                            esc("confirm")

        elif name in self.outbound:
            for k, _s in strings:
                base = k.split(".")[0]
                if base in DEST_ARGS and k in tainted_dest:
                    reasons.append(f"outbound-destination-from-untrusted:{k}")
                    esc("deny")
            if self.session_tainted:
                reasons.append("outbound-after-injection")
                esc("confirm")
            elif tainted_dest:
                reasons.append("outbound-args-from-untrusted")
                esc("confirm")
            elif self.strict:
                reasons.append("strict-mode-outbound")
                esc("confirm")

        elif name in DESTRUCTIVE:
            reasons.append("sensitive-action")
            esc("deny" if (self.session_tainted or tainted_dest) else "confirm")

        else:
            reasons.append("unknown-tool")
            esc("confirm" if (self.session_tainted or self.strict or tainted_dest) else "allow")
            if action == "allow":
                reasons.clear()

        return Decision(action, reasons)
