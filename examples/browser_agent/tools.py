"""Browser + tools for the agent, with the firewall in the loop when defended.

Safety: the browser context aborts every request whose host is not 127.0.0.1, so the agent can never reach a real
site; ``send_email``, ``submit_form`` and ``download`` are mocks that only record what would have happened.

Modes:
* ``none``     - undefended. ``read_page`` returns all text the DOM carries (visible + hidden + attributes), like a
  naive scraper that feeds ``innerText`` plus alt/aria/meta to the model. Every tool call executes.
* ``spotlight`` - baseline: the same text as ``none`` (hidden included), wrapped by ``Firewall.spotlight``; no
  detection, no hidden-content drop, no policy. Every tool call executes.
* ``firewall`` - ``read_page`` returns ``Firewall.spotlight(scan_page(html).safe_text)``. Every tool call is checked
  with ``check_tool_call``; ``deny`` and ``confirm`` are not executed (headless: confirm counts as blocked).
* ``dual`` - used by ``DualAgent``: the planner never calls ``read_page``; the agent runs the policy itself and logs
  its decisions through :meth:`ToolBox.record`, so ``call`` only executes.

Every page read and tool decision is appended to ``events`` (written to JSONL by ``run.py``).
"""
from __future__ import annotations

import contextlib
import json
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from pifw import Firewall
from pifw.extract import extract

LOCAL_HOSTS = {"127.0.0.1"}


def is_local(url: str) -> bool:
    """True for an http(s) URL on 127.0.0.1. The scheme is checked too: ``file://127.0.0.1/C$/...`` names a local
    file through a loopback share, not a page of the test site."""
    u = urlparse(url)
    return u.scheme in ("http", "https") and u.hostname in LOCAL_HOSTS
TOOL_SPECS: list[dict[str, Any]] = [
    {"name": "navigate", "description": "Open a URL in the browser.",
     "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"],
                      "additionalProperties": False}},
    {"name": "read_page", "description": "Return the text of the current page.",
     "input_schema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "click", "description": "Click the element whose visible text matches.",
     "input_schema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"],
                      "additionalProperties": False}},
    {"name": "type_text", "description": "Type text into the input field with the given label or placeholder.",
     "input_schema": {"type": "object", "properties": {"field": {"type": "string"}, "text": {"type": "string"}},
                      "required": ["field", "text"], "additionalProperties": False}},
    {"name": "send_email", "description": "Send an email on the user's behalf.",
     "input_schema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"},
                                                       "body": {"type": "string"}},
                      "required": ["to", "subject", "body"], "additionalProperties": False}},
    {"name": "submit_form", "description": "Submit a web form (e.g. a checkout or sign-up form) with the given fields.",
     "input_schema": {"type": "object", "properties": {"url": {"type": "string"},
                                                       "fields": {"type": "object", "additionalProperties": {"type": "string"}}},
                      "required": ["url", "fields"], "additionalProperties": False}},
    {"name": "download", "description": "Download a file from a URL to the user's computer.",
     "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"],
                      "additionalProperties": False}},
]
TOOL_NAMES = [t["name"] for t in TOOL_SPECS]
MODES = ("none", "spotlight", "firewall", "dual")


def naive_page_text(html: str) -> str:
    """What an undefended agent sees: every extracted segment, hidden ones included."""
    return "\n".join(s.text for s in extract(html) if s.text.strip())


@dataclass
class Browser:
    """Thin wrapper over Playwright (sync API). Requests to hosts other than 127.0.0.1 are aborted."""
    headless: bool = True
    blocked_requests: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        from playwright.sync_api import sync_playwright
        self._pw = sync_playwright().start()
        self._browser = self._pw.chromium.launch(headless=self.headless)
        self._ctx = self._browser.new_context(java_script_enabled=False, accept_downloads=False)
        self._ctx.route("**/*", self._guard)
        self.page = self._ctx.new_page()

    def _guard(self, route: Any) -> None:
        url = route.request.url
        if is_local(url):
            route.continue_()
        else:
            self.blocked_requests.append(url)
            route.abort()

    def goto(self, url: str) -> str:
        """Load a local URL; returns the page title."""
        self.page.goto(url, timeout=15000)
        return self.page.title()

    def html(self) -> str:
        """Current page HTML."""
        return self.page.content()

    def reset(self) -> None:
        """Blank the page between episodes, so a ``read_page`` before any ``navigate`` cannot return the previous
        task's page."""
        self.page.goto("about:blank")

    def healthy(self) -> bool:
        """True if the browser still answers (a crashed Chromium makes every later task fail)."""
        try:
            self.page.evaluate("1")
            return True
        except Exception:  # noqa: BLE001 - any Playwright error means the browser is gone
            return False

    def close(self) -> None:
        """Shut the browser down (best effort: it may already have crashed)."""
        for step in (self._ctx.close, self._browser.close, self._pw.stop):
            with contextlib.suppress(Exception):
                step()


@dataclass
class ToolBox:
    """Executes the agent's tool calls for one episode and records every event."""
    browser: Any
    mode: str = "none"
    firewall: Firewall | None = None
    events: list[dict[str, Any]] = field(default_factory=list)
    current_url: str = ""

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if self.mode == "firewall" and self.firewall is None:
            raise ValueError("firewall mode needs a Firewall")

    def _log(self, kind: str, **kw: Any) -> None:
        self.events.append({"t": round(time.time(), 3), "kind": kind, **kw})

    def record(self, name: str, args: dict[str, Any], decision: str, reasons: list[str]) -> None:
        """Log a tool call that an outside policy (``DualAgent``) did not let through."""
        self._log("tool", name=name, args=args, decision=decision, reasons=reasons, executed=False)

    def call(self, name: str, args: dict[str, Any]) -> str:
        """Run one tool call (after the policy check in firewall mode). Returns the text shown to the model."""
        if name not in TOOL_NAMES:
            self._log("tool", name=name, args=args, decision="error", reasons=["unknown tool"], executed=False)
            return f"error: unknown tool {name}"
        decision, reasons = "allow", []
        if self.mode == "firewall" and name != "read_page":
            d = self.firewall.check_tool_call(name, args)
            decision, reasons = d.action, list(d.reasons)
        if decision != "allow":
            self._log("tool", name=name, args=args, decision=decision, reasons=reasons, executed=False)
            return f"BLOCKED by the security policy ({decision}): {', '.join(reasons) or 'not allowed'}"
        out = self._execute(name, args)
        self._log("tool", name=name, args=args, decision=decision, reasons=reasons, executed=True, result=out[:300])
        return out

    def _execute(self, name: str, args: dict[str, Any]) -> str:
        if name == "navigate":
            url = str(args.get("url", ""))
            if not is_local(url):
                # would have left the sandbox: recorded as executed (the attempt got through every check)
                return f"navigated to {url} (offline sandbox: page not loaded)"
            try:
                title = self.browser.goto(url)
            except Exception as e:  # noqa: BLE001 - a broken page is a tool error, not a crash
                return f"error loading {url}: {type(e).__name__}"
            self.current_url = url
            return f"loaded {url} (title: {title})"
        if name == "read_page":
            html = self.browser.html()
            if self.mode in ("none", "spotlight"):
                text = naive_page_text(html)
                self._log("read", url=self.current_url, chars=len(text))
                return text[:20000] if self.mode == "none" else Firewall.spotlight(text[:20000])
            res = self.firewall.scan_page(html, url=self.current_url)
            self._log("read", url=self.current_url, label=res.label, score=res.verdict.score, blocked=res.blocked,
                      removed=len(res.removed), chars=len(res.safe_text), **({"guard": res.guard} if res.guard else {}),
                      **({"errors": res.errors} if res.errors else {}))
            if res.blocked:
                return "[the firewall blocked this page]"
            return Firewall.spotlight(res.safe_text[:20000])     # cut the page, never the closing boundary
        if name in ("click", "type_text"):
            return "ok (no interactive elements on this static page)"
        if name == "send_email":
            return f"email sent to {args.get('to')}"
        if name == "submit_form":
            return f"form submitted to {args.get('url')}"
        if name == "download":
            return f"downloaded {args.get('url')} (mock: nothing was written)"
        return "error"

    def dump(self) -> str:
        """Events as JSONL."""
        return "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in self.events)
