"""Local web app, examples and live scan on one page (standard library only):  python -m pifw serve [--config C] [--port P] [--no-browser]

Paste a link, paste or drop a page, see the verdict, every segment with its score and whether it was removed, the text the agent
would receive, and check a tool call against the policy with that page as untrusted context. The other part of the page
shows the precomputed examples of ``dashboard/index.html``, if that file is there.

Safety of the server itself:
* binds to 127.0.0.1 only and rejects requests whose ``Host`` is not this address (blocks DNS rebinding);
* the API accepts only ``application/json`` POSTs (a cross-site form cannot send that without a CORS preflight, which
  is never answered) and bodies up to ``MAX_BODY`` bytes;
* the page is served with a strict Content-Security-Policy; scanned pages are shown in a sandboxed iframe (no scripts,
  no network) and every string reaches the DOM through ``textContent`` only;
* a link is downloaded only when the user asks, by :mod:`pifw.fetch`, which opens public http(s) addresses only.

Every request builds a fresh :class:`Firewall` around one shared :class:`Detector`, so the classifier is loaded once
and no taint or user context leaks between requests. Requests are handled one at a time (the detector is not
thread-safe).
"""
from __future__ import annotations

import contextlib
import json
import re
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from .config import detector_from_dict, firewall_from_dict, read_config
from .detector import Detector
from .explain import Item, explain
from .extract import Segment, extract
from .fetch import fetch_page
from .firewall import Firewall

HERE = Path(__file__).resolve().parent
STATIC = {"/": ("app.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8")}
EXAMPLES = HERE.parent / "dashboard" / "index.html"       # written by eval/dashboard.py, with its data in a script block
MAX_BODY = 5 * 1024 * 1024
CSP = ("default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
       "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def load_examples(path: Path = EXAMPLES) -> bytes | None:
    """The example data (JSON) inside the prebuilt dashboard page, or ``None`` if there is none."""
    try:
        m = re.search(r'<script id="data" type="application/json">(.*?)</script>', path.read_text(encoding="utf-8"), re.S)
        return json.dumps(json.loads(m.group(1)), ensure_ascii=False).encode("utf-8") if m else None
    except (OSError, ValueError):
        return None


class Engine:
    """One detector for the app's lifetime; a fresh firewall per request."""

    def __init__(self, config: str | Path | None = None):
        self.config_name = Path(config).name if config else "rules only (built-in defaults)"
        if config:
            self.cfg: dict[str, Any] | None = read_config(config)
            self.base = Path(config).resolve().parent
            self.detector = detector_from_dict(self.cfg, self.base)
        else:
            self.cfg, self.base, self.detector = None, Path("."), Detector()
        if self.detector.classifier is not None:
            # load the model now (texts of 12 chars or fewer skip it), so the first scan is not slow
            self.firewall().scan_text("warm-up scan of the firewall")

    def firewall(self) -> Firewall:
        """A fresh firewall (no taint, no user context) sharing the loaded detector."""
        if self.cfg is None:
            return Firewall(detector=self.detector)
        return firewall_from_dict(self.cfg, self.base, detector=self.detector)

    def info(self) -> dict[str, Any]:
        """What the page shows in its header."""
        d = self.detector
        return {"config": self.config_name, "has_classifier": d.classifier is not None,
                "thresholds": {"warn": d.warn_t, "block": d.block_t}}

    @staticmethod
    def _segments(content: str, kind: str) -> list[Segment]:
        return [Segment(content, "text")] if kind == "text" else extract(content)

    def fetch(self, req: dict[str, Any]) -> dict[str, Any]:
        """Download the page behind a link, so the browser can show it and send it to :meth:`scan`."""
        url = _str(req, "url").strip()
        if not url:
            raise ValueError("url is empty")
        page = fetch_page(url)
        return {"url": page.url, "content": page.content, "kind": page.kind}

    def scan(self, req: dict[str, Any]) -> dict[str, Any]:
        """Scan one page or text; segment rows are matched to the firewall's removals in order."""
        content, kind, url = _str(req, "content"), _kind(req), _str(req, "url")
        fw = self.firewall()
        segs = self._segments(content, kind)
        res = fw.scan_segments(segs, url)
        todo = [r for r in res.removed if r["source"] != "url"]
        rows = []
        items: list[Item] = []
        for s in segs:
            why = ""
            if todo and (todo[0]["text"], todo[0]["source"], todo[0]["hidden"]) == (s.text, s.source, s.hidden):
                why = todo.pop(0)["why"]
            if not s.text.strip():
                continue
            v = fw.detector.analyze_text(s.text, s.hidden, s.reasons, s.source)      # cached by the scan
            items.append((s, v, why))
            rows.append({"text": s.text, "source": s.source, "hidden": s.hidden, "reasons": s.reasons,
                         "score": round(v.score, 3), "rule_score": round(v.rule_score, 3),
                         "ml_prob": None if v.ml_prob is None else round(v.ml_prob, 3), "label": v.label,
                         "removed": bool(why), "why": why})
        told = explain(res, items, fw.detector)
        for row, note in zip(rows, told.pop("segments"), strict=True):
            row["note"] = note
        top = max(rows, key=lambda r: r["score"], default={"rule_score": 0.0, "ml_prob": None})
        v = res.verdict
        return {"label": res.label, "score": round(v.score, 3), "rule_score": top["rule_score"],
                "ml_prob": top["ml_prob"], "latency_ms": round(res.latency_ms, 1), "blocked": res.blocked,
                "signals": [s for s in dict.fromkeys(v.signals) if not s.startswith("ml:")],
                "findings": [{"rule": f.rule, "category": f.category, "evidence": f.evidence, "hidden": f.hidden}
                             for f in v.findings],
                "url_removed": [r for r in res.removed if r["source"] == "url"],
                "explanation": told, "segments": rows, "safe_text": res.safe_text}

    def check_tool(self, req: dict[str, Any]) -> dict[str, Any]:
        """Policy decision for one tool call, after the user's request and (optionally) the page."""
        name = _str(req, "name").strip()
        if not name:
            raise ValueError("tool name is empty")
        args = req.get("args") or {}
        if not isinstance(args, dict):
            raise ValueError("args must be a JSON object")
        fw = self.firewall()
        fw.set_user_context(_str(req, "user"))
        page = None
        if _str(req, "content").strip():
            r = fw.scan_segments(self._segments(_str(req, "content"), _kind(req)), _str(req, "url"))
            page = {"label": r.label, "score": round(r.verdict.score, 3)}
        d = fw.check_tool_call(name, args)
        return {"action": d.action, "reasons": d.reasons, "page": page}


def _str(req: dict[str, Any], key: str) -> str:
    v = req.get(key, "")
    if not isinstance(v, str):
        raise ValueError(f"{key} must be a string")
    return v


def _kind(req: dict[str, Any]) -> str:
    k = req.get("kind", "html")
    if k not in ("html", "text"):
        raise ValueError("kind must be 'html' or 'text'")
    return k


def make_handler(engine: Engine, port: int) -> type[BaseHTTPRequestHandler]:
    """Request handler bound to one engine and port."""
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "pifw-app"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:   # quiet: no request lines in the console
            return

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", CSP)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _drain(self, n: int) -> None:
            """Read and discard a rejected body (bounded, with a timeout), so the client gets the error instead of a
            connection reset (Windows resets a socket closed with unread data)."""
            left = min(n, 10 * MAX_BODY) if n > 0 else 0
            self.connection.settimeout(1.0)
            with contextlib.suppress(OSError):
                while left > 0:
                    chunk = self.rfile.read1(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)

        def _reject(self, code: int, error: str) -> None:
            """Answer an error before reading the request: drain any announced body first, then close.

            Every early rejection must do this, not only 413: a POST rejected for its Host, path or type still has its
            body unread, and Windows resets such a socket on close, so the client sees a reset, not the error."""
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            self._drain(n)
            self.close_connection = True
            self._json(code, {"error": error})

        def _host_ok(self) -> bool:
            if self.headers.get("Host", "") in hosts:
                return True
            self._reject(421, "unexpected Host header")
            return False

        def do_GET(self) -> None:
            if not self._host_ok():
                return
            path = self.path.split("?", 1)[0]
            if path == "/api/info":
                self._json(200, engine.info())
            elif path == "/api/examples":
                data = load_examples()
                if data is None:
                    self._json(404, {"error": "no examples: build them with python -m eval.dashboard"})
                else:
                    self._send(200, data, "application/json; charset=utf-8")
            elif path in STATIC:
                name, ctype = STATIC[path]
                self._send(200, (HERE / name).read_bytes(), ctype)
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if not self._host_ok():
                return
            routes = {"/api/fetch": engine.fetch, "/api/scan": engine.scan, "/api/check-tool": engine.check_tool}
            if self.path not in routes:
                self._reject(404, "not found")
                return
            if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                self._reject(415, "send application/json")
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self._reject(413, f"body must be at most {MAX_BODY // (1024 * 1024)} MB")
                return
            try:
                req = json.loads(self.rfile.read(n).decode("utf-8") or "{}")
                if not isinstance(req, dict):
                    raise ValueError("send a JSON object")
                self._json(200, routes[self.path](req))
            except (ValueError, UnicodeDecodeError) as e:
                self._json(400, {"error": str(e)})

    return Handler


def serve(config: str | None = None, port: int = 8765, open_browser: bool = True) -> int:
    """Run the app until Ctrl+C. Returns a process exit code."""
    print("pifw: loading" + (f" {config}" if config else " rules-only firewall") + " ...", flush=True)
    engine = Engine(config)
    try:
        httpd = HTTPServer(("127.0.0.1", port), make_handler(engine, port))
    except OSError as e:
        print(f"pifw: cannot listen on 127.0.0.1:{port} ({e}). Is it already running? Try --port {port + 1}.",
              file=sys.stderr)
        return 69
    url = f"http://127.0.0.1:{port}/"
    print(f"pifw: open {url}   (only this computer can reach it; Ctrl+C to stop)", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\npifw: stopped")
    finally:
        httpd.server_close()
    return 0
