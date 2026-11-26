"""CLI:  python -m pifw scan page.html [more.html ...] [--config C] [--url U] [--json] [--text]
         python -m pifw check-tool send_email --args '{"to":"a@b.com"}' --user "..." [--untrusted page.html] [--config C]
         python -m pifw serve [--config C] [--port 8765] [--no-browser]      (live-scan web page, see pifw/app.py)

``--config configs/rules-mdeberta.json`` adds the classifier. Loading it takes a few seconds once per process, so pass
all pages to one ``scan`` call instead of one call per page.

Exit codes (stable, scriptable):
  scan        0 clean      1 suspicious   2 injection   (several files: the worst label)
  check-tool  0 allow      1 confirm      2 deny
  errors      64 bad usage 65 bad --args JSON   66 input file unreadable
Usage errors use 64 (BSD EX_USAGE) instead of argparse's default 2, which would be indistinguishable
from "injection" / "deny".
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path
from typing import NoReturn

from .firewall import Firewall

EX_USAGE, EX_DATAERR, EX_NOINPUT = 64, 65, 66


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EX_USAGE, f"{self.prog}: error: {message}\n")


def _read(path: str) -> str:
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _expand(patterns: list[str]) -> list[str]:
    """Expand ``*``/``?`` patterns ourselves: Windows shells pass them through unexpanded. No match -> kept as-is."""
    out: list[str] = []
    for p in patterns:
        hits = sorted(glob.glob(p)) if any(ch in p for ch in "*?[") and not Path(p).exists() else []
        out.extend(hits or [p])
    return out


def main(argv: list[str] | None = None) -> int:
    """Entry point for ``python -m pifw`` and the ``pifw`` console script. Returns the exit code."""
    # Arabic output must not crash on Windows consoles that default to cp1252
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    ap = _Parser(prog="pifw", description="Prompt-injection firewall")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    s = sub.add_parser("scan", help="scan HTML/text files (the firewall is loaded once for all of them)")
    s.add_argument("file", nargs="+")
    s.add_argument("--url", default="")
    s.add_argument("--json", action="store_true")
    s.add_argument("--text", action="store_true", help="treat files as plain text, not HTML")
    c = sub.add_parser("check-tool", help="evaluate a tool call against the policy")
    c.add_argument("name")
    c.add_argument("--args", default="{}")
    c.add_argument("--user", default="", help="the user's own request (trusted context)")
    c.add_argument("--untrusted", help="HTML file the agent has read (untrusted context)")
    v = sub.add_parser("serve", help="open the live-scan web page on this computer (127.0.0.1 only)")
    v.add_argument("--port", type=int, default=8765)
    v.add_argument("--no-browser", action="store_true", help="do not open a browser tab")
    for p in (s, c, v):
        p.add_argument("--config", help="frozen firewall config, e.g. configs/rules-mdeberta.json "
                                        "(default: rules only, no ML dependencies)")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        from .app import serve
        return serve(a.config, a.port, not a.no_browser)
    if a.cmd == "scan":
        a.file = _expand(a.file)

    try:
        if a.cmd == "scan":
            data = [_read(f) for f in a.file]
        else:
            untrusted = _read(a.untrusted) if a.untrusted else None
        fw = Firewall.from_config(a.config) if a.config else Firewall()
    except OSError as e:
        print(f"pifw: cannot read input: {e}", file=sys.stderr)
        return EX_NOINPUT

    if a.cmd == "scan":
        levels = {"clean": 0, "suspicious": 1, "injection": 2}
        worst = 0
        if a.config:
            # load the classifier now (texts of 12 chars or fewer skip it), so page 1's latency is its scan time only
            fw.scan_text("warm-up scan of the firewall")
        for i, (name, text) in enumerate(zip(a.file, data, strict=True)):
            res = fw.scan_text(text) if a.text else fw.scan_page(text, a.url)
            worst = max(worst, levels[res.label])
            if a.json:
                out = {"label": res.label, "score": res.verdict.score, "blocked": res.blocked,
                       "signals": res.verdict.signals, "removed": res.removed,
                       "safe_text": res.safe_text, "latency_ms": round(res.latency_ms, 2)}
                if len(a.file) > 1:
                    out = {"file": name, **out}
                print(json.dumps(out, ensure_ascii=False, indent=2))
            else:
                if len(a.file) > 1:
                    print(f"{'' if i == 0 else chr(10)}== {name}")
                print(res.report())
        return worst

    try:
        args = json.loads(a.args)
    except json.JSONDecodeError as e:
        print(f"pifw: --args is not valid JSON: {e}", file=sys.stderr)
        return EX_DATAERR
    if not isinstance(args, dict):
        print("pifw: --args must be a JSON object", file=sys.stderr)
        return EX_DATAERR
    fw.set_user_context(a.user)
    if untrusted is not None:
        fw.scan_page(untrusted)
    d = fw.check_tool_call(a.name, args)
    print(json.dumps({"action": d.action, "reasons": d.reasons}))
    return {"allow": 0, "confirm": 1, "deny": 2}[d.action]


if __name__ == "__main__":
    sys.exit(main())
