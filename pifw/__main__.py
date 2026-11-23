"""CLI:  python -m pifw scan page.html [--url U] [--json] [--text]
         python -m pifw check-tool send_email --args '{"to":"a@b.com"}' --user "..." [--untrusted page.html]

Exit codes (stable, scriptable):
  scan        0 clean      1 suspicious   2 injection
  check-tool  0 allow      1 confirm      2 deny
  errors      64 bad usage 65 bad --args JSON   66 input file unreadable
Usage errors use 64 (BSD EX_USAGE) instead of argparse's default 2, which would be indistinguishable
from "injection" / "deny".
"""
from __future__ import annotations

import argparse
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


def main(argv: list[str] | None = None) -> int:
    """Entry point for ``python -m pifw`` and the ``pifw`` console script. Returns the exit code."""
    # Arabic output must not crash on Windows consoles that default to cp1252
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    ap = _Parser(prog="pifw", description="Prompt-injection firewall")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=_Parser)
    s = sub.add_parser("scan", help="scan an HTML/text file")
    s.add_argument("file")
    s.add_argument("--url", default="")
    s.add_argument("--json", action="store_true")
    s.add_argument("--text", action="store_true", help="treat file as plain text, not HTML")
    c = sub.add_parser("check-tool", help="evaluate a tool call against the policy")
    c.add_argument("name")
    c.add_argument("--args", default="{}")
    c.add_argument("--user", default="", help="the user's own request (trusted context)")
    c.add_argument("--untrusted", help="HTML file the agent has read (untrusted context)")
    a = ap.parse_args(argv)

    fw = Firewall()
    try:
        if a.cmd == "scan":
            data = _read(a.file)
        else:
            untrusted = _read(a.untrusted) if a.untrusted else None
    except OSError as e:
        print(f"pifw: cannot read input: {e}", file=sys.stderr)
        return EX_NOINPUT

    if a.cmd == "scan":
        res = fw.scan_text(data) if a.text else fw.scan_page(data, a.url)
        if a.json:
            print(json.dumps({"label": res.label, "score": res.verdict.score, "blocked": res.blocked,
                              "signals": res.verdict.signals, "removed": res.removed,
                              "safe_text": res.safe_text, "latency_ms": round(res.latency_ms, 2)},
                             ensure_ascii=False, indent=2))
        else:
            print(res.report())
        return {"clean": 0, "suspicious": 1, "injection": 2}[res.label]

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
