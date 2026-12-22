from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .engine import scan_path
from .model import SEVERITY_ORDER
from .report import render_json, render_sarif, render_text

ATTRIBUTION = f"{__author__} <{__email__}>"


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcpbound",
        description=(
            "Offline MCP manifest and tool-definition attack-surface oracle. "
            "Detects prompt-injection/tool-poisoning indicators, unsafe tool schemas, "
            "and risky server configs. "
            f"Built by {ATTRIBUTION}."
        ),
        epilog=f"Built by {ATTRIBUTION}.",
    )
    p.add_argument("--version", action="store_true", help="show program version and exit")
    sub = p.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan an MCP manifest file or directory for security risks.")
    scan.add_argument("target", help="Path to an MCP JSON manifest or a directory containing MCP configs.")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text", help="Output format.")
    scan.add_argument("--output", "-o", help="Write report to this file instead of stdout.")
    scan.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="high",
        help="Exit non-zero when findings at or above this severity exist (default: high).",
    )
    scan.add_argument("--max-findings", type=int, default=0, help="Limit number of findings emitted (0 = no limit).")

    return p


def _should_fail(report, fail_on: str) -> bool:
    if fail_on == "none":
        return bool(report.errors)
    threshold = SEVERITY_ORDER[fail_on]
    for f in report.findings:
        if SEVERITY_ORDER.get(f.severity, 99) <= threshold:
            return True
    return bool(report.errors)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return 0 if code is None else int(code)

    if args.version:
        sys.stdout.write(f"mcpbound {__version__} — {ATTRIBUTION}\n")
        return 0

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "scan":
        target = Path(args.target)
        report = scan_path(target)
        if args.max_findings and args.max_findings > 0:
            report.findings = report.findings[: args.max_findings]
        if args.format == "json":
            out = render_json(report)
        elif args.format == "sarif":
            out = render_sarif(report)
        else:
            out = render_text(report)

        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
        else:
            sys.stdout.write(out)

        return 1 if _should_fail(report, args.fail_on) else 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
