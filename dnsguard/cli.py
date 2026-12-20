"""Command line interface for dnsguard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import audit_path
from .formats import FORMATS, format_rules_text, render
from .models import SEVERITIES, SEVERITY_RANK, ZoneError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnsguard",
        description="Offline email and DNS security posture auditor (SPF, DMARC, DKIM, MX, CAA).",
    )
    parser.add_argument("--version", action="version", version=f"dnsguard {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit", help="audit one zone JSON file")
    audit.add_argument("path", help="zone JSON file with domain and DNS records")
    audit.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    audit.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="medium",
        help="lowest severity that makes the exit code 1 (default: medium)",
    )
    audit.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "audit":
        try:
            result = audit_path(args.path)
        except ZoneError as exc:
            print(f"dnsguard: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"dnsguard: error: cannot write {args.output}: {exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        threshold = SEVERITY_RANK[args.min_severity]
        if any(SEVERITY_RANK[f.severity] >= threshold for f in result.findings):
            return 1
        return 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
