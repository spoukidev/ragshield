"""Command-line interface for ragshield."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ragshield import __version__
from ragshield.detectors import scan_path
from ragshield.formatters import format_json, format_markdown, format_sarif, format_text
from ragshield.models import RULE_CATALOG, Severity
from ragshield.sanitizer import sanitize_corpus


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Error: path does not exist: {target}", file=sys.stderr)
        return 2

    report = scan_path(target)
    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_text(report)

    if args.output:
        try:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error: failed to write output file: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    threshold = Severity(args.fail_on)
    return 1 if report.has_findings_at_or_above(threshold) else 0


def _cmd_sanitize(args: argparse.Namespace) -> int:
    source = Path(args.path)
    if not source.exists():
        print(f"Error: path does not exist: {source}", file=sys.stderr)
        return 2

    try:
        summary = sanitize_corpus(
            source,
            Path(args.output_dir),
            strip_hidden=not args.no_strip_hidden,
            redact_secrets=not args.no_redact_secrets,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(
        f"Sanitized {summary.files_processed} file(s) -> {args.output_dir} "
        f"(hidden_removed={summary.hidden_items_removed}, secrets_redacted={summary.secrets_redacted})"
    )
    return 0


def _cmd_rules(_args: argparse.Namespace) -> int:
    print(f"ragshield v{__version__} rule catalog ({len(RULE_CATALOG)} rules)\n")
    for meta in RULE_CATALOG.values():
        print(f"{meta.rule_id}  [{meta.severity.value.upper():8s}]  {meta.title}")
        print(f"       {meta.owasp} | {meta.cwe} | {meta.category}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ragshield",
        description="Offline-first RAG corpus security auditor, poisoning detector, and sanitizer.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan a RAG corpus directory or file for security issues.")
    scan_p.add_argument("path", help="File or directory to scan.")
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    scan_p.add_argument("--output", "-o", help="Write formatted output to a file instead of stdout.")
    scan_p.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="Exit with code 1 if findings meet or exceed this severity (default: high).",
    )
    scan_p.set_defaults(func=_cmd_scan)

    san_p = sub.add_parser("sanitize", help="Write a sanitized copy of a corpus directory or file.")
    san_p.add_argument("path", help="Source file or directory.")
    san_p.add_argument("--output-dir", required=True, help="Destination directory for cleaned files.")
    san_p.add_argument("--no-strip-hidden", action="store_true", help="Do not remove hidden Unicode/HTML/CSS content.")
    san_p.add_argument("--no-redact-secrets", action="store_true", help="Do not redact detected secrets or PII.")
    san_p.set_defaults(func=_cmd_sanitize)

    rules_p = sub.add_parser("rules", help="List all built-in detection rules.")
    rules_p.set_defaults(func=_cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
