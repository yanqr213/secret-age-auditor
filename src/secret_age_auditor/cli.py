"""Command line interface for Secret Age Auditor."""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path
from typing import Sequence, TextIO

from . import __version__
from .manifest import ManifestError, load_manifest
from .reports import render_report
from .rules import audit_secrets, exit_code_for_result


EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_HIGH_FINDINGS = 2
EXIT_USAGE = 64
EXIT_MANIFEST = 65


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secret-age-auditor",
        description="Audit metadata-only secret ages, expirations, owners, and rotation windows.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subcommands = parser.add_subparsers(dest="command", required=True)

    validate = subcommands.add_parser("validate", help="Validate a secret metadata manifest.")
    validate.add_argument("manifest", help="Path to a JSON or simple YAML-like manifest.")
    validate.set_defaults(func=_cmd_validate)

    audit = subcommands.add_parser("audit", help="Run audit rules and return findings.")
    _add_audit_args(audit)
    audit.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Audit output format.",
    )
    audit.set_defaults(func=_cmd_audit)

    report = subcommands.add_parser("report", help="Generate a Markdown or JSON audit report.")
    _add_audit_args(report)
    report.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Report output format.",
    )
    report.add_argument("-o", "--output", help="Write report to this file instead of stdout.")
    report.set_defaults(func=_cmd_report)

    calendar = subcommands.add_parser("calendar", help="Generate rotation reminder calendar CSV.")
    _add_audit_args(calendar)
    calendar.add_argument("-o", "--output", help="Write CSV to this file instead of stdout.")
    calendar.set_defaults(func=_cmd_calendar)

    return parser


def main(argv: Sequence[str] | None = None, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args, stdout, stderr)
    except ManifestError as exc:
        print(f"manifest error: {exc}", file=stderr)
        return EXIT_MANIFEST
    except OSError as exc:
        print(f"io error: {exc}", file=stderr)
        return EXIT_USAGE


def _add_audit_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("manifest", help="Path to a JSON or simple YAML-like manifest.")
    parser.add_argument(
        "--today",
        help="Override current date for repeatable audits (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--expiring-days",
        type=int,
        default=30,
        help="Flag secrets expiring within this many days.",
    )


def _cmd_validate(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    del stderr
    secrets = load_manifest(args.manifest)
    print(f"OK: {len(secrets)} secret metadata record(s) validated.", file=stdout)
    return EXIT_OK


def _cmd_audit(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    del stderr
    result = _audit_from_args(args)
    print(render_report(result, args.format), end="", file=stdout)
    return exit_code_for_result(result)


def _cmd_report(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    del stderr
    result = _audit_from_args(args)
    output = render_report(result, args.format)
    _write_or_print(output, args.output, stdout)
    return exit_code_for_result(result)


def _cmd_calendar(args: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> int:
    del stderr
    result = _audit_from_args(args)
    output = render_report(result, "csv")
    _write_or_print(output, args.output, stdout)
    return EXIT_OK


def _audit_from_args(args: argparse.Namespace):
    if args.expiring_days < 0:
        raise ManifestError("--expiring-days must be zero or greater.")
    secrets = load_manifest(args.manifest)
    today = _parse_today(args.today)
    return audit_secrets(secrets, today=today, expiring_days=args.expiring_days)


def _parse_today(raw: str | None) -> date | None:
    if raw is None:
        return None
    try:
        return date.fromisoformat(raw)
    except ValueError as exc:
        raise ManifestError("--today must be YYYY-MM-DD.") from exc


def _write_or_print(output: str, path: str | None, stdout: TextIO) -> None:
    if path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(output, encoding="utf-8", newline="")
    else:
        print(output, end="", file=stdout)
