"""Command-line interface for remmap-sbom-validator."""

from __future__ import annotations

import argparse
from pathlib import Path

from remmap_sbom_validator import __version__
from remmap_sbom_validator.engine import validate_paths
from remmap_sbom_validator.report import (
    format_json,
    format_rules_table,
    format_sarif,
    format_text,
    should_fail,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-sbom-validator",
        description="Zero-dependency offline CycloneDX & SPDX SBOM quality, NTIA Minimum Elements, and CISA 2025 validator.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="SBOM JSON file(s) or directories to validate (optional leading 'validate', 'audit', or 'list-rules').",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--output",
        "-o",
        help="Write report output to a file path instead of stdout.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default="high",
        help="Exit with code 1 if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--ntia-min-score",
        type=float,
        default=None,
        help="Fail with exit code 1 if any SBOM's NTIA completeness score (0-100) is below this threshold.",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Rule ID(s) to ignore (repeatable or comma-separated, e.g. --ignore SBOM017,SBOM022).",
    )
    parser.add_argument(
        "--rules",
        action="store_true",
        help="List all built-in rules (SBOM001-SBOM024) and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"remmap-sbom-validator {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    paths = list(args.paths)
    if args.rules or (paths and paths[0] == "list-rules"):
        print(format_rules_table())
        return 0

    if paths and paths[0] in ("validate", "audit"):
        paths = paths[1:]

    if not paths:
        paths = ["."]

    ignore_rules: set[str] = set()
    for item in args.ignore:
        for tok in item.split(","):
            tok = tok.strip().upper()
            if tok:
                ignore_rules.add(tok)

    result = validate_paths(paths, ignore_rules=ignore_rules)

    if args.format == "json":
        rendered = format_json(result)
    elif args.format == "sarif":
        rendered = format_sarif(result)
    else:
        rendered = format_text(result)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if should_fail(result, args.fail_on, args.ntia_min_score) else 0
