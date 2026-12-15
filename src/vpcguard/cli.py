from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from vpcguard import __version__
from vpcguard.baseline import apply_waivers, load_waivers
from vpcguard.models import Severity
from vpcguard.parser import InputParseError, load_inputs
from vpcguard.reporters import render_report
from vpcguard.rules import ALL_RULES, RULES_BY_ID, run_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vpcguard",
        description="Offline security auditor for Google Cloud VPC firewall rules and project IAM policies.",
    )
    parser.add_argument("--version", action="version", version=f"vpcguard {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Scan gcloud JSON, GCP REST API wrapper, or Terraform show -json outputs.",
    )
    scan.add_argument(
        "paths",
        nargs="+",
        help="File paths, directories, or '-' to read JSON from stdin.",
    )
    scan.add_argument(
        "--type",
        dest="scan_type",
        choices=("auto", "firewall", "iam"),
        default="auto",
        help="Force input schema type (default: auto).",
    )
    scan.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Report output format (default: text).",
    )
    scan.add_argument(
        "--fail-on",
        dest="fail_on",
        default=None,
        help="Exit with code 1 if any active finding meets or exceeds severity (low, medium, high, critical).",
    )
    scan.add_argument(
        "--ignore-file",
        dest="ignore_file",
        default=None,
        help="Path to .vpcguard-ignore.json waiver file.",
    )
    scan.add_argument(
        "--show-waived",
        action="store_true",
        help="Include waived findings in text output.",
    )
    scan.add_argument(
        "--only-rule",
        action="append",
        default=[],
        help="Run only specified rule ID(s) (repeatable or comma-separated).",
    )
    scan.add_argument(
        "--exclude-rule",
        action="append",
        default=[],
        help="Exclude specified rule ID(s) (repeatable or comma-separated).",
    )
    scan.add_argument(
        "--strict",
        action="store_true",
        help="Also audit Google-managed Service Agents in IAM policies.",
    )
    scan.add_argument(
        "--strict-schema",
        action="store_true",
        help="Treat malformed entries, invalid CIDRs, or invalid port specs as fatal exit code 2 errors.",
    )
    scan.add_argument(
        "-o",
        "--output",
        dest="output_file",
        default=None,
        help="Write rendered report to a file instead of stdout.",
    )

    rules_cmd = sub.add_parser("rules", help="List all built-in audit rules.")
    rules_cmd.add_argument(
        "--type",
        dest="rule_type",
        choices=("all", "firewall", "iam"),
        default="all",
        help="Filter listed rules by resource type.",
    )

    return parser


def _split_rule_args(values: list[str]) -> set[str]:
    result: set[str] = set()
    for v in values:
        for part in v.split(","):
            cleaned = part.strip().upper()
            if cleaned:
                result.add(cleaned)
    return result


def _handle_rules(rule_type: str) -> int:
    for r in ALL_RULES:
        if rule_type != "all" and r.resource_type != rule_type:
            continue
        print(f"{r.rule_id:<12} {r.severity.label:<8} [{r.resource_type:<8}] {r.title} ({r.cis_ref})")
    return 0


def _handle_scan(args: argparse.Namespace, stdin_bytes: bytes | None = None) -> int:
    threshold: Severity | None = None
    if args.fail_on is not None:
        try:
            threshold = Severity.from_str(args.fail_on)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    only_rules = _split_rule_args(args.only_rule)
    exclude_rules = _split_rule_args(args.exclude_rule)
    unknown_rules = (only_rules | exclude_rules) - set(RULES_BY_ID)
    if unknown_rules:
        print(f"error: unknown rule ID(s): {', '.join(sorted(unknown_rules))}", file=sys.stderr)
        return 2

    try:
        firewalls, iam_policies, warnings, scanned_files = load_inputs(
            args.paths,
            scan_type=args.scan_type,
            strict_schema=args.strict_schema,
            stdin_bytes=stdin_bytes,
        )
        waivers, waiver_warnings = load_waivers(args.ignore_file)
    except InputParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    warnings.extend(waiver_warnings)
    report = run_audit(
        firewall_rules=firewalls,
        iam_policies=iam_policies,
        warnings=warnings,
        scanned_files=scanned_files,
        strict=args.strict,
        only_rules=only_rules if only_rules else None,
        exclude_rules=exclude_rules if exclude_rules else None,
    )
    if waivers:
        apply_waivers(report, waivers, waiver_source=args.ignore_file or ".vpcguard-ignore.json")

    rendered = render_report(report, args.output_format, show_waived=args.show_waived)
    if args.output_file:
        Path(args.output_file).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if threshold is not None and report.has_findings_at_or_above(threshold):
        return 1
    return 0


def main(argv: Sequence[str] | None = None, stdin_bytes: bytes | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return _handle_rules(args.rule_type)
    if args.command == "scan":
        return _handle_scan(args, stdin_bytes=stdin_bytes)
    parser.print_help()
    return 2
