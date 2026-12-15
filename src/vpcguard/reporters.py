"""Text, JSON, Markdown, and SARIF report renderers."""

from __future__ import annotations

import json
from typing import Any

from vpcguard import __version__
from vpcguard.models import AuditReport
from vpcguard.rules import ALL_RULES


def render_text(report: AuditReport, show_waived: bool = False) -> str:
    counts = report.summary_counts()
    lines: list[str] = [
        f"vpcguard {__version__} - GCP VPC Firewall & IAM Audit",
        f"Scanned: {report.firewall_rules_count} firewall rule(s), {report.iam_policies_count} IAM policy(ies) "
        f"across {len(report.scanned_files)} source(s)",
        (
            f"Active Findings: {counts['TOTAL_ACTIVE']} "
            f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}) | "
            f"Waived: {counts['WAIVED']} | Warnings: {counts['WARNINGS']}"
        ),
    ]

    if report.findings:
        lines.append("")
        lines.append("FINDINGS:")
        for idx, f in enumerate(report.findings, 1):
            cond_tag = " [conditional]" if f.conditional else ""
            lines.append(f"[{idx}] {f.severity.label} {f.rule_id} ({f.cis_ref}){cond_tag} - {f.title}")
            lines.append(f"    Resource:    {f.resource} ({f.source_file})")
            lines.append(f"    Reason:      {f.reason}")
            lines.append(f"    Remediation: {f.remediation}")
    else:
        lines.append("")
        lines.append("No active security findings detected.")

    if show_waived and report.waived_findings:
        lines.append("")
        lines.append("WAIVED FINDINGS:")
        for wf in report.waived_findings:
            lines.append(f"  - {wf.rule_id} | {wf.resource} | Reason: {wf.waiver_reason}")

    if report.warnings:
        lines.append("")
        lines.append("WARNINGS:")
        for w in report.warnings:
            lines.append(f"  - [{w.code}] {w.source_file}: {w.message}")

    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    payload: dict[str, Any] = {
        "tool": "vpcguard",
        "version": __version__,
        "summary": {
            "firewall_rules": report.firewall_rules_count,
            "iam_policies": report.iam_policies_count,
            "scanned_sources": report.scanned_files,
            "counts": report.summary_counts(),
        },
        "findings": [f.to_dict() for f in report.findings],
        "waived_findings": [f.to_dict() for f in report.waived_findings],
        "warnings": [w.to_dict() for w in report.warnings],
    }
    return json.dumps(payload, indent=2)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: AuditReport) -> str:
    counts = report.summary_counts()
    lines: list[str] = [
        "# vpcguard Security Audit Report",
        "",
        f"- **Firewall Rules Scanned:** {report.firewall_rules_count}",
        f"- **IAM Policies Scanned:** {report.iam_policies_count}",
        (
            f"- **Active Findings:** {counts['TOTAL_ACTIVE']} "
            f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
        ),
        f"- **Waived Findings:** {counts['WAIVED']}",
        f"- **Warnings:** {counts['WARNINGS']}",
        "",
    ]

    if report.findings:
        lines.append("## Active Findings")
        lines.append("")
        lines.append("| Severity | Rule ID | Resource | Reason | Remediation |")
        lines.append("|---|---|---|---|---|")
        for f in report.findings:
            sev = f"{f.severity.label} (conditional)" if f.conditional else f.severity.label
            lines.append(
                f"| {_md_escape(sev)} | `{f.rule_id}` | `{_md_escape(f.resource)}` | "
                f"{_md_escape(f.reason)} | {_md_escape(f.remediation)} |"
            )
    else:
        lines.append("No active findings detected.")

    if report.warnings:
        lines.append("")
        lines.append("## Warnings")
        lines.append("")
        for w in report.warnings:
            lines.append(f"- **[{w.code}]** `{w.source_file}`: {w.message}")

    return "\n".join(lines)


def render_sarif(report: AuditReport) -> str:
    rules_meta = []
    for r in ALL_RULES:
        rules_meta.append(
            {
                "id": r.rule_id,
                "name": r.rule_id,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "defaultConfiguration": {"level": r.severity.sarif_level},
                "properties": {"cis_ref": r.cis_ref, "resource_type": r.resource_type},
            }
        )

    results = []
    for f in report.findings:
        uri = f.source_file.replace("\\", "/")
        results.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f"{f.reason} Remediation: {f.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        },
                        "logicalLocations": [
                            {
                                "name": f.resource,
                                "kind": f.resource_type,
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": f.severity.label,
                    "conditional": f.conditional,
                    "cis_ref": f.cis_ref,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vpcguard",
                        "version": __version__,
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_report(report: AuditReport, fmt: str, show_waived: bool = False) -> str:
    normalized = fmt.strip().lower()
    if normalized == "text":
        return render_text(report, show_waived=show_waived)
    if normalized == "json":
        return render_json(report)
    if normalized == "markdown":
        return render_markdown(report)
    if normalized == "sarif":
        return render_sarif(report)
    raise ValueError(f"Unsupported output format: {fmt}")
