from __future__ import annotations

from vpcguard.models import AuditReport, FirewallRule, IamPolicy, RuleMetadata, ScanWarning
from vpcguard.rules.firewall import FIREWALL_RULE_METADATA, evaluate_firewall_rules
from vpcguard.rules.iam import IAM_RULE_METADATA, evaluate_iam_policies

ALL_RULES: tuple[RuleMetadata, ...] = FIREWALL_RULE_METADATA + IAM_RULE_METADATA
RULES_BY_ID: dict[str, RuleMetadata] = {r.rule_id: r for r in ALL_RULES}


def run_audit(
    firewall_rules: list[FirewallRule],
    iam_policies: list[IamPolicy],
    warnings: list[ScanWarning] | None = None,
    scanned_files: list[str] | None = None,
    strict: bool = False,
    only_rules: set[str] | None = None,
    exclude_rules: set[str] | None = None,
) -> AuditReport:
    audit_warnings = list(warnings or [])
    raw_findings = []
    if firewall_rules:
        raw_findings.extend(evaluate_firewall_rules(firewall_rules, strict=strict))
    if iam_policies:
        raw_findings.extend(evaluate_iam_policies(iam_policies, strict=strict, warnings=audit_warnings))

    only_norm = {r.strip().upper() for r in only_rules} if only_rules else None
    excl_norm = {r.strip().upper() for r in exclude_rules} if exclude_rules else set()

    filtered = []
    for f in raw_findings:
        rid = f.rule_id.upper()
        if only_norm is not None and rid not in only_norm:
            continue
        if rid in excl_norm:
            continue
        filtered.append(f)

    # Keep finding order consistent across runs.
    filtered.sort(key=lambda f: (-int(f.severity), f.rule_id, f.resource, f.source_file))

    return AuditReport(
        firewall_rules_count=len(firewall_rules),
        iam_policies_count=len(iam_policies),
        findings=filtered,
        warnings=audit_warnings,
        scanned_files=list(scanned_files or []),
    )
