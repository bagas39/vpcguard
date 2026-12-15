"""VPC firewall audit checks and ALLOW/DENY priority resolution."""

from __future__ import annotations

from vpcguard.models import Finding, FirewallRule, PortInterval, ProtocolRule, RuleMetadata, Severity
from vpcguard.net_utils import (
    ADMIN_PORTS,
    DB_CACHE_PORTS,
    PLAINTEXT_PORTS,
    cidrs_cover_cidr,
    classify_source_ranges,
    intersect_ports,
    merge_intervals,
    protocol_covers,
)

FIREWALL_RULE_METADATA: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="GCP-FW-001",
        title="Public ingress allows all protocols or all ports",
        severity=Severity.CRITICAL,
        resource_type="firewall",
        cis_ref="CIS GCP 3.6 / 3.7",
        description="Ingress rule exposes all ports (0-65535) or all protocols from non-Google public CIDRs.",
    ),
    RuleMetadata(
        rule_id="GCP-FW-002",
        title="Public ingress exposes remote administration ports",
        severity=Severity.CRITICAL,
        resource_type="firewall",
        cis_ref="CIS GCP 3.6 / 3.7",
        description="Ingress rule allows SSH (22), RDP (3389), or WinRM (5985/5986) from public internet outside IAP (35.235.240.0/20).",
    ),
    RuleMetadata(
        rule_id="GCP-FW-003",
        title="Public ingress exposes database or cache services",
        severity=Severity.CRITICAL,
        resource_type="firewall",
        cis_ref="CIS GCP 3.6",
        description="Ingress rule exposes SQL Server, MySQL, PostgreSQL, Oracle, Redis, MongoDB, Elasticsearch, or Memcached to public internet.",
    ),
    RuleMetadata(
        rule_id="GCP-FW-004",
        title="Public ingress applies network-wide without target tags or service accounts",
        severity=Severity.HIGH,
        resource_type="firewall",
        cis_ref="CIS GCP 3.6",
        description="Active public ingress ALLOW rule targets all instances in the VPC without targetTags or targetServiceAccounts.",
    ),
    RuleMetadata(
        rule_id="GCP-FW-005",
        title="Public ingress exposes insecure plaintext protocols",
        severity=Severity.MEDIUM,
        resource_type="firewall",
        cis_ref="Best Practice",
        description="Ingress rule exposes FTP (21), Telnet (23), or SMTP (25) to public internet.",
    ),
    RuleMetadata(
        rule_id="GCP-FW-006",
        title="Public ingress rule has firewall logging disabled",
        severity=Severity.LOW,
        resource_type="firewall",
        cis_ref="CIS GCP 3.8",
        description="Active public ingress rule does not enable VPC Firewall Rules Logging (logConfig.enable).",
    ),
    RuleMetadata(
        rule_id="GCP-FW-007",
        title="Firewall rule attached to legacy GCP default network",
        severity=Severity.MEDIUM,
        resource_type="firewall",
        cis_ref="CIS GCP 3.1",
        description="Active ingress ALLOW rule is attached to the legacy 'default' VPC network.",
    ),
    RuleMetadata(
        rule_id="GCP-FW-008",
        title="DENY rule is shadowed by a higher-priority ALLOW rule",
        severity=Severity.HIGH,
        resource_type="firewall",
        cis_ref="GCP VPC Firewall Spec",
        description="Active INGRESS DENY rule is completely shadowed because an ALLOW rule with smaller priority number matches first.",
    ),
)

_META_BY_ID = {m.rule_id: m for m in FIREWALL_RULE_METADATA}


def _active_ingress(rules: list[FirewallRule]) -> list[FirewallRule]:
    return [r for r in rules if not r.disabled and r.direction == "INGRESS"]


def _atomic_targets(rule: FirewallRule) -> list[tuple[str, str]]:
    if rule.is_network_wide_target:
        return [("network", "")]
    targets: list[tuple[str, str]] = [("tag", t) for t in rule.target_tags]
    targets.extend(("sa", sa) for sa in rule.target_service_accounts)
    return targets


def _rule_covers_atomic_target(rule: FirewallRule, kind: str, value: str) -> bool:
    if rule.is_network_wide_target:
        return True
    if kind == "tag":
        return value in rule.target_tags
    if kind == "sa":
        return value in rule.target_service_accounts
    return False


def _rule_port_intervals_for_proto(rule: FirewallRule, proto: str) -> tuple[PortInterval, ...]:
    intervals: list[PortInterval] = []
    for pr in rule.protocols:
        if not protocol_covers(pr.protocol, proto):
            continue
        if pr.protocol == "all" or not pr.ports:
            return (PortInterval(0, 65535),)
        intervals.extend(pr.ports)
    if not intervals:
        return ()
    return merge_intervals(intervals)


def _rules_cover_exposure(
    target_rule: FirewallRule,
    cidr_net,
    proto: str,
    port_interval: PortInterval,
    covering_rules: list[FirewallRule],
) -> list[FirewallRule]:
    """Return covering rules if they together cover (target, cidr, proto, port)."""
    contributing: dict[str, FirewallRule] = {}

    for kind, val in _atomic_targets(target_rule):
        candidates: list[tuple[FirewallRule, tuple[PortInterval, ...]]] = []
        for candidate in covering_rules:
            if not _rule_covers_atomic_target(candidate, kind, val):
                continue
            c_ports = _rule_port_intervals_for_proto(candidate, proto)
            if c_ports:
                candidates.append((candidate, c_ports))

        if not candidates:
            return []

        cuts = {port_interval.start, port_interval.end + 1}
        for _, c_ports in candidates:
            for iv in c_ports:
                if iv.end >= port_interval.start and iv.start <= port_interval.end:
                    cuts.add(max(iv.start, port_interval.start))
                    cuts.add(min(iv.end, port_interval.end) + 1)

        boundaries = sorted(cuts)
        for a, b in zip(boundaries, boundaries[1:]):
            if a >= b:
                continue
            sub_iv = PortInterval(a, b - 1)
            matching_rules = [
                cand for cand, c_ports in candidates if any(iv.covers(sub_iv) for iv in c_ports)
            ]
            covering_cidrs = [cidr for cand in matching_rules for cidr in cand.source_ranges]
            if not covering_cidrs or not cidrs_cover_cidr(tuple(covering_cidrs), cidr_net):
                return []
            for cand in matching_rules:
                contributing[cand.name] = cand

    return sorted(contributing.values(), key=lambda r: (r.priority, r.name))


def _is_port_exposure_blocked(
    allow_rule: FirewallRule,
    cidr_net,
    proto: str,
    port_interval: PortInterval,
    active_denies: list[FirewallRule],
) -> bool:
    eligible = [
        d for d in active_denies if d.network == allow_rule.network and d.priority <= allow_rule.priority
    ]
    return bool(_rules_cover_exposure(allow_rule, cidr_net, proto, port_interval, eligible))


def _is_entire_allow_neutralized(allow_rule: FirewallRule, active_denies: list[FirewallRule]) -> bool:
    summary = classify_source_ranges(allow_rule.source_ranges)
    if not summary.non_google_public_cidrs or not allow_rule.protocols:
        return False
    for cidr in summary.non_google_public_cidrs:
        for pr in allow_rule.protocols:
            target_ports = pr.ports if pr.ports else (PortInterval(0, 65535),)
            for iv in target_ports:
                if not _is_port_exposure_blocked(allow_rule, cidr, pr.protocol, iv, active_denies):
                    return False
    return True


def _shadowing_allows(deny_rule: FirewallRule, active_allows: list[FirewallRule]) -> list[FirewallRule]:
    """Return higher-priority ALLOW rules (smaller priority number) that shadow a DENY rule."""
    deny_summary = classify_source_ranges(deny_rule.source_ranges)
    if not deny_summary.valid_cidrs or not deny_rule.protocols:
        return []
    higher_allows = [
        a for a in active_allows if a.network == deny_rule.network and a.priority < deny_rule.priority
    ]
    if not higher_allows:
        return []

    contributing: dict[str, FirewallRule] = {}
    for net in deny_summary.valid_cidrs:
        for dp in deny_rule.protocols:
            target_ports = dp.ports if dp.ports else (PortInterval(0, 65535),)
            for iv in target_ports:
                hits = _rules_cover_exposure(deny_rule, net, dp.protocol, iv, higher_allows)
                if not hits:
                    return []
                for h in hits:
                    contributing[h.name] = h
    return sorted(contributing.values(), key=lambda r: (r.priority, r.name))


def _exposed_catalog_ports(
    allow_rule: FirewallRule,
    public_cidrs: tuple,
    catalog: dict[int, str],
    active_denies: list[FirewallRule],
) -> list[tuple[int, str]]:
    exposed: dict[int, str] = {}
    for pr in allow_rule.protocols:
        if pr.protocol not in ("tcp", "all", "udp"):
            continue
        hits = intersect_ports(pr.ports, catalog)
        for port, label in hits:
            port_iv = PortInterval(port, port)
            unblocked_somewhere = any(
                not _is_port_exposure_blocked(allow_rule, cidr, pr.protocol, port_iv, active_denies)
                for cidr in public_cidrs
            )
            if unblocked_somewhere:
                exposed[port] = label
    return [(p, exposed[p]) for p in sorted(exposed)]


def evaluate_firewall_rules(rules: list[FirewallRule], strict: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    active = _active_ingress(rules)
    active_allows = [r for r in active if r.action == "ALLOW"]
    active_denies = [r for r in active if r.action == "DENY"]

    for rule in active_allows:
        summary = classify_source_ranges(rule.source_ranges)
        pub_cidrs = summary.non_google_public_cidrs
        cidr_str = ", ".join(str(c) for c in pub_cidrs) if pub_cidrs else ""

        # GCP-FW-001: Public all protocols or all ports (0-65535)
        if pub_cidrs:
            all_port_protos: list[str] = []
            for pr in rule.protocols:
                is_all = pr.protocol == "all" or any(iv.start == 0 and iv.end == 65535 for iv in pr.ports)
                if is_all:
                    unblocked = any(
                        not _is_port_exposure_blocked(rule, c, pr.protocol, PortInterval(0, 65535), active_denies)
                        for c in pub_cidrs
                    )
                    if unblocked:
                        all_port_protos.append(pr.protocol)
            if all_port_protos:
                meta = _META_BY_ID["GCP-FW-001"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        severity=meta.severity,
                        resource_type=meta.resource_type,
                        resource=f"{rule.network}/{rule.name}",
                        source_file=rule.source_file,
                        cis_ref=meta.cis_ref,
                        reason=(
                            f"Rule (priority {rule.priority}) allows all traffic ({', '.join(all_port_protos)}) "
                            f"from public range {cidr_str}."
                        ),
                        remediation=(
                            f"Restrict ports and sources: `gcloud compute firewall-rules update {rule.name} "
                            f"--rules=tcp:<port> --source-ranges=<trusted_cidr>`."
                        ),
                        details={"network": rule.network, "priority": rule.priority, "public_cidrs": cidr_str},
                    )
                )

        # GCP-FW-002: Public remote admin ports (22, 3389, 5985, 5986) outside IAP
        if pub_cidrs and not summary.iap_only:
            admin_hits = _exposed_catalog_ports(rule, pub_cidrs, ADMIN_PORTS, active_denies)
            if admin_hits:
                meta = _META_BY_ID["GCP-FW-002"]
                port_desc = ", ".join(f"{p}/{svc}" for p, svc in admin_hits)
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        severity=meta.severity,
                        resource_type=meta.resource_type,
                        resource=f"{rule.network}/{rule.name}",
                        source_file=rule.source_file,
                        cis_ref=meta.cis_ref,
                        reason=(
                            f"Rule (priority {rule.priority}) exposes admin port(s) [{port_desc}] to {cidr_str} "
                            f"without restricting sourceRanges to Google IAP (35.235.240.0/20)."
                        ),
                        remediation=(
                            f"Migrate admin access to Identity-Aware Proxy: "
                            f"`gcloud compute firewall-rules update {rule.name} --source-ranges=35.235.240.0/20`."
                        ),
                        details={"ports": [p for p, _ in admin_hits], "public_cidrs": cidr_str},
                    )
                )

        # GCP-FW-003: Public DB/cache ports
        if pub_cidrs:
            db_hits = _exposed_catalog_ports(rule, pub_cidrs, DB_CACHE_PORTS, active_denies)
            if db_hits:
                meta = _META_BY_ID["GCP-FW-003"]
                port_desc = ", ".join(f"{p}/{svc}" for p, svc in db_hits)
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        severity=meta.severity,
                        resource_type=meta.resource_type,
                        resource=f"{rule.network}/{rule.name}",
                        source_file=rule.source_file,
                        cis_ref=meta.cis_ref,
                        reason=f"Rule (priority {rule.priority}) exposes database/cache port(s) [{port_desc}] to {cidr_str}.",
                        remediation=(
                            f"Restrict DB access to internal VPC/bastion ranges: "
                            f"`gcloud compute firewall-rules update {rule.name} --source-ranges=10.0.0.0/8`."
                        ),
                        details={"ports": [p for p, _ in db_hits], "public_cidrs": cidr_str},
                    )
                )

        # GCP-FW-004: Public ingress without targetTags / targetServiceAccounts
        if (
            pub_cidrs
            and rule.is_network_wide_target
            and not summary.health_check_only
            and not _is_entire_allow_neutralized(rule, active_denies)
        ):
            meta = _META_BY_ID["GCP-FW-004"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    severity=meta.severity,
                    resource_type=meta.resource_type,
                    resource=f"{rule.network}/{rule.name}",
                    source_file=rule.source_file,
                    cis_ref=meta.cis_ref,
                    reason=(
                        f"Rule applies to every VM in network '{rule.network}' because targetTags and "
                        f"targetServiceAccounts are empty."
                    ),
                    remediation=(
                        f"Scope rule to specific workloads: `gcloud compute firewall-rules update {rule.name} "
                        f"--target-tags=<service-tag>` (or `--target-service-accounts=<sa-email>`)."
                    ),
                )
            )

        # GCP-FW-005: Public plaintext protocols (FTP 21, Telnet 23, SMTP 25)
        if pub_cidrs:
            plain_hits = _exposed_catalog_ports(rule, pub_cidrs, PLAINTEXT_PORTS, active_denies)
            if plain_hits:
                meta = _META_BY_ID["GCP-FW-005"]
                port_desc = ", ".join(f"{p}/{svc}" for p, svc in plain_hits)
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        severity=meta.severity,
                        resource_type=meta.resource_type,
                        resource=f"{rule.network}/{rule.name}",
                        source_file=rule.source_file,
                        cis_ref=meta.cis_ref,
                        reason=f"Rule exposes plaintext service port(s) [{port_desc}] to {cidr_str}.",
                        remediation=(
                            f"Close legacy plaintext ports or require encrypted alternatives (SFTP/SSH/TLS) and remove "
                            f"them from `{rule.name}`."
                        ),
                        details={"ports": [p for p, _ in plain_hits]},
                    )
                )

        # GCP-FW-006: Logging disabled on public ingress rule
        if pub_cidrs and not rule.log_enabled:
            meta = _META_BY_ID["GCP-FW-006"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    severity=meta.severity,
                    resource_type=meta.resource_type,
                    resource=f"{rule.network}/{rule.name}",
                    source_file=rule.source_file,
                    cis_ref=meta.cis_ref,
                    reason=f"Public ingress rule '{rule.name}' does not have Firewall Rules Logging enabled.",
                    remediation=f"Enable logging: `gcloud compute firewall-rules update {rule.name} --enable-logging`.",
                )
            )

        # GCP-FW-007: Active ingress rule attached to legacy 'default' network
        if rule.network == "default":
            meta = _META_BY_ID["GCP-FW-007"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    severity=meta.severity,
                    resource_type=meta.resource_type,
                    resource=f"{rule.network}/{rule.name}",
                    source_file=rule.source_file,
                    cis_ref=meta.cis_ref,
                    reason="Rule is attached to the legacy auto-mode 'default' VPC network.",
                    remediation="Migrate workloads to a custom-mode VPC network and delete legacy 'default' network rules.",
                )
            )

    # GCP-FW-008: Shadowed DENY rules
    for deny in active_denies:
        shadowers = _shadowing_allows(deny, active_allows)
        if not shadowers:
            continue
        meta = _META_BY_ID["GCP-FW-008"]
        if len(shadowers) == 1:
            shadowing_allow = shadowers[0]
            min_prio = shadowing_allow.priority
            reason = (
                f"DENY rule '{deny.name}' (priority {deny.priority}) is completely shadowed by higher-priority "
                f"ALLOW rule '{shadowing_allow.name}' (priority {shadowing_allow.priority}) on network '{deny.network}'."
            )
            shadowed_by_detail: str | list[str] = shadowing_allow.name
        else:
            min_prio = min(a.priority for a in shadowers)
            desc = ", ".join(f"'{a.name}' (priority {a.priority})" for a in shadowers)
            reason = (
                f"DENY rule '{deny.name}' (priority {deny.priority}) is completely shadowed by combined higher-priority "
                f"ALLOW rules [{desc}] on network '{deny.network}'."
            )
            shadowed_by_detail = [a.name for a in shadowers]

        findings.append(
            Finding(
                rule_id=meta.rule_id,
                title=meta.title,
                severity=meta.severity,
                resource_type=meta.resource_type,
                resource=f"{deny.network}/{deny.name}",
                source_file=deny.source_file,
                cis_ref=meta.cis_ref,
                reason=reason,
                remediation=(
                    f"Lower the priority number of '{deny.name}' below {min_prio}: "
                    f"`gcloud compute firewall-rules update {deny.name} --priority={max(0, min_prio - 10)}`."
                ),
                details={
                    "shadowed_by": shadowed_by_detail,
                    "allow_priority": min_prio,
                    "deny_priority": deny.priority,
                },
            )
        )

    return findings
