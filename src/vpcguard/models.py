from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    def downgrade(self) -> Severity:
        """Lower severity by one step, floored at LOW."""
        return Severity(max(int(Severity.LOW), int(self) - 1))

    @classmethod
    def from_str(cls, raw: str) -> Severity:
        normalized = raw.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(m.name.lower() for m in cls)
            raise ValueError(f"Invalid severity '{raw}'. Choose from: {valid}") from exc


@dataclass(frozen=True)
class PortInterval:
    """Inclusive port range [start, end]."""

    start: int
    end: int

    def contains(self, port: int) -> bool:
        return self.start <= port <= self.end

    def covers(self, other: PortInterval) -> bool:
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other: PortInterval) -> bool:
        return self.start <= other.end and other.start <= self.end

    def format(self) -> str:
        if self.start == 0 and self.end == 65535:
            return "all (0-65535)"
        if self.start == self.end:
            return str(self.start)
        return f"{self.start}-{self.end}"


@dataclass(frozen=True)
class ProtocolRule:
    protocol: str
    ports: tuple[PortInterval, ...] = ()
    explicit_ports: tuple[str, ...] = ()


@dataclass(frozen=True)
class FirewallRule:
    name: str
    network: str
    direction: str
    action: str  # "ALLOW" or "DENY"
    priority: int
    disabled: bool
    source_ranges: tuple[str, ...]
    destination_ranges: tuple[str, ...]
    source_tags: tuple[str, ...]
    target_tags: tuple[str, ...]
    target_service_accounts: tuple[str, ...]
    source_service_accounts: tuple[str, ...]
    protocols: tuple[ProtocolRule, ...]
    log_enabled: bool
    source_file: str = "<stdin>"
    project: str = ""

    @property
    def is_network_wide_target(self) -> bool:
        return not self.target_tags and not self.target_service_accounts


@dataclass(frozen=True)
class IamCondition:
    title: str = ""
    expression: str = ""
    description: str = ""


@dataclass(frozen=True)
class IamBinding:
    role: str
    members: tuple[str, ...]
    condition: IamCondition | None = None


@dataclass(frozen=True)
class IamPolicy:
    bindings: tuple[IamBinding, ...]
    source_file: str = "<stdin>"
    project: str = ""
    etag: str = ""
    version: int = 1


@dataclass(frozen=True)
class RuleMetadata:
    rule_id: str
    title: str
    severity: Severity
    resource_type: str  # "firewall" or "iam"
    cis_ref: str
    description: str


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    resource_type: str
    resource: str
    source_file: str
    reason: str
    remediation: str
    cis_ref: str = ""
    conditional: bool = False
    waived: bool = False
    waiver_reason: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "resource_type": self.resource_type,
            "resource": self.resource,
            "source_file": self.source_file,
            "cis_ref": self.cis_ref,
            "reason": self.reason,
            "remediation": self.remediation,
            "conditional": self.conditional,
        }
        if self.waived:
            data["waived"] = True
            data["waiver_reason"] = self.waiver_reason
        if self.details:
            data["details"] = self.details
        return data


@dataclass(frozen=True)
class ScanWarning:
    code: str
    source_file: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "source_file": self.source_file,
            "message": self.message,
        }


@dataclass
class AuditReport:
    firewall_rules_count: int = 0
    iam_policies_count: int = 0
    findings: list[Finding] = field(default_factory=list)
    waived_findings: list[Finding] = field(default_factory=list)
    warnings: list[ScanWarning] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)

    def summary_counts(self) -> dict[str, int]:
        counts = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[f.severity.label] += 1
        counts["TOTAL_ACTIVE"] = len(self.findings)
        counts["WAIVED"] = len(self.waived_findings)
        counts["WARNINGS"] = len(self.warnings)
        return counts

    def has_findings_at_or_above(self, threshold: Severity) -> bool:
        return any(f.severity >= threshold for f in self.findings)
