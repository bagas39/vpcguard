"""Waiver loading and matching for .vpcguard-ignore.json."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from vpcguard.models import AuditReport, Finding, ScanWarning
from vpcguard.parser import InputParseError, decode_json_bytes


@dataclass(frozen=True)
class WaiverEntry:
    rule_id: str
    resource: str
    reason: str
    expires_at: date | None = None


def load_waivers(ignore_path: str | None) -> tuple[list[WaiverEntry], list[ScanWarning]]:
    """Load waivers from a JSON array or {"waivers": [...]} file."""
    if not ignore_path:
        return [], []

    p = Path(ignore_path)
    if not p.exists():
        raise InputParseError(f"Ignore/waiver file not found: {ignore_path}")

    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise InputParseError(f"{ignore_path}: unable to read waiver file ({exc}).") from exc

    data = decode_json_bytes(raw, ignore_path)
    if isinstance(data, dict) and isinstance(data.get("waivers"), list):
        items = data["waivers"]
    elif isinstance(data, list):
        items = data
    else:
        raise InputParseError(f"{ignore_path}: expected JSON array or {{\"waivers\": [...]}}.")

    waivers: list[WaiverEntry] = []
    warnings: list[ScanWarning] = []

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            warnings.append(
                ScanWarning("MALFORMED_WAIVER", ignore_path, f"Waiver entry #{idx} is not an object; ignored.")
            )
            continue
        rule_id = str(item.get("rule_id") or "").strip().upper()
        resource = str(item.get("resource") or "").strip()
        reason = str(item.get("reason") or "").strip()
        if not rule_id or not resource:
            warnings.append(
                ScanWarning(
                    "MALFORMED_WAIVER",
                    ignore_path,
                    f"Waiver entry #{idx} requires both 'rule_id' and 'resource'; ignored.",
                )
            )
            continue

        exp_raw = item.get("expires_at")
        exp_date: date | None = None
        if exp_raw:
            try:
                exp_date = date.fromisoformat(str(exp_raw).strip())
            except ValueError:
                warnings.append(
                    ScanWarning(
                        "INVALID_WAIVER_DATE",
                        ignore_path,
                        f"Waiver {rule_id} on '{resource}' has invalid expires_at '{exp_raw}' (expected YYYY-MM-DD).",
                    )
                )
                continue

        waivers.append(
            WaiverEntry(
                rule_id=rule_id,
                resource=resource,
                reason=reason or "Accepted risk",
                expires_at=exp_date,
            )
        )

    return waivers, warnings


def _resource_matches(waiver_pattern: str, finding_resource: str) -> bool:
    if waiver_pattern == "*":
        return True
    if waiver_pattern == finding_resource:
        return True
    # Allow matching short firewall name without "<network>/" prefix
    if "/" not in waiver_pattern and finding_resource.endswith(f"/{waiver_pattern}"):
        return True
    return False


def apply_waivers(
    report: AuditReport,
    waivers: list[WaiverEntry],
    waiver_source: str = ".vpcguard-ignore.json",
    today: date | None = None,
) -> AuditReport:
    if not waivers:
        return report

    check_date = today or date.today()
    remaining: list[Finding] = []
    waived: list[Finding] = list(report.waived_findings)
    expired_warned: set[tuple[str, str]] = set()

    for finding in report.findings:
        matched_active: WaiverEntry | None = None
        for w in waivers:
            if w.rule_id != finding.rule_id.upper():
                continue
            if not _resource_matches(w.resource, finding.resource):
                continue
            if w.expires_at is not None and check_date > w.expires_at:
                key = (w.rule_id, w.resource)
                if key not in expired_warned:
                    expired_warned.add(key)
                    report.warnings.append(
                        ScanWarning(
                            code="EXPIRED_WAIVER",
                            source_file=waiver_source,
                            message=(
                                f"Waiver for {w.rule_id} on '{w.resource}' expired on {w.expires_at.isoformat()} "
                                f"and is no longer suppressed."
                            ),
                        )
                    )
                continue
            matched_active = w
            break

        if matched_active is not None:
            finding.waived = True
            finding.waiver_reason = matched_active.reason
            waived.append(finding)
        else:
            remaining.append(finding)

    report.findings = remaining
    report.waived_findings = waived
    return report
