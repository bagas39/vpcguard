"""Loaders for gcloud, GCP REST API, and Terraform plan JSON."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from vpcguard.models import (
    FirewallRule,
    IamBinding,
    IamCondition,
    IamPolicy,
    ProtocolRule,
    ScanWarning,
)
from vpcguard.net_utils import (
    classify_source_ranges,
    normalize_network_name,
    normalize_protocol,
    parse_port_specs,
)


class InputParseError(Exception):
    """Fatal input error (CLI exit code 2)."""


class UnrecognizedSchemaError(InputParseError):
    pass


def decode_json_bytes(raw: bytes, source_label: str) -> Any:
    """Decode UTF-8/UTF-16 JSON bytes, including BOMs from PowerShell output."""
    if not raw or not raw.strip():
        raise InputParseError(f"{source_label}: input is empty.")

    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        encoding = "utf-16"
    elif raw.startswith(b"\xef\xbb\xbf"):
        encoding = "utf-8-sig"
    else:
        encoding = "utf-8"

    try:
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise InputParseError(f"{source_label}: unable to decode text encoding ({exc}).") from exc

    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputParseError(f"{source_label}: invalid JSON at line {exc.lineno}: {exc.msg}") from exc


def _to_str_tuple(val: Any) -> tuple[str, ...]:
    if not isinstance(val, list):
        return ()
    return tuple(str(item).strip() for item in val if item is not None and str(item).strip())


def _parse_protocol_entries(
    entries: Any,
    rule_name: str,
    source_label: str,
    warnings: list[ScanWarning],
) -> tuple[ProtocolRule, ...]:
    if not isinstance(entries, list):
        return ()
    parsed: list[ProtocolRule] = []
    for entry in entries:
        if not isinstance(entry, dict):
            warnings.append(
                ScanWarning(
                    code="MALFORMED_PROTOCOL_ENTRY",
                    source_file=source_label,
                    message=f"Firewall '{rule_name}': ignored non-object protocol entry.",
                )
            )
            continue
        proto = normalize_protocol(str(entry.get("IPProtocol") or entry.get("protocol") or ""))
        if not proto:
            warnings.append(
                ScanWarning(
                    code="MISSING_PROTOCOL",
                    source_file=source_label,
                    message=f"Firewall '{rule_name}': missing IPProtocol field.",
                )
            )
            continue
        raw_ports = entry.get("ports")
        if isinstance(raw_ports, list):
            explicit_ports = tuple(str(p).strip() for p in raw_ports if p is not None and str(p).strip())
        elif isinstance(raw_ports, str) and raw_ports.strip():
            explicit_ports = (raw_ports.strip(),)
        else:
            explicit_ports = ()

        intervals, port_errors = parse_port_specs(proto, list(explicit_ports) if explicit_ports else None)
        for bad_port in port_errors:
            warnings.append(
                ScanWarning(
                    code="INVALID_PORT_SPEC",
                    source_file=source_label,
                    message=f"Firewall '{rule_name}': invalid port spec '{bad_port}' ignored.",
                )
            )
        parsed.append(ProtocolRule(protocol=proto, ports=intervals, explicit_ports=explicit_ports))
    return tuple(parsed)


def _normalize_firewall_dict(
    raw: Any,
    source_label: str,
    warnings: list[ScanWarning],
    project_hint: str = "",
    unknown_fields: set[str] | None = None,
) -> FirewallRule | None:
    if not isinstance(raw, dict):
        warnings.append(
            ScanWarning(
                code="MALFORMED_FIREWALL_ENTRY",
                source_file=source_label,
                message="Ignored non-object firewall rule entry.",
            )
        )
        return None

    name = str(raw.get("name") or "").strip()
    if not name:
        warnings.append(
            ScanWarning(
                code="MISSING_RULE_NAME",
                source_file=source_label,
                message="Ignored firewall rule without a valid 'name'.",
            )
        )
        return None

    has_allowed = bool(raw.get("allowed"))
    has_denied = bool(raw.get("denied"))
    tf_allow = raw.get("allow")
    tf_deny = raw.get("deny")
    if has_allowed:
        action = "ALLOW"
        protocols = _parse_protocol_entries(raw.get("allowed"), name, source_label, warnings)
    elif has_denied:
        action = "DENY"
        protocols = _parse_protocol_entries(raw.get("denied"), name, source_label, warnings)
    elif isinstance(tf_allow, list) and len(tf_allow) > 0:
        action = "ALLOW"
        protocols = _parse_protocol_entries(tf_allow, name, source_label, warnings)
    elif isinstance(tf_deny, list) and len(tf_deny) > 0:
        action = "DENY"
        protocols = _parse_protocol_entries(tf_deny, name, source_label, warnings)
    elif isinstance(tf_deny, list) and "allow" not in raw:
        action = "DENY"
        protocols = ()
    else:
        action = "ALLOW"
        protocols = ()

    raw_priority = raw.get("priority", 1000)
    if isinstance(raw_priority, bool):
        warnings.append(
            ScanWarning(
                code="INVALID_PRIORITY",
                source_file=source_label,
                message=f"Firewall '{name}': invalid priority {raw_priority!r}, defaulted to 1000.",
            )
        )
        priority = 1000
    else:
        try:
            priority = int(raw_priority)
            if priority < 0 or priority > 65535:
                raise ValueError("priority out of 0..65535 range")
        except (TypeError, ValueError):
            warnings.append(
                ScanWarning(
                    code="INVALID_PRIORITY",
                    source_file=source_label,
                    message=f"Firewall '{name}': invalid priority {raw_priority!r}, defaulted to 1000.",
                )
            )
            priority = 1000

    unknown = unknown_fields or set()
    direction = str(raw.get("direction") or "INGRESS").strip().upper()
    raw_network = raw.get("network")
    if "network" in unknown and not raw_network:
        network = "<unknown>"
    else:
        network = normalize_network_name(str(raw_network or "default"))
    disabled = _to_bool(raw.get("disabled"), default=False)

    source_ranges = _to_str_tuple(raw.get("sourceRanges") if "sourceRanges" in raw else raw.get("source_ranges"))
    dest_ranges = _to_str_tuple(raw.get("destinationRanges") if "destinationRanges" in raw else raw.get("destination_ranges"))
    source_tags = _to_str_tuple(raw.get("sourceTags") if "sourceTags" in raw else raw.get("source_tags"))
    target_tags = _to_str_tuple(raw.get("targetTags") if "targetTags" in raw else raw.get("target_tags"))
    target_sas = _to_str_tuple(
        raw.get("targetServiceAccounts") if "targetServiceAccounts" in raw else raw.get("target_service_accounts")
    )
    source_sas = _to_str_tuple(
        raw.get("sourceServiceAccounts") if "sourceServiceAccounts" in raw else raw.get("source_service_accounts")
    )

    # GCP defaults INGRESS rules with no source filter to 0.0.0.0/0.
    source_unknown = bool(unknown & {"source_ranges", "source_tags", "source_service_accounts"})
    if direction == "INGRESS" and not source_ranges and not source_tags and not source_sas and not source_unknown:
        source_ranges = ("0.0.0.0/0",)

    if source_ranges:
        src_summary = classify_source_ranges(source_ranges)
        for bad_cidr in src_summary.invalid_cidrs:
            warnings.append(
                ScanWarning(
                    code="INVALID_CIDR",
                    source_file=source_label,
                    message=f"Firewall '{name}': invalid source CIDR '{bad_cidr}' ignored.",
                )
            )

    log_cfg = raw.get("logConfig") if "logConfig" in raw else raw.get("log_config")
    log_enabled = False
    if isinstance(log_cfg, dict):
        log_enabled = _to_bool(log_cfg.get("enable"), default=False)
    elif isinstance(log_cfg, list) and log_cfg and isinstance(log_cfg[0], dict):
        # Terraform `log_config` block in some schemas
        log_enabled = log_cfg[0].get("metadata") is not None or _to_bool(log_cfg[0].get("enable"), default=True)

    project = project_hint or str(raw.get("project") or "")
    return FirewallRule(
        name=name,
        network=network,
        direction=direction,
        action=action,
        priority=priority,
        disabled=disabled,
        source_ranges=source_ranges,
        destination_ranges=dest_ranges,
        source_tags=source_tags,
        target_tags=target_tags,
        target_service_accounts=target_sas,
        source_service_accounts=source_sas,
        protocols=protocols,
        log_enabled=log_enabled,
        source_file=source_label,
        project=project,
    )


def _normalize_iam_policy_dict(
    raw: dict[str, Any],
    source_label: str,
    warnings: list[ScanWarning],
    project_hint: str = "",
) -> IamPolicy:
    raw_bindings = raw.get("bindings", [])
    if not isinstance(raw_bindings, list):
        warnings.append(
            ScanWarning(
                code="MALFORMED_IAM_BINDINGS",
                source_file=source_label,
                message="IAM 'bindings' field is not a list.",
            )
        )
        raw_bindings = []

    bindings: list[IamBinding] = []
    for idx, b in enumerate(raw_bindings):
        if not isinstance(b, dict):
            warnings.append(
                ScanWarning(
                    code="MALFORMED_IAM_BINDING",
                    source_file=source_label,
                    message=f"IAM binding at index {idx} is not an object.",
                )
            )
            continue
        role = str(b.get("role") or "").strip()
        if not role:
            warnings.append(
                ScanWarning(
                    code="MISSING_IAM_ROLE",
                    source_file=source_label,
                    message=f"IAM binding at index {idx} is missing 'role'.",
                )
            )
            continue

        members_raw = b.get("members")
        if not isinstance(members_raw, list):
            warnings.append(
                ScanWarning(
                    code="MALFORMED_IAM_MEMBERS",
                    source_file=source_label,
                    message=f"IAM role '{role}': 'members' field is missing or not a list.",
                )
            )
            continue
        members = tuple(dict.fromkeys(str(m).strip() for m in members_raw if m is not None and str(m).strip()))

        cond_raw = b.get("condition")
        condition: IamCondition | None = None
        if isinstance(cond_raw, dict) and cond_raw.get("expression"):
            condition = IamCondition(
                title=str(cond_raw.get("title") or ""),
                expression=str(cond_raw.get("expression") or ""),
                description=str(cond_raw.get("description") or ""),
            )

        bindings.append(IamBinding(role=role, members=members, condition=condition))

    version_val = raw.get("version", 1)
    try:
        version = int(version_val)
    except (TypeError, ValueError):
        version = 1

    return IamPolicy(
        bindings=tuple(bindings),
        source_file=source_label,
        project=project_hint or str(raw.get("project") or ""),
        etag=str(raw.get("etag") or ""),
        version=version,
    )


def _extract_tf_module_resources(module_obj: dict[str, Any]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    res_list = module_obj.get("resources")
    if isinstance(res_list, list):
        for r in res_list:
            if isinstance(r, dict):
                resources.append(r)
    children = module_obj.get("child_modules")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                resources.extend(_extract_tf_module_resources(child))
    return resources


def _to_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    if isinstance(val, str):
        cleaned = val.strip().lower()
        if cleaned in ("true", "1", "yes"):
            return True
        if cleaned in ("false", "0", "no", ""):
            return False
        return default
    return bool(val)


def _has_unknown(val: Any) -> bool:
    if val is True:
        return True
    if isinstance(val, list):
        return any(_has_unknown(item) for item in val)
    if isinstance(val, dict):
        return any(_has_unknown(v) for v in val.values())
    return False


def _unknown_field_names(after_unknown: dict[str, Any], fields: tuple[str, ...]) -> set[str]:
    return {field for field in fields if _has_unknown(after_unknown.get(field))}


def _extract_terraform_plan(
    data: dict[str, Any],
    source_label: str,
    warnings: list[ScanWarning],
) -> tuple[list[FirewallRule], list[IamPolicy]]:
    firewalls: list[FirewallRule] = []
    iam_bindings: list[IamBinding] = []
    iam_policies: list[IamPolicy] = []
    project_hint = ""

    by_address: dict[str, tuple[str, dict[str, Any], dict[str, Any]]] = {}
    planned = data.get("planned_values") or data.get("values") or {}
    root_mod = planned.get("root_module") if isinstance(planned, dict) else None
    if isinstance(root_mod, dict):
        for idx, res in enumerate(_extract_tf_module_resources(root_mod)):
            if res.get("mode", "managed") == "data":
                continue
            vals = res.get("values")
            if isinstance(vals, dict):
                addr = str(res.get("address") or f"__planned_{idx}")
                by_address[addr] = (str(res.get("type") or ""), vals, {})

    changes = data.get("resource_changes")
    if isinstance(changes, list):
        for idx, ch in enumerate(changes):
            if not isinstance(ch, dict):
                continue
            change_obj = ch.get("change")
            if not isinstance(change_obj, dict):
                continue
            addr = str(ch.get("address") or f"__change_{idx}")
            actions = change_obj.get("actions") or []
            if actions == ["delete"]:
                by_address.pop(addr, None)
                continue
            after = change_obj.get("after")
            after_unk_raw = change_obj.get("after_unknown")
            after_unk = after_unk_raw if isinstance(after_unk_raw, dict) else {}
            if isinstance(after, dict):
                by_address[addr] = (str(ch.get("type") or ""), after, after_unk)

    fw_security_fields = (
        "network",
        "source_ranges",
        "allow",
        "deny",
        "target_tags",
        "target_service_accounts",
        "source_tags",
        "source_service_accounts",
    )

    for addr, (rtype, vals, after_unk) in by_address.items():
        if rtype == "google_compute_firewall":
            unk = _unknown_field_names(after_unk, fw_security_fields)
            if unk:
                warnings.append(
                    ScanWarning(
                        code="TF_UNKNOWN_VALUE",
                        source_file=source_label,
                        message=f"Terraform resource '{addr}': field(s) {', '.join(sorted(unk))} unknown until apply.",
                    )
                )
            fw = _normalize_firewall_dict(
                vals,
                source_label,
                warnings,
                project_hint=project_hint,
                unknown_fields=unk,
            )
            if fw is not None:
                firewalls.append(fw)
        elif rtype == "google_project_iam_member":
            role = str(vals.get("role") or "").strip()
            member = str(vals.get("member") or "").strip()
            if not project_hint and vals.get("project"):
                project_hint = str(vals.get("project"))
            unk = _unknown_field_names(after_unk, ("role", "member"))
            cond_list = vals.get("condition")
            cond_obj = None
            if isinstance(cond_list, list) and cond_list and isinstance(cond_list[0], dict):
                c0 = cond_list[0]
                if c0.get("expression"):
                    cond_obj = IamCondition(
                        title=str(c0.get("title") or ""),
                        expression=str(c0.get("expression") or ""),
                        description=str(c0.get("description") or ""),
                    )
            if unk:
                warnings.append(
                    ScanWarning(
                        code="TF_UNKNOWN_VALUE",
                        source_file=source_label,
                        message=f"Terraform resource '{addr}': field(s) {', '.join(sorted(unk))} unknown until apply.",
                    )
                )
            if role and member:
                iam_bindings.append(IamBinding(role=role, members=(member,), condition=cond_obj))
            elif not unk:
                warnings.append(
                    ScanWarning(
                        code="MALFORMED_TF_IAM_MEMBER",
                        source_file=source_label,
                        message="Terraform google_project_iam_member missing role or member.",
                    )
                )
        elif rtype == "google_project_iam_binding":
            role = str(vals.get("role") or "").strip()
            members = _to_str_tuple(vals.get("members"))
            if not project_hint and vals.get("project"):
                project_hint = str(vals.get("project"))
            unk = _unknown_field_names(after_unk, ("role", "members"))
            cond_list = vals.get("condition")
            cond_obj = None
            if isinstance(cond_list, list) and cond_list and isinstance(cond_list[0], dict):
                c0 = cond_list[0]
                if c0.get("expression"):
                    cond_obj = IamCondition(
                        title=str(c0.get("title") or ""),
                        expression=str(c0.get("expression") or ""),
                        description=str(c0.get("description") or ""),
                    )
            if unk:
                warnings.append(
                    ScanWarning(
                        code="TF_UNKNOWN_VALUE",
                        source_file=source_label,
                        message=f"Terraform resource '{addr}': field(s) {', '.join(sorted(unk))} unknown until apply.",
                    )
                )
            if role and members:
                iam_bindings.append(IamBinding(role=role, members=members, condition=cond_obj))
        elif rtype == "google_project_iam_policy":
            if not project_hint and vals.get("project"):
                project_hint = str(vals.get("project"))
            policy_data = vals.get("policy_data")
            unk = _unknown_field_names(after_unk, ("policy_data",))
            if unk:
                warnings.append(
                    ScanWarning(
                        code="TF_UNKNOWN_VALUE",
                        source_file=source_label,
                        message=f"Terraform resource '{addr}': field(s) {', '.join(sorted(unk))} unknown until apply.",
                    )
                )
            if isinstance(policy_data, str) and policy_data.strip():
                try:
                    decoded = json.loads(policy_data)
                    if isinstance(decoded, dict):
                        iam_policies.append(
                            _normalize_iam_policy_dict(decoded, source_label, warnings, project_hint=project_hint)
                        )
                except json.JSONDecodeError:
                    warnings.append(
                        ScanWarning(
                            code="MALFORMED_TF_POLICY_DATA",
                            source_file=source_label,
                            message="Terraform google_project_iam_policy has invalid policy_data JSON.",
                        )
                    )

    if iam_bindings:
        iam_policies.append(
            IamPolicy(
                bindings=tuple(iam_bindings),
                source_file=source_label,
                project=project_hint,
            )
        )
    return firewalls, iam_policies


def _is_iam_policy_dict(obj: Any) -> bool:
    return isinstance(obj, dict) and ("bindings" in obj or "auditConfigs" in obj)


def parse_json_payload(
    data: Any,
    source_label: str,
    scan_type: str = "auto",
) -> tuple[list[FirewallRule], list[IamPolicy], list[ScanWarning]]:
    warnings: list[ScanWarning] = []
    firewalls: list[FirewallRule] = []
    iam_policies: list[IamPolicy] = []

    if isinstance(data, list):
        if scan_type == "iam":
            raise InputParseError(f"{source_label}: expected IAM policy object, got JSON array.")
        for item in data:
            fw = _normalize_firewall_dict(item, source_label, warnings)
            if fw is not None:
                firewalls.append(fw)
        return firewalls, iam_policies, warnings

    if not isinstance(data, dict):
        raise InputParseError(f"{source_label}: expected JSON object or array.")

    # Terraform show -json
    if "planned_values" in data or "resource_changes" in data or ("format_version" in data and "values" in data):
        tf_fw, tf_iam = _extract_terraform_plan(data, source_label, warnings)
        if scan_type in ("auto", "firewall"):
            firewalls.extend(tf_fw)
        if scan_type in ("auto", "iam"):
            iam_policies.extend(tf_iam)
        return firewalls, iam_policies, warnings

    # Combined {firewalls, iam} bundle
    if "firewalls" in data or "iam" in data:
        if scan_type in ("auto", "firewall") and isinstance(data.get("firewalls"), list):
            for item in data["firewalls"]:
                fw = _normalize_firewall_dict(item, source_label, warnings)
                if fw is not None:
                    firewalls.append(fw)
        if scan_type in ("auto", "iam") and isinstance(data.get("iam"), dict):
            iam_policies.append(_normalize_iam_policy_dict(data["iam"], source_label, warnings))
        return firewalls, iam_policies, warnings

    # GCP REST compute.firewalls.list wrapper
    if "items" in data and isinstance(data["items"], list):
        if scan_type == "iam":
            raise InputParseError(f"{source_label}: expected IAM policy object, got firewall list wrapper.")
        for item in data["items"]:
            fw = _normalize_firewall_dict(item, source_label, warnings)
            if fw is not None:
                firewalls.append(fw)
        return firewalls, iam_policies, warnings

    # IAM policy
    if _is_iam_policy_dict(data) or _is_iam_policy_dict(data.get("policy")):
        if scan_type == "firewall":
            raise InputParseError(f"{source_label}: expected firewall rules, got IAM policy object.")
        policy_obj = data["policy"] if _is_iam_policy_dict(data.get("policy")) else data
        iam_policies.append(_normalize_iam_policy_dict(policy_obj, source_label, warnings))
        return firewalls, iam_policies, warnings

    # Single firewall rule
    if any(k in data for k in ("allowed", "denied", "sourceRanges", "direction", "priority")):
        if scan_type == "iam":
            raise InputParseError(f"{source_label}: expected IAM policy object, got firewall rule.")
        fw = _normalize_firewall_dict(data, source_label, warnings)
        if fw is not None:
            firewalls.append(fw)
        return firewalls, iam_policies, warnings

    raise UnrecognizedSchemaError(
        f"{source_label}: unrecognized GCP/Terraform JSON schema (expected firewall rules, IAM policy, or terraform plan JSON)."
    )


def _is_waiver_filename(name: str) -> bool:
    lower = name.lower()
    return lower == "vpcguard-ignore.json" or lower.startswith(".vpcguard-ignore")


def _discover_json_files(paths: list[str]) -> list[tuple[str, bool]]:
    resolved: list[tuple[str, bool]] = []
    for raw_path in paths:
        if raw_path == "-":
            resolved.append(("-", False))
            continue
        p = Path(raw_path)
        if not p.exists():
            raise InputParseError(f"Path not found: {raw_path}")
        if p.is_dir():
            files = sorted(
                f
                for f in p.rglob("*.json")
                if ".git" not in f.parts and not _is_waiver_filename(f.name)
            )
            if not files:
                raise InputParseError(f"Directory contains no JSON configuration files: {raw_path}")
            resolved.extend((str(f), True) for f in files)
        else:
            resolved.append((str(p), False))
    return resolved


def load_inputs(
    paths: list[str],
    scan_type: str = "auto",
    strict_schema: bool = False,
    stdin_bytes: bytes | None = None,
) -> tuple[list[FirewallRule], list[IamPolicy], list[ScanWarning], list[str]]:
    if not paths:
        raise InputParseError("No input path provided. Pass JSON files, directories, or '-' for stdin.")

    targets = _discover_json_files(paths)
    all_fw: list[FirewallRule] = []
    all_iam: list[IamPolicy] = []
    all_warnings: list[ScanWarning] = []
    scanned: list[str] = []

    for target, from_dir in targets:
        if target == "-":
            label = "<stdin>"
            raw = stdin_bytes if stdin_bytes is not None else sys.stdin.buffer.read()
        else:
            label = target
            try:
                raw = Path(target).read_bytes()
            except OSError as exc:
                raise InputParseError(f"{target}: unable to read file ({exc}).") from exc

        payload = decode_json_bytes(raw, label)
        try:
            fw, iam, warnings = parse_json_payload(payload, label, scan_type=scan_type)
        except UnrecognizedSchemaError as exc:
            if not from_dir:
                raise
            all_warnings.append(
                ScanWarning(
                    code="SKIPPED_UNRECOGNIZED_JSON",
                    source_file=label,
                    message=str(exc),
                )
            )
            continue
        all_fw.extend(fw)
        all_iam.extend(iam)
        all_warnings.extend(warnings)
        scanned.append(label)

    if not scanned and all_warnings:
        first = all_warnings[0]
        raise InputParseError(first.message)

    if strict_schema and all_warnings:
        first = all_warnings[0]
        raise InputParseError(
            f"Strict schema validation failed with {len(all_warnings)} warning(s); first: "
            f"[{first.code}] {first.source_file}: {first.message}"
        )

    return all_fw, all_iam, all_warnings, scanned
