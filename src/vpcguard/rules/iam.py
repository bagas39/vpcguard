"""Project IAM audit checks (CIS GCP 1.1-1.8)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re

from vpcguard.models import Finding, IamCondition, IamPolicy, RuleMetadata, ScanWarning, Severity

IAM_RULE_METADATA: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="GCP-IAM-001",
        title="Public principals allUsers or allAuthenticatedUsers granted IAM role",
        severity=Severity.CRITICAL,
        resource_type="iam",
        cis_ref="CIS GCP 1.1",
        description="Project IAM policy grants access to allUsers or allAuthenticatedUsers.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-002",
        title="User-managed service account granted primitive owner/editor role",
        severity=Severity.HIGH,
        resource_type="iam",
        cis_ref="CIS GCP 1.5",
        description="User-managed service account holds broad roles/owner or roles/editor instead of least-privilege roles.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-003",
        title="Default Compute or App Engine service account holds editor/owner role",
        severity=Severity.HIGH,
        resource_type="iam",
        cis_ref="CIS GCP 1.5 / 1.6",
        description="Default Compute Engine or App Engine service account retains primitive Editor/Owner permissions.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-004",
        title="Privilege-escalation sensitive IAM role assigned",
        severity=Severity.HIGH,
        resource_type="iam",
        cis_ref="CIS GCP 1.8",
        description="Principal holds sensitive IAM impersonation, key creation, or policy administration role.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-005",
        title="Principal holds combined privilege-escalation roles across bindings",
        severity=Severity.CRITICAL,
        resource_type="iam",
        cis_ref="CIS GCP 1.8",
        description="Aggregated bindings grant a single principal a toxic combination of workload admin and iam.serviceAccountUser.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-006",
        title="Personal email account holds administrative or primitive project role",
        severity=Severity.MEDIUM,
        resource_type="iam",
        cis_ref="CIS GCP 1.1",
        description="Consumer email account (@gmail.com, etc.) holds owner, editor, or security/IAM admin privileges.",
    ),
    RuleMetadata(
        rule_id="GCP-IAM-007",
        title="Excessive number of project owners",
        severity=Severity.MEDIUM,
        resource_type="iam",
        cis_ref="CIS GCP 1.2",
        description="More than two active principals are assigned roles/owner on the project.",
    ),
)

_META_BY_ID = {m.rule_id: m for m in IAM_RULE_METADATA}

PRIMITIVE_HIGH_ROLES = {"roles/owner", "roles/editor"}

# Google-managed service agents (skipped unless --strict is set).
_GOOGLE_MANAGED_SA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^serviceAccount:\d+@cloudservices\.gserviceaccount\.com$", re.IGNORECASE),
    re.compile(r"^serviceAccount:service-\d+@[a-z0-9.-]+\.iam\.gserviceaccount\.com$", re.IGNORECASE),
    re.compile(
        r"^serviceAccount:firebase-service-account@firebase-sa-management\.iam\.gserviceaccount\.com$",
        re.IGNORECASE,
    ),
)

_DEFAULT_WORKLOAD_SA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^serviceAccount:\d+-compute@developer\.gserviceaccount\.com$", re.IGNORECASE),
    re.compile(r"^serviceAccount:[a-z0-9-]+@appspot\.gserviceaccount\.com$", re.IGNORECASE),
)

SENSITIVE_PRIVESC_ROLES: dict[str, str] = {
    "roles/iam.serviceAccountTokenCreator": "Allows impersonation and minting access tokens for service accounts",
    "roles/iam.serviceAccountKeyAdmin": "Allows creating persistent JSON private keys for service accounts",
    "roles/iam.securityAdmin": "Allows modifying IAM policies across project resources",
    "roles/resourcemanager.projectIamAdmin": "Allows granting arbitrary IAM roles at the project level",
    "roles/iam.workloadIdentityUser": "Allows external identities to impersonate service accounts",
}

PERSONAL_DOMAINS = {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com"}

TOXIC_ROLE_COMBINATIONS: tuple[tuple[str, set[str], set[str]], ...] = (
    (
        "Compute Admin + ServiceAccountUser (SSH/startup-script VM privilege escalation)",
        {"roles/compute.admin", "roles/compute.instanceAdmin", "roles/compute.instanceAdmin.v1"},
        {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"},
    ),
    (
        "Serverless Admin + ServiceAccountUser (Function/Run deploy as target SA)",
        {"roles/cloudfunctions.admin", "roles/cloudfunctions.developer", "roles/run.admin", "roles/run.developer"},
        {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"},
    ),
    (
        "Deployment/Build Editor + ServiceAccountUser",
        {"roles/deploymentmanager.editor", "roles/cloudbuild.builds.editor"},
        {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"},
    ),
)


@dataclass(frozen=True)
class _MemberGrant:
    role: str
    condition: IamCondition | None


def is_deleted_principal(member: str) -> bool:
    return member.lower().startswith("deleted:")


def is_google_managed_service_agent(member: str) -> bool:
    return any(p.match(member) for p in _GOOGLE_MANAGED_SA_PATTERNS)


def is_default_workload_sa(member: str) -> bool:
    return any(p.match(member) for p in _DEFAULT_WORKLOAD_SA_PATTERNS)


def is_user_managed_sa(member: str) -> bool:
    if not member.lower().startswith("serviceaccount:"):
        return False
    return not is_google_managed_service_agent(member) and not is_default_workload_sa(member)


_TRIVIAL_NUM_EQ_RE = re.compile(r"^(\d+)\s*(==|!=)\s*(\d+)$")
_TRIVIAL_STR_EQ_RE = re.compile(r"""^(['"])(.*?)\1\s*(==|!=)\s*\1(.*?)\1$""")
_REQUEST_TIME_RE = re.compile(
    r"""^request\.time\s*(<=|<)\s*timestamp\(\s*(['"])([^'"]+)\2\s*\)$"""
)
_REQUEST_TIME_REV_RE = re.compile(
    r"""^timestamp\(\s*(['"])([^'"]+)\1\s*\)\s*(>=|>)\s*request\.time$"""
)


def _strip_outer_parens(expr: str) -> str:
    text = expr.strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        balanced = True
        in_quote: str | None = None
        escaped = False
        for idx, ch in enumerate(text):
            if escaped:
                escaped = False
                continue
            if in_quote is not None:
                if ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    in_quote = None
                continue
            if ch in ("'", '"'):
                in_quote = ch
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(text) - 1:
                    balanced = False
                    break
        if balanced and depth == 0:
            text = text[1:-1].strip()
        else:
            break
    return text


def _split_top_level(expr: str, op: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    start = 0
    i = 0
    op_len = len(op)
    while i < len(expr):
        ch = expr[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_quote is not None:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and expr.startswith(op, i):
            parts.append(expr[start:i].strip())
            i += op_len
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _parse_cel_timestamp(raw_iso: str) -> datetime | None:
    try:
        limit = datetime.fromisoformat(raw_iso.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if limit.tzinfo is None:
        limit = limit.replace(tzinfo=timezone.utc)
    return limit


def _eval_cel_static(expr: str, ref_now: datetime) -> str:
    """Evaluate constant CEL expressions and request.time expiry bounds statically."""
    inner = _strip_outer_parens(expr)
    if not inner:
        return "unknown"

    or_parts = _split_top_level(inner, "||")
    if len(or_parts) > 1:
        statuses = [_eval_cel_static(part, ref_now) for part in or_parts]
        if "always_true" in statuses:
            return "always_true"
        if all(s in ("always_false", "expired") for s in statuses):
            return "expired" if "expired" in statuses else "always_false"
        return "unknown"

    and_parts = _split_top_level(inner, "&&")
    if len(and_parts) > 1:
        statuses = [_eval_cel_static(part, ref_now) for part in and_parts]
        if "expired" in statuses:
            return "expired"
        if "always_false" in statuses:
            return "always_false"
        if all(s == "always_true" for s in statuses):
            return "always_true"
        return "unknown"

    if inner.startswith("!") and not inner.startswith("!="):
        sub = _eval_cel_static(inner[1:], ref_now)
        if sub == "always_true":
            return "always_false"
        if sub == "always_false":
            return "always_true"
        return "unknown"

    lowered = inner.lower()
    if lowered == "true":
        return "always_true"
    if lowered == "false":
        return "always_false"

    m_num = _TRIVIAL_NUM_EQ_RE.match(inner)
    if m_num:
        left, op, right = m_num.groups()
        is_true = (left == right) if op == "==" else (left != right)
        return "always_true" if is_true else "always_false"

    m_str = _TRIVIAL_STR_EQ_RE.match(inner)
    if m_str:
        _, left, op, right = m_str.groups()
        is_true = (left == right) if op == "==" else (left != right)
        return "always_true" if is_true else "always_false"

    m_ts = _REQUEST_TIME_RE.match(inner)
    if m_ts:
        op, _, raw_iso = m_ts.groups()
        limit = _parse_cel_timestamp(raw_iso)
        if limit is not None and ((op == "<" and ref_now >= limit) or (op == "<=" and ref_now > limit)):
            return "expired"
        return "unknown"

    m_rev = _REQUEST_TIME_REV_RE.match(inner)
    if m_rev:
        _, raw_iso, op = m_rev.groups()
        limit = _parse_cel_timestamp(raw_iso)
        if limit is not None and ((op == ">" and ref_now >= limit) or (op == ">=" and ref_now > limit)):
            return "expired"
        return "unknown"

    return "unknown"


def classify_iam_condition(
    condition: IamCondition | None,
    now: datetime | None = None,
) -> str:
    if condition is None or not condition.expression.strip():
        return "none"

    ref_now = now or datetime.now(timezone.utc)
    outcome = _eval_cel_static(condition.expression, ref_now)
    if outcome == "always_true":
        return "trivial"
    if outcome == "always_false":
        return "inactive"
    if outcome == "expired":
        return "expired"
    return "active"


def _apply_condition_adjustment(
    base_severity: Severity,
    condition: IamCondition | None,
    cond_status: str = "active",
) -> tuple[Severity, bool]:
    if condition is not None and cond_status == "active":
        return base_severity.downgrade(), True
    return base_severity, False


def _condition_suffix(condition: IamCondition | None, cond_status: str = "active") -> str:
    if condition is None or cond_status == "none":
        return ""
    if cond_status == "trivial":
        return " (IAM condition is trivially always true)"
    label = condition.title.strip() or condition.expression.strip()
    if label:
        return f" (scoped by IAM condition '{label}')"
    return " (scoped by IAM condition)"


def _condition_details(condition: IamCondition | None, cond_status: str = "active") -> dict[str, str]:
    if condition is None or cond_status == "none":
        return {}
    details: dict[str, str] = {}
    if cond_status == "trivial":
        details["condition_status"] = "trivial"
    if condition.title:
        details["condition_title"] = condition.title
    if condition.expression:
        details["condition_expression"] = condition.expression
    return details


def _project_flag(policy: IamPolicy) -> str:
    return policy.project if policy.project else "<PROJECT_ID>"


def evaluate_iam_policies(
    policies: list[IamPolicy],
    strict: bool = False,
    warnings: list[ScanWarning] | None = None,
    now: datetime | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    for policy in policies:
        proj = _project_flag(policy)
        owner_principals: set[str] = set()
        grants_by_member: dict[str, list[_MemberGrant]] = {}

        for binding in policy.bindings:
            role = binding.role
            cond = binding.condition
            cond_status = classify_iam_condition(cond, now=now)
            if cond_status in ("expired", "inactive"):
                if warnings is not None and cond is not None:
                    code = "EXPIRED_IAM_CONDITION" if cond_status == "expired" else "INACTIVE_IAM_CONDITION"
                    desc = "expired" if cond_status == "expired" else "always-false"
                    warnings.append(
                        ScanWarning(
                            code=code,
                            source_file=policy.source_file,
                            message=f"Skipped {desc} IAM binding on '{role}' ({cond.title or cond.expression}).",
                        )
                    )
                continue

            effective_cond = cond if cond_status == "active" else None

            for member in binding.members:
                if member in ("allUsers", "allAuthenticatedUsers"):
                    meta = _META_BY_ID["GCP-IAM-001"]
                    sev, is_cond = _apply_condition_adjustment(meta.severity, cond, cond_status)
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            severity=sev,
                            resource_type="iam",
                            resource=f"{member} ({role})",
                            source_file=policy.source_file,
                            cis_ref=meta.cis_ref,
                            conditional=is_cond,
                            reason=(
                                f"Public principal '{member}' is granted '{role}' at project scope"
                                f"{_condition_suffix(cond, cond_status)}."
                            ),
                            remediation=(
                                f"Remove public binding: `gcloud projects remove-iam-policy-binding {proj} "
                                f"--member='{member}' --role='{role}'`."
                            ),
                            details=_condition_details(cond, cond_status),
                        )
                    )
                    continue

                if is_deleted_principal(member):
                    continue

                if is_google_managed_service_agent(member) and not strict:
                    continue

                grants_by_member.setdefault(member, []).append(_MemberGrant(role=role, condition=effective_cond))

                if role == "roles/owner":
                    owner_principals.add(member)

                # GCP-IAM-002: Service account with owner/editor (includes Google-managed agents when strict=True)
                if (is_user_managed_sa(member) or (strict and is_google_managed_service_agent(member))) and role in PRIMITIVE_HIGH_ROLES:
                    meta = _META_BY_ID["GCP-IAM-002"]
                    sev, is_cond = _apply_condition_adjustment(meta.severity, cond, cond_status)
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            severity=sev,
                            resource_type="iam",
                            resource=f"{member} ({role})",
                            source_file=policy.source_file,
                            cis_ref=meta.cis_ref,
                            conditional=is_cond,
                            reason=f"Service account '{member}' holds broad primitive role '{role}'{_condition_suffix(cond, cond_status)}.",
                            remediation=(
                                f"Replace '{role}' with predefined least-privilege roles via "
                                f"`gcloud projects remove-iam-policy-binding {proj} --member='{member}' --role='{role}'`."
                            ),
                            details=_condition_details(cond, cond_status),
                        )
                    )

                # GCP-IAM-003: Default Compute / App Engine SA with owner/editor
                if is_default_workload_sa(member) and role in PRIMITIVE_HIGH_ROLES:
                    meta = _META_BY_ID["GCP-IAM-003"]
                    sev, is_cond = _apply_condition_adjustment(meta.severity, cond, cond_status)
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            severity=sev,
                            resource_type="iam",
                            resource=f"{member} ({role})",
                            source_file=policy.source_file,
                            cis_ref=meta.cis_ref,
                            conditional=is_cond,
                            reason=(
                                f"Default workload service account '{member}' holds primitive '{role}'{_condition_suffix(cond, cond_status)}, "
                                f"granting broad access to every default-SA instance."
                            ),
                            remediation=(
                                f"Create dedicated least-privilege service accounts for workloads and remove '{role}' "
                                f"from '{member}'."
                            ),
                            details=_condition_details(cond, cond_status),
                        )
                    )

                # GCP-IAM-004: Sensitive privilege-escalation roles
                if role in SENSITIVE_PRIVESC_ROLES:
                    meta = _META_BY_ID["GCP-IAM-004"]
                    sev, is_cond = _apply_condition_adjustment(meta.severity, cond, cond_status)
                    if is_cond:
                        rem = (
                            f"Review IAM condition on '{role}' to verify it tightly restricts target resources and roles, "
                            f"or remove the binding: `gcloud projects remove-iam-policy-binding {proj} "
                            f"--member='{member}' --role='{role}'`."
                        )
                    else:
                        rem = (
                            f"Scope '{role}' to specific target service accounts or add an IAM condition: "
                            f"`gcloud projects remove-iam-policy-binding {proj} --member='{member}' --role='{role}'`."
                        )
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            severity=sev,
                            resource_type="iam",
                            resource=f"{member} ({role})",
                            source_file=policy.source_file,
                            cis_ref=meta.cis_ref,
                            conditional=is_cond,
                            reason=(
                                f"Principal '{member}' holds '{role}': "
                                f"{SENSITIVE_PRIVESC_ROLES[role]}{_condition_suffix(cond, cond_status)}."
                            ),
                            remediation=rem,
                            details=_condition_details(cond, cond_status),
                        )
                    )

                # GCP-IAM-006: Personal Gmail/consumer accounts in admin/primitive roles
                if member.lower().startswith("user:") and "@" in member:
                    domain = member.rsplit("@", 1)[-1].lower()
                    if domain in PERSONAL_DOMAINS and (
                        role in PRIMITIVE_HIGH_ROLES or role in SENSITIVE_PRIVESC_ROLES or "admin" in role.lower()
                    ):
                        meta = _META_BY_ID["GCP-IAM-006"]
                        sev, is_cond = _apply_condition_adjustment(meta.severity, cond, cond_status)
                        findings.append(
                            Finding(
                                rule_id=meta.rule_id,
                                title=meta.title,
                                severity=sev,
                                resource_type="iam",
                                resource=f"{member} ({role})",
                                source_file=policy.source_file,
                                cis_ref=meta.cis_ref,
                                conditional=is_cond,
                                reason=(
                                    f"Unmanaged consumer email '{member}' holds privileged role '{role}' "
                                    f"outside a Cloud Identity / Google Workspace organization{_condition_suffix(cond, cond_status)}."
                                ),
                                remediation="Use managed corporate Cloud Identity accounts and remove consumer accounts.",
                                details=_condition_details(cond, cond_status),
                            )
                        )

        # GCP-IAM-005: Per-principal aggregated toxic privilege-escalation role combinations
        for member, grants in grants_by_member.items():
            role_to_cond: dict[str, bool] = {}
            for g in grants:
                # Unconditional grant overrides conditional if the same role appears twice
                if g.role not in role_to_cond:
                    role_to_cond[g.role] = g.condition is not None
                elif g.condition is None:
                    role_to_cond[g.role] = False

            held_roles = set(role_to_cond)
            for combo_name, left_set, right_set in TOXIC_ROLE_COMBINATIONS:
                left_hits = sorted(held_roles & left_set)
                right_hits = sorted(held_roles & right_set)
                if left_hits and right_hits:
                    meta = _META_BY_ID["GCP-IAM-005"]
                    is_cond = all(role_to_cond[r] for r in left_hits + right_hits)
                    sev = meta.severity.downgrade() if is_cond else meta.severity
                    combo_rem = (
                        "Separate duties or verify the existing IAM conditions strictly limit target service accounts "
                        "rather than relying on project-wide bindings."
                        if is_cond
                        else "Separate duties or constrain `roles/iam.serviceAccountUser` using IAM conditions "
                        "on specific service accounts instead of project-wide bindings."
                    )
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            severity=sev,
                            resource_type="iam",
                            resource=member,
                            source_file=policy.source_file,
                            cis_ref=meta.cis_ref,
                            conditional=is_cond,
                            reason=(
                                f"Principal '{member}' combines [{', '.join(left_hits)}] with "
                                f"[{', '.join(right_hits)}] ({combo_name})."
                            ),
                            remediation=combo_rem,
                            details={"left_roles": left_hits, "right_roles": right_hits},
                        )
                    )

        # GCP-IAM-007: Too many project owners (>2)
        if len(owner_principals) > 2:
            meta = _META_BY_ID["GCP-IAM-007"]
            owners_sorted = sorted(owner_principals)
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    severity=meta.severity,
                    resource_type="iam",
                    resource=f"{proj}/roles/owner",
                    source_file=policy.source_file,
                    cis_ref=meta.cis_ref,
                    reason=(
                        f"Project has {len(owners_sorted)} principals with 'roles/owner' "
                        f"(CIS recommends <= 2): {', '.join(owners_sorted)}."
                    ),
                    remediation="Reduce 'roles/owner' assignments to <= 2 break-glass administrators and assign granular roles.",
                    details={"owners": owners_sorted},
                )
            )

    return findings
