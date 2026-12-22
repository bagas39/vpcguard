# vpcguard

Offline security auditor for Google Cloud VPC firewall rules and project IAM policies. Built with Python 3.10+ standard library only (zero external runtime dependencies) for local audits and CI/CD policy gates.

## What It Checks

### VPC Firewall Rules (`GCP-FW-001` .. `GCP-FW-008`)
- Evaluates `INGRESS` rules using official GCP VPC priority resolution (`deny.priority <= allow.priority`), including unions across multiple `DENY` rules covering split CIDRs, targets, or port ranges, and detects `DENY` rules shadowed by single or combined higher-priority `ALLOW` rules (`GCP-FW-008`).
- Handles GCP firewall semantics: empty `ports` on `tcp`/`udp` means `0-65535`, unscoped `INGRESS` rules default to `0.0.0.0/0`, IANA protocol numbers (`6`/`17`) are normalized, port ranges such as `1000-7000` are checked for sensitive database/admin ports, and both IPv4 (`0.0.0.0/1` + `128.0.0.0/1`) and IPv6 (`::/0`, `::/1` + `8000::/1`) ranges are handled.
- Recognizes Google IAP (`35.235.240.0/20`), Google Cloud Health Checks (`130.211.0.0/22`, `35.191.0.0/16`), and pinned single-host allowlists (`/32`, `/128`) to avoid false positives.
- Checks Firewall Rules Logging (`logConfig.enable`) and legacy `default` network usage.

### Project IAM Policies (`GCP-IAM-001` .. `GCP-IAM-007`)
- Flags `allUsers` and `allAuthenticatedUsers` project bindings (`GCP-IAM-001`).
- Skips Google-managed Service Agents by default (audited when `--strict` is set) as well as inactive `deleted:` principals, while auditing Default Compute/App Engine service accounts (`GCP-IAM-003`) and user-managed service accounts (`GCP-IAM-002`).
- Aggregates roles per principal across separate bindings to detect combined privilege-escalation pairs such as `roles/compute.instanceAdmin.v1` + `roles/iam.serviceAccountUser` (`GCP-IAM-005`).
- Downgrades severity by one level and marks `conditional=true` for active IAM CEL `condition` bindings, while rejecting trivial tautologies (`true`, `true || ...`, `1 == 1`) and skipping always-false or expired `request.time` bindings (including reversed timestamp comparisons) with a warning.
- Audits consumer email domains in privileged roles (`GCP-IAM-006`) and >2 project owners (`GCP-IAM-007`).

## Supported Input Formats

- Raw `gcloud compute firewall-rules list --format=json`
- Raw `gcloud projects get-iam-policy <PROJECT_ID> --format=json`
- GCP REST API `{"items": [...]}` and `{"policy": {"bindings": [...]}}`
- `terraform show -json` (`google_compute_firewall`, `google_project_iam_member`, `google_project_iam_binding`, `google_project_iam_policy`)
- Files, directories (auto-detected recursively), or `stdin` (`-`), with UTF-8 / UTF-8 BOM / UTF-16 BOM decoding.

## Quick Start

```bash
# Install locally in editable mode (Python >= 3.10)
pip install -e .

# Or run directly without installation
PYTHONPATH=src python -m vpcguard scan examples/
```

### Real `gcloud` Usage Examples

```bash
# Export configs from GCP and audit locally
gcloud compute firewall-rules list --format=json > firewall.json
gcloud projects get-iam-policy YOUR_PROJECT_ID --format=json > iam.json

vpcguard scan firewall.json iam.json
vpcguard scan firewall.json iam.json --fail-on high --format sarif -o vpcguard.sarif

# Pipe directly from stdin
gcloud compute firewall-rules list --format=json | vpcguard scan - --type firewall
```

### PowerShell (Windows)

```powershell
$env:PYTHONPATH = "src"
python -m vpcguard scan examples/ --ignore-file examples/vpcguard-ignore.json
python -m vpcguard scan examples/ --fail-on high --format markdown
```

## Example Fixtures

The `examples/` directory contains both real `gcloud` captures and synthetic edge-case fixtures:

- `examples/gcsb-lab-firewall.json` and `examples/gcsb-lab-iam.json`: Raw `gcloud` JSON exports from a temporary Google Cloud Skills Boost lab project, containing default VPC rules, custom egress allow/deny rules, and an IAM v3 policy with a CEL condition.
- `examples/firewall-mixed.json`, `examples/iam-policy.json`, and `examples/tfplan-sample.json`: Synthetic fixtures covering split-internet CIDRs (`0.0.0.0/1` + `128.0.0.0/1`), shadowed deny rules, combined privilege-escalation bindings, and `terraform show -json` output.
- `examples/vpcguard-ignore.json`: Sample waiver file with active and expired entries.

```bash
vpcguard scan examples/gcsb-lab-firewall.json examples/gcsb-lab-iam.json --strict-schema
```

## Exit Codes & Waivers

- `0`: Audit completed without exceeding `--fail-on` (or `--fail-on` not set).
- `1`: One or more active (non-waived) findings meet or exceed `--fail-on <low|medium|high|critical>`.
- `2`: Unreadable input, invalid JSON, unrecognized schema, or warnings encountered under `--strict-schema`.

Use `--ignore-file .vpcguard-ignore.json` for documented temporary waivers with `expires_at` (`YYYY-MM-DD`); expired waivers emit an `EXPIRED_WAIVER` warning and no longer suppress findings.

## Scope & Limitations

`vpcguard` is an offline single-project auditor for classic GCP VPC firewall rules and project-level IAM policies. By design, the following areas require external GCP API queries or additional resource exports and fall outside its scope:

- Expanding permissions inside custom IAM roles (`projects/*/roles/*`), Google Workspace groups (`group:*`), or IAM bindings inherited from Folders and the Organization.
- Evaluating Global or Hierarchical Network Firewall Policies that depend on `goto_next` traversal across resource hierarchy levels.
- Graph-based lateral movement analysis across VM inventories via `sourceTags` or `sourceServiceAccounts`.
- Values in `terraform show -json` marked `after_unknown` until apply (`TF_UNKNOWN_VALUE` warnings are emitted instead of guessing defaults).

## Running Tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## License

MIT License. See [LICENSE](LICENSE).
