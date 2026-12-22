# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories:

- <https://github.com/bagas39/vpcguard/security/advisories/new>

Do **not** open public GitHub issues for unpatched vulnerabilities. Include reproduction steps, the affected version, and potential impact. Maintainers aim to acknowledge reports within 72 hours.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Security Model & Boundaries

- **Offline and read-only:** `vpcguard` inspects local JSON files, directories, or `stdin` and makes zero network requests or telemetry calls.
- **No credential handling:** It never reads, stores, or transmits GCP credentials, API keys, or service account private keys.
- **Untrusted input safety:** Firewall exports, IAM policies, Terraform plan JSON, and waiver files are parsed strictly as data using Python standard library modules (`json`, `ipaddress`). `vpcguard` never executes shell commands or dynamically evaluates CEL expressions.
- **Explicit scope boundaries:** Because it runs offline against single-project exports, it does not query GCP APIs to expand custom IAM role permissions, Google Workspace groups, or Organization/Folder hierarchies.
