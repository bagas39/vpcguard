# Contributing to vpcguard

Thank you for helping improve `vpcguard`.

## Development Setup

Requirements:

- Python 3.10+ (standard library only, zero external runtime dependencies)
- Git

Clone the repository and run the checks locally:

```bash
git clone https://github.com/bagas39/vpcguard.git
cd vpcguard
```

### Run Tests

```bash
# macOS / Linux
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Windows PowerShell
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v
```

### Run CLI Smoke Checks

```bash
PYTHONPATH=src python3 -m vpcguard scan examples/gcsb-lab-firewall.json examples/gcsb-lab-iam.json --strict-schema
PYTHONPATH=src python3 -m vpcguard scan examples/ --ignore-file examples/vpcguard-ignore.json --format sarif
```

## Pull Request Guidelines

1. Keep `vpcguard` free of mandatory third-party runtime dependencies.
2. Add or update unit tests for any new firewall/IAM rule, CEL evaluation case, or parser edge case.
3. Keep changes aligned with the single-project offline VPC firewall and IAM policy audit scope.
4. Keep documentation and comments concise and factual.

## License

`vpcguard` is licensed under the **MIT License** (`LICENSE`). By submitting a contribution, you agree that your contribution will be licensed under the same MIT License.
