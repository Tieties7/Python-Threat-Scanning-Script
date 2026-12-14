# Repo Threat Scanner

A zero-dependency static threat and secret scanner for Git repositories.

## Features
- **Secret Detection:** Scans text and config files for AWS keys, GitHub tokens, private keys, Slack webhooks, and hardcoded password/API key assignments.
- **Python AST Analysis:** Detects `eval()`, `exec()`, unsafe `pickle`/`yaml` deserialization, `subprocess` with `shell=True`, weak hashes (`MD5`/`SHA1`), and disabled TLS verification (`verify=False`).
- **CI/CD Ready:** Returns exit code `1` when findings meet or exceed the configured `--fail-on` severity threshold.

## Usage

Run locally against the current repository:
```bash
python3 scanner.py .
```

Output JSON for automated tooling and fail on `MEDIUM` or higher:
```bash
python3 scanner.py . --format json --fail-on MEDIUM > scan-report.json
```

### Suppressing False Positives
Add `# nosec` or `# threat-scanner: ignore` to any line that triggers an intentional false positive:
```python
TEST_API_KEY = "dummy_key_for_unit_tests_only"  # nosec
```

### Optional: Git Pre-Commit Hook
To block commits locally before they leave your machine:
```bash
echo '#!/bin/sh\npython3 scanner.py . --fail-on HIGH' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```
