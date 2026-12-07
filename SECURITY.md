# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on `main` (tracked by the floating `v0` GitHub Action tag):

| Version | Supported |
| ------- | --------- |
| `0.6.x` (latest `0.x`) / `v0` | Yes |
| `< 0.6.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, detector bypasses, or exploitable bugs in `aegis-ci`.

Instead, report vulnerabilities privately via GitHub Security Advisories:

- **Private Vulnerability Reporting:** https://github.com/adambernier/aegis-ci/security/advisories/new

When submitting a report, please include:
- A concise description of the issue and potential impact
- Minimal reproduction steps (e.g., a sample file, workflow YAML, lockfile, or GitHub event JSON payload)
- The `aegis-ci` version (`aegis-ci --version`) and environment (local CLI vs. GitHub Actions)

## Scope

In-scope reports include:
- **GitHub Action & supply-chain issues:** Command injection, untrusted input handling, or binary/checksum verification flaws in `action.yml` or release workflows
- **Parser or runtime vulnerabilities:** Panics, memory exhaustion, or denial-of-service triggered by untrusted PR files, lockfiles, YAML/JSON configs, or event payloads
- **Policy & diff-mode bypasses:** Ways a hostile PR can evade `--policy-from-base`, suppression expiration, or `aegis-ci diff`
- **High-impact detector evasions:** Practical bypasses of `unicode`, `ai_config`, `event`, `workflows`, or `supply_chain` checks

False positives or general feature requests can be opened as regular GitHub issues.

## Response & Disclosure

- **Acknowledgement:** Best-effort initial response within 3 business days.
- **Remediation:** Confirmed issues will be fixed privately and published in a new patch or minor release (with updated checksums and floating `v0` tag).
- **Disclosure:** Coordinated disclosure after a fix is released, with credit to the reporter unless anonymity is preferred.
