# aegis-ci

[![Built with Gemini](https://img.shields.io/badge/Built%20with-Google%20Gemini-4285F4?logo=googlegemini&logoColor=white)](https://deepmind.google/technologies/gemini/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**A fast, single-binary Rust security scanner and GitHub Action built to defend open-source repositories against AI-era threats and rapidly weaponized 1-day CVEs.**

> **Status:** Early development / active implementation. See [PLAN.md](./PLAN.md) for the full architecture and roadmap.
> **Development note:** This project is designed and developed using **Google Gemini**.

---

## Why `aegis-ci`?

AI lowers the cost of attacking open-source repositories in two distinct ways:

1. **AI-Era Repository & Agent Poisoning**
   - **Hidden Unicode & Steganography:** Trojan Source BiDi overrides, invisible zero-width characters, variation-selector payloads, and Unicode Tag blocks (`U+E0000–U+E007F`) smuggled into code, docs, or PRs to hide malicious code or prompt injections from human reviewers.
   - **Prompt Injection & Rules-File Backdoors:** Malicious instructions or unsafe MCP tool definitions hidden inside agent configuration files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/**`, `.windsurfrules`, `.github/copilot-instructions.md`, `.mcp.json`, `.claude/**`).
2. **AI-Accelerated 1-Day CVE Exploitation**
   - Newly disclosed vulnerabilities can be weaponized within hours against unpatched dependencies and CI/CD workflows—even when no new PR is opened.

`aegis-ci` unifies **offline AI-era static checks** and **threat-prioritized CVE auditing** (OSV + CISA KEV + recent-disclosure urgency) in one lightweight static Rust binary that runs locally, in pre-commit hooks, on `pull_request`, and on scheduled daily audits.

---

## Planned v1 Capabilities

| Check | Mode | What It Catches |
| --- | --- | --- |
| **Hidden Unicode & Steganography** | Offline | BiDi overrides, suspicious zero-width/format chars, variation-selector stego, and decoded Unicode Tag-block ASCII payloads. |
| **AI Agent Config & MCP Hygiene** | Offline | Instruction overrides, hidden HTML-comment directives, obfuscated shell/exfiltration commands, and risky MCP entries (`npx -y`, `uvx`, `sh -c`). |
| **Recent & Exploited CVE Audit** | Online (skippable via `--offline`) | Known vulnerabilities across Rust, JS/TS, Python, Go, and GitHub Actions workflows via OSV, enriched with **CISA KEV** (`KEV`) and **`RECENT`** 1-day urgency tags plus earliest fixed versions. |

### Supported Ecosystems & Configs (v1)
- **Rust:** `Cargo.lock`
- **JavaScript / TypeScript:** `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`
- **Python:** `uv.lock`, `poetry.lock`, `requirements.txt`
- **Go:** `go.mod` (with `go.sum` fallback when no sibling `go.mod` is present)
- **GitHub Actions:** `.github/workflows/*.{yml,yaml}` (CVE checks + unpinned mutable tag/branch warnings)

---

## Planned CLI Usage

```bash
aegis-ci scan [PATH] \
  --format text|json|sarif \
  --output aegis-ci.sarif \
  --fail-on high \
  --recent-days 30 \
  --timeout 10 \
  --offline \
  --strict-network
```

### Exit Codes
- `0` — No findings at or above `--fail-on` (default: `high`).
- `1` — One or more findings met or exceeded `--fail-on`.
- `2` — CLI/runtime error, or network failure when `--strict-network` is enabled.

---

## Planned GitHub Actions Usage

### Pull Request Gate (with SARIF upload)

```yaml
name: aegis-ci

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * *" # Daily 1-day CVE / KEV watchdog

permissions:
  contents: read
  security-events: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: adambernier/aegis-ci@v0
        with:
          fail-on: high
          upload-sarif: true
```

---

## Roadmap

See [PLAN.md](./PLAN.md) for the detailed architecture, severity model, v1 implementation milestones, and Phase 2+ roadmap (git diff-only mode, PR/issue metadata scanning, EPSS enrichment, `.aegis.toml` policy files, and build-hook supply-chain checks).
