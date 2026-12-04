# aegis-ci

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-aegis--ci-blue?logo=github&logoColor=white)](https://github.com/marketplace/actions/aegis-ci)
[![Built with Gemini](https://img.shields.io/badge/Built%20with-Google%20Gemini-4285F4?logo=googlegemini&logoColor=white)](https://deepmind.google/technologies/gemini/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**A fast, single-binary Rust security scanner and GitHub Action built to defend open-source repositories against AI-era threats and rapidly weaponized 1-day CVEs.**

> **Development note:** Designed and developed using **Google Gemini**. See [PLAN.md](./PLAN.md) for the full architecture and roadmap.

---

## Why `aegis-ci`?

AI lowers the cost of attacking open-source repositories in two distinct ways:

1. **AI-Era Repository & Agent Poisoning**
   - **Hidden Unicode & Steganography:** Trojan Source BiDi overrides, mixed-script Cyrillic/Greek homoglyphs, invisible zero-width characters, variation-selector payloads (`U+FE00..=U+FE0F`, `U+E0100..=U+E01EF`), and Unicode Tag blocks (`U+E0000–U+E007F`) smuggled into code, docs, or PRs to hide malicious code or prompt injections from human reviewers.
   - **Prompt Injection & Rules-File Backdoors:** Malicious instructions, hidden HTML-comment directives, zero-click Markdown/HTML image exfiltration beacons, obfuscated shell/exfiltration commands, or unsafe MCP tool definitions inside agent configuration files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, `.cursor/rules/**`, `.windsurfrules`, `.windsurf/rules/**`, `.clinerules`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/agents/**`, `.mcp.json`, `.vscode/mcp.json`, `.claude/**`, `.codex/**`, `.gemini/**`).
2. **AI-Accelerated Supply-Chain & 1-Day CVE Exploitation**
   - Newly disclosed vulnerabilities, malicious packages (`MAL-*`), lockfile registry tampering, and AI-hallucinated ("slopsquatted") dependencies can be weaponized within hours against repositories and CI/CD workflows—even when no new PR is opened.

`aegis-ci` unifies **offline AI-era & supply-chain static checks**, **diff-only package-age slopsquatting detection**, and **threat-prioritized CVE/malware auditing** (OSV + OpenSSF `MAL-*` + CISA KEV + FIRST EPSS + recent-disclosure urgency) in one lightweight static Rust binary that runs locally, in pre-commit hooks, on `pull_request`, and on scheduled daily audits.

---

## Capabilities

| Check | Mode | What It Catches |
| --- | --- | --- |
| **Hidden Unicode & Steganography** | Offline | BiDi overrides (`High`), mixed-script Cyrillic/Greek homoglyphs (`High`), suspicious zero-width/format chars (`Medium`), variation-selector stego (`Critical`), and decoded Unicode Tag-block ASCII payloads (`Critical`). |
| **AI Agent Config & MCP Hygiene** | Offline | Instruction overrides (`Critical`), hidden HTML-comment directives (`Critical`), zero-click Markdown/HTML image data exfiltration (`Critical`), piped/base64 shell & credential exfiltration (`Critical`), risky Claude permission bypasses (`High`), and unsafe MCP definitions (raw shell wrappers, unpinned `npx`/`uvx`/`pnpx`/`bunx`/`pipx` runners, overly broad `/` / `~` / `~/.ssh` mounts, insecure/tunnel URLs, hardcoded secrets) across `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.cursor/`, `.windsurf/`, `.clinerules`, `.claude/`, `.codex/`, `.gemini/`, `.github/agents/`, and `.mcp.json`. |
| **PR & Issue Metadata Guard (`event`)** | Offline | Prompt-injection overrides, hidden HTML/Markdown review-hijack comments, zero-click Markdown image exfiltration, credential/base64 exfiltration, and hidden Unicode payloads across GitHub PR titles/bodies/branch names, issues, reviews, comments, discussions, or `--stdin`. |
| **GitHub Actions Workflow Security** | Offline | Script injection (`${{ github.event.* }}` / `${{ github.head_ref }}` in `run:` or `actions/github-script`, `Critical`), `pull_request_target` PR-head checkouts ("Pwn Request", `Critical`), `permissions: write-all` or high-risk write scopes on untrusted triggers (`High`), and unpinned action refs (`Medium`/`High`). |
| **Supply-Chain & Registry Guard** | Offline + Diff-Only Online | Risky install/build hooks in `package.json`, Rust `build.rs`, and Python `setup.py`; `.vscode/tasks.json` (`"runOn": "folderOpen"`) and `.devcontainer/devcontainer.json` payloads; lockfile tampering (`--extra-index-url` in `requirements*.txt`, unexpected/HTTP `resolved` hosts in `package-lock.json`, insecure `http://`/`git://` sources in `Cargo.toml`/`Cargo.lock`); plus diff-only npm/PyPI/crates.io package-age checks (`< 14 days`, `Medium`) to catch AI slopsquatting before `MAL-*` advisories exist. |
| **Recent & Exploited CVE / Malware Audit** | Online (skippable via `--offline`) | Known vulnerabilities and active supply-chain malware across Rust, JS/TS, Python, Go, and GitHub Actions workflows via OSV (`querybatch` + `/v1/vulns/{id}` hydration), elevating OpenSSF Malicious Packages (`MAL-*` -> **`MALWARE`**, `Critical`), **CISA KEV** (`KEV`, `Critical`), **FIRST EPSS** (`EPSS`, `High+` at `>= 50%` probability), and **`RECENT`** 1-day urgency tags (`High+`) plus earliest fixed versions. |

### Supported Ecosystems & Configs
- **Rust:** `Cargo.toml`, `Cargo.lock`, `build.rs`
- **JavaScript / TypeScript:** `package.json`, `package-lock.json` (v1–v3), `pnpm-lock.yaml` (v6 & v9), `yarn.lock` (v1 & Berry v2+)
- **Python:** `uv.lock`, `poetry.lock`, `requirements*.txt`, `setup.py`
- **Go:** `go.mod` (primary, including `replace` directives; `go.sum` fallback when no sibling `go.mod` is present)
- **IDE / DevContainers:** `.vscode/tasks.json`, `.devcontainer/devcontainer.json` (JSONC supported)
- **GitHub Actions:** `.github/workflows/*.{yml,yaml}` (OSV lookup + script injection, `pull_request_target` checkouts, dangerous permissions, and unpinned mutable tag `Medium` / floating branch `High` warnings)

---

## Quick Start (Local CLI & `pre-commit`)

Install via Cargo (requires Rust 1.85+ / 2024 edition) or build from source:

```bash
# Install from source via Cargo
cargo install --git https://github.com/adambernier/aegis-ci

# Or build locally
cargo build --release
./target/release/aegis-ci scan /path/to/repo
```

### `pre-commit` Hook

Add `aegis-ci` to `.pre-commit-config.yaml` to block newly staged Unicode steganography, homoglyphs, prompt injections, workflow script injections, lockfile tampering, and risky build hooks locally:

```yaml
repos:
  - repo: https://github.com/adambernier/aegis-ci
    rev: v0.5.0
    hooks:
      - id: aegis-ci-diff # Fast offline staged diff (use aegis-ci-diff-online for OSV/KEV/EPSS)
```

### CLI Options

```bash
aegis-ci scan [PATH] \
  --format text|json|sarif \
  --output aegis-ci.sarif \
  --summary-file "$GITHUB_STEP_SUMMARY" \
  --fail-on high \
  --recent-days 30 \
  --epss-threshold 0.50 \
  --timeout 10 \
  --offline \
  --strict-network \
  --exclude tests/fixtures \
  --config .aegis.toml \
  --no-config \
  --no-suppressions \
  --show-suppressed

# Scan only newly introduced threats and newly added dependencies in a git diff
aegis-ci diff origin/main...HEAD --policy-from-base --new-package-days 14
aegis-ci diff --staged                     # pre-commit hook mode
aegis-ci diff                              # working tree + untracked files vs HEAD

# Scan GitHub PR/issue/comment metadata (defaults to $GITHUB_EVENT_PATH) or stdin
aegis-ci event --event-json "$GITHUB_EVENT_PATH" --event-name pull_request
echo "PR body text" | aegis-ci event --stdin --label "pr#42/body"
```

### Policy Configuration (`.aegis.toml`)

If `.aegis.toml` exists in the scanned directory (or is passed via `--config`), `aegis-ci` automatically applies its settings—with explicit CLI flags taking precedence:

```toml
version = 1

[scan]
fail_on = "high"
recent_days = 30
epss_threshold = 0.50
new_package_days = 14
exclude = ["tests/fixtures/adversarial"]

[rules]
"actions/unpinned-tag" = "low"
"unicode/zero-width" = "off"

[[suppress]]
id = "CVE-2025-12345"          # matches rule_id or CVE/GHSA/RUSTSEC/OSV alias
package = "openssl-sys"
ecosystem = "crates.io"
reason = "Only affects TLS server mode; this CLI is client-only"
expires = "2027-02-01"         # YYYY-MM-DD (UTC); expired entries resurface + warn
```

Suppressed findings are excluded from exit-code gating, remain auditable in JSON (`suppressed`) and SARIF 2.1.0 (`suppressions`), and trigger warnings when expired or when suppressing an active `MALWARE` or CISA `KEV` finding.

### Exit Codes
- `0` — No findings at or above `--fail-on` (default: `high`).
- `1` — One or more findings met or exceeded `--fail-on`.
- `2` — CLI/runtime error, or network failure when `--strict-network` is enabled.

---

## GitHub Actions Usage

`action.yml` is a fast **composite action** that downloads the matching prebuilt static release binary (verifying its SHA-256 checksum, and falling back to `cargo build --release` when `version: source` or pre-release), appends a Markdown findings table to `$GITHUB_STEP_SUMMARY` (`step-summary: true`, so fork PRs see findings even without `security-events: write`), and uploads SARIF before enforcing the exit code so findings always appear in the GitHub Security tab.

By default (`scan-mode: auto`, `scan-event: auto`, `scan-repo: auto`):
- On **`pull_request`**: runs **diff-only mode** (`aegis-ci diff --policy-from-base`) with zero legacy backlog noise **and** scans the PR title, body, and branch name for prompt injections / hidden Unicode.
- On **`push` / `schedule`**: runs a full-repo `aegis-ci scan` to catch brand-new 1-day CVEs and CISA KEVs.
- On **`issues` / `issue_comment` / `discussion`**: scans untrusted metadata automatically without needing `actions/checkout`.
- When `fail-on`, `recent-days`, `epss-threshold`, `new-package-days`, or `timeout` inputs are omitted, `action.yml` defers to `.aegis.toml` (falling back to built-in defaults).

### Pull Request Gate + Daily 1-Day CVE Watchdog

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
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0 # Recommended so PR diff mode has full merge-base history
      - uses: adambernier/aegis-ci@v0.5.0
        with:
          # Skip SARIF upload on public fork PRs where security-events: write is unavailable
          upload-sarif: ${{ github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository }}
```

### Issue & Comment Prompt-Injection Guard (No Checkout Required)

```yaml
name: aegis-ci-events

on:
  issues:
    types: [opened, edited]
  issue_comment:
    types: [created, edited]

permissions:
  contents: read

jobs:
  guard-metadata:
    runs-on: ubuntu-latest
    steps:
      - uses: adambernier/aegis-ci@v0.5.0
        with:
          upload-sarif: false
```

---

## Roadmap

See [PLAN.md](./PLAN.md) for the full architecture and v0.6 roadmap (inline GitHub workflow annotations, `aegis-ci init`/`baseline`/`rules`, `cargo-binstall` & OIDC `crates.io` publishing, expanded lockfile/Dockerfile coverage, and offline OSV advisory bundles).
