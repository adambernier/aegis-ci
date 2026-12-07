# `aegis-ci` — Plan & Architecture

`aegis-ci` is a fast, single-binary Rust security scanner and GitHub Action designed to help open-source projects defend against **AI-enabled attacks and intrusions**—covering both hostile incoming changes (PRs/commits/configs) and rapidly weaponized **recent CVEs (1-days)**.

---

## 1. Threat Model & Why `aegis-ci` Exists

AI changes attacker economics against open-source repositories in two main ways:

1. **AI-Era Repository & Agent Poisoning**
   - **Hidden Unicode / Steganography:** Trojan Source BiDi overrides, zero-width/format characters, and Unicode Tag blocks (`U+E0000–U+E007F`) smuggled into source files, docs, or PRs to hide malicious code or prompt injections from human reviewers.
   - **Prompt Injection & Rules-File Backdoors:** Malicious instructions or risky tool definitions embedded in agent config files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.github/copilot-instructions.md`, `.mcp.json`, `.claude/`) to hijack maintainers' coding agents or AI PR reviewers.
2. **AI-Accelerated 1-Day CVE Exploitation**
   - Autonomous exploit agents can turn newly published CVEs into working exploits within hours, targeting unpatched application dependencies, CI/CD GitHub Actions, and MCP tooling even when no new PR is opened.

### Positioning vs. Existing GitHub Actions
Existing tools are fragmented across point solutions (`unicode-safety-check`, `mcp-scan-action`, `aisecscan`, `osv-scanner-action`, `trivy-action`, plus DIY CISA KEV / EPSS scripts). `aegis-ci` unifies **AI-era static repo threats** and **threat-prioritized CVE auditing** in one lightweight static Rust binary that works locally, in pre-commit hooks, on `pull_request`, and on scheduled daily audits.

---

## 2. v1 Scope (Smallest High-Signal Footprint)

Start as a single Rust binary crate (easy to split into a Cargo workspace later if needed) with **three focused detectors**:

1. **Hidden Unicode & Steganography (`checks/unicode.rs`)** — *100% offline*
   - Detects BiDi control characters (`U+202A..=U+202E`, `U+2066..=U+2069`), suspicious zero-width/format characters, variation-selector steganography (`U+E0100..=U+E01EF`), and Unicode Tag blocks (`U+E0000..=U+E007F`).
   - Reduces false positives by ignoring leading UTF-8 BOMs (`U+FEFF` at byte 0) and emoji ZWJ sequences (`U+200D`), while skipping binary files and files above a safe size cap.
   - Decodes hidden Unicode Tag-block ASCII payloads directly into the finding output so maintainers can inspect what was smuggled.
2. **AI Agent Config & Prompt-Injection Hygiene (`checks/ai_config.rs`)** — *100% offline*
   - Scans `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.cursor/rules/**`, `.windsurfrules`, `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.mcp.json`, `.vscode/mcp.json`, and `.claude/**`.
   - Flags high-confidence instruction-override patterns, directives hidden in HTML comments (`<!-- ... -->`), obfuscated/piped shell or exfiltration directives (`curl | sh`, base64-decoded execution), and unsafe MCP definitions (e.g., unpinned `npx -y` / `uvx` or `sh -c` / `bash -c` wrappers).
3. **Recent & Actively Exploited CVE Auditing (`checks/cve.rs`)** — *async online by default, skippable via `--offline`*
   - Extracts exact package versions across major ecosystems and GitHub Actions workflows:
     - **Rust:** `Cargo.lock`
     - **JavaScript / TypeScript:** `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`
     - **Python:** `uv.lock`, `poetry.lock`, `requirements.txt`
     - **Go:** `go.mod` (primary, covering direct + `// indirect` resolved modules without `go.sum` historical false positives; `go.sum` fallback only when no sibling `go.mod` exists)
     - **CI/CD:** `.github/workflows/*.{yml,yaml}` (`uses:` action references + unpinned mutable tag/branch warnings)
   - Two-phase OSV lookup:
     1. Deduplicates `(ecosystem, name, version)` tuples and queries [`api.osv.dev/v1/querybatch`](https://osv.dev/) in chunks (up to 1,000 queries/batch).
     2. Hydrates unique matched vulnerability IDs via bounded concurrent `GET /v1/vulns/{id}` requests to fetch `aliases` (`CVE-*`), `published` date, severity, and earliest `fixed` versions.
   - Cross-references matched CVE aliases against the **CISA KEV** catalog and advisory publish date, surfacing **Urgency Tags** (`KEV`, `RECENT` within `--recent-days` / default 30 days) along with earliest `fixed` versions when available.

### Severity Model & Default Policy

Default threshold is `--fail-on high`:
- **Critical:** CISA KEV matches, decoded Unicode Tag-block payloads, active prompt-injection / exfiltration payloads (`curl | sh`, hidden instruction overrides).
- **High:** Trojan Source BiDi overrides, high/critical CVEs (including recent 1-days), unsafe MCP execution wrappers (`npx -y`, `uvx`, `sh -c`), floating branch-pinned GitHub Actions (`@main`, `@master`, `@HEAD`).
- **Medium:** Mutable tag-pinned GitHub Actions (`@v4`), suspicious isolated zero-width characters, medium-severity CVEs.
- **Low:** Low-severity CVEs and minor hygiene warnings.

---

## 3. Project Layout

```text
aegis-ci/
├── Cargo.toml
├── README.md
├── PLAN.md
├── .aegis.toml              # Repo policy configuration & expiring suppressions
├── action.yml               # Composite GitHub Action (prebuilt binary + cargo build fallback)
├── src/
│   ├── main.rs              # CLI (`aegis-ci scan <path>`)
│   ├── finding.rs           # Unified Finding, Severity, Urgency, text/JSON/SARIF reporters
│   ├── git_diff.rs          # Git diff range resolution, multiset finding diff, semantic component diff
│   ├── policy.rs            # `.aegis.toml` schema, rule overrides, and expiring suppressions
│   ├── walk.rs              # .gitignore-aware repo walker (`ignore`, hidden(false), skips .git & binaries)
│   ├── inventory/
│   │   ├── mod.rs           # Normalized Component { ecosystem, name, version, file, line }
│   │   ├── cargo.rs         # Cargo.lock
│   │   ├── js.rs            # package-lock.json, pnpm-lock.yaml, yarn.lock
│   │   ├── python.rs        # uv.lock, poetry.lock, requirements.txt
│   │   ├── go.rs            # go.mod (primary), go.sum (fallback)
│   │   └── workflows.rs     # .github/workflows/*.{yml,yaml}
│   └── checks/
│       ├── mod.rs
│       ├── unicode.rs
│       ├── ai_config.rs
│       ├── event.rs         # GitHub PR/issue/comment metadata & stdin scanner
│       ├── supply_chain.rs  # Build hooks (package.json, build.rs, setup.py) & repo-open IDE/devcontainer RCE
│       └── cve.rs
└── tests/
    └── fixtures/            # Benign & adversarial unit/integration test fixtures
```

---

## 4. Runtime, Async Concurrency & Resilience

- **Async runtime:** `tokio` (slim feature set: `rt-multi-thread`, `macros`, `time`) + `reqwest` (`json`, `rustls-tls` to avoid system OpenSSL dependencies).
- **Non-blocking execution:** Local static checks (`unicode`, `ai_config`, lockfile extraction) run concurrently alongside the CISA KEV fetch; OSV `querybatch` requests and bounded concurrent `/v1/vulns/{id}` hydration requests execute with per-request timeouts (default `10s`, configurable via `--timeout`).
- **Graceful degradation:** If `api.osv.dev` or `cisa.gov` times out or returns `5xx`, `aegis-ci` logs a clear non-fatal warning to `stderr` (failing with exit code `2` only if `--strict-network` is passed) and still reports all completed local and advisory findings.

---

## 5. CLI & GitHub Action Interface

### CLI
```bash
aegis-ci scan [PATH] \
  --format text|json|sarif \
  --output <FILE> \
  --fail-on critical|high|medium|low \
  --recent-days 30 \
  --timeout 10 \
  --offline \
  --strict-network \
  --exclude <PATH_PREFIX>
```

- `--output` (`-o`): Writes the formatted report (`text`, `json`, or `sarif`) to a file path instead of `stdout`, keeping diagnostics and warnings on `stderr`.
- `--fail-on`: Defaults to `high`.
- **Exit Codes:** `0` = pass (no findings at or above `--fail-on`), `1` = policy violation (findings >= `--fail-on`), `2` = CLI/runtime error or network failure under `--strict-network`.

### GitHub Action (`action.yml`)
Implemented as a **composite action** so it stays fast and cross-platform (Linux/macOS):
- Downloads the prebuilt static release binary for the runner OS/arch (falling back to a local `cargo build --release` when testing pre-release branches or running without a published release).
- Captures `aegis-ci`’s exit code, optionally uploads SARIF via `github/codeql-action/upload-sarif` when `upload-sarif: true`, and then exits with `aegis-ci`’s original status code so findings always appear in the GitHub Security tab even when a PR check fails.

### GitHub Actions Modes
1. **Pull Request Gate (`on: pull_request`):** Runs all static AI-threat checks + CVE checks and uploads SARIF to the GitHub Security tab.
2. **Scheduled Watchdog (`on: schedule` + `push` to `main`):** Daily scan catching brand-new CVEs (especially KEV / recent 1-days) affecting already-merged code and workflows.

---

## 6. v1 Implementation Milestones *(Shipped in `v0.1.3`)*

- [x] **Scaffold, Core Model & Reporters:** `Cargo.toml`, `src/finding.rs` (text/JSON/SARIF 2.1.0), `src/walk.rs` (`hidden(false)`, `.git` exclusion, binary/size guard, `--exclude`), and `src/main.rs` CLI.
- [x] **Offline Detectors:** `checks/unicode.rs` (BiDi, zero-width filtering, variation-selector stego, Tag-block decoding) and `checks/ai_config.rs` (prompt injection + MCP hygiene + Claude settings) with benign/adversarial fixtures.
- [x] **Ecosystem & Workflow Inventory:** Parsers for Cargo, JS (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`), Python (`uv.lock`, `poetry.lock`, `requirements*.txt`), Go (`go.mod` primary + `go.sum` fallback), and `.github/workflows/*.{yml,yaml}` with unit tests.
- [x] **Async CVE & KEV Engine:** Concurrent CISA KEV fetch, chunked OSV `querybatch`, bounded concurrent `/v1/vulns/{id}` hydration, mirror-advisory deduplication, semver-aware non-downgrading upgrade selection, informational/unmaintained `Low` rating, urgency tagging (`KEV`/`RECENT`), and mock-server integration tests.
- [x] **Composite GitHub Action & Verification:** `action.yml`, CI & cross-platform release workflows (`.github/workflows/ci.yml`, `release.yml`), dogfood self-scan, and release binary publishing.

---

## 7. v0.2 Roadmap (Prioritized by Leverage)

Ordered to remove day-1 adoption friction on existing repositories first, then expand uniquely AI-era and threat-prioritized coverage:

1. **[x] Policy Configuration (`.aegis.toml`) with Expiring Suppressions** *(Tier 1 — Adoption Unlock — Implemented)*
   - Declarative repo policy supporting `exclude` path prefixes, default `fail_on` / `recent_days` / `timeout` / `offline` / `strict_network`, per-rule severity overrides (`low`/`medium`/`high`/`critical`/`off`), and **expiring suppressions** (`id` matching `rule_id` and CVE/OSV aliases, `path`, `package`, `ecosystem`, `reason`, `expires = "YYYY-MM-DD"`), with SARIF 2.1.0 `suppressions`, KEV suppression warnings, and expired-entry resurfacing.
2. **[x] Git Diff-Only Mode (`aegis-ci diff <base>..<head>`)** *(Tier 1 — PR UX Unlock — Implemented)*
   - Flags only **newly introduced** Unicode payloads, AI-config injections, unpinned actions (per-file multiset diff), and **newly added/upgraded** vulnerable dependencies (semantic component set-diff) across `base...head`, `base..head`, `--staged`, and working tree—with `--policy-from-base` anti-tampering support and automatic PR diff mode (`scan-mode: auto`) + shallow-clone handling in `action.yml`.
3. **[x] PR & Issue Metadata Scanning (`aegis-ci event`)** *(Tier 1 — Unique AI-Era Defense — Implemented)*
   - Scans GitHub PR titles/bodies/branch names, issues, reviews, comments, and discussions (via `$GITHUB_EVENT_PATH`, `--event-json`, or `--stdin`) using `unicode` and prose-calibrated `event/*` prompt-injection & hidden HTML/Markdown comment detectors, wired automatically into `action.yml` (`scan-event: auto`, `scan-repo: auto`) with step-summary reporting.
4. **[x] OSV `MAL-*` Malware Advisory Elevation** *(Implemented — Supply-Chain Malware)*
   - Elevates OpenSSF Malicious Packages advisories (`MAL-*` in OSV, which often lack CVSS scores or `CVE-*` aliases) to **`Critical`** severity with an explicit **`MALWARE`** urgency tag, top-priority sorting, malware-specific title/remediation ("remove immediately and rotate credentials"), and warning on suppression.
5. **[x] GitHub Actions Script Injection & `pull_request_target` ("Pwn Request") Checks** *(Implemented — Offline CI/CD Intrusion Defense)*
   - Extends `.github/workflows/*.{yml,yaml}` static analysis (`CheckKind::Workflow`) to catch untrusted `${{ github.event.* }}` / `${{ github.head_ref }}` interpolation inside `run:` and `actions/github-script` (`Critical`), dangerous `pull_request_target` checkouts of untrusted PR heads (`Critical`), and `permissions: write-all` or high-risk write scopes on `pull_request_target` / `issue_comment` workflows (`High`).
6. **[x] Diff-Aware Build-Hook & Repo-Open RCE Checks** *(Implemented — Offline Supply-Chain Defense)*
   - Flags risky lifecycle/build hooks in `package.json` (`preinstall`/`install`/`postinstall`/`prepare`), Rust `build.rs`, Python `setup.py`, `.vscode/tasks.json` (`"runOn": "folderOpen"` with JSONC support), and `.devcontainer/devcontainer.json` (`initializeCommand`/`postCreateCommand`/etc.) across both `scan` and diff-only PR checks (`diff`).
7. **[x] FIRST EPSS Enrichment** *(Implemented — Threat-Prioritization Depth)*
   - Batch-queries `api.first.org/data/v1/epss` only when OSV matches `CVE-*` IDs (0 overhead on clean repos), surfaces `[EPSS]` urgency (`MALWARE > KEV > EPSS > RECENT`), elevates high-EPSS CVEs (`>= --epss-threshold` / `.aegis.toml` `scan.epss_threshold`, default `0.50`) to at least `High`, records `epss` + `epss_percentile` in JSON/SARIF `details`, and degrades gracefully on network errors.

### Phase 3+ / Deferred
- **Offline OSV Cache (`aegis-ci db update`):** Local cached advisory bundles for air-gapped CI environments (deferred separately from EPSS until needed).

---

## 8. v0.5 Roadmap (Expanded AI-Era & Supply-Chain Defense)

1. **[x] Expanded AI-Era Defense** *(Implemented — 100% Offline)*
   - **Zero-Click Markdown Image/Link Exfiltration (`ai-config/markdown-exfiltration`, `event/markdown-exfiltration` — `Critical`):** Detects Markdown `![...](https://...)` and HTML `<img src="https://...">` exfiltration beacons carrying template placeholders (`${...}`, `{{...}}`, `<SECRET>`, `<TOKEN>`, `<ENV>`, etc.) or secret-bearing query params across committed AI configs and PR/issue metadata, while ignoring standard badges and screenshots.
   - **Newer Coding-Agent Configs & Overly Broad MCP Mounts (`ai-config/mcp-overbroad-mount` — `High`):** Expands `is_ai_config_path` to `.codex/**`, `.gemini/**`, `.github/agents/**`, `.windsurf/rules/**`, `.clinerules`, `.clinerules/**`, and `SKILL.md`; flags MCP server arguments mounting `/`, `~`/`$HOME`, `/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, or `~/.kube` while allowing project-scoped mounts (`.`, `./src`, `${workspaceFolder}`).
   - **Mixed-Script Unicode Homoglyphs (`unicode/mixed-script-homoglyph` — `High`):** Detects ASCII Latin letters mixed with Cyrillic/Greek lookalike characters within the same identifier token or URL hostname (catching Trojan Source identifier spoofing and homoglyph domains without flagging pure Cyrillic/Greek text or math symbols like `α_1`).
2. **[x] Lockfile Registry Tampering & Diff-Only AI Slopsquatting** *(Implemented)*
   - **Offline (`supply-chain/python-extra-index-url`, `supply-chain/lockfile-unexpected-registry`, `supply-chain/cargo-insecure-source`):** Flags `--extra-index-url` and plaintext `http://` index URLs in `requirements*.txt` (dependency confusion / MITM), unexpected non-registry or plaintext `http://` `resolved` URLs in `package-lock.json`, and insecure `http://`/`git://` dependency sources in `Cargo.toml`/`Cargo.lock`.
   - **Online diff-only (`supply-chain/new-package-age` — `Medium`):** Concurrently queries npm, PyPI, and crates.io metadata for newly added package names in `aegis-ci diff` (ignoring version upgrades of pre-existing packages and silently skipping 404 private packages) to warn on brand-new packages (`< --new-package-days` / `scan.new_package_days`, default `14` days, `0` disables) before `MAL-*` advisories exist.

---

## 9. v0.6 Roadmap (Adoption, Developer UX & Broader Ecosystem Coverage)

Ordered by leverage for real-world adoption, zero-friction onboarding, and expanded polyglot coverage:

1. **Zero-Friction Adoption & Inline PR UX**
   - **[x] GitHub Workflow Annotations (`--format github` / `--github-annotations` / `action.yml`):** Emits native `::error file=...,line=...::` / `::warning ...::` / `::notice ...::` annotations directly on PR diff lines (enabled by default via `annotations: true` in `action.yml`, working even on public fork PRs where `security-events: write` is unavailable).
   - **[x] `aegis-ci baseline`:** Generates deduplicated, expiring `[[suppress]]` entries (`--expires-days 90` default, `--write` to create/append `.aegis.toml`) for pre-existing findings with `MALWARE`/`KEV` warnings so mature repositories can adopt full `aegis-ci scan` on day 1.
   - **[x] `aegis-ci rules`:** Prints a built-in reference table (or `--format json`, filterable by `--category` and `--mode`) of every rule ID, default severity, category, and mode (`offline` / `online`).
   - **[ ] `aegis-ci init`:** Scaffold a tailored `.github/workflows/aegis-ci.yml`, starter `.aegis.toml`, and optional `.pre-commit-config.yaml` hook snippet in one command.
2. **Release, Trust & Multi-Channel Distribution** *(see [docs/DISTRIBUTION.md](./docs/DISTRIBUTION.md))*
   - **[x] Trust & Provenance Hardening:** Visual trust-boundary diagram & security/privacy model in `README.md`, SHA-pinned version resolution in `action.yml` (reads pinned commit's `Cargo.toml` instead of drifting to `latest`), SLSA build provenance attestations (`actions/attest-build-provenance`) in `release.yml`, and automatic `gh attestation verify` (`verify-attestation: auto`).
   - **[x] `crates.io` + `cargo-binstall` + OIDC Trusted Publishing:** Added `[package.metadata.binstall]` to `Cargo.toml`, wired automated OIDC `crates-io` publishing (`id-token: write` + `rust-lang/crates-io-auth-action`) into `.github/workflows/release.yml`, and published `aegis-ci` to `crates.io` with Trusted Publishing enabled.
   - **[x] Multi-Arch `ghcr.io` Container Image (`ghcr.io/adambernier/aegis-ci`):** Added multi-stage `Dockerfile` (static `musl` binary on minimal `alpine:3.21` with `git`, `ca-certificates`, `safe.directory '*'`, and non-root `aegis` user) and native `linux/amd64` + `linux/arm64` build, manifest merge, and SLSA OCI attestation jobs in `.github/workflows/release.yml`—unlocking GitLab CI, CircleCI, Bitbucket Pipelines, Jenkins, Dagger, and local Docker.
   - **[x] Homebrew Tap (`brew install adambernier/tap/aegis-ci`):** Added automated `homebrew` formula-update job (`Formula/aegis-ci.rb` for macOS/Linux x64+ARM64 with SHA-256 verification) to `.github/workflows/release.yml` and setup docs in `RELEASING.md`.
   - **[x] AI Coding Agent Lifecycle Hooks (`aegis-ci hook claude|gemini|cursor`):** Added 100% offline, anti-tampering native hook engine (`src/hook.rs`, `tests/hook.rs`) supporting `SessionStart`, `PreToolUse`/`BeforeTool`/`beforeShellExecution`/`beforeReadFile` (`exit 2` hard-block or `--warn-only`), `PostToolUse`/`AfterTool`/`afterMCPExecution`, and `UserPromptSubmit`, plus copy-paste global config recipes in [docs/AGENT_HOOKS.md](./docs/AGENT_HOOKS.md).
3. **False-Positive Hardening & Polyglot Supply-Chain Depth**
   - **[x] Extended Lockfile Tampering:** Extended `supply-chain/lockfile-unexpected-registry` from `package-lock.json` to `pnpm-lock.yaml`, `yarn.lock` (v1 & Berry), `uv.lock`, and `poetry.lock`.
   - **[x] `Dockerfile` Supply-Chain Checks:** Added `supply-chain/dockerfile-shell-exec`, `supply-chain/dockerfile-insecure-add`, `supply-chain/dockerfile-unpinned-latest`, and `supply-chain/dockerfile-hardcoded-secret` across `Dockerfile*` and `Containerfile*`.
   - **[ ] Additional Ecosystem Parsers & Calibration Corpus:** Add OSV lockfile parsers for `Gemfile.lock` (Ruby) and `composer.lock` (PHP) and benchmark scan latency and false-positive rate across popular open-source repositories.
4. **Air-Gapped / Offline OSV Cache (`aegis-ci db update`)**
   - Local cached advisory bundles for restricted/air-gapped CI networks without outbound internet access to OSV/KEV/EPSS.
