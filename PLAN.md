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
├── action.yml               # Composite GitHub Action (prebuilt binary + cargo build fallback)
├── src/
│   ├── main.rs              # CLI (`aegis-ci scan <path>`)
│   ├── finding.rs           # Unified Finding, Severity, Urgency, text/JSON/SARIF reporters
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

## 6. v1 Implementation Milestones

1. **Scaffold, Core Model & Reporters:** `Cargo.toml`, `src/finding.rs` (text/JSON/SARIF 2.1.0), `src/walk.rs` (`hidden(false)`, `.git` exclusion, binary/size guard), and `src/main.rs` CLI.
2. **Offline Detectors:** `checks/unicode.rs` (BiDi, zero-width filtering, variation-selector stego, Tag-block decoding) and `checks/ai_config.rs` (prompt injection + MCP hygiene) with benign/adversarial fixtures.
3. **Ecosystem & Workflow Inventory:** Parsers for Cargo, JS (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`), Python (`uv.lock`, `poetry.lock`, `requirements.txt`), Go (`go.mod` primary + `go.sum` fallback), and `.github/workflows/*.{yml,yaml}` with unit tests.
4. **Async CVE & KEV Engine:** Concurrent CISA KEV fetch, chunked OSV `querybatch`, bounded concurrent `/v1/vulns/{id}` hydration, urgency tagging (`KEV`/`RECENT`), fixed-version extraction, and mock-server integration tests.
5. **Composite GitHub Action & Verification:** `action.yml`, end-to-end verification (`cargo test`, `cargo clippy`, self-scan), and release binary workflow.

---

## 7. Phase 2+ Expansion Roadmap

- **Git diff-only mode (`aegis-ci diff <base>..<head>`):** Flag only newly introduced threats/CVEs on PRs.
- **PR/Issue metadata scanning:** Inspect GitHub PR titles, bodies, and comments for prompt injections targeting AI triage/review bots.
- **EPSS enrichment & offline OSV cache (`aegis-ci db update`):** Add FIRST EPSS exploitation probability scoring and local cached advisory bundles for air-gapped CI.
- **Policy configuration (`.aegis.toml`):** Custom severity thresholds, allowlists, and expiring suppression entries.
- **Supply-chain & build-hook checks:** Alert on risky edits to `build.rs`, `postinstall`, `setup.py`, plus optional online package-age checks for slopsquatting.
