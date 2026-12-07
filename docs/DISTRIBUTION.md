# `aegis-ci` Beyond GitHub Actions — Distribution & Ecosystem Strategy

Because `aegis-ci` is a fast, self-contained Rust binary with `scan`, `diff`, `event --stdin`, and SARIF 2.1.0 / JSON output—and zero GitHub-specific coupling in the core scanner—it can defend repositories across developer machines, AI coding agents, editors, and other CI/CD platforms.

---

## Distribution Opportunities (Ranked by Impact vs. Effort)

### 1. Zero-Friction Binary & Container Distribution *(Foundation)*
Removes the Rust 1.85+ toolchain prerequisite for non-Rust teams and unlocks every other CI/CD platform:
- **OCI Container Image (`ghcr.io/adambernier/aegis-ci`):** Multi-arch (`linux/amd64` + `linux/arm64`) minimal Alpine image bundling the static `musl` binary + `git` (so `scan`, `diff`, and `event` all work) + SLSA provenance attestation. Unlocks GitLab CI, CircleCI, Bitbucket Pipelines, Jenkins, Dagger, and Kubernetes cron jobs in one line.
- **Homebrew Tap (`brew install adambernier/tap/aegis-ci`):** Auto-updated on every `v*.*.*` release using the existing macOS/Linux x64+ARM64 tarballs and SHA-256 digests.
- **`crates.io` + `cargo-binstall`:** Reserves the `aegis-ci` crate name, automates future releases via **OIDC Trusted Publishing** (zero stored tokens), and adds `[package.metadata.binstall]` for instant prebuilt installs.
- **Windows Release Binary (`x86_64-pc-windows-msvc`):** Expands coverage to Windows developer machines and VS Code users (and later `winget` / `scoop`).

### 2. AI Coding Agent Hooks & Guardrails *(Highest Differentiation)*
CI catches threats *after* a developer clones a repo or opens a PR—often after a local coding agent has already ingested a poisoned `AGENTS.md`, `SKILL.md`, `.mcp.json`, or GitHub issue.
- **Agent lifecycle hooks (Claude Code, Gemini CLI, Cursor, Codex):** Drop-in `SessionStart` / `PreToolUse` hook recipes that run `aegis-ci scan --offline .` before an agent trusts an unfamiliar repo, or pipe external PR/issue/web text through `aegis-ci event --stdin` as a deterministic pre-filter.
- **Agent skill / plugin or thin MCP wrapper:** Exposes deterministic `scan_repo` / `scan_text` checks to MCP-compatible agents without relying on an LLM to detect prompt injection.

### 3. Other Git Forges & CI Catalogs *(Low Effort, New Audiences)*
- **GitLab CI/CD Catalog Component:** Wraps `ghcr.io/adambernier/aegis-ci`, integrates with GitLab security/SAST reports, and (longer-term) adds `.gitlab-ci.yml` static workflow security checks.
- **Forgejo / Gitea / Codeberg Actions:** Runner syntax is already largely compatible with `action.yml`; self-hosted OSS communities strongly favor zero-telemetry, offline-capable Rust scanners.
- **CircleCI Orb / Buildkite Plugin / Azure Pipelines:** Thin wrappers around the static binary or `ghcr.io` container image.
- **JS/TS Git Hooks (`husky` / `lefthook`):** Ready-to-copy snippets alongside `.pre-commit-hooks.yaml` for teams that don't use Python's `pre-commit`.

### 4. Local IDE & Editor Integration
- **VS Code / Cursor / Zed extension:** Runs `aegis-ci scan --offline` on workspace open and renders inline diagnostics from SARIF/JSON—catching hidden BiDi/Tag-block Unicode, poisoned `.mcp.json`/`AGENTS.md`, and `.vscode/tasks.json` `folderOpen` RCE at the exact moment an untrusted repo is opened.

### 5. Org-Scale Deployment *(Enterprise / Maintainer Scale)*
- **Git `pre-receive` server-side hook:** Blocks Trojan Source, Unicode steganography, and malicious agent configs at `git push` time on GitHub Enterprise Server or self-hosted Git.
- **GitHub App (or self-hosted webhook service):** Scans PR diffs, issues, comments, and daily CVEs across an entire organization without adding a workflow file to every repository.

---

## Deep Dive: Phase 1 Distribution (`ghcr.io` + Homebrew Tap + `crates.io`)

All three integrate directly into `.github/workflows/release.yml` so cutting a single `vX.Y.Z` tag publishes GitHub Releases, GitHub Marketplace, `ghcr.io`, Homebrew, and `crates.io` in lockstep.

### A. `ghcr.io` Multi-Arch Container Image (`ghcr.io/adambernier/aegis-ci`)
- **Base image choice:** Build static `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` binaries (`rustls-tls` avoids OpenSSL cross-compile issues) and package them into a minimal **`alpine:3.21`** image with `git` + `ca-certificates` and a non-root user (`~18 MB` total).
  - *Why Alpine + `git` instead of `scratch`?* `aegis-ci diff` invokes read-only `git`; including `git` guarantees `scan`, `diff`, and `event` all work out of the box in GitLab CI, CircleCI, Bitbucket, and local Docker runs.
- **Tags published:** `vX.Y.Z`, `vX.Y`, `vX`, and `latest` (plus immutable `@sha256:...` digest).
- **Zero-secret publishing & SLSA attestation:** Uses built-in `GITHUB_TOKEN` (`permissions: { packages: write, id-token: write, attestations: write }`)—no external registry credentials needed—and signs the pushed OCI digest with `actions/attest-build-provenance` (`subject-name` + `subject-digest` + `push-to-registry: true`).
- **One-time setup:** None (first push creates the GHCR package; set package visibility to **Public** once in GitHub Packages settings).

### B. Homebrew Tap (`brew install adambernier/tap/aegis-ci`)
- **How it works:** A tiny separate repo `adambernier/homebrew-tap` containing `Formula/aegis-ci.rb`, which selects the right prebuilt tarball (`arm64`/`x86_64` macOS or Linux) from GitHub Releases and verifies its SHA-256 checksum.
- **Automation in `release.yml`:** After the `publish` job uploads the release tarballs and `.sha256` files, a `homebrew` job renders `Formula/aegis-ci.rb` with the new version + 4 SHA-256 digests and commits/pushes it to `adambernier/homebrew-tap`.
- **One-time setup:**
  1. Create public repo `adambernier/homebrew-tap`.
  2. Create a fine-grained PAT (or GitHub App) scoped **only** to `Contents: Read & Write` on `adambernier/homebrew-tap`, stored as secret `HOMEBREW_TAP_TOKEN` in `adambernier/aegis-ci`.
- **Future upgrade:** Once the repo meets Homebrew Core's notability bar, submit to `homebrew-core` for `brew install aegis-ci` without the tap prefix.

### C. `crates.io` + `cargo-binstall` (`cargo install aegis-ci` / `cargo binstall aegis-ci`)
- **`cargo-binstall` metadata:** Add `[package.metadata.binstall]` to `Cargo.toml` pointing to `https://github.com/adambernier/aegis-ci/releases/download/v{ version }/aegis-ci-{ target }.tar.gz` so `cargo binstall aegis-ci` installs the prebuilt binary in ~1 second without compiling.
- **First publish (one-time manual):** Run `cargo package --list`, `cargo publish --dry-run`, `cargo login`, and `cargo publish` (per `RELEASING.md`) to reserve the `aegis-ci` crate name.
- **Automated OIDC Trusted Publishing:** Register `adambernier/aegis-ci` + `release.yml` under **crates.io → Settings → Trusted Publishing**, then add a `crates-io` job in `release.yml` with `permissions: { id-token: write }` using `rust-lang/crates-io-auth-action` + `cargo publish --locked`. Zero long-lived `CARGO_REGISTRY_TOKEN` secrets needed.

---

## Recommended Rollout Order

1. **`crates.io` initial publish + `[package.metadata.binstall]` + OIDC job in `release.yml`** (~15 min setup, reserves crate name immediately).
2. **`Dockerfile` + multi-arch `ghcr.io` job in `release.yml`** (~20 min, zero external secrets, unlocks GitLab/CircleCI/Bitbucket/Docker immediately).
3. **`adambernier/homebrew-tap` + auto-bump job in `release.yml`** (~15 min, gives macOS/Linux devs one-command `brew install`).
4. **AI coding agent hooks (`docs/AGENT_HOOKS.md`)** (Claude Code, Gemini CLI, Cursor recipes using `aegis-ci scan --offline` and `aegis-ci event --stdin`).
