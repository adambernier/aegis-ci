# Releasing `aegis-ci`

Maintainer checklist for cutting a new release across GitHub Releases, GitHub Marketplace, and `crates.io`.

---

## 1. Pre-Release Verification

Ensure `main` is clean and all checks pass locally:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
GITHUB_EVENT_NAME=push cargo test
cargo build --release
./target/release/aegis-ci scan --strict-network .
```

---

## 2. Bump Version

Keep the crate version and Git tag aligned 1:1 (required before publishing to `crates.io`):

1. Update `version` in `Cargo.toml` (e.g., `0.4.1` or `0.5.0`).
2. Update version references in `README.md` (`@vX.Y.Z` and `rev: vX.Y.Z`) and `action.yml` (`version` description example).
3. Sync `Cargo.lock` and verify version output:
   ```bash
   cargo check
   cargo run -- --version
   ```
4. Commit the bump:
   ```bash
   git add Cargo.toml Cargo.lock README.md action.yml
   git commit -m "chore(release): bump version to vX.Y.Z"
   ```

---

## 3. Tag & Push (Triggers Cross-Platform Binary Build)

`.github/workflows/release.yml` triggers on `v*.*.*` tags (ignoring floating major tags like `v0`), builds Linux/macOS x64 + ARM64 tarballs and `.sha256` checksums, signs GitHub SLSA build provenance attestations (`actions/attest-build-provenance`) for each tarball and binary, and creates the GitHub Release automatically:

```bash
git tag -a vX.Y.Z -m "vX.Y.Z"
git tag -f v0 vX.Y.Z
git push origin main vX.Y.Z
git push -f origin v0
```

Wait for the **CI** and **Release** workflows to finish at:
`https://github.com/adambernier/aegis-ci/actions`

Optionally verify a published release asset's SLSA attestation locally:

```bash
gh attestation verify aegis-ci-x86_64-unknown-linux-gnu.tar.gz \
  --repo adambernier/aegis-ci \
  --signer-workflow adambernier/aegis-ci/.github/workflows/release.yml \
  --deny-self-hosted-runners
```

---

## 4. Publish Update to GitHub Marketplace

GitHub requires publishing an Action release through the Web UI (and editing the workflow-created release preserves all 8 binary + `.sha256` assets):

1. Open `https://github.com/adambernier/aegis-ci/releases/tag/vX.Y.Z` and click **Edit release**.
2. Check **"Publish this Action to the GitHub Marketplace"**.
3. Confirm **Set as the latest release** is checked (so `releases/latest/download` resolves to `vX.Y.Z`).
4. Review/polish the release notes and click **Update release**.

---

## 5. Publishing the CLI to `crates.io`

Publishing to `crates.io` reserves the `aegis-ci` crate name defensively and enables one-line installation (`cargo install aegis-ci`). Note that published crate versions are immutable (can only be `cargo yank`ed), so always publish from a clean tagged release.

### First-Time / Manual Publish

Verify the packaged file list first (excludes repo-only files like `action.yml`, `.github/*`, `PLAN.md`, and `RELEASING.md`):

```bash
cargo package --list
cargo publish --dry-run
```

Then authenticate once and publish:

```bash
cargo login
cargo publish
```

After publishing the first version, you can update `README.md` to feature `cargo install aegis-ci` and add a `crates.io` badge:

```markdown
[![Crates.io](https://img.shields.io/crates/v/aegis-ci.svg)](https://crates.io/crates/aegis-ci)
```

### Automating Future Publishes (Trusted Publishing / OIDC)

`.github/workflows/release.yml` already includes the `crates-io` job (`permissions: { id-token: write }` using pinned `rust-lang/crates-io-auth-action` + `cargo publish --locked`) so future `v*.*.*` releases publish automatically with zero stored API tokens.

Once the crate exists on `crates.io` after your first manual publish, enable Trusted Publishing once:

1. On `crates.io`, open `aegis-ci` → **Settings → Trusted Publishing** and register:
   - **Repository owner:** `adambernier`
   - **Repository name:** `aegis-ci`
   - **Workflow filename:** `release.yml`
2. Subsequent `v*.*.*` tags will publish to GitHub Releases and `crates.io` automatically.

---

## 6. Container Image (`ghcr.io/adambernier/aegis-ci`)

`.github/workflows/release.yml` automatically builds native `linux/amd64` and `linux/arm64` Alpine containers (`Dockerfile`, bundling `aegis-ci` + `git` + `ca-certificates` under a non-root user), merges them into a multi-arch manifest list (`vX.Y.Z`, `X.Y.Z`, `vX.Y`, `vX`, `latest`), and signs a GitHub SLSA OCI provenance attestation pushed to GHCR—using built-in `GITHUB_TOKEN` with zero extra secrets.

### First-Time Visibility Check

After the first tagged release pushes `ghcr.io/adambernier/aegis-ci`:
1. Open `https://github.com/users/adambernier/packages/container/package/aegis-ci` → **Package settings**.
2. Set package visibility to **Public** so anyone can pull without authentication.
3. Optionally verify the published container's SLSA attestation locally:
   ```bash
   gh attestation verify oci://ghcr.io/adambernier/aegis-ci:vX.Y.Z \
     --repo adambernier/aegis-ci \
     --signer-workflow adambernier/aegis-ci/.github/workflows/release.yml \
     --deny-self-hosted-runners
   ```

---

## 7. Homebrew Tap (`adambernier/homebrew-tap`)

`.github/workflows/release.yml` includes a `homebrew` job that renders `Formula/aegis-ci.rb` with all four macOS/Linux x64+ARM64 release URLs and SHA-256 digests and commits it to `adambernier/homebrew-tap` on every `v*.*.*` tag (skipping cleanly with a notice if `HOMEBREW_TAP_TOKEN` is not configured).

### One-Time Setup

1. Create a public GitHub repository named `adambernier/homebrew-tap` (initialize with a `README.md` so the default branch exists).
2. Create a **Fine-grained Personal Access Token** scoped strictly to:
   - **Repository access:** Only select repositories → `adambernier/homebrew-tap`
   - **Permissions:** Repository permissions → **Contents: Read and write**
3. Save that token as a repository Actions secret named `HOMEBREW_TAP_TOKEN` in `adambernier/aegis-ci` (**Settings → Secrets and variables → Actions**).
4. On the next `v*.*.*` release tag, `Formula/aegis-ci.rb` will be published automatically and users can install via:
   ```bash
   brew install adambernier/tap/aegis-ci
   ```
