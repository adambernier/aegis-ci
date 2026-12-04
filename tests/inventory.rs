use std::fs;
use std::process::Command;

use aegis_ci::inventory::{Ecosystem, extract_inventory};
use aegis_ci::walk::{WalkOptions, walk_repo};
use serde_json::Value;
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aegis-ci"))
}

#[test]
fn extracts_polyglot_inventory_and_prefers_go_mod_over_go_sum() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    // Rust
    fs::write(
        root.join("Cargo.lock"),
        r#"
version = 4

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#,
    )
    .unwrap();

    // JavaScript (npm)
    fs::write(
        root.join("package-lock.json"),
        r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.20" }
  }
}"#,
    )
    .unwrap();

    // Python (requirements.txt)
    fs::write(
        root.join("requirements.txt"),
        "requests==2.31.0\nflask>=3.0.0\n",
    )
    .unwrap();

    // Go: both go.mod and go.sum present -> go.sum stale entry must be ignored
    fs::write(
        root.join("go.mod"),
        "module example.com/svc\n\nrequire golang.org/x/net v0.20.0\n",
    )
    .unwrap();
    fs::write(
        root.join("go.sum"),
        "golang.org/x/net v0.10.0 h1:stale=\ngolang.org/x/net v0.20.0 h1:cur=\n",
    )
    .unwrap();

    // Standalone go.sum fallback in a subdirectory without go.mod
    fs::create_dir_all(root.join("legacy")).unwrap();
    fs::write(
        root.join("legacy/go.sum"),
        "github.com/legacy/pkg v1.0.1 h1:abc=\n",
    )
    .unwrap();

    // GitHub Actions workflow
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(
        root.join(".github/workflows/release.yml"),
        r#"name: Release
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: dtolnay/rust-toolchain@stable
      - uses: actions/cache@v4
"#,
    )
    .unwrap();

    let walked = walk_repo(root, &WalkOptions::default()).expect("walk ok");
    let inv = extract_inventory(&walked.files);

    assert!(inv.warnings.is_empty(), "warnings: {:?}", inv.warnings);

    let keys: Vec<(Ecosystem, &str, &str)> = inv
        .components
        .iter()
        .map(|c| (c.ecosystem, c.name.as_str(), c.version.as_str()))
        .collect();

    assert!(keys.contains(&(Ecosystem::CratesIo, "serde", "1.0.219")));
    assert!(keys.contains(&(Ecosystem::Npm, "lodash", "4.17.20")));
    assert!(keys.contains(&(Ecosystem::PyPi, "requests", "2.31.0")));
    assert!(keys.contains(&(Ecosystem::Go, "golang.org/x/net", "0.20.0")));
    assert!(
        !keys.contains(&(Ecosystem::Go, "golang.org/x/net", "0.10.0")),
        "stale go.sum version should be skipped when sibling go.mod exists"
    );
    assert!(keys.contains(&(Ecosystem::Go, "github.com/legacy/pkg", "1.0.1")));
    assert!(keys.contains(&(
        Ecosystem::GitHubActions,
        "actions/checkout",
        "11bd71901bbe5b1630ceea73d27597364c9af683"
    )));
    assert!(keys.contains(&(Ecosystem::GitHubActions, "dtolnay/rust-toolchain", "stable")));
    assert!(keys.contains(&(Ecosystem::GitHubActions, "actions/cache", "v4")));

    // Static workflow findings: `@stable` (High branch) + `@v4` (Medium tag)
    assert_eq!(inv.findings.len(), 2);
}

#[test]
fn cli_reports_unpinned_workflow_actions_with_expected_severity_and_exit_codes() {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();

    // Tag-only workflow -> Medium finding -> passes default --fail-on high
    fs::write(
        dir.path().join(".github/workflows/tag-only.yml"),
        "steps:\n  - uses: actions/checkout@v4\n",
    )
    .unwrap();

    let pass = bin()
        .args(["scan", "--offline", "--format", "json"])
        .arg(dir.path())
        .output()
        .expect("run");
    assert_eq!(pass.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&pass.stdout).expect("valid json");
    assert_eq!(parsed["findings"][0]["rule_id"], "actions/unpinned-tag");
    assert_eq!(parsed["findings"][0]["severity"], "medium");

    // Adding a floating branch ref -> High finding -> fails default --fail-on high
    fs::write(
        dir.path().join(".github/workflows/branch.yml"),
        "steps:\n  - uses: evil/action@main\n",
    )
    .unwrap();

    let fail = bin()
        .args(["scan", "--offline", "--format", "json"])
        .arg(dir.path())
        .output()
        .expect("run");
    assert_eq!(fail.status.code(), Some(1));
    let parsed_fail: Value = serde_json::from_slice(&fail.stdout).expect("valid json");
    assert_eq!(
        parsed_fail["findings"][0]["rule_id"],
        "actions/unpinned-branch"
    );
    assert_eq!(parsed_fail["findings"][0]["severity"], "high");
}

#[test]
fn cli_detects_workflow_script_injection_pwn_request_and_dangerous_permissions() {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    fs::write(
        dir.path().join(".github/workflows/vuln.yml"),
        r#"name: Vulnerable PR Target
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: write
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          echo "PR: ${{ github.event.pull_request.title }}"
"#,
    )
    .unwrap();

    let out = bin()
        .args(["scan", "--offline", "--format", "json"])
        .arg(dir.path())
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(1));

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    let rules: Vec<(&str, &str)> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap(),
                f["severity"].as_str().unwrap(),
            )
        })
        .collect();
    assert!(rules.contains(&("actions/script-injection", "critical")));
    assert!(rules.contains(&("actions/pull-request-target-checkout", "critical")));
    assert!(rules.contains(&("actions/dangerous-permissions", "high")));
}
