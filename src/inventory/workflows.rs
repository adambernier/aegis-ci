use std::sync::LazyLock;

use regex::Regex;
use serde_json::json;

use crate::finding::{CheckKind, Finding, Severity};
use crate::inventory::{Component, Ecosystem};

/// Returns true if `rel_path` is a GitHub Actions workflow YAML file.
pub fn is_workflow_path(rel_path: &str) -> bool {
    let lower = rel_path.trim_start_matches("./").to_ascii_lowercase();
    let in_workflows =
        lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/");
    in_workflows && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
}

static USES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r##"^\s*(?:-\s+)?uses\s*:\s*['"]?([^'"#\s]+)['"]?"##).unwrap());

/// Extract `GitHub Actions` `uses:` references and emit static hygiene findings
/// for mutable version tags (`Medium`) and floating branch refs (`High`).
pub fn parse_workflow(rel_path: &str, content: &str) -> (Vec<Component>, Vec<Finding>) {
    let mut components = Vec::new();
    let mut findings = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }

        let Some(caps) = USES_RE.captures(line) else {
            continue;
        };
        let uses_ref = caps[1].trim();

        // Ignore local relative actions (`./.github/actions/foo`) and Docker refs (`docker://...`)
        if uses_ref.starts_with("./")
            || uses_ref.starts_with("../")
            || uses_ref.starts_with("docker://")
        {
            continue;
        }

        let Some((action_path, git_ref)) = uses_ref.rsplit_once('@') else {
            continue;
        };
        if action_path.is_empty() || git_ref.is_empty() {
            continue;
        }

        // Canonical GitHub repo is `owner/repo` (strip optional `/subpath` for OSV lookup).
        let mut segments = action_path.split('/');
        let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
            continue;
        };
        let canonical_repo = format!("{owner}/{repo}");

        let is_full_sha = is_full_commit_sha(git_ref);
        components.push(Component {
            ecosystem: Ecosystem::GitHubActions,
            name: canonical_repo.clone(),
            version: git_ref.to_string(),
            commit: if is_full_sha {
                Some(git_ref.to_string())
            } else {
                None
            },
            path: rel_path.to_string(),
            line: Some(line_num),
        });

        if !is_full_sha {
            if is_version_tag(git_ref) {
                findings.push(Finding {
                    rule_id: "actions/unpinned-tag".to_string(),
                    check: CheckKind::Cve,
                    severity: Severity::Medium,
                    urgency: Vec::new(),
                    title: "GitHub Action pinned to mutable version tag".to_string(),
                    message: format!(
                        "Workflow references `{uses_ref}` using mutable tag `{git_ref}` instead of an immutable 40-character commit SHA."
                    ),
                    path: rel_path.to_string(),
                    line: Some(line_num),
                    column: None,
                    remediation: Some(format!(
                        "Pin `{action_path}` to a full 40-character commit SHA (e.g., `uses: {action_path}@<commit-sha> # {git_ref}`)."
                    )),
                    details: Some(json!({
                        "action": canonical_repo,
                        "uses": uses_ref,
                        "ref": git_ref,
                    })),
                });
            } else {
                findings.push(Finding {
                    rule_id: "actions/unpinned-branch".to_string(),
                    check: CheckKind::Cve,
                    severity: Severity::High,
                    urgency: Vec::new(),
                    title: "GitHub Action pinned to floating branch or non-version ref".to_string(),
                    message: format!(
                        "Workflow references `{uses_ref}` using floating ref `{git_ref}`, allowing immediate upstream supply-chain takeover."
                    ),
                    path: rel_path.to_string(),
                    line: Some(line_num),
                    column: None,
                    remediation: Some(format!(
                        "Pin `{action_path}` to an immutable 40-character commit SHA instead of `{git_ref}`."
                    )),
                    details: Some(json!({
                        "action": canonical_repo,
                        "uses": uses_ref,
                        "ref": git_ref,
                    })),
                });
            }
        }
    }

    (components, findings)
}

fn is_full_commit_sha(git_ref: &str) -> bool {
    git_ref.len() == 40 && git_ref.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_version_tag(git_ref: &str) -> bool {
    let trimmed = git_ref.strip_prefix('v').unwrap_or(git_ref);
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split('.');
    let first = parts.next().unwrap_or("");
    if first.is_empty() || !first.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    for part in parts {
        // Allow semver suffixes like `4.2.0-rc1`
        let numeric = part.split('-').next().unwrap_or("");
        if numeric.is_empty() || !numeric.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_workflow_actions_and_classifies_pinning() {
        let yml = r#"
name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: actions/setup-node@v4
      - uses: third-party/tool/subaction@main
      - uses: ./local-action
      - uses: docker://alpine:3.19
"#;
        let (comps, findings) = parse_workflow(".github/workflows/ci.yml", yml);

        assert_eq!(comps.len(), 3);
        assert_eq!(comps[0].name, "actions/checkout");
        assert_eq!(
            comps[0].commit.as_deref(),
            Some("11bd71901bbe5b1630ceea73d27597364c9af683")
        );
        assert_eq!(comps[1].name, "actions/setup-node");
        assert_eq!(comps[1].version, "v4");
        assert_eq!(comps[1].commit, None);
        assert_eq!(comps[2].name, "third-party/tool");
        assert_eq!(comps[2].version, "main");

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].rule_id, "actions/unpinned-tag");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].line, Some(9));

        assert_eq!(findings[1].rule_id, "actions/unpinned-branch");
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(findings[1].line, Some(10));
    }
}
