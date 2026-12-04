use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::json;
use serde_yaml_ng::{Mapping, Value as YamlValue};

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

static GITHUB_EXPR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{\{([\s\S]*?)\}\}").unwrap());

static UNTRUSTED_EXPR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bgithub\.(head_ref|event\.(pull_request\.(title|body|head\.(ref|label|repo\.default_branch))|issue\.(title|body)|comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|head_commit\.(message|author\.(name|email))|commits(?:\[[^\]]*\]|\.\*)\.(message|author\.(name|email))|pages(?:\[[^\]]*\]|\.\*)\.page_name|workflow_run\.(head_branch|display_title|head_commit\.message)))\b",
    )
    .unwrap()
});

const HIGH_RISK_UNTRUSTED_SCOPES: &[&str] = &[
    "contents",
    "actions",
    "id-token",
    "packages",
    "security-events",
];

/// Extract `GitHub Actions` `uses:` references and emit static security/hygiene findings
/// for unpinned refs, script injection (`${{ github.event.* }}` in `run:`/`github-script`),
/// `pull_request_target` PR-head checkouts ("Pwn Request"), and dangerous permissions.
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
                    check: CheckKind::Workflow,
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
                    check: CheckKind::Workflow,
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

    if let Ok(doc) = serde_yaml_ng::from_str::<YamlValue>(content)
        && let Some(root) = doc.as_mapping()
    {
        scan_workflow_yaml(rel_path, content, root, &mut findings);
    }

    (components, findings)
}

fn scan_workflow_yaml(rel_path: &str, content: &str, root: &Mapping, findings: &mut Vec<Finding>) {
    let triggers = extract_triggers(root);
    let has_pr_target = triggers.contains("pull_request_target");
    let untrusted_trigger = if has_pr_target {
        Some("pull_request_target")
    } else if triggers.contains("issue_comment") {
        Some("issue_comment")
    } else {
        None
    };

    if let Some(perms) = map_get_str(root, "permissions") {
        check_permissions(
            rel_path,
            content,
            perms,
            "workflow",
            untrusted_trigger,
            findings,
        );
    }

    let Some(jobs) = map_get_str(root, "jobs").and_then(YamlValue::as_mapping) else {
        return;
    };

    let mut search_after_line: usize = 0;

    for (job_key, job_val) in jobs {
        let job_name = job_key.as_str().unwrap_or("unknown");
        let Some(job_map) = job_val.as_mapping() else {
            continue;
        };

        if let Some(perms) = map_get_str(job_map, "permissions") {
            check_permissions(
                rel_path,
                content,
                perms,
                &format!("job `{job_name}`"),
                untrusted_trigger,
                findings,
            );
        }

        let Some(steps) = map_get_str(job_map, "steps").and_then(YamlValue::as_sequence) else {
            continue;
        };

        for step in steps {
            let Some(step_map) = step.as_mapping() else {
                continue;
            };

            // 1. Script injection in `run:` blocks
            if let Some(run_script) = map_get_str(step_map, "run").and_then(YamlValue::as_str) {
                scan_script_injection(
                    rel_path,
                    content,
                    job_name,
                    "run",
                    run_script,
                    &mut search_after_line,
                    findings,
                );
            }

            let uses_str = map_get_str(step_map, "uses")
                .and_then(YamlValue::as_str)
                .map(str::trim);

            // 2. Script injection in `actions/github-script` `with.script`
            if let Some(uses) = uses_str
                && uses
                    .to_ascii_lowercase()
                    .starts_with("actions/github-script@")
                && let Some(script) = map_get_str(step_map, "with")
                    .and_then(YamlValue::as_mapping)
                    .and_then(|w| map_get_str(w, "script"))
                    .and_then(YamlValue::as_str)
            {
                scan_script_injection(
                    rel_path,
                    content,
                    job_name,
                    "actions/github-script",
                    script,
                    &mut search_after_line,
                    findings,
                );
            }

            // 3. `pull_request_target` + untrusted PR head checkout ("Pwn Request")
            if has_pr_target
                && let Some(uses) = uses_str
                && uses.to_ascii_lowercase().starts_with("actions/checkout@")
                && let Some(with_map) =
                    map_get_str(step_map, "with").and_then(YamlValue::as_mapping)
            {
                check_pr_target_checkout(
                    rel_path,
                    content,
                    job_name,
                    with_map,
                    &mut search_after_line,
                    findings,
                );
            }
        }
    }
}

fn scan_script_injection(
    rel_path: &str,
    content: &str,
    job_name: &str,
    sink: &str,
    script: &str,
    search_after_line: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let mut seen_in_step: HashSet<String> = HashSet::new();

    for expr_caps in GITHUB_EXPR_RE.captures_iter(script) {
        let full_expr = expr_caps[0].trim();
        let inner = &expr_caps[1];
        for hit in UNTRUSTED_EXPR_RE.find_iter(inner) {
            let ctx = hit.as_str().to_string();
            let dedup_key = ctx.to_ascii_lowercase();
            if !seen_in_step.insert(dedup_key) {
                continue;
            }

            let line = find_line_containing(content, full_expr, *search_after_line)
                .or_else(|| find_line_containing(content, &ctx, *search_after_line))
                .or_else(|| find_line_containing(content, &ctx, 0));
            if let Some(ln) = line {
                *search_after_line = ln;
            }

            findings.push(Finding {
                rule_id: "actions/script-injection".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::Critical,
                urgency: Vec::new(),
                title: "GitHub Actions script injection via untrusted expression".to_string(),
                message: format!(
                    "Job `{job_name}` interpolates attacker-controlled expression `{ctx}` directly inside `{sink}` script, enabling arbitrary command/code execution."
                ),
                path: rel_path.to_string(),
                line,
                column: None,
                remediation: Some(format!(
                    "Pass `${{{{ {ctx} }}}}` through a step `env:` variable and reference the quoted environment variable inside `{sink}` instead of direct `${{{{ ... }}}}` interpolation."
                )),
                details: Some(json!({
                    "job": job_name,
                    "sink": sink,
                    "expression": ctx,
                })),
            });
        }
    }
}

fn check_pr_target_checkout(
    rel_path: &str,
    content: &str,
    job_name: &str,
    with_map: &Mapping,
    search_after_line: &mut usize,
    findings: &mut Vec<Finding>,
) {
    let ref_val = map_get_str(with_map, "ref").and_then(YamlValue::as_str);
    let repo_val = map_get_str(with_map, "repository").and_then(YamlValue::as_str);

    let untrusted_ref = ref_val.filter(|r| is_untrusted_pr_checkout_ref(r));
    let untrusted_repo = repo_val.filter(|r| {
        r.to_ascii_lowercase()
            .contains("github.event.pull_request.head.repo")
    });

    if untrusted_ref.is_none() && untrusted_repo.is_none() {
        return;
    }

    let trigger_val = untrusted_ref
        .or(untrusted_repo)
        .unwrap_or("pull_request.head");
    let line = find_line_containing(content, trigger_val.trim(), *search_after_line)
        .or_else(|| find_line_containing(content, "actions/checkout@", *search_after_line))
        .or_else(|| find_line_containing(content, trigger_val.trim(), 0));
    if let Some(ln) = line {
        *search_after_line = ln;
    }

    findings.push(Finding {
        rule_id: "actions/pull-request-target-checkout".to_string(),
        check: CheckKind::Workflow,
        severity: Severity::Critical,
        urgency: Vec::new(),
        title: "Dangerous pull_request_target checkout of untrusted PR head (Pwn Request)"
            .to_string(),
        message: format!(
            "Workflow triggered by `pull_request_target` checks out untrusted PR code (`{}`) in job `{job_name}`, exposing base-repo write permissions and secrets to arbitrary PR code.",
            trigger_val.trim()
        ),
        path: rel_path.to_string(),
        line,
        column: None,
        remediation: Some(
            "Use `pull_request` instead of `pull_request_target` when checking out PR head code, or keep `pull_request_target` strictly on the base branch without executing untrusted PR files."
                .to_string(),
        ),
        details: Some(json!({
            "job": job_name,
            "ref": ref_val,
            "repository": repo_val,
        })),
    });
}

fn check_permissions(
    rel_path: &str,
    content: &str,
    perms: &YamlValue,
    scope_label: &str,
    untrusted_trigger: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    if let Some(perm_str) = perms.as_str()
        && perm_str.trim().eq_ignore_ascii_case("write-all")
    {
        let line = find_line_containing(content, "write-all", 0);
        findings.push(Finding {
            rule_id: "actions/dangerous-permissions".to_string(),
            check: CheckKind::Workflow,
            severity: Severity::High,
            urgency: Vec::new(),
            title: "Over-privileged GitHub Actions `permissions: write-all`".to_string(),
            message: format!(
                "Workflow grants `permissions: write-all` at {scope_label} level, violating least privilege for GITHUB_TOKEN."
            ),
            path: rel_path.to_string(),
            line,
            column: None,
            remediation: Some(
                "Replace `permissions: write-all` with minimal explicit read/write scopes (e.g., `contents: read`)."
                    .to_string(),
            ),
            details: Some(json!({
                "scope": scope_label,
                "permissions": "write-all",
            })),
        });
        return;
    }

    let Some(trigger) = untrusted_trigger else {
        return;
    };

    if let Some(perm_map) = perms.as_mapping() {
        let mut risky: Vec<String> = Vec::new();
        for (k, v) in perm_map {
            let Some(key) = k.as_str() else {
                continue;
            };
            let Some(val) = v.as_str() else {
                continue;
            };
            if val.trim().eq_ignore_ascii_case("write")
                && HIGH_RISK_UNTRUSTED_SCOPES
                    .iter()
                    .any(|s| key.eq_ignore_ascii_case(s))
            {
                risky.push(format!("{key}: write"));
            }
        }
        if !risky.is_empty() {
            risky.sort();
            let first_key = risky[0].split(':').next().unwrap_or("permissions");
            let line = find_line_containing(content, first_key, 0)
                .or_else(|| find_line_containing(content, "permissions:", 0));
            findings.push(Finding {
                rule_id: "actions/dangerous-permissions".to_string(),
                check: CheckKind::Workflow,
                severity: Severity::High,
                urgency: Vec::new(),
                title: "High-risk write permissions on untrusted workflow trigger".to_string(),
                message: format!(
                    "Workflow triggered by `{trigger}` grants high-risk write permissions ({}) at {scope_label} level.",
                    risky.join(", ")
                ),
                path: rel_path.to_string(),
                line,
                column: None,
                remediation: Some(format!(
                    "Drop high-risk write permissions on `{trigger}` workflows (keep only minimal scopes like `pull-requests: write` or `issues: write` if needed)."
                )),
                details: Some(json!({
                    "scope": scope_label,
                    "trigger": trigger,
                    "risky_permissions": risky,
                })),
            });
        }
    }
}

fn extract_triggers(root: &Mapping) -> HashSet<String> {
    let mut triggers = HashSet::new();
    let on_val = map_get_str(root, "on").or_else(|| root.get(YamlValue::Bool(true)));
    let Some(val) = on_val else {
        return triggers;
    };

    match val {
        YamlValue::String(s) => {
            triggers.insert(s.trim().to_ascii_lowercase());
        }
        YamlValue::Sequence(seq) => {
            for item in seq {
                if let Some(s) = item.as_str() {
                    triggers.insert(s.trim().to_ascii_lowercase());
                }
            }
        }
        YamlValue::Mapping(map) => {
            for key in map.keys() {
                if let Some(s) = key.as_str() {
                    triggers.insert(s.trim().to_ascii_lowercase());
                }
            }
        }
        _ => {}
    }

    triggers
}

fn map_get_str<'a>(map: &'a Mapping, key: &str) -> Option<&'a YamlValue> {
    map.get(YamlValue::String(key.to_string()))
}

fn is_untrusted_pr_checkout_ref(raw_ref: &str) -> bool {
    let lower = raw_ref.to_ascii_lowercase();
    lower.contains("github.event.pull_request.head.sha")
        || lower.contains("github.event.pull_request.head.ref")
        || lower.contains("github.head_ref")
        || lower.contains("refs/pull/")
}

fn find_line_containing(content: &str, needle: &str, after_line: usize) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let needle_lower = needle.to_ascii_lowercase();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        if line_num < after_line {
            continue;
        }
        if raw_line.to_ascii_lowercase().contains(&needle_lower) {
            return Some(line_num);
        }
    }
    None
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

    #[test]
    fn detects_script_injection_in_run_and_github_script_but_allows_env_indirection() {
        let yml = r#"
name: PR Title Check
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Safe env indirection
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: echo "$PR_TITLE"
      - name: Unsafe run interpolation
        run: |
          echo "Checking ${{ github.event.pull_request.title }} on ${{ github.head_ref }}"
      - name: Unsafe github-script interpolation
        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
        with:
          script: |
            console.log("${{ github.event.comment.body }}")
"#;
        let (_, findings) = parse_workflow(".github/workflows/pr.yml", yml);
        let inj: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == "actions/script-injection")
            .collect();
        assert_eq!(inj.len(), 3, "findings: {inj:?}");
        assert!(inj.iter().all(|f| f.severity == Severity::Critical));
        assert!(inj.iter().all(|f| f.check == CheckKind::Workflow));
        let exprs: Vec<&str> = inj
            .iter()
            .map(|f| f.details.as_ref().unwrap()["expression"].as_str().unwrap())
            .collect();
        assert_eq!(
            exprs,
            vec![
                "github.event.pull_request.title",
                "github.head_ref",
                "github.event.comment.body",
            ]
        );
    }

    #[test]
    fn detects_pwn_request_checkout_and_dangerous_permissions_without_false_positives() {
        let unsafe_yml = r#"
name: Pwn Request
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  contents: write
  pull-requests: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm test
"#;
        let (_, findings) = parse_workflow(".github/workflows/pwn.yml", unsafe_yml);
        assert!(findings.iter().any(|f| {
            f.rule_id == "actions/pull-request-target-checkout" && f.severity == Severity::Critical
        }));
        assert!(findings.iter().any(|f| {
            f.rule_id == "actions/dangerous-permissions" && f.severity == Severity::High
        }));

        // Safe pull_request_target (no PR head checkout, only pull-requests: write) -> 0 findings
        let safe_yml = r#"
name: Safe Labeler
on:
  pull_request_target:
    types: [opened]
permissions:
  pull-requests: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
      - run: echo "base branch only"
"#;
        let (_, safe_findings) = parse_workflow(".github/workflows/safe.yml", safe_yml);
        assert!(
            safe_findings.is_empty(),
            "expected no findings on safe pull_request_target, got: {safe_findings:?}"
        );

        // Explicit write-all on any trigger -> High finding
        let write_all_yml = r#"
name: Too Broad
on: push
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"#;
        let (_, wa_findings) = parse_workflow(".github/workflows/broad.yml", write_all_yml);
        assert_eq!(wa_findings.len(), 1);
        assert_eq!(wa_findings[0].rule_id, "actions/dangerous-permissions");
        assert_eq!(wa_findings[0].severity, Severity::High);
    }
}
