use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::finding::TOOL_VERSION;
use crate::hook::HookAgent;
use crate::policy::DEFAULT_POLICY_FILENAME;

pub const DEFAULT_WORKFLOW_REL_PATH: &str = ".github/workflows/aegis.yml";
pub const DEFAULT_EVENTS_WORKFLOW_REL_PATH: &str = ".github/workflows/aegis-events.yml";
const PINNED_CHECKOUT_ACTION: &str =
    "actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5";

#[derive(Debug, Error)]
pub enum InitError {
    #[error("target path does not exist or is not a directory: {0}")]
    InvalidDirectory(PathBuf),
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write {path}: {source}")]
    WriteFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub path: PathBuf,
    pub force: bool,
    pub dry_run: bool,
    pub write_workflow: bool,
    pub write_policy: bool,
    pub with_event_guard: bool,
    pub action_ref: Option<String>,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            force: false,
            dry_run: false,
            write_workflow: true,
            write_policy: true,
            with_event_guard: false,
            action_ref: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoProfile {
    pub default_branch: String,
    pub has_git: bool,
    pub has_github_workflows: bool,
    pub ecosystems: Vec<&'static str>,
    pub ai_configs: Vec<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAction {
    Created,
    Overwritten,
    WouldCreate,
    WouldOverwrite,
    SkippedExisting,
}

#[derive(Debug, Clone)]
pub struct PlannedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub action: FileAction,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct InitResult {
    pub profile: RepoProfile,
    pub files: Vec<PlannedFile>,
}

/// Inspect top-level repository markers to tailor generated config and guidance.
pub fn detect_repo_profile(root: &Path) -> RepoProfile {
    let has_git = root.join(".git").exists();
    let has_github_workflows = root.join(".github/workflows").is_dir();
    let default_branch = detect_default_branch(root);

    let mut ecosystems = Vec::new();
    if root.join("Cargo.toml").is_file() || root.join("Cargo.lock").is_file() {
        ecosystems.push("Rust");
    }
    if root.join("package.json").is_file()
        || root.join("package-lock.json").is_file()
        || root.join("pnpm-lock.yaml").is_file()
        || root.join("yarn.lock").is_file()
    {
        ecosystems.push("Node.js");
    }
    if root.join("pyproject.toml").is_file()
        || root.join("requirements.txt").is_file()
        || root.join("uv.lock").is_file()
        || root.join("poetry.lock").is_file()
    {
        ecosystems.push("Python");
    }
    if root.join("go.mod").is_file() || root.join("go.sum").is_file() {
        ecosystems.push("Go");
    }

    let ai_candidates: &[(&str, &str)] = &[
        ("AGENTS.md", "AGENTS.md"),
        ("CLAUDE.md", "CLAUDE.md"),
        ("GEMINI.md", "GEMINI.md"),
        ("SKILL.md", "SKILL.md"),
        (".mcp.json", ".mcp.json"),
        (".vscode/mcp.json", ".vscode/mcp.json"),
        (".claude", ".claude/"),
        (".gemini", ".gemini/"),
        (".cursor", ".cursor/"),
        (".cursorrules", ".cursorrules"),
        (".windsurf", ".windsurf/"),
        (".windsurfrules", ".windsurfrules"),
        (".clinerules", ".clinerules"),
        (
            ".github/copilot-instructions.md",
            ".github/copilot-instructions.md",
        ),
        (".github/agents", ".github/agents/"),
    ];
    let mut ai_configs = Vec::new();
    for (rel, label) in ai_candidates {
        if root.join(rel).exists() {
            ai_configs.push(*label);
        }
    }

    RepoProfile {
        default_branch,
        has_git,
        has_github_workflows,
        ecosystems,
        ai_configs,
    }
}

fn detect_default_branch(root: &Path) -> String {
    let head_path = root.join(".git/HEAD");
    if let Ok(raw) = fs::read_to_string(head_path)
        && let Some(branch) = raw.trim().strip_prefix("ref: refs/heads/")
        && !branch.is_empty()
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        return branch.to_string();
    }
    "main".to_string()
}

pub fn render_workflow_yaml(profile: &RepoProfile, action_ref: Option<&str>) -> String {
    let raw_ref = resolve_action_ref(action_ref);
    let branch = &profile.default_branch;

    format!(
        r#"name: aegis-ci

on:
  pull_request:
  push:
    branches: [{branch}]
  schedule:
    - cron: "0 6 * * *" # Daily 1-day CVE / KEV watchdog

permissions:
  contents: read
  security-events: write

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: {PINNED_CHECKOUT_ACTION}
        with:
          fetch-depth: 0 # Recommended so PR diff mode has full merge-base history
      # Tip: pin to a 40-char commit SHA from GitHub Releases for strict immutability.
      - uses: adambernier/aegis-ci@{raw_ref}
        with:
          # Skip SARIF upload on public fork PRs where security-events: write is unavailable
          upload-sarif: ${{{{ github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository }}}}
"#
    )
}

/// Separate least-privilege workflow (`contents: read` only) for untrusted issue/comment triggers.
pub fn render_events_workflow_yaml(action_ref: Option<&str>) -> String {
    let raw_ref = resolve_action_ref(action_ref);

    format!(
        r#"name: aegis-ci-events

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
      # Tip: pin to a 40-char commit SHA from GitHub Releases for strict immutability.
      - uses: adambernier/aegis-ci@{raw_ref}
        with:
          upload-sarif: false
"#
    )
}

fn resolve_action_ref(action_ref: Option<&str>) -> String {
    action_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("v{TOOL_VERSION}"))
}

pub fn render_policy_toml(profile: &RepoProfile) -> String {
    let detected_comment = if profile.ecosystems.is_empty() && profile.ai_configs.is_empty() {
        String::new()
    } else {
        let mut parts = Vec::new();
        if !profile.ecosystems.is_empty() {
            parts.push(format!("ecosystems: {}", profile.ecosystems.join(", ")));
        }
        if !profile.ai_configs.is_empty() {
            parts.push(format!("AI configs: {}", profile.ai_configs.join(", ")));
        }
        format!("# Detected {}\n", parts.join(" | "))
    };

    format!(
        r#"# aegis-ci policy configuration (https://github.com/adambernier/aegis-ci)
{detected_comment}version = 1

[scan]
fail_on = "high"
recent_days = 30
epss_threshold = 0.50
new_package_days = 14
new_version_hours = 48
# exclude = ["tests/fixtures"]

[rules]
# Example severity overrides ("off" | "low" | "medium" | "high" | "critical"):
# "actions/unpinned-tag" = "low"
# "unicode/zero-width" = "off"

# Run `aegis-ci baseline --write` to generate expiring [[suppress]] entries
# for any pre-existing findings you want to track and remediate over time.
"#
    )
}

/// Scaffold `.github/workflows/aegis.yml` and `.aegis.toml` safely without touching
/// files outside `options.path`.
pub fn run_init(options: &InitOptions) -> Result<InitResult, InitError> {
    if !options.path.is_dir() {
        return Err(InitError::InvalidDirectory(options.path.clone()));
    }

    let profile = detect_repo_profile(&options.path);
    let mut files = Vec::new();

    if options.write_workflow {
        let rel_path = DEFAULT_WORKFLOW_REL_PATH.to_string();
        let abs_path = options.path.join(&rel_path);
        let content = render_workflow_yaml(&profile, options.action_ref.as_deref());
        let action = plan_or_write(&abs_path, &content, options.force, options.dry_run)?;
        files.push(PlannedFile {
            rel_path,
            abs_path,
            action,
            content,
        });

        if options.with_event_guard {
            let events_rel = DEFAULT_EVENTS_WORKFLOW_REL_PATH.to_string();
            let events_abs = options.path.join(&events_rel);
            let events_content = render_events_workflow_yaml(options.action_ref.as_deref());
            let events_action =
                plan_or_write(&events_abs, &events_content, options.force, options.dry_run)?;
            files.push(PlannedFile {
                rel_path: events_rel,
                abs_path: events_abs,
                action: events_action,
                content: events_content,
            });
        }
    }

    if options.write_policy {
        let rel_path = DEFAULT_POLICY_FILENAME.to_string();
        let abs_path = options.path.join(&rel_path);
        let content = render_policy_toml(&profile);
        let action = plan_or_write(&abs_path, &content, options.force, options.dry_run)?;
        files.push(PlannedFile {
            rel_path,
            abs_path,
            action,
            content,
        });
    }

    Ok(InitResult { profile, files })
}

fn plan_or_write(
    abs_path: &Path,
    content: &str,
    force: bool,
    dry_run: bool,
) -> Result<FileAction, InitError> {
    let exists = abs_path.exists();
    if exists && !force {
        return Ok(FileAction::SkippedExisting);
    }

    if dry_run {
        return Ok(if exists {
            FileAction::WouldOverwrite
        } else {
            FileAction::WouldCreate
        });
    }

    if let Some(parent) = abs_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| InitError::CreateDir {
            path: parent.to_path_buf(),
            source,
        })?;
    }

    fs::write(abs_path, content).map_err(|source| InitError::WriteFile {
        path: abs_path.to_path_buf(),
        source,
    })?;

    Ok(if exists {
        FileAction::Overwritten
    } else {
        FileAction::Created
    })
}

/// Return the global config path and copy-paste JSON snippet for local AI coding agent hooks.
pub fn hook_snippet(agent: HookAgent) -> (&'static str, &'static str) {
    match agent {
        HookAgent::Claude => (
            "~/.claude/settings.json",
            r#"{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "aegis-ci hook claude"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "aegis-ci hook claude"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "WebFetch|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "aegis-ci hook claude"
          }
        ]
      }
    ],
    "UserPromptSubmit": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "aegis-ci hook claude"
          }
        ]
      }
    ]
  }
}"#,
        ),
        HookAgent::Gemini => (
            "~/.gemini/settings.json",
            r#"{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          {
            "name": "aegis-ci-session-audit",
            "type": "command",
            "command": "aegis-ci hook gemini",
            "timeout": 5000
          }
        ]
      }
    ],
    "BeforeTool": [
      {
        "matcher": "run_shell_command|read_file|write_file|replace",
        "hooks": [
          {
            "name": "aegis-ci-pre-tool",
            "type": "command",
            "command": "aegis-ci hook gemini",
            "timeout": 5000
          }
        ]
      }
    ],
    "AfterTool": [
      {
        "matcher": "web_fetch|google_web_search|mcp_.*",
        "hooks": [
          {
            "name": "aegis-ci-post-tool",
            "type": "command",
            "command": "aegis-ci hook gemini",
            "timeout": 5000
          }
        ]
      }
    ]
  }
}"#,
        ),
        HookAgent::Cursor => (
            "~/.cursor/hooks.json",
            r#"{
  "version": 1,
  "hooks": {
    "sessionStart": [
      {
        "command": "aegis-ci hook cursor"
      }
    ],
    "beforeShellExecution": [
      {
        "command": "aegis-ci hook cursor"
      }
    ],
    "beforeReadFile": [
      {
        "command": "aegis-ci hook cursor"
      }
    ],
    "afterMCPExecution": [
      {
        "command": "aegis-ci hook cursor"
      }
    ]
  }
}"#,
        ),
    }
}

pub fn render_init_summary(result: &InitResult, dry_run: bool) -> String {
    let mut out = String::new();
    let mode = if dry_run { " (dry run)" } else { "" };
    out.push_str(&format!("aegis-ci init{mode}\n"));

    if !result.profile.ecosystems.is_empty() {
        out.push_str(&format!(
            "  Detected ecosystems: {}\n",
            result.profile.ecosystems.join(", ")
        ));
    }
    if !result.profile.ai_configs.is_empty() {
        out.push_str(&format!(
            "  Detected AI configs: {}\n",
            result.profile.ai_configs.join(", ")
        ));
    }
    out.push_str(&format!(
        "  Default branch:      {}\n",
        result.profile.default_branch
    ));

    out.push('\n');
    let mut any_skipped = false;
    for f in &result.files {
        let label = match f.action {
            FileAction::Created => "created",
            FileAction::Overwritten => "overwrote",
            FileAction::WouldCreate => "would create",
            FileAction::WouldOverwrite => "would overwrite",
            FileAction::SkippedExisting => {
                any_skipped = true;
                "skipped (exists)"
            }
        };
        out.push_str(&format!("  [{label}] {}\n", f.rel_path));
    }

    if dry_run {
        for f in &result.files {
            if f.action != FileAction::SkippedExisting {
                out.push_str(&format!("\n--- {} ---\n{}", f.rel_path, f.content));
            }
        }
    }

    out.push_str("\nNext steps:\n");
    out.push_str("  1. Run a local scan:          aegis-ci scan .\n");
    out.push_str("  2. Baseline legacy findings:  aegis-ci baseline --write\n");
    if !result.profile.ai_configs.is_empty() {
        out.push_str(
            "  3. Local coding-agent hooks:  aegis-ci init --print-hook claude|gemini|cursor\n",
        );
    }
    if any_skipped {
        out.push_str("  Tip: pass --force to overwrite existing files.\n");
    }

    out
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::finding::Severity;
    use crate::inventory::workflows::parse_workflow;
    use crate::policy::load_policy;

    #[test]
    fn generated_policy_parses_cleanly() {
        let dir = TempDir::new().expect("tempdir");
        let profile = RepoProfile {
            default_branch: "main".to_string(),
            has_git: true,
            has_github_workflows: true,
            ecosystems: vec!["Rust", "Node.js"],
            ai_configs: vec!["CLAUDE.md", ".mcp.json"],
        };
        let toml = render_policy_toml(&profile);
        fs::write(dir.path().join(".aegis.toml"), &toml).unwrap();
        let (_, parsed) = load_policy(dir.path(), None, false)
            .expect("generated .aegis.toml must parse")
            .expect("policy loaded");
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.scan.fail_on, Some(Severity::High));
        assert_eq!(parsed.scan.new_package_days, Some(14));
        assert_eq!(parsed.scan.new_version_hours, Some(48));
    }

    #[test]
    fn generated_workflows_have_no_high_or_critical_security_findings() {
        let profile = RepoProfile {
            default_branch: "master".to_string(),
            has_git: true,
            has_github_workflows: false,
            ecosystems: vec!["Python"],
            ai_configs: Vec::new(),
        };

        let workflows = [
            (
                DEFAULT_WORKFLOW_REL_PATH,
                render_workflow_yaml(&profile, None),
            ),
            (
                DEFAULT_EVENTS_WORKFLOW_REL_PATH,
                render_events_workflow_yaml(None),
            ),
        ];
        assert!(workflows[0].1.contains("branches: [master]"));
        assert!(workflows[1].1.contains("guard-metadata:"));

        for (rel, yml) in workflows {
            let (_components, findings) = parse_workflow(rel, &yml);
            assert!(
                findings.iter().all(|f| f.severity < Severity::High),
                "unexpected High/Critical findings in generated {rel}: {:?}",
                findings
            );
            // actions/checkout must be SHA-pinned (no unpinned-tag finding for checkout).
            assert!(
                !findings.iter().any(|f| {
                    f.details
                        .as_ref()
                        .and_then(|d| d["action"].as_str())
                        .is_some_and(|a| a.starts_with("actions/checkout"))
                }),
                "checkout should be SHA-pinned in {rel}: {:?}",
                findings
            );
        }
    }

    #[test]
    fn init_respects_dry_run_existing_files_and_force() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/HEAD"), "ref: refs/heads/develop\n").unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        fs::write(root.join("CLAUDE.md"), "# rules\n").unwrap();

        // Dry run writes nothing
        let dry = run_init(&InitOptions {
            path: root.to_path_buf(),
            dry_run: true,
            ..InitOptions::default()
        })
        .expect("dry run");
        assert_eq!(dry.profile.default_branch, "develop");
        assert_eq!(dry.profile.ecosystems, vec!["Rust"]);
        assert_eq!(dry.profile.ai_configs, vec!["CLAUDE.md"]);
        assert!(!root.join(".aegis.toml").exists());
        assert!(!root.join(DEFAULT_WORKFLOW_REL_PATH).exists());

        // Real init creates both files
        let created = run_init(&InitOptions {
            path: root.to_path_buf(),
            ..InitOptions::default()
        })
        .expect("init");
        assert!(
            created
                .files
                .iter()
                .all(|f| f.action == FileAction::Created)
        );
        assert!(root.join(".aegis.toml").is_file());
        assert!(root.join(DEFAULT_WORKFLOW_REL_PATH).is_file());

        // Second init without --force skips both
        let skipped = run_init(&InitOptions {
            path: root.to_path_buf(),
            ..InitOptions::default()
        })
        .expect("second init");
        assert!(
            skipped
                .files
                .iter()
                .all(|f| f.action == FileAction::SkippedExisting)
        );

        // Init with --force and --with-event-guard overwrites existing files and creates events workflow
        let forced = run_init(&InitOptions {
            path: root.to_path_buf(),
            force: true,
            with_event_guard: true,
            ..InitOptions::default()
        })
        .expect("force init");
        assert_eq!(forced.files.len(), 3);
        assert_eq!(forced.files[0].action, FileAction::Overwritten);
        assert_eq!(forced.files[1].action, FileAction::Created);
        assert_eq!(forced.files[2].action, FileAction::Overwritten);
        let events_yml = fs::read_to_string(root.join(DEFAULT_EVENTS_WORKFLOW_REL_PATH)).unwrap();
        assert!(events_yml.contains("guard-metadata:"));
    }

    #[test]
    fn hook_snippets_are_valid_json() {
        for agent in [HookAgent::Claude, HookAgent::Gemini, HookAgent::Cursor] {
            let (path, snippet) = hook_snippet(agent);
            assert!(path.starts_with("~/."));
            let parsed: serde_json::Value =
                serde_json::from_str(snippet).expect("hook snippet must be valid JSON");
            assert!(parsed["hooks"].is_object());
        }
    }
}
