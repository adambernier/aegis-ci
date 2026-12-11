use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

use crate::checks::package_age::normalize_package_name;
use crate::checks::run_offline_checks_on_content;
use crate::finding::Finding;
use crate::inventory::{Component, Ecosystem, extract_inventory_from_contents, is_inventory_path};
use crate::policy::{DEFAULT_POLICY_FILENAME, Policy, PolicyError};
use crate::walk::{
    DEFAULT_BINARY_SNIFF_BYTES, DEFAULT_MAX_FILE_SIZE, has_binary_extension, is_binary_bytes,
    matches_path_prefix,
};

/// Well-known SHA-1 of Git's empty tree object, used when diffing against an unborn `HEAD`.
const EMPTY_TREE_SHA: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

#[derive(Debug, Error)]
pub enum GitDiffError {
    #[error("failed to invoke git: {0}")]
    GitInvoke(#[source] std::io::Error),
    #[error("path is not inside a git repository: {0}")]
    NotAGitRepo(PathBuf),
    #[error("git command `{command}` failed: {stderr}")]
    GitCommand { command: String, stderr: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadSource {
    Commit(String),
    Index,
    Worktree,
}

#[derive(Debug, Clone)]
pub struct ResolvedDiff {
    pub repo_root: PathBuf,
    pub base_sha: String,
    pub head_source: HeadSource,
    pub display_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    Renamed { old_path: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedFile {
    pub path: String,
    pub kind: ChangeKind,
}

#[derive(Debug, Default)]
pub struct DiffLocalResult {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub new_components: Vec<Component>,
    pub added_packages: Vec<Component>,
    pub warnings: Vec<String>,
    pub policy_file_modified: bool,
}

/// Resolve a diff range (e.g. `origin/main...HEAD`, `HEAD~1..HEAD`, `<ref>`, `--staged`, or
/// uncommitted working tree) into a concrete base commit SHA and head content source.
pub fn resolve_diff(
    path: &Path,
    range: Option<&str>,
    staged: bool,
) -> Result<(ResolvedDiff, Vec<String>), GitDiffError> {
    let mut warnings = Vec::new();
    let repo_root = git_repo_root(path)?;

    if staged {
        let base_sha = git_rev_parse_optional(&repo_root, "HEAD")?
            .unwrap_or_else(|| EMPTY_TREE_SHA.to_string());
        return Ok((
            ResolvedDiff {
                repo_root,
                base_sha,
                head_source: HeadSource::Index,
                display_target: "--staged".to_string(),
            },
            warnings,
        ));
    }

    let Some(raw) = range.map(str::trim).filter(|s| !s.is_empty()) else {
        let base_sha = git_rev_parse_optional(&repo_root, "HEAD")?
            .unwrap_or_else(|| EMPTY_TREE_SHA.to_string());
        return Ok((
            ResolvedDiff {
                repo_root,
                base_sha,
                head_source: HeadSource::Worktree,
                display_target: "worktree".to_string(),
            },
            warnings,
        ));
    };

    if let Some((base_raw, head_raw)) = raw.split_once("...") {
        let base_ref = if base_raw.is_empty() {
            "HEAD"
        } else {
            base_raw
        };
        let head_ref = if head_raw.is_empty() {
            "HEAD"
        } else {
            head_raw
        };
        let head_sha = git_rev_parse(&repo_root, head_ref)?;

        let base_sha = match git_merge_base(&repo_root, base_ref, &head_sha)? {
            Some(mb) => mb,
            None => {
                // Shallow clones may have both commits without a common merge-base ancestor.
                let direct_base = git_rev_parse(&repo_root, base_ref)?;
                warnings.push(format!(
                    "could not compute git merge-base for '{raw}' (shallow history?); falling back to two-dot diff against {base_ref}"
                ));
                direct_base
            }
        };

        return Ok((
            ResolvedDiff {
                repo_root,
                base_sha,
                head_source: HeadSource::Commit(head_sha),
                display_target: raw.to_string(),
            },
            warnings,
        ));
    }

    if let Some((base_raw, head_raw)) = raw.split_once("..") {
        let base_ref = if base_raw.is_empty() {
            "HEAD"
        } else {
            base_raw
        };
        let head_ref = if head_raw.is_empty() {
            "HEAD"
        } else {
            head_raw
        };
        let base_sha = git_rev_parse(&repo_root, base_ref)?;
        let head_sha = git_rev_parse(&repo_root, head_ref)?;
        return Ok((
            ResolvedDiff {
                repo_root,
                base_sha,
                head_source: HeadSource::Commit(head_sha),
                display_target: raw.to_string(),
            },
            warnings,
        ));
    }

    let base_sha = git_rev_parse(&repo_root, raw)?;
    Ok((
        ResolvedDiff {
            repo_root,
            base_sha,
            head_source: HeadSource::Worktree,
            display_target: raw.to_string(),
        },
        warnings,
    ))
}

/// Load `.aegis.toml` from the resolved diff's `<base>` commit (returns `Ok(None)` if absent).
pub fn load_base_policy(diff: &ResolvedDiff) -> Result<Option<Policy>, PolicyError> {
    let Some(bytes) = read_git_blob(&diff.repo_root, &diff.base_sha, DEFAULT_POLICY_FILENAME)
        .map_err(|err| PolicyError::Invalid {
            path: PathBuf::from(format!("{}:{DEFAULT_POLICY_FILENAME}", diff.base_sha)),
            message: err.to_string(),
        })?
    else {
        return Ok(None);
    };

    let raw = String::from_utf8_lossy(&bytes);
    let label = PathBuf::from(format!("{}:{DEFAULT_POLICY_FILENAME}", diff.base_sha));
    let policy = Policy::from_str(&raw, &label)?;
    Ok(Some(policy))
}

/// Collect changed/added files for `diff` and run local offline + semantic inventory diffing.
pub fn run_local_diff_checks(
    diff: &ResolvedDiff,
    excludes: &[String],
) -> Result<DiffLocalResult, GitDiffError> {
    let all_changed = collect_changed_files(diff)?;
    let mut result = DiffLocalResult {
        policy_file_modified: all_changed
            .iter()
            .any(|f| f.path == DEFAULT_POLICY_FILENAME),
        ..DiffLocalResult::default()
    };

    let mut head_go_mod_cache: HashMap<String, bool> = HashMap::new();
    let mut base_go_mod_cache: HashMap<String, bool> = HashMap::new();

    for file in all_changed {
        if excludes
            .iter()
            .any(|pat| matches_path_prefix(&file.path, pat))
        {
            continue;
        }

        let head_bytes = match read_head_bytes(diff, &file.path) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(err) => {
                result.warnings.push(format!(
                    "failed to read {} from diff head: {err}",
                    file.path
                ));
                continue;
            }
        };

        if has_binary_extension(Path::new(&file.path))
            || head_bytes.len() as u64 > DEFAULT_MAX_FILE_SIZE
            || is_binary_slice(&head_bytes)
        {
            continue;
        }

        result.files_scanned += 1;
        let head_text = String::from_utf8_lossy(&head_bytes);

        let base_bytes = match &file.kind {
            ChangeKind::Added => None,
            ChangeKind::Modified => read_git_blob(&diff.repo_root, &diff.base_sha, &file.path)
                .unwrap_or_else(|err| {
                    result.warnings.push(format!(
                        "failed to read {} from base commit: {err}",
                        file.path
                    ));
                    None
                }),
            ChangeKind::Renamed { old_path } => {
                read_git_blob(&diff.repo_root, &diff.base_sha, old_path).unwrap_or_else(|err| {
                    result
                        .warnings
                        .push(format!("failed to read {old_path} from base commit: {err}"));
                    None
                })
            }
        };
        let base_text = base_bytes
            .as_deref()
            .filter(|b| (b.len() as u64) <= DEFAULT_MAX_FILE_SIZE && !is_binary_slice(b))
            .map(|b| String::from_utf8_lossy(b));

        // 1. Offline static checks (`unicode` + `ai_config`), diffed against `<base>` when modified.
        let head_offline = run_offline_checks_on_content(&file.path, &head_text);
        let new_offline = match &base_text {
            Some(base_str) => {
                let base_offline = run_offline_checks_on_content(&file.path, base_str);
                diff_findings(head_offline, base_offline)
            }
            None => head_offline,
        };
        result.findings.extend(new_offline);

        // 2. Inventory & workflow checks, semantically diffed against `<base>`.
        if is_inventory_path(&file.path) {
            let mut head_go_mods = HashSet::new();
            let mut base_go_mods = HashSet::new();
            if file_name(&file.path) == "go.sum" {
                let dir = parent_dir(&file.path);
                let go_mod_path = if dir.is_empty() {
                    "go.mod".to_string()
                } else {
                    format!("{dir}/go.mod")
                };
                if *head_go_mod_cache
                    .entry(go_mod_path.clone())
                    .or_insert_with(|| head_file_exists(diff, &go_mod_path))
                {
                    head_go_mods.insert(dir.clone());
                }
                if *base_go_mod_cache
                    .entry(go_mod_path.clone())
                    .or_insert_with(|| {
                        read_git_blob(&diff.repo_root, &diff.base_sha, &go_mod_path)
                            .ok()
                            .flatten()
                            .is_some()
                    })
                {
                    base_go_mods.insert(dir);
                }
            }

            let head_inv =
                extract_inventory_from_contents(&[(&file.path, &head_text)], &head_go_mods);
            result.warnings.extend(head_inv.warnings);

            if let Some(base_str) = &base_text {
                let base_inv =
                    extract_inventory_from_contents(&[(&file.path, base_str)], &base_go_mods);
                result
                    .findings
                    .extend(diff_findings(head_inv.findings, base_inv.findings));
                result.added_packages.extend(diff_added_packages(
                    &head_inv.components,
                    &base_inv.components,
                ));
                result
                    .new_components
                    .extend(diff_components(head_inv.components, base_inv.components));
            } else {
                result.findings.extend(head_inv.findings);
                result.added_packages.extend(head_inv.components.clone());
                result.new_components.extend(head_inv.components);
            }
        }
    }

    Ok(result)
}

/// Multiset difference of findings (`head - base`) keyed by `(rule_id, title, message)`.
///
/// Handles line shifts, whitespace reformatting, multi-line comments, and JSON edits cleanly
/// without false positives on pre-existing findings.
pub fn diff_findings(head: Vec<Finding>, base: Vec<Finding>) -> Vec<Finding> {
    let mut base_counts: HashMap<(String, String, String), usize> = HashMap::new();
    for f in base {
        *base_counts
            .entry((f.rule_id, f.title, f.message))
            .or_insert(0) += 1;
    }

    let mut newly_introduced = Vec::new();
    for f in head {
        let key = (f.rule_id.clone(), f.title.clone(), f.message.clone());
        if let Some(count) = base_counts.get_mut(&key)
            && *count > 0
        {
            *count -= 1;
            continue;
        }
        newly_introduced.push(f);
    }

    newly_introduced
}

/// Return components whose `(ecosystem, normalized_name)` did not appear at all in `base`
/// (excluding version upgrades of already-present packages).
pub fn diff_added_packages(head: &[Component], base: &[Component]) -> Vec<Component> {
    let base_names: HashSet<(Ecosystem, String)> = base
        .iter()
        .map(|c| (c.ecosystem, normalize_package_name(c.ecosystem, &c.name)))
        .collect();

    head.iter()
        .filter(|c| {
            !base_names.contains(&(c.ecosystem, normalize_package_name(c.ecosystem, &c.name)))
        })
        .cloned()
        .collect()
}

/// Semantic set-difference of extracted dependency/workflow components (`head - base`)
/// keyed by `(ecosystem, name, version, commit)`.
pub fn diff_components(head: Vec<Component>, base: Vec<Component>) -> Vec<Component> {
    let base_keys: HashSet<(Ecosystem, String, String, Option<String>)> = base
        .into_iter()
        .map(|c| (c.ecosystem, c.name, c.version, c.commit))
        .collect();

    head.into_iter()
        .filter(|c| {
            !base_keys.contains(&(
                c.ecosystem,
                c.name.clone(),
                c.version.clone(),
                c.commit.clone(),
            ))
        })
        .collect()
}

fn collect_changed_files(diff: &ResolvedDiff) -> Result<Vec<ChangedFile>, GitDiffError> {
    let mut args = vec![
        "diff",
        "--name-status",
        "-z",
        "--find-renames",
        "--no-ext-diff",
    ];
    match &diff.head_source {
        HeadSource::Commit(head_sha) => {
            args.push(&diff.base_sha);
            args.push(head_sha);
        }
        HeadSource::Index => {
            args.push("--cached");
            args.push(&diff.base_sha);
        }
        HeadSource::Worktree => {
            args.push(&diff.base_sha);
        }
    }

    let raw = run_git_bytes(&diff.repo_root, &args)?;
    let mut files = parse_name_status_z(&raw);

    if diff.head_source == HeadSource::Worktree {
        let untracked_raw = run_git_bytes(
            &diff.repo_root,
            &["ls-files", "--others", "--exclude-standard", "-z"],
        )?;
        let mut seen: HashSet<String> = files.iter().map(|f| f.path.clone()).collect();
        for chunk in untracked_raw.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            let path = String::from_utf8_lossy(chunk).into_owned();
            if seen.insert(path.clone()) {
                files.push(ChangedFile {
                    path,
                    kind: ChangeKind::Added,
                });
            }
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn parse_name_status_z(raw: &[u8]) -> Vec<ChangedFile> {
    let tokens: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|c| !c.is_empty())
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();

    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let status = &tokens[i];
        let code = status.as_bytes().first().copied().unwrap_or(b' ');
        match code {
            b'R' => {
                if i + 2 < tokens.len() {
                    let old_path = tokens[i + 1].clone();
                    let new_path = tokens[i + 2].clone();
                    out.push(ChangedFile {
                        path: new_path,
                        kind: ChangeKind::Renamed { old_path },
                    });
                }
                i += 3;
            }
            b'C' => {
                if i + 2 < tokens.len() {
                    let new_path = tokens[i + 2].clone();
                    out.push(ChangedFile {
                        path: new_path,
                        kind: ChangeKind::Added,
                    });
                }
                i += 3;
            }
            b'A' => {
                if i + 1 < tokens.len() {
                    out.push(ChangedFile {
                        path: tokens[i + 1].clone(),
                        kind: ChangeKind::Added,
                    });
                }
                i += 2;
            }
            b'M' | b'T' | b'U' => {
                if i + 1 < tokens.len() {
                    out.push(ChangedFile {
                        path: tokens[i + 1].clone(),
                        kind: ChangeKind::Modified,
                    });
                }
                i += 2;
            }
            b'D' => {
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    out
}

fn read_head_bytes(diff: &ResolvedDiff, rel_path: &str) -> Result<Option<Vec<u8>>, GitDiffError> {
    match &diff.head_source {
        HeadSource::Commit(head_sha) => read_git_blob(&diff.repo_root, head_sha, rel_path),
        HeadSource::Index => read_git_index_blob(&diff.repo_root, rel_path),
        HeadSource::Worktree => {
            let full = diff.repo_root.join(rel_path);
            if !full.is_file() {
                return Ok(None);
            }
            fs::read(&full).map(Some).map_err(GitDiffError::GitInvoke)
        }
    }
}

fn head_file_exists(diff: &ResolvedDiff, rel_path: &str) -> bool {
    match &diff.head_source {
        HeadSource::Commit(head_sha) => read_git_blob(&diff.repo_root, head_sha, rel_path)
            .ok()
            .flatten()
            .is_some(),
        HeadSource::Index => read_git_index_blob(&diff.repo_root, rel_path)
            .ok()
            .flatten()
            .is_some(),
        HeadSource::Worktree => diff.repo_root.join(rel_path).is_file(),
    }
}

fn read_git_blob(
    repo_root: &Path,
    rev: &str,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, GitDiffError> {
    if rev == EMPTY_TREE_SHA {
        return Ok(None);
    }
    let spec = format!("{rev}:{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", &spec])
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if out.status.success() {
        Ok(Some(out.stdout))
    } else {
        Ok(None)
    }
}

fn read_git_index_blob(repo_root: &Path, rel_path: &str) -> Result<Option<Vec<u8>>, GitDiffError> {
    let spec = format!(":{rel_path}");
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["show", &spec])
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if out.status.success() {
        Ok(Some(out.stdout))
    } else {
        Ok(None)
    }
}

fn git_repo_root(path: &Path) -> Result<PathBuf, GitDiffError> {
    let dir = if path.is_file() {
        path.parent().unwrap_or_else(|| Path::new("."))
    } else {
        path
    };
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if !out.status.success() {
        return Err(GitDiffError::NotAGitRepo(path.to_path_buf()));
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(PathBuf::from(text))
}

fn git_rev_parse(repo_root: &Path, rev: &str) -> Result<String, GitDiffError> {
    let raw = run_git_bytes(repo_root, &["rev-parse", "--verify", rev])?;
    Ok(String::from_utf8_lossy(&raw).trim().to_string())
}

fn git_rev_parse_optional(repo_root: &Path, rev: &str) -> Result<Option<String>, GitDiffError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", rev])
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if out.status.success() {
        Ok(Some(
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
        ))
    } else {
        Ok(None)
    }
}

fn git_merge_base(
    repo_root: &Path,
    base_ref: &str,
    head_sha: &str,
) -> Result<Option<String>, GitDiffError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["merge-base", base_ref, head_sha])
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if out.status.success() {
        let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if sha.is_empty() {
            Ok(None)
        } else {
            Ok(Some(sha))
        }
    } else {
        Ok(None)
    }
}

fn run_git_bytes(repo_root: &Path, args: &[&str]) -> Result<Vec<u8>, GitDiffError> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(args)
        .output()
        .map_err(GitDiffError::GitInvoke)?;
    if !out.status.success() {
        return Err(GitDiffError::GitCommand {
            command: format!("git {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(out.stdout)
}

fn is_binary_slice(bytes: &[u8]) -> bool {
    let end = bytes.len().min(DEFAULT_BINARY_SNIFF_BYTES);
    is_binary_bytes(&bytes[..end])
}

fn file_name(rel_path: &str) -> &str {
    rel_path.rsplit('/').next().unwrap_or(rel_path)
}

fn parent_dir(rel_path: &str) -> String {
    Path::new(rel_path)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{CheckKind, Severity};

    fn mk_finding(rule_id: &str, msg: &str, line: usize) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            check: CheckKind::AiConfig,
            severity: Severity::High,
            urgency: vec![],
            title: "Title".to_string(),
            message: msg.to_string(),
            path: "AGENTS.md".to_string(),
            line: Some(line),
            column: None,
            remediation: None,
            details: None,
        }
    }

    #[test]
    fn parses_nul_delimited_git_name_status_output() {
        let raw = b"A\0new.rs\0M\0Cargo.lock\0D\0old.rs\0R100\0old_dir/a.md\0new_dir/a.md\0C090\0src/x.rs\0src/y.rs\0";
        let parsed = parse_name_status_z(raw);
        assert_eq!(
            parsed,
            vec![
                ChangedFile {
                    path: "new.rs".to_string(),
                    kind: ChangeKind::Added,
                },
                ChangedFile {
                    path: "Cargo.lock".to_string(),
                    kind: ChangeKind::Modified,
                },
                ChangedFile {
                    path: "new_dir/a.md".to_string(),
                    kind: ChangeKind::Renamed {
                        old_path: "old_dir/a.md".to_string(),
                    },
                },
                ChangedFile {
                    path: "src/y.rs".to_string(),
                    kind: ChangeKind::Added,
                },
            ]
        );
    }

    #[test]
    fn multiset_finding_diff_cancels_preexisting_and_keeps_added_duplicates() {
        let base = vec![
            mk_finding("actions/unpinned-tag", "checkout@v4", 10),
            mk_finding("unicode/zero-width", "zwsp", 2),
        ];
        let head = vec![
            // Shifted down to line 15 — still pre-existing
            mk_finding("actions/unpinned-tag", "checkout@v4", 15),
            // Newly added second occurrence of the same message
            mk_finding("actions/unpinned-tag", "checkout@v4", 25),
            // Brand new finding
            mk_finding("ai-config/instruction-override", "ignore previous", 30),
        ];

        let diffed = diff_findings(head, base);
        assert_eq!(diffed.len(), 2);
        assert_eq!(diffed[0].line, Some(25));
        assert_eq!(diffed[1].rule_id, "ai-config/instruction-override");
    }

    #[test]
    fn semantic_component_diff_keeps_only_new_or_upgraded_versions() {
        let base = vec![
            Component {
                ecosystem: Ecosystem::CratesIo,
                name: "serde".to_string(),
                version: "1.0.200".to_string(),
                commit: None,
                path: "Cargo.lock".to_string(),
                line: Some(10),
            },
            Component {
                ecosystem: Ecosystem::CratesIo,
                name: "tokio".to_string(),
                version: "1.40.0".to_string(),
                commit: None,
                path: "Cargo.lock".to_string(),
                line: Some(20),
            },
        ];
        let head = vec![
            // Unchanged (line moved from 10 to 14)
            Component {
                ecosystem: Ecosystem::CratesIo,
                name: "serde".to_string(),
                version: "1.0.200".to_string(),
                commit: None,
                path: "Cargo.lock".to_string(),
                line: Some(14),
            },
            // Upgraded version -> included
            Component {
                ecosystem: Ecosystem::CratesIo,
                name: "tokio".to_string(),
                version: "1.41.0".to_string(),
                commit: None,
                path: "Cargo.lock".to_string(),
                line: Some(25),
            },
            // Newly added crate -> included
            Component {
                ecosystem: Ecosystem::CratesIo,
                name: "openssl".to_string(),
                version: "0.10.55".to_string(),
                commit: None,
                path: "Cargo.lock".to_string(),
                line: Some(40),
            },
        ];

        let added = diff_components(head, base);
        let names: Vec<(&str, &str)> = added
            .iter()
            .map(|c| (c.name.as_str(), c.version.as_str()))
            .collect();
        assert_eq!(names, vec![("tokio", "1.41.0"), ("openssl", "0.10.55")]);
    }
}
