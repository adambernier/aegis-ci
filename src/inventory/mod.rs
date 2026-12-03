pub mod cargo;
pub mod go;
pub mod js;
pub mod python;
pub mod workflows;

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::finding::Finding;
use crate::walk::WalkedFile;

/// Package ecosystems using canonical OSV ecosystem names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Ecosystem {
    CratesIo,
    Npm,
    PyPi,
    Go,
    GitHubActions,
}

impl Ecosystem {
    pub const fn osv_name(self) -> &'static str {
        match self {
            Self::CratesIo => "crates.io",
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Go => "Go",
            Self::GitHubActions => "GitHub Actions",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Default)]
pub struct InventoryResult {
    pub components: Vec<Component>,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

/// Returns true if any walked file is a supported dependency lockfile or GitHub Actions workflow.
pub fn has_inventory_files(files: &[WalkedFile]) -> bool {
    files.iter().any(|file| {
        let rel = file.rel_path.as_str();
        let name = file_name(rel);
        matches!(
            name,
            "Cargo.lock"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "uv.lock"
                | "poetry.lock"
                | "go.mod"
                | "go.sum"
        ) || python::is_requirements_path(rel)
            || workflows::is_workflow_path(rel)
    })
}

/// Extract normalized software/workflow components and static workflow hygiene findings
/// from all supported lockfiles and GitHub Actions workflow definitions.
pub fn extract_inventory(files: &[WalkedFile]) -> InventoryResult {
    let mut result = InventoryResult::default();

    // Track directories containing `go.mod` so we avoid `go.sum` historical false positives
    // when a sibling `go.mod` is present.
    let go_mod_dirs: HashSet<String> = files
        .iter()
        .filter(|f| file_name(&f.rel_path) == "go.mod")
        .map(|f| parent_dir(&f.rel_path))
        .collect();

    for file in files {
        let rel = file.rel_path.as_str();
        let name = file_name(rel);

        let is_workflow = workflows::is_workflow_path(rel);
        let is_requirements = python::is_requirements_path(rel);
        let is_go_sum_fallback = name == "go.sum" && !go_mod_dirs.contains(&parent_dir(rel));

        let supported = matches!(
            name,
            "Cargo.lock"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "uv.lock"
                | "poetry.lock"
                | "go.mod"
        ) || is_go_sum_fallback
            || is_requirements
            || is_workflow;

        if !supported {
            continue;
        }

        let content = match fs::read_to_string(&file.abs_path) {
            Ok(c) => c,
            Err(err) => {
                result
                    .warnings
                    .push(format!("failed to read inventory file {rel}: {err}"));
                continue;
            }
        };

        let parse_res: Result<(), String> =
            match name {
                "Cargo.lock" => cargo::parse_cargo_lock(rel, &content)
                    .map(|comps| result.components.extend(comps)),
                "package-lock.json" => js::parse_package_lock(rel, &content)
                    .map(|comps| result.components.extend(comps)),
                "pnpm-lock.yaml" => {
                    js::parse_pnpm_lock(rel, &content).map(|comps| result.components.extend(comps))
                }
                "yarn.lock" => {
                    js::parse_yarn_lock(rel, &content).map(|comps| result.components.extend(comps))
                }
                "uv.lock" => python::parse_uv_lock(rel, &content)
                    .map(|comps| result.components.extend(comps)),
                "poetry.lock" => python::parse_poetry_lock(rel, &content)
                    .map(|comps| result.components.extend(comps)),
                "go.mod" => {
                    result.components.extend(go::parse_go_mod(rel, &content));
                    Ok(())
                }
                "go.sum" if is_go_sum_fallback => {
                    result.components.extend(go::parse_go_sum(rel, &content));
                    Ok(())
                }
                _ if is_requirements => {
                    result
                        .components
                        .extend(python::parse_requirements_txt(rel, &content));
                    Ok(())
                }
                _ if is_workflow => {
                    let (comps, findings) = workflows::parse_workflow(rel, &content);
                    result.components.extend(comps);
                    result.findings.extend(findings);
                    Ok(())
                }
                _ => Ok(()),
            };

        if let Err(err) = parse_res {
            result
                .warnings
                .push(format!("failed to parse {rel}: {err}"));
        }
    }

    dedup_and_sort(&mut result.components);
    result
}

fn dedup_and_sort(components: &mut Vec<Component>) {
    components.sort_by(|a, b| {
        a.ecosystem
            .cmp(&b.ecosystem)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut seen = HashSet::new();
    components.retain(|c| {
        seen.insert((
            c.ecosystem,
            c.name.clone(),
            c.version.clone(),
            c.commit.clone(),
            c.path.clone(),
        ))
    });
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
