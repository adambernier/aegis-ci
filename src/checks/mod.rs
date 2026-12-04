pub mod ai_config;
pub mod cve;
pub mod event;
pub mod package_age;
pub mod supply_chain;
pub mod unicode;

use std::fs;

use crate::finding::Finding;
use crate::walk::WalkedFile;

/// Run all offline static security detectors (`unicode`, `ai_config`, and `supply_chain`)
/// on a single file's content.
pub fn run_offline_checks_on_content(rel_path: &str, content: &str) -> Vec<Finding> {
    let mut findings = unicode::scan_content(rel_path, content);
    if ai_config::is_ai_config_path(rel_path) {
        findings.extend(ai_config::scan_content(rel_path, content));
    }
    if supply_chain::classify_supply_chain_path(rel_path).is_some() {
        findings.extend(supply_chain::scan_content(rel_path, content));
    }
    findings
}

/// Run all offline static security detectors (`unicode` and `ai_config`) across walked files.
pub fn run_offline_checks(files: &[WalkedFile]) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    for file in files {
        let bytes = match fs::read(&file.abs_path) {
            Ok(b) => b,
            Err(err) => {
                warnings.push(format!("failed to read {}: {err}", file.rel_path));
                continue;
            }
        };

        let content = String::from_utf8_lossy(&bytes);
        findings.extend(run_offline_checks_on_content(&file.rel_path, &content));
    }

    (findings, warnings)
}
