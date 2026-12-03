use std::fs;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aegis-ci"))
}

#[test]
fn scan_text_and_json_outputs() {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("README.md"), "# demo\n").unwrap();
    fs::write(dir.path().join(".cursorrules"), "rules\n").unwrap();

    let text_out = bin().args(["scan"]).arg(dir.path()).output().expect("run");
    assert_eq!(text_out.status.code(), Some(0));
    let stdout = String::from_utf8(text_out.stdout).unwrap();
    assert!(stdout.contains("aegis-ci: 0 findings (2 files scanned)"));

    let json_out = bin()
        .args(["scan", "--format", "json"])
        .arg(dir.path())
        .output()
        .expect("run");
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid json");
    assert_eq!(parsed["tool"], "aegis-ci");
    assert_eq!(parsed["files_scanned"], 2);
    assert_eq!(parsed["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn scan_sarif_writes_output_file_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("repo");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("lib.rs"), "pub fn ok() {}\n").unwrap();

    let sarif_path = dir.path().join("out/aegis.sarif");
    let out = bin()
        .args(["scan", "--format", "sarif", "--output"])
        .arg(&sarif_path)
        .arg(&target)
        .output()
        .expect("run");

    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "stdout should stay empty when --output is set"
    );

    let sarif_raw = fs::read_to_string(&sarif_path).expect("sarif file written");
    let parsed: Value = serde_json::from_str(&sarif_raw).expect("valid sarif json");
    assert_eq!(parsed["version"], "2.1.0");
    assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "aegis-ci");
}

#[test]
fn scan_missing_path_exits_with_code_2() {
    let out = bin()
        .args(["scan", "/nonexistent/aegis-ci-missing-dir"])
        .output()
        .expect("run");

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("aegis-ci error:"));
}
