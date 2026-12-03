use std::collections::HashMap;

use serde::Deserialize;

use crate::inventory::{Component, Ecosystem};

#[derive(Debug, Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoPackage>,
}

#[derive(Debug, Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
}

/// Parse a `Cargo.lock` file into crates.io `Component`s.
/// Local workspace crates without a `source` field are skipped so internal crate names
/// do not produce false positives against public crates.io advisories.
pub fn parse_cargo_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let lock: CargoLock = toml::from_str(content).map_err(|e| e.to_string())?;
    let line_index = build_package_line_index(content);
    let mut occurrence_count: HashMap<(String, String), usize> = HashMap::new();

    let mut components = Vec::new();
    for pkg in lock.package {
        let Some(source) = pkg.source.as_deref() else {
            continue;
        };
        if !source.starts_with("registry+") {
            continue;
        }

        let key = (pkg.name.clone(), pkg.version.clone());
        let occ = occurrence_count.entry(key.clone()).or_insert(0);
        let line = line_index
            .get(&key)
            .and_then(|lines| lines.get(*occ).copied());
        *occ += 1;

        components.push(Component {
            ecosystem: Ecosystem::CratesIo,
            name: pkg.name,
            version: pkg.version,
            commit: None,
            path: rel_path.to_string(),
            line,
        });
    }

    Ok(components)
}

fn build_package_line_index(content: &str) -> HashMap<(String, String), Vec<usize>> {
    let mut map: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut current_name: Option<String> = None;
    let mut current_line: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw.trim();

        if trimmed == "[[package]]" {
            current_name = None;
            current_line = None;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("name = \"")
            && let Some(name) = rest.strip_suffix('"')
        {
            current_name = Some(name.to_string());
            current_line = Some(line_num);
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("version = \"")
            && let Some(ver) = rest.strip_suffix('"')
            && let (Some(name), Some(line)) = (current_name.take(), current_line.take())
        {
            map.entry((name, ver.to_string())).or_default().push(line);
        }
    }

    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_crates_and_skips_local_workspace_members() {
        let lock = r#"
version = 4

[[package]]
name = "aegis-ci"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.44.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let comps = parse_cargo_lock("Cargo.lock", lock).expect("parse ok");
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "serde");
        assert_eq!(comps[0].version, "1.0.219");
        assert_eq!(comps[0].ecosystem, Ecosystem::CratesIo);
        assert_eq!(comps[0].line, Some(9));
        assert_eq!(comps[1].name, "tokio");
        assert_eq!(comps[1].line, Some(14));
    }
}
