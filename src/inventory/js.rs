use std::collections::HashMap;

use serde_json::Value as JsonValue;
use yaml_rust2::{Yaml, YamlLoader};

use crate::inventory::{Component, Ecosystem};

/// Parse npm `package-lock.json` (lockfileVersion 1, 2, and 3).
pub fn parse_package_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let parsed: JsonValue = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let mut components = Vec::new();

    if let Some(packages) = parsed.get("packages").and_then(JsonValue::as_object) {
        let key_lines = index_json_keys(content);
        for (pkg_path, meta) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            if meta.get("link").and_then(JsonValue::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = meta.get("version").and_then(JsonValue::as_str) else {
                continue;
            };
            let name = meta
                .get("name")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .or_else(|| extract_node_modules_name(pkg_path));
            let Some(name) = name else {
                continue;
            };
            let line = key_lines.get(pkg_path).copied();
            components.push(Component {
                ecosystem: Ecosystem::Npm,
                name,
                version: version.to_string(),
                commit: None,
                path: rel_path.to_string(),
                line,
            });
        }
        return Ok(components);
    }

    // Fallback for npm lockfileVersion 1 (`dependencies` tree).
    if let Some(deps) = parsed.get("dependencies").and_then(JsonValue::as_object) {
        let key_lines = index_json_keys(content);
        collect_v1_deps(rel_path, deps, &key_lines, &mut components);
    }

    Ok(components)
}

fn collect_v1_deps(
    rel_path: &str,
    deps: &serde_json::Map<String, JsonValue>,
    key_lines: &HashMap<String, usize>,
    out: &mut Vec<Component>,
) {
    for (name, meta) in deps {
        if let Some(version) = meta.get("version").and_then(JsonValue::as_str) {
            out.push(Component {
                ecosystem: Ecosystem::Npm,
                name: name.clone(),
                version: version.to_string(),
                commit: None,
                path: rel_path.to_string(),
                line: key_lines.get(name).copied(),
            });
        }
        if let Some(nested) = meta.get("dependencies").and_then(JsonValue::as_object) {
            collect_v1_deps(rel_path, nested, key_lines, out);
        }
    }
}

fn extract_node_modules_name(pkg_path: &str) -> Option<String> {
    let idx = pkg_path.rfind("node_modules/")?;
    let name = &pkg_path[idx + "node_modules/".len()..];
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Parse `pnpm-lock.yaml` (supports pnpm v6 and v9 `packages` / `snapshots` keys).
pub fn parse_pnpm_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| e.to_string())?;
    let Some(parsed) = docs.into_iter().next() else {
        return Ok(Vec::new());
    };
    let Some(root) = parsed.as_hash() else {
        return Ok(Vec::new());
    };
    let mut components = Vec::new();
    let line_map = index_yaml_lines(content);

    for section in ["packages", "snapshots"] {
        let Some(map) = root
            .get(&Yaml::String(section.to_string()))
            .and_then(Yaml::as_hash)
        else {
            continue;
        };
        for (key_val, _entry) in map {
            let Some(raw_key) = key_val.as_str() else {
                continue;
            };
            let Some((name, version)) = parse_pnpm_package_key(raw_key) else {
                continue;
            };
            components.push(Component {
                ecosystem: Ecosystem::Npm,
                name,
                version,
                commit: None,
                path: rel_path.to_string(),
                line: line_map.get(raw_key).copied(),
            });
        }
    }

    Ok(components)
}

fn parse_pnpm_package_key(raw: &str) -> Option<(String, String)> {
    // Examples:
    //   pnpm v6: "/lodash@4.17.21", "/@babel/core@7.24.0(peer@1.0.0)", "/foo/1.2.3"
    //   pnpm v9: "lodash@4.17.21", "@babel/core@7.24.0(@types/node@20.0.0)"
    let trimmed = raw.trim().trim_start_matches('/');
    // Strip peer dependency suffix `(...)` or `_...`
    let base = trimmed.split('(').next().unwrap_or(trimmed);

    // Handle scoped packages `@scope/name@version` vs unscoped `name@version`
    if let Some(rest) = base.strip_prefix('@') {
        let (scope, after_scope) = rest.split_once('/')?;
        let (pkg, version) = after_scope
            .split_once('@')
            .or_else(|| after_scope.split_once('/'))?;
        let version = version.split('_').next().unwrap_or(version);
        if pkg.is_empty()
            || version.is_empty()
            || version.starts_with("file:")
            || version.starts_with("link:")
        {
            return None;
        }
        return Some((format!("@{scope}/{pkg}"), version.to_string()));
    }

    let (pkg, version) = base.split_once('@').or_else(|| base.split_once('/'))?;
    let version = version.split('_').next().unwrap_or(version);
    if pkg.is_empty()
        || version.is_empty()
        || version.starts_with("file:")
        || version.starts_with("link:")
    {
        return None;
    }
    Some((pkg.to_string(), version.to_string()))
}

/// Parse `yarn.lock` (supports both Yarn v1 classic and Yarn Berry v2+ YAML format).
pub fn parse_yarn_lock(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    if content.contains("__metadata:") {
        return parse_yarn_berry(rel_path, content);
    }
    Ok(parse_yarn_v1(rel_path, content))
}

fn parse_yarn_v1(rel_path: &str, content: &str) -> Vec<Component> {
    let mut components = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_line: Option<usize> = None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if !line.starts_with(' ') && !line.starts_with('\t') && trimmed.ends_with(':') {
            let header = trimmed.trim_end_matches(':');
            let first_spec = header
                .split(',')
                .next()
                .unwrap_or(header)
                .trim()
                .trim_matches('"');
            current_name = extract_yarn_package_name(first_spec);
            current_line = Some(line_num);
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("version ") {
            let version = rest.trim().trim_matches('"');
            if let (Some(name), false) = (current_name.take(), version.is_empty()) {
                components.push(Component {
                    ecosystem: Ecosystem::Npm,
                    name,
                    version: version.to_string(),
                    commit: None,
                    path: rel_path.to_string(),
                    line: current_line.take(),
                });
            }
        }
    }

    components
}

fn parse_yarn_berry(rel_path: &str, content: &str) -> Result<Vec<Component>, String> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| e.to_string())?;
    let Some(parsed) = docs.into_iter().next() else {
        return Ok(Vec::new());
    };
    let Some(map) = parsed.as_hash() else {
        return Ok(Vec::new());
    };
    let line_map = index_yaml_lines(content);
    let mut components = Vec::new();

    for (key_val, entry) in map {
        let Some(raw_key) = key_val.as_str() else {
            continue;
        };
        if raw_key == "__metadata" {
            continue;
        }
        let Some(version) = entry
            .as_hash()
            .and_then(|h| h.get(&Yaml::String("version".to_string())))
            .and_then(Yaml::as_str)
        else {
            continue;
        };
        if version.starts_with("0.0.0-use.local") {
            continue;
        }
        let first_spec = raw_key.split(',').next().unwrap_or(raw_key).trim();
        let Some(name) = extract_yarn_package_name(first_spec) else {
            continue;
        };
        components.push(Component {
            ecosystem: Ecosystem::Npm,
            name,
            version: version.to_string(),
            commit: None,
            path: rel_path.to_string(),
            line: line_map.get(raw_key).copied(),
        });
    }

    Ok(components)
}

fn extract_yarn_package_name(spec: &str) -> Option<String> {
    let s = spec.trim().trim_matches('"');
    if let Some(rest) = s.strip_prefix('@') {
        let (scope, after_scope) = rest.split_once('/')?;
        let pkg = after_scope.split('@').next()?;
        if pkg.is_empty() {
            return None;
        }
        return Some(format!("@{scope}/{pkg}"));
    }
    let pkg = s.split('@').next()?;
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

fn index_json_keys(content: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some((key, after)) = rest.split_once('"')
            && after.trim_start().starts_with(':')
        {
            map.entry(key.to_string()).or_insert(idx + 1);
        }
    }
    map
}

fn index_yaml_lines(content: &str) -> HashMap<String, usize> {
    let mut map = HashMap::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(before_colon) = trimmed.strip_suffix(':') {
            let key = before_colon.trim().trim_matches('\'').trim_matches('"');
            map.entry(key.to_string()).or_insert(idx + 1);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_lock_v3() {
        let raw = r#"{
  "name": "demo",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo", "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.20" },
    "node_modules/@babel/core": { "version": "7.24.0" },
    "node_modules/a/node_modules/semver": { "version": "7.5.4" },
    "node_modules/local-pkg": { "version": "0.1.0", "link": true }
  }
}"#;
        let comps = parse_package_lock("package-lock.json", raw).expect("parse ok");
        let pairs: Vec<(&str, &str)> = comps
            .iter()
            .map(|c| (c.name.as_str(), c.version.as_str()))
            .collect();
        assert!(pairs.contains(&("lodash", "4.17.20")));
        assert!(pairs.contains(&("@babel/core", "7.24.0")));
        assert!(pairs.contains(&("semver", "7.5.4")));
        assert_eq!(pairs.len(), 3);
    }

    #[test]
    fn parses_pnpm_lock_v6_and_v9() {
        let v9 = r#"
lockfileVersion: '9.0'
packages:
  lodash@4.17.21:
    resolution: {integrity: sha512-abc}
  '@types/node@20.11.5':
    resolution: {integrity: sha512-def}
snapshots:
  'express@4.18.2(@types/node@20.11.5)': {}
"#;
        let comps = parse_pnpm_lock("pnpm-lock.yaml", v9).expect("parse ok");
        let pairs: Vec<(&str, &str)> = comps
            .iter()
            .map(|c| (c.name.as_str(), c.version.as_str()))
            .collect();
        assert!(pairs.contains(&("lodash", "4.17.21")));
        assert!(pairs.contains(&("@types/node", "20.11.5")));
        assert!(pairs.contains(&("express", "4.18.2")));
    }

    #[test]
    fn parses_yarn_v1_and_berry() {
        let v1 = r#"# yarn lockfile v1

"@scope/pkg@^1.0.0":
  version "1.2.3"

lodash@^4.17.20, lodash@^4.17.21:
  version "4.17.21"
"#;
        let comps = parse_yarn_lock("yarn.lock", v1).expect("v1 ok");
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "@scope/pkg");
        assert_eq!(comps[0].version, "1.2.3");
        assert_eq!(comps[0].line, Some(3));
        assert_eq!(comps[1].name, "lodash");
        assert_eq!(comps[1].version, "4.17.21");

        let berry = r#"__metadata:
  version: 8

"axios@npm:^1.6.0":
  version: 1.6.7
  resolution: "axios@npm:1.6.7"
"#;
        let berry_comps = parse_yarn_lock("yarn.lock", berry).expect("berry ok");
        assert_eq!(berry_comps.len(), 1);
        assert_eq!(berry_comps[0].name, "axios");
        assert_eq!(berry_comps[0].version, "1.6.7");
    }
}
