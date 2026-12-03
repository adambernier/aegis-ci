use std::collections::HashMap;

use crate::inventory::{Component, Ecosystem};

#[derive(Debug, Clone)]
enum ReplaceTarget {
    Local,
    Module { name: String, version: String },
}

/// Parse a `go.mod` file (direct and `// indirect` `require` entries), respecting
/// `replace` directives so local or patched replacements do not trigger stale advisories.
pub fn parse_go_mod(rel_path: &str, content: &str) -> Vec<Component> {
    let mut requires: Vec<(String, String, usize)> = Vec::new();
    let mut replaces: HashMap<(String, Option<String>), ReplaceTarget> = HashMap::new();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Block {
        None,
        Require,
        Replace,
    }

    let mut block = Block::None;

    for (idx, raw) in content.lines().enumerate() {
        let line_num = idx + 1;
        let line = strip_go_comment(raw).trim();
        if line.is_empty() {
            continue;
        }

        if block != Block::None {
            if line == ")" {
                block = Block::None;
                continue;
            }
            match block {
                Block::Require => {
                    if let Some((module, ver)) = parse_require_entry(line) {
                        requires.push((module, ver, line_num));
                    }
                }
                Block::Replace => {
                    parse_replace_entry(line, &mut replaces);
                }
                Block::None => {}
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("require")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('('))
        {
            let rest = rest.trim();
            if rest.starts_with('(') {
                if !rest.contains(')') {
                    block = Block::Require;
                }
            } else if let Some((module, ver)) = parse_require_entry(rest) {
                requires.push((module, ver, line_num));
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("replace")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('('))
        {
            let rest = rest.trim();
            if rest.starts_with('(') {
                if !rest.contains(')') {
                    block = Block::Replace;
                }
            } else {
                parse_replace_entry(rest, &mut replaces);
            }
        }
    }

    let mut components = Vec::new();
    for (module, raw_ver, line_num) in requires {
        let replacement = replaces
            .get(&(module.clone(), Some(raw_ver.clone())))
            .or_else(|| replaces.get(&(module.clone(), None)));

        let (final_name, final_ver) = match replacement {
            Some(ReplaceTarget::Local) => continue,
            Some(ReplaceTarget::Module { name, version }) => (name.clone(), version.clone()),
            None => (module, raw_ver),
        };

        components.push(Component {
            ecosystem: Ecosystem::Go,
            name: final_name,
            version: normalize_go_version(&final_ver),
            commit: None,
            path: rel_path.to_string(),
            line: Some(line_num),
        });
    }

    components
}

/// Fallback parser for `go.sum` when no sibling `go.mod` is present.
pub fn parse_go_sum(rel_path: &str, content: &str) -> Vec<Component> {
    let mut components = Vec::new();

    for (idx, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(module) = parts.next() else {
            continue;
        };
        let Some(raw_ver) = parts.next() else {
            continue;
        };
        let Some(_hash) = parts.next() else {
            continue;
        };

        let ver = raw_ver.strip_suffix("/go.mod").unwrap_or(raw_ver);
        components.push(Component {
            ecosystem: Ecosystem::Go,
            name: module.to_string(),
            version: normalize_go_version(ver),
            commit: None,
            path: rel_path.to_string(),
            line: Some(idx + 1),
        });
    }

    components
}

fn strip_go_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or(line)
}

fn parse_require_entry(entry: &str) -> Option<(String, String)> {
    let mut parts = entry.split_whitespace();
    let module = parts.next()?.trim_matches('"');
    let version = parts.next()?.trim_matches('"');
    if module.is_empty() || version.is_empty() {
        return None;
    }
    Some((module.to_string(), version.to_string()))
}

fn parse_replace_entry(entry: &str, out: &mut HashMap<(String, Option<String>), ReplaceTarget>) {
    let Some((left, right)) = entry.split_once("=>") else {
        return;
    };
    let left_parts: Vec<&str> = left.split_whitespace().collect();
    let right_parts: Vec<&str> = right.split_whitespace().collect();
    if left_parts.is_empty() || right_parts.is_empty() {
        return;
    }

    let old_mod = left_parts[0].trim_matches('"').to_string();
    let old_ver = left_parts.get(1).map(|v| v.trim_matches('"').to_string());

    let new_target = right_parts[0].trim_matches('"');
    let target = if right_parts.len() == 1
        || new_target.starts_with("./")
        || new_target.starts_with("../")
        || new_target.starts_with('/')
    {
        ReplaceTarget::Local
    } else {
        ReplaceTarget::Module {
            name: new_target.to_string(),
            version: right_parts[1].trim_matches('"').to_string(),
        }
    };

    out.insert((old_mod, old_ver), target);
}

fn normalize_go_version(ver: &str) -> String {
    ver.trim()
        .strip_prefix('v')
        .unwrap_or(ver.trim())
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_mod_direct_indirect_and_replaces() {
        let gomod = r#"
module example.com/app

go 1.23

require github.com/pkg/errors v0.9.1

require (
	golang.org/x/net v0.17.0
	golang.org/x/sys v0.15.0 // indirect
	example.com/local-fork v0.0.0
	github.com/old/mod v1.0.0
)

replace (
	example.com/local-fork => ./vendor/local-fork
	github.com/old/mod v1.0.0 => github.com/new/mod v1.2.3
)
"#;
        let comps = parse_go_mod("go.mod", gomod);
        let summary: Vec<(&str, &str)> = comps
            .iter()
            .map(|c| (c.name.as_str(), c.version.as_str()))
            .collect();

        assert_eq!(
            summary,
            vec![
                ("github.com/pkg/errors", "0.9.1"),
                ("golang.org/x/net", "0.17.0"),
                ("golang.org/x/sys", "0.15.0"),
                ("github.com/new/mod", "1.2.3"),
            ]
        );
    }

    #[test]
    fn parses_go_sum_fallback() {
        let gosum = "\
golang.org/x/crypto v0.14.0 h1:abc=
golang.org/x/crypto v0.14.0/go.mod h1:def=
";
        let comps = parse_go_sum("go.sum", gosum);
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0].name, "golang.org/x/crypto");
        assert_eq!(comps[0].version, "0.14.0");
    }
}
