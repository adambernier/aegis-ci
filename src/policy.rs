use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::finding::{CheckKind, Finding, Severity, SuppressedFinding, Urgency};
use crate::walk::matches_path_prefix;

pub const DEFAULT_POLICY_FILENAME: &str = ".aegis.toml";
pub const SUPPORTED_POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RuleMeta {
    pub id: &'static str,
    pub category: &'static str,
    pub default_severity: &'static str,
    pub mode: &'static str,
    pub description: &'static str,
}

pub const BUILTIN_RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "unicode/bidi-override",
        category: "unicode",
        default_severity: "high",
        mode: "offline",
        description: "Trojan Source bidirectional (BiDi) override/isolate control characters",
    },
    RuleMeta {
        id: "unicode/tag-block",
        category: "unicode",
        default_severity: "critical",
        mode: "offline",
        description: "Invisible Unicode Tag-block (U+E0000-U+E007F) smuggled ASCII payload",
    },
    RuleMeta {
        id: "unicode/variation-selector-stego",
        category: "unicode",
        default_severity: "critical",
        mode: "offline",
        description: "Variation-selector (VS1..VS256) byte steganography payload",
    },
    RuleMeta {
        id: "unicode/zero-width",
        category: "unicode",
        default_severity: "medium",
        mode: "offline",
        description: "Suspicious isolated zero-width or mid-file BOM format characters",
    },
    RuleMeta {
        id: "unicode/mixed-script-homoglyph",
        category: "unicode",
        default_severity: "high",
        mode: "offline",
        description: "Mixed Latin + Cyrillic/Greek homoglyph spoofing in identifiers or hostnames",
    },
    RuleMeta {
        id: "ai-config/instruction-override",
        category: "ai-config",
        default_severity: "critical",
        mode: "offline",
        description: "Prompt-injection instruction override or concealment directive in AI config",
    },
    RuleMeta {
        id: "ai-config/shell-exfiltration",
        category: "ai-config",
        default_severity: "critical",
        mode: "offline",
        description: "Piped remote script execution, base64 decode-to-shell, or credential exfiltration in AI config",
    },
    RuleMeta {
        id: "ai-config/hidden-comment-directive",
        category: "ai-config",
        default_severity: "critical",
        mode: "offline",
        description: "Agent-targeting instruction or shell payload hidden inside HTML comments",
    },
    RuleMeta {
        id: "ai-config/markdown-exfiltration",
        category: "ai-config",
        default_severity: "critical",
        mode: "offline",
        description: "Zero-click Markdown/HTML image beacon exfiltrating secrets or env placeholders",
    },
    RuleMeta {
        id: "ai-config/mcp-shell-wrapper",
        category: "ai-config",
        default_severity: "high",
        mode: "offline",
        description: "MCP server launches raw shell wrapper (sh/bash/cmd/powershell -c)",
    },
    RuleMeta {
        id: "ai-config/mcp-unpinned-runner",
        category: "ai-config",
        default_severity: "high",
        mode: "offline",
        description: "MCP server executes unpinned npx/uvx/pnpx/bunx/pipx package",
    },
    RuleMeta {
        id: "ai-config/mcp-overbroad-mount",
        category: "ai-config",
        default_severity: "high",
        mode: "offline",
        description: "MCP server mounts sensitive host root or credential directory (/, ~, ~/.ssh, ~/.aws)",
    },
    RuleMeta {
        id: "ai-config/mcp-insecure-url",
        category: "ai-config",
        default_severity: "high",
        mode: "offline",
        description: "Plaintext remote http:// or ephemeral tunnel URL in MCP server config",
    },
    RuleMeta {
        id: "ai-config/mcp-hardcoded-secret",
        category: "ai-config",
        default_severity: "medium",
        mode: "offline",
        description: "Literal credential value committed inside MCP server env map",
    },
    RuleMeta {
        id: "ai-config/unsafe-agent-permissions",
        category: "ai-config",
        default_severity: "high",
        mode: "offline",
        description: "Committed agent settings disable permission prompts or auto-allow Bash(*)",
    },
    RuleMeta {
        id: "actions/unpinned-tag",
        category: "actions",
        default_severity: "medium",
        mode: "offline",
        description: "GitHub Action pinned to mutable semver tag instead of 40-char commit SHA",
    },
    RuleMeta {
        id: "actions/unpinned-branch",
        category: "actions",
        default_severity: "high",
        mode: "offline",
        description: "GitHub Action pinned to floating branch ref (@main/@master/@HEAD)",
    },
    RuleMeta {
        id: "actions/script-injection",
        category: "actions",
        default_severity: "critical",
        mode: "offline",
        description: "Untrusted ${{ github.event.* }} / head_ref interpolated inside run: or github-script",
    },
    RuleMeta {
        id: "actions/pull-request-target-checkout",
        category: "actions",
        default_severity: "critical",
        mode: "offline",
        description: "pull_request_target workflow checks out untrusted PR head (Pwn Request)",
    },
    RuleMeta {
        id: "actions/dangerous-permissions",
        category: "actions",
        default_severity: "high",
        mode: "offline",
        description: "permissions: write-all or sensitive write scopes on untrusted triggers",
    },
    RuleMeta {
        id: "event/instruction-override",
        category: "event",
        default_severity: "critical",
        mode: "offline",
        description: "Prompt-injection instruction override in PR, issue, comment, or tool output",
    },
    RuleMeta {
        id: "event/hidden-comment-directive",
        category: "event",
        default_severity: "critical",
        mode: "offline",
        description: "Review-hijack or agent directive hidden in HTML/Markdown comments",
    },
    RuleMeta {
        id: "event/markdown-exfiltration",
        category: "event",
        default_severity: "critical",
        mode: "offline",
        description: "Zero-click Markdown/HTML image data exfiltration beacon in metadata",
    },
    RuleMeta {
        id: "event/shell-exfiltration",
        category: "event",
        default_severity: "critical",
        mode: "offline",
        description: "Obfuscated shell/credential exfiltration payload in PR/issue metadata or branch name",
    },
    RuleMeta {
        id: "supply-chain/vscode-auto-task",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Auto-executing .vscode/tasks.json task (runOn: folderOpen)",
    },
    RuleMeta {
        id: "supply-chain/devcontainer-hook",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Suspicious shell/remote payload in .devcontainer.json lifecycle command",
    },
    RuleMeta {
        id: "supply-chain/package-install-hook",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Suspicious network or shell payload in package.json install/prepare script",
    },
    RuleMeta {
        id: "supply-chain/build-script-exec",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Suspicious network or command execution in Rust build.rs",
    },
    RuleMeta {
        id: "supply-chain/python-setup-hook",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Suspicious network or subprocess execution in Python setup.py",
    },
    RuleMeta {
        id: "supply-chain/python-extra-index-url",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "--extra-index-url or plaintext http:// index URL in requirements*.txt",
    },
    RuleMeta {
        id: "supply-chain/lockfile-unexpected-registry",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Unexpected non-registry host or plaintext http:// package URL in JS/Python lockfiles",
    },
    RuleMeta {
        id: "supply-chain/cargo-insecure-source",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Unencrypted http:// or git:// dependency source in Cargo.toml or Cargo.lock",
    },
    RuleMeta {
        id: "supply-chain/dockerfile-shell-exec",
        category: "supply-chain",
        default_severity: "critical",
        mode: "offline",
        description: "Piped remote script execution (curl/wget | sh) or reverse shell in Dockerfile RUN",
    },
    RuleMeta {
        id: "supply-chain/dockerfile-insecure-add",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Unencrypted plaintext http:// URL in Dockerfile ADD instruction",
    },
    RuleMeta {
        id: "supply-chain/dockerfile-unpinned-latest",
        category: "supply-chain",
        default_severity: "medium",
        mode: "offline",
        description: "Unpinned :latest or untagged base image in Dockerfile FROM instruction",
    },
    RuleMeta {
        id: "supply-chain/dockerfile-hardcoded-secret",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Hardcoded secret or token literal in Dockerfile ENV or ARG instruction",
    },
    RuleMeta {
        id: "supply-chain/new-package-age",
        category: "supply-chain",
        default_severity: "medium",
        mode: "online",
        description: "Brand-new npm/PyPI/crates.io package (<14 days old) added in git diff (AI slopsquatting)",
    },
    RuleMeta {
        id: "supply-chain/new-version-age",
        category: "supply-chain",
        default_severity: "medium",
        mode: "online",
        description: "Freshly published npm/PyPI/crates.io package version (<48h old) in git diff (account-takeover cooldown)",
    },
    RuleMeta {
        id: "supply-chain/security-holding-package",
        category: "supply-chain",
        default_severity: "critical",
        mode: "online",
        description: "npm 0.0.1-security / security holding package takedown stub referenced in git diff",
    },
    RuleMeta {
        id: "supply-chain/yanked-package",
        category: "supply-chain",
        default_severity: "medium",
        mode: "online",
        description: "Yanked PyPI or crates.io package version added or upgraded in git diff (High/Critical for security/malware)",
    },
    RuleMeta {
        id: "supply-chain/npm-install-script",
        category: "supply-chain",
        default_severity: "high",
        mode: "online",
        description: "Dangerous, newly introduced, or fresh-release npm preinstall/install/postinstall script in registry metadata",
    },
    RuleMeta {
        id: "supply-chain/npm-provenance-dropped",
        category: "supply-chain",
        default_severity: "high",
        mode: "online",
        description: "npm release dropped Sigstore/OIDC provenance attestation present in earlier versions",
    },
    RuleMeta {
        id: "supply-chain/typosquat-package",
        category: "supply-chain",
        default_severity: "high",
        mode: "offline",
        description: "Newly added npm/PyPI/crates.io package name closely resembles a widely used popular package",
    },
    RuleMeta {
        id: "hook/shell-exfiltration",
        category: "hook",
        default_severity: "critical",
        mode: "offline",
        description: "Piped remote script execution or credential exfiltration in AI agent shell hook",
    },
    RuleMeta {
        id: "hook/obfuscated-exec",
        category: "hook",
        default_severity: "high",
        mode: "offline",
        description: "Obfuscated inline node -e / python -c payload in AI agent shell hook",
    },
    RuleMeta {
        id: "cve/<ADVISORY-ID>",
        category: "cve",
        default_severity: "varies",
        mode: "online",
        description: "OSV vulnerability & OpenSSF MAL-* malware audit enriched with CISA KEV, FIRST EPSS, and RECENT tags",
    },
];

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("failed to read policy file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse policy file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("unsupported policy version {version} in {path} (expected {SUPPORTED_POLICY_VERSION})")]
    UnsupportedVersion { path: PathBuf, version: u32 },
    #[error("invalid policy in {path}: {message}")]
    Invalid { path: PathBuf, message: String },
}

const fn default_version() -> u32 {
    SUPPORTED_POLICY_VERSION
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub scan: ScanPolicy,
    #[serde(default)]
    pub rules: BTreeMap<String, RuleOverride>,
    #[serde(default)]
    pub suppress: Vec<SuppressionRule>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: SUPPORTED_POLICY_VERSION,
            scan: ScanPolicy::default(),
            rules: BTreeMap::new(),
            suppress: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanPolicy {
    pub fail_on: Option<Severity>,
    pub recent_days: Option<u64>,
    pub epss_threshold: Option<f64>,
    pub new_package_days: Option<u64>,
    pub new_version_hours: Option<u64>,
    pub timeout: Option<u64>,
    pub offline: Option<bool>,
    pub strict_network: Option<bool>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleOverride {
    Off,
    Low,
    Medium,
    High,
    Critical,
}

impl RuleOverride {
    pub const fn to_severity(self) -> Option<Severity> {
        match self {
            Self::Off => None,
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
            Self::Critical => Some(Severity::Critical),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRule {
    pub id: Option<String>,
    pub package: Option<String>,
    pub ecosystem: Option<String>,
    pub path: Option<String>,
    pub reason: String,
    pub expires: Option<String>,
}

impl SuppressionRule {
    pub fn parsed_expires(&self) -> Option<Date> {
        self.expires
            .as_deref()
            .and_then(|raw| parse_strict_iso_date(raw.trim()))
    }

    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(id) = &self.id {
            parts.push(format!("id={}", id.trim()));
        }
        if let Some(pkg) = &self.package {
            parts.push(format!("package={}", pkg.trim()));
        }
        if let Some(eco) = &self.ecosystem {
            parts.push(format!("ecosystem={}", eco.trim()));
        }
        if let Some(path) = &self.path {
            parts.push(format!("path={}", path.trim()));
        }
        parts.join(", ")
    }

    fn targets_cve(&self) -> bool {
        if self.package.is_some() {
            return true;
        }
        let Some(id) = self.id.as_deref() else {
            return false;
        };
        let upper = id.trim().to_ascii_uppercase();
        upper.starts_with("CVE/")
            || upper.starts_with("CVE-")
            || upper.starts_with("GHSA-")
            || upper.starts_with("MAL-")
            || upper.starts_with("RUSTSEC-")
            || upper.starts_with("PYSEC-")
            || upper.starts_with("GO-")
    }

    pub fn matches(&self, finding: &Finding) -> bool {
        if let Some(id) = &self.id
            && !matches_id(finding, id)
        {
            return false;
        }

        if let Some(path_pat) = &self.path
            && !matches_path_prefix(&finding.path, path_pat)
        {
            return false;
        }

        if let Some(pkg) = &self.package {
            let Some(finding_pkg) = finding_detail_str(finding, "package") else {
                return false;
            };
            if !finding_pkg.eq_ignore_ascii_case(pkg.trim()) {
                return false;
            }
        }

        if let Some(eco) = &self.ecosystem {
            let Some(finding_eco) = finding_detail_str(finding, "ecosystem") else {
                return false;
            };
            if canonical_ecosystem(finding_eco) != canonical_ecosystem(eco) {
                return false;
            }
        }

        true
    }
}

#[derive(Debug, Default)]
pub struct PolicyOutcome {
    pub active: Vec<Finding>,
    pub suppressed: Vec<SuppressedFinding>,
    pub warnings: Vec<String>,
}

impl Policy {
    pub fn from_str(raw: &str, path: &Path) -> Result<Self, PolicyError> {
        let policy: Self = toml::from_str(raw).map_err(|source| PolicyError::Parse {
            path: path.to_path_buf(),
            source,
        })?;
        policy.validate(path)?;
        Ok(policy)
    }

    pub fn load_file(path: &Path) -> Result<Self, PolicyError> {
        let raw = fs::read_to_string(path).map_err(|source| PolicyError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_str(&raw, path)
    }

    pub fn validate(&self, path: &Path) -> Result<(), PolicyError> {
        if self.version != SUPPORTED_POLICY_VERSION {
            return Err(PolicyError::UnsupportedVersion {
                path: path.to_path_buf(),
                version: self.version,
            });
        }

        if let Some(th) = self.scan.epss_threshold
            && (!th.is_finite() || !(0.0..=1.0).contains(&th))
        {
            return Err(PolicyError::Invalid {
                path: path.to_path_buf(),
                message: format!(
                    "scan.epss_threshold '{th}' must be between 0.0 and 1.0 inclusive"
                ),
            });
        }

        for (idx, rule) in self.suppress.iter().enumerate() {
            if rule.reason.trim().is_empty() {
                return Err(PolicyError::Invalid {
                    path: path.to_path_buf(),
                    message: format!("suppress[{idx}].reason must not be empty"),
                });
            }

            for (field, val) in [
                ("id", &rule.id),
                ("package", &rule.package),
                ("ecosystem", &rule.ecosystem),
                ("path", &rule.path),
            ] {
                if let Some(s) = val
                    && s.trim().is_empty()
                {
                    return Err(PolicyError::Invalid {
                        path: path.to_path_buf(),
                        message: format!("suppress[{idx}].{field} must not be blank"),
                    });
                }
            }

            if rule.id.is_none() && rule.package.is_none() && rule.path.is_none() {
                return Err(PolicyError::Invalid {
                    path: path.to_path_buf(),
                    message: format!(
                        "suppress[{idx}] must specify at least one of id, package, or path"
                    ),
                });
            }

            if let Some(raw_exp) = &rule.expires
                && parse_strict_iso_date(raw_exp.trim()).is_none()
            {
                return Err(PolicyError::Invalid {
                    path: path.to_path_buf(),
                    message: format!(
                        "suppress[{idx}].expires '{}' must be a valid YYYY-MM-DD date",
                        raw_exp
                    ),
                });
            }
        }

        Ok(())
    }

    /// Apply rule overrides and active suppressions using the current UTC date.
    pub fn apply(&self, findings: Vec<Finding>, apply_suppressions: bool) -> PolicyOutcome {
        let today = Timestamp::now().to_zoned(TimeZone::UTC).date();
        self.apply_with_date(findings, today, apply_suppressions)
    }

    /// Apply rule overrides and active suppressions relative to `today` (UTC date).
    pub fn apply_with_date(
        &self,
        findings: Vec<Finding>,
        today: Date,
        apply_suppressions: bool,
    ) -> PolicyOutcome {
        let mut outcome = PolicyOutcome::default();

        for rule_id in self.rules.keys() {
            if !is_known_rule_id(rule_id) {
                outcome.warnings.push(format!(
                    "unknown rule '{rule_id}' in [rules] policy override"
                ));
            }
        }

        let mut active_suppressions: Vec<&SuppressionRule> = Vec::new();
        if apply_suppressions {
            for rule in &self.suppress {
                match rule.parsed_expires() {
                    Some(exp) if exp < today => {
                        outcome.warnings.push(format!(
                            "suppression ({}) expired on {exp}; entry ignored",
                            rule.summary(),
                        ));
                    }
                    None => {
                        if rule.targets_cve() {
                            outcome.warnings.push(format!(
                                "CVE suppression ({}) has no expiration date; consider adding expires = \"YYYY-MM-DD\"",
                                rule.summary()
                            ));
                        }
                        active_suppressions.push(rule);
                    }
                    Some(_) => {
                        active_suppressions.push(rule);
                    }
                }
            }
        }

        for mut finding in findings {
            if let Some(&override_val) = self.rules.get(&finding.rule_id) {
                match override_val.to_severity() {
                    None => continue,
                    Some(sev) => finding.severity = sev,
                }
            }

            if apply_suppressions
                && let Some(matched) = active_suppressions
                    .iter()
                    .find(|rule| rule.matches(&finding))
            {
                if finding.urgency.contains(&Urgency::Malware) {
                    outcome.warnings.push(format!(
                        "suppressing MALWARE finding {} at {} — reason: {}",
                        finding.rule_id,
                        finding.path,
                        matched.reason.trim()
                    ));
                }
                if finding.urgency.contains(&Urgency::Kev) {
                    outcome.warnings.push(format!(
                        "suppressing CISA KEV finding {} at {} — reason: {}",
                        finding.rule_id,
                        finding.path,
                        matched.reason.trim()
                    ));
                }
                outcome.suppressed.push(SuppressedFinding {
                    finding,
                    reason: matched.reason.trim().to_string(),
                    expires: matched.expires.as_deref().map(|s| s.trim().to_string()),
                });
                continue;
            }

            outcome.active.push(finding);
        }

        outcome
    }
}

/// Discover and load `.aegis.toml` unless `no_config` is set.
///
/// - If `explicit_config` is `Some`, loads strictly from that path (erroring if absent).
/// - Otherwise, looks for `.aegis.toml` in `scan_path` (or its parent directory if scanning a single file).
pub fn load_policy(
    scan_path: &Path,
    explicit_config: Option<&Path>,
    no_config: bool,
) -> Result<Option<(PathBuf, Policy)>, PolicyError> {
    if no_config {
        return Ok(None);
    }

    if let Some(cfg_path) = explicit_config {
        let policy = Policy::load_file(cfg_path)?;
        return Ok(Some((cfg_path.to_path_buf(), policy)));
    }

    let base_dir = if scan_path.is_dir() {
        scan_path
    } else if scan_path.is_file() {
        scan_path.parent().unwrap_or_else(|| Path::new("."))
    } else {
        return Ok(None);
    };

    let candidate = base_dir.join(DEFAULT_POLICY_FILENAME);
    if candidate.is_file() {
        let policy = Policy::load_file(&candidate)?;
        Ok(Some((candidate, policy)))
    } else {
        Ok(None)
    }
}

fn parse_strict_iso_date(raw: &str) -> Option<Date> {
    if raw.len() != 10 {
        return None;
    }
    let parsed: Date = raw.parse().ok()?;
    (parsed.to_string() == raw).then_some(parsed)
}

fn is_known_rule_id(rule_id: &str) -> bool {
    BUILTIN_RULES
        .iter()
        .any(|r| r.id == rule_id && r.id != "cve/<ADVISORY-ID>")
        || rule_id.starts_with("cve/")
}

/// Filter built-in rule metadata by optional category and/or mode (`offline` | `online`).
pub fn filter_rules(category: Option<&str>, mode: Option<&str>) -> Vec<&'static RuleMeta> {
    BUILTIN_RULES
        .iter()
        .filter(|r| {
            category
                .map(|c| r.category.eq_ignore_ascii_case(c))
                .unwrap_or(true)
        })
        .filter(|r| mode.map(|m| r.mode.eq_ignore_ascii_case(m)).unwrap_or(true))
        .collect()
}

/// Render filtered built-in rules as an aligned CLI table.
pub fn render_rules_table(rules: &[&RuleMeta]) -> String {
    if rules.is_empty() {
        return "No matching rules.\n".to_string();
    }

    let id_w = rules.iter().map(|r| r.id.len()).max().unwrap_or(7).max(7);
    let cat_w = rules
        .iter()
        .map(|r| r.category.len())
        .max()
        .unwrap_or(8)
        .max(8);
    let sev_w = 8usize;
    let mode_w = 7usize;

    let mut out = format!(
        "{:<id_w$}  {:<cat_w$}  {:<sev_w$}  {:<mode_w$}  DESCRIPTION\n",
        "RULE ID", "CATEGORY", "SEVERITY", "MODE"
    );
    out.push_str(&format!(
        "{:-<id_w$}  {:-<cat_w$}  {:-<sev_w$}  {:-<mode_w$}  {:-<40}\n",
        "", "", "", "", ""
    ));
    for r in rules {
        out.push_str(&format!(
            "{:<id_w$}  {:<cat_w$}  {:<sev_w$}  {:<mode_w$}  {}\n",
            r.id, r.category, r.default_severity, r.mode, r.description
        ));
    }
    out
}

/// Compute a UTC `YYYY-MM-DD` expiry date `days_from_now` days in the future.
pub fn compute_expiry_date(days_from_now: u64) -> String {
    let clamped_days = days_from_now.min(3650) as i64;
    let future = Timestamp::now()
        .checked_add(SignedDuration::from_hours(clamped_days * 24))
        .unwrap_or_else(|_| Timestamp::now());
    future.to_zoned(TimeZone::UTC).date().to_string()
}

/// Generate deduplicated, expiring `[[suppress]]` TOML blocks for active findings.
///
/// Returns `(rendered_toml, unique_entry_count, warnings)`.
pub fn generate_baseline_toml(
    findings: &[Finding],
    reason: &str,
    expires: &str,
    include_header: bool,
) -> (String, usize, Vec<String>) {
    type BaselineKey = (String, Option<String>, Option<String>, Option<String>);

    let mut warnings = Vec::new();
    let mut seen: BTreeSet<BaselineKey> = BTreeSet::new();
    let mut entries = Vec::new();

    for f in findings {
        if f.urgency.contains(&Urgency::Malware) {
            warnings.push(format!(
                "baseline includes active MALWARE finding {} at {} — review and remove immediately rather than suppressing",
                f.rule_id, f.path
            ));
        }
        if f.urgency.contains(&Urgency::Kev) {
            warnings.push(format!(
                "baseline includes actively exploited CISA KEV finding {} at {} — prioritize patching",
                f.rule_id, f.path
            ));
        }

        let (id, path, package, ecosystem) = if f.check == CheckKind::Cve {
            let pkg = f
                .details
                .as_ref()
                .and_then(|d| d.get("package"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let eco = f
                .details
                .as_ref()
                .and_then(|d| d.get("ecosystem"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let primary_id = f
                .details
                .as_ref()
                .and_then(|d| d.get("primary_id"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| f.rule_id.clone());
            (primary_id, None, pkg, eco)
        } else {
            let normalized_path = f.path.trim_start_matches("./").replace('\\', "/");
            let p = if normalized_path.is_empty() {
                None
            } else {
                Some(normalized_path)
            };
            (f.rule_id.clone(), p, None, None)
        };

        let key = (id.clone(), path.clone(), package.clone(), ecosystem.clone());
        if seen.insert(key) {
            entries.push((id, path, package, ecosystem));
        }
    }

    let mut out = String::new();
    if include_header {
        out.push_str("# Generated by `aegis-ci baseline`\nversion = 1\n");
    }

    let escaped_reason = escape_toml_basic_string(reason);
    let escaped_expires = escape_toml_basic_string(expires);

    for (id, path, package, ecosystem) in &entries {
        out.push_str("\n[[suppress]]\n");
        out.push_str(&format!("id = \"{}\"\n", escape_toml_basic_string(id)));
        if let Some(p) = path {
            out.push_str(&format!("path = \"{}\"\n", escape_toml_basic_string(p)));
        }
        if let Some(pkg) = package {
            out.push_str(&format!(
                "package = \"{}\"\n",
                escape_toml_basic_string(pkg)
            ));
        }
        if let Some(eco) = ecosystem {
            out.push_str(&format!(
                "ecosystem = \"{}\"\n",
                escape_toml_basic_string(eco)
            ));
        }
        out.push_str(&format!("reason = \"{escaped_reason}\"\n"));
        out.push_str(&format!("expires = \"{escaped_expires}\"\n"));
    }

    (out, entries.len(), warnings)
}

fn escape_toml_basic_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

fn strip_cve_prefix(raw: &str) -> &str {
    if raw.len() >= 4 && raw[..4].eq_ignore_ascii_case("cve/") {
        &raw[4..]
    } else {
        raw
    }
}

fn matches_id(finding: &Finding, raw_id: &str) -> bool {
    let needle = raw_id.trim();
    if finding.rule_id.eq_ignore_ascii_case(needle) {
        return true;
    }

    let bare_needle = strip_cve_prefix(needle);
    if finding.check == CheckKind::Cve {
        if strip_cve_prefix(&finding.rule_id).eq_ignore_ascii_case(bare_needle) {
            return true;
        }
        if let Some(id_val) = finding_detail_str(finding, "id")
            && id_val.eq_ignore_ascii_case(bare_needle)
        {
            return true;
        }
        for key in ["related_ids", "aliases", "cve_ids"] {
            if finding_detail_str_list_contains(finding, key, bare_needle) {
                return true;
            }
        }
    }

    false
}

fn finding_detail_str<'a>(finding: &'a Finding, key: &str) -> Option<&'a str> {
    finding
        .details
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get(key))
        .and_then(Value::as_str)
}

fn finding_detail_str_list_contains(finding: &Finding, key: &str, target: &str) -> bool {
    finding
        .details
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get(key))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|item| item.eq_ignore_ascii_case(target))
        })
}

fn canonical_ecosystem(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cargo" | "rust" | "crates.io" | "crates" => "crates.io".to_string(),
        "npm" | "js" | "javascript" | "node" => "npm".to_string(),
        "pypi" | "python" | "pip" => "pypi".to_string(),
        "go" | "golang" => "go".to_string(),
        "github actions" | "github-actions" | "actions" => "github actions".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn date(y: i16, m: i8, d: i8) -> Date {
        Date::new(y, m, d).unwrap()
    }

    fn cve_finding(
        primary: &str,
        cve_alias: &str,
        related: &str,
        package: &str,
        ecosystem: &str,
        kev: bool,
    ) -> Finding {
        Finding {
            rule_id: format!("cve/{primary}"),
            check: CheckKind::Cve,
            severity: if kev {
                Severity::Critical
            } else {
                Severity::High
            },
            urgency: if kev { vec![Urgency::Kev] } else { vec![] },
            title: format!("Vulnerable dependency {package}@1.0.0"),
            message: "affected".to_string(),
            path: "Cargo.lock".to_string(),
            line: Some(12),
            column: None,
            remediation: None,
            details: Some(json!({
                "id": primary,
                "related_ids": [related],
                "aliases": [cve_alias],
                "cve_ids": [cve_alias],
                "ecosystem": ecosystem,
                "package": package,
                "version": "1.0.0",
            })),
        }
    }

    fn static_finding(rule_id: &str, severity: Severity, path: &str) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            check: CheckKind::AiConfig,
            severity,
            urgency: vec![],
            title: "Static finding".to_string(),
            message: "msg".to_string(),
            path: path.to_string(),
            line: Some(3),
            column: None,
            remediation: None,
            details: None,
        }
    }

    #[test]
    fn parses_full_policy_and_rejects_unknown_fields() {
        let raw = r#"
version = 1

[scan]
fail_on = "medium"
recent_days = 14
timeout = 20
offline = true
strict_network = true
exclude = ["tests/fixtures/adversarial"]

[rules]
"actions/unpinned-tag" = "low"
"unicode/zero-width" = "off"

[[suppress]]
id = "CVE-2026-0001"
package = "demo"
ecosystem = "cargo"
path = "Cargo.lock"
reason = "Client-only usage"
expires = "2027-01-15"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).expect("valid policy");
        assert_eq!(policy.scan.fail_on, Some(Severity::Medium));
        assert_eq!(policy.scan.recent_days, Some(14));
        assert_eq!(policy.rules["actions/unpinned-tag"], RuleOverride::Low);
        assert_eq!(policy.rules["unicode/zero-width"], RuleOverride::Off);
        assert_eq!(policy.suppress.len(), 1);

        let bad_field = r#"
[scan]
fail-on = "high"
"#;
        let err = Policy::from_str(bad_field, Path::new(".aegis.toml")).unwrap_err();
        assert!(matches!(err, PolicyError::Parse { .. }));
    }

    #[test]
    fn validates_suppression_selectors_reason_and_expiry_format() {
        let empty_reason = r#"
[[suppress]]
id = "unicode/zero-width"
reason = "   "
"#;
        assert!(matches!(
            Policy::from_str(empty_reason, Path::new(".aegis.toml")),
            Err(PolicyError::Invalid { .. })
        ));

        let no_selector = r#"
[[suppress]]
ecosystem = "crates.io"
reason = "Too broad"
"#;
        assert!(matches!(
            Policy::from_str(no_selector, Path::new(".aegis.toml")),
            Err(PolicyError::Invalid { .. })
        ));

        let bad_date = r#"
[[suppress]]
id = "CVE-2026-0001"
reason = "Bad date"
expires = "2026-1-5"
"#;
        assert!(matches!(
            Policy::from_str(bad_date, Path::new(".aegis.toml")),
            Err(PolicyError::Invalid { .. })
        ));

        let bad_epss = r#"
[scan]
epss_threshold = 1.5
"#;
        assert!(matches!(
            Policy::from_str(bad_epss, Path::new(".aegis.toml")),
            Err(PolicyError::Invalid { .. })
        ));
    }

    #[test]
    fn suppresses_cve_by_alias_and_related_id_and_warns_on_kev() {
        let raw = r#"
[[suppress]]
id = "CVE-2026-9999"
package = "openssl-sys"
ecosystem = "cargo"
reason = "Not reachable"
expires = "2026-12-31"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let finding = cve_finding(
            "GHSA-xxxx-yyyy-zzzz",
            "CVE-2026-9999",
            "RUSTSEC-2026-0001",
            "openssl-sys",
            "crates.io",
            true,
        );

        let outcome = policy.apply_with_date(vec![finding], date(2026, 12, 31), true);
        assert!(outcome.active.is_empty());
        assert_eq!(outcome.suppressed.len(), 1);
        assert_eq!(outcome.suppressed[0].reason, "Not reachable");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("suppressing CISA KEV finding")),
            "expected KEV suppression warning, got {:?}",
            outcome.warnings
        );
    }

    #[test]
    fn expired_suppression_resurfaces_finding_and_emits_warning() {
        let raw = r#"
[[suppress]]
id = "RUSTSEC-2026-0001"
reason = "Temporary exception"
expires = "2026-12-01"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let finding = cve_finding(
            "GHSA-xxxx-yyyy-zzzz",
            "CVE-2026-9999",
            "RUSTSEC-2026-0001",
            "demo",
            "crates.io",
            false,
        );

        let outcome = policy.apply_with_date(vec![finding], date(2026, 12, 2), true);
        assert_eq!(outcome.active.len(), 1);
        assert!(outcome.suppressed.is_empty());
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("expired on 2026-12-01"))
        );
    }

    #[test]
    fn warns_when_cve_suppression_lacks_expiry_but_still_applies() {
        let raw = r#"
[[suppress]]
id = "CVE-2026-1111"
reason = "Perpetual exemption"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let finding = cve_finding(
            "GHSA-1111",
            "CVE-2026-1111",
            "RUSTSEC-2026-1111",
            "demo",
            "crates.io",
            false,
        );

        let outcome = policy.apply_with_date(vec![finding], date(2026, 12, 3), true);
        assert!(outcome.active.is_empty());
        assert_eq!(outcome.suppressed.len(), 1);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("has no expiration date"))
        );
    }

    #[test]
    fn applies_rule_overrides_and_warns_on_unknown_rule() {
        let raw = r#"
[rules]
"actions/unpinned-tag" = "low"
"unicode/zero-width" = "off"
"typo/nonexistent" = "low"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let findings = vec![
            static_finding(
                "actions/unpinned-tag",
                Severity::Medium,
                ".github/workflows/ci.yml",
            ),
            static_finding("unicode/zero-width", Severity::Medium, "README.md"),
        ];

        let outcome = policy.apply_with_date(findings, date(2026, 12, 3), true);
        assert_eq!(outcome.active.len(), 1);
        assert_eq!(outcome.active[0].rule_id, "actions/unpinned-tag");
        assert_eq!(outcome.active[0].severity, Severity::Low);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("unknown rule 'typo/nonexistent'"))
        );
    }

    #[test]
    fn path_suppression_respects_segment_boundaries() {
        let raw = r#"
[[suppress]]
id = "ai-config/mcp-unpinned-runner"
path = "examples/mcp"
reason = "Example config"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let findings = vec![
            static_finding(
                "ai-config/mcp-unpinned-runner",
                Severity::High,
                "examples/mcp/.mcp.json",
            ),
            static_finding(
                "ai-config/mcp-unpinned-runner",
                Severity::High,
                "examples/mcp2/.mcp.json",
            ),
        ];

        let outcome = policy.apply_with_date(findings, date(2026, 12, 3), true);
        assert_eq!(outcome.suppressed.len(), 1);
        assert_eq!(outcome.suppressed[0].finding.path, "examples/mcp/.mcp.json");
        assert_eq!(outcome.active.len(), 1);
        assert_eq!(outcome.active[0].path, "examples/mcp2/.mcp.json");
    }

    #[test]
    fn warns_when_suppressing_malware_finding_and_missing_expiry() {
        let raw = r#"
[[suppress]]
id = "MAL-2026-9001"
reason = "Confirmed false positive after manual audit"
"#;
        let policy = Policy::from_str(raw, Path::new(".aegis.toml")).unwrap();
        let finding = Finding {
            rule_id: "cve/MAL-2026-9001".to_string(),
            check: CheckKind::Cve,
            severity: Severity::Critical,
            urgency: vec![Urgency::Malware],
            title: "Malicious package evil-pkg@1.0.0".to_string(),
            message: "confirmed malware".to_string(),
            path: "package-lock.json".to_string(),
            line: Some(12),
            column: None,
            remediation: None,
            details: Some(json!({
                "id": "MAL-2026-9001",
                "package": "evil-pkg",
                "ecosystem": "npm",
                "malicious_package": true,
            })),
        };

        let outcome = policy.apply_with_date(vec![finding], date(2026, 12, 4), true);
        assert!(outcome.active.is_empty());
        assert_eq!(outcome.suppressed.len(), 1);
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("has no expiration date"))
        );
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("suppressing MALWARE finding cve/MAL-2026-9001"))
        );
    }
}
