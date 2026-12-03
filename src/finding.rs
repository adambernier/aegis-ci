use std::collections::BTreeMap;
use std::fmt;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const TOOL_NAME: &str = "aegis-ci";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const TOOL_INFO_URI: &str = "https://github.com/adambernier/aegis-ci";
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Unicode,
    AiConfig,
    Cve,
}

impl CheckKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unicode => "unicode",
            Self::AiConfig => "ai_config",
            Self::Cve => "cve",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Urgency {
    Kev,
    Recent,
}

impl Urgency {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kev => "KEV",
            Self::Recent => "RECENT",
        }
    }
}

impl fmt::Display for Urgency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub check: CheckKind,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urgency: Vec<Urgency>,
    pub title: String,
    pub message: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl Finding {
    fn location_display(&self) -> String {
        match (self.line, self.column) {
            (Some(line), Some(col)) => format!("{}:{}:{}", self.path, line, col),
            (Some(line), None) => format!("{}:{}", self.path, line),
            _ => self.path.clone(),
        }
    }

    fn has_urgency(&self, target: Urgency) -> bool {
        self.urgency.contains(&target)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl ScanReport {
    pub fn new(target: impl Into<String>, files_scanned: usize) -> Self {
        Self {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            target: target.into(),
            files_scanned,
            findings: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn sort_findings(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| {
                    b.has_urgency(Urgency::Kev)
                        .cmp(&a.has_urgency(Urgency::Kev))
                })
                .then_with(|| {
                    b.has_urgency(Urgency::Recent)
                        .cmp(&a.has_urgency(Urgency::Recent))
                })
                .then_with(|| a.path.cmp(&b.path))
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
    }

    pub fn exceeds_threshold(&self, threshold: Severity) -> bool {
        self.findings.iter().any(|f| f.severity >= threshold)
    }

    pub fn count_at_or_above(&self, threshold: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity >= threshold)
            .count()
    }

    pub fn render(&self, format: OutputFormat) -> Result<String, serde_json::Error> {
        match format {
            OutputFormat::Text => Ok(self.render_text()),
            OutputFormat::Json => self.render_json(),
            OutputFormat::Sarif => self.render_sarif(),
        }
    }

    pub fn render_text(&self) -> String {
        let mut out = String::new();
        if self.findings.is_empty() {
            out.push_str(&format!(
                "{}: 0 findings ({} files scanned)\n",
                self.tool, self.files_scanned
            ));
            return out;
        }

        out.push_str(&format!(
            "{}: {} finding(s) across {} files scanned\n\n",
            self.tool,
            self.findings.len(),
            self.files_scanned
        ));

        for finding in &self.findings {
            out.push_str(&format!("[{}]", finding.severity.label()));
            for tag in &finding.urgency {
                out.push_str(&format!(" [{}]", tag.label()));
            }
            out.push_str(&format!(
                " {} {} — {}\n",
                finding.rule_id,
                finding.location_display(),
                finding.title
            ));
            out.push_str(&format!("  {}\n", finding.message));
            if let Some(remediation) = &finding.remediation {
                out.push_str(&format!("  Remediation: {remediation}\n"));
            }
        }

        out
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }

    pub fn render_sarif(&self) -> Result<String, serde_json::Error> {
        let mut rules_map: BTreeMap<&str, Value> = BTreeMap::new();
        for finding in &self.findings {
            rules_map
                .entry(finding.rule_id.as_str())
                .or_insert_with(|| {
                    json!({
                        "id": finding.rule_id,
                        "name": finding.title,
                        "shortDescription": {
                            "text": finding.title
                        },
                        "defaultConfiguration": {
                            "level": finding.severity.sarif_level()
                        },
                        "properties": {
                            "check": finding.check.as_str()
                        }
                    })
                });
        }

        let rules: Vec<Value> = rules_map.into_values().collect();
        let results: Vec<Value> = self
            .findings
            .iter()
            .map(|finding| {
                let mut physical_location = json!({
                    "artifactLocation": {
                        "uri": finding.path
                    }
                });

                if let Some(line) = finding.line {
                    let mut region = json!({ "startLine": line });
                    if let Some(col) = finding.column {
                        region["startColumn"] = json!(col);
                    }
                    physical_location["region"] = region;
                }

                let mut message_text = format!("{}: {}", finding.title, finding.message);
                if let Some(remediation) = &finding.remediation {
                    message_text.push_str(&format!(" Remediation: {remediation}"));
                }

                let mut props = json!({
                    "severity": finding.severity.as_str(),
                    "check": finding.check.as_str(),
                });
                if !finding.urgency.is_empty() {
                    props["urgency"] = json!(finding.urgency);
                }
                if let Some(remediation) = &finding.remediation {
                    props["remediation"] = json!(remediation);
                }
                if let Some(details) = &finding.details {
                    props["details"] = details.clone();
                }

                json!({
                    "ruleId": finding.rule_id,
                    "level": finding.severity.sarif_level(),
                    "message": {
                        "text": message_text
                    },
                    "locations": [{
                        "physicalLocation": physical_location
                    }],
                    "properties": props
                })
            })
            .collect();

        let sarif = json!({
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": self.tool,
                        "version": self.version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules
                    }
                },
                "results": results
            }]
        });

        let mut s = serde_json::to_string_pretty(&sarif)?;
        s.push('\n');
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(
        rule_id: &str,
        severity: Severity,
        urgency: Vec<Urgency>,
        path: &str,
        line: Option<usize>,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            check: CheckKind::Unicode,
            severity,
            urgency,
            title: "Sample finding".to_string(),
            message: "Detected suspicious content".to_string(),
            path: path.to_string(),
            line,
            column: None,
            remediation: Some("Remove the offending sequence".to_string()),
            details: None,
        }
    }

    #[test]
    fn sorts_by_severity_then_urgency_then_location() {
        let mut report = ScanReport::new(".", 4);
        report.findings.push(sample_finding(
            "unicode/zw",
            Severity::Medium,
            vec![],
            "b.rs",
            Some(10),
        ));
        report.findings.push(sample_finding(
            "cve/osv",
            Severity::Critical,
            vec![],
            "Cargo.lock",
            Some(20),
        ));
        report.findings.push(sample_finding(
            "cve/osv",
            Severity::Critical,
            vec![Urgency::Kev, Urgency::Recent],
            "package-lock.json",
            Some(5),
        ));
        report.findings.push(sample_finding(
            "unicode/bidi",
            Severity::High,
            vec![],
            "a.rs",
            Some(1),
        ));

        report.sort_findings();

        let keys: Vec<(&str, Severity, &str)> = report
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.severity, f.path.as_str()))
            .collect();
        assert_eq!(
            keys,
            vec![
                ("cve/osv", Severity::Critical, "package-lock.json"),
                ("cve/osv", Severity::Critical, "Cargo.lock"),
                ("unicode/bidi", Severity::High, "a.rs"),
                ("unicode/zw", Severity::Medium, "b.rs"),
            ]
        );
    }

    #[test]
    fn threshold_check_respects_severity_order() {
        let mut report = ScanReport::new(".", 2);
        report.findings.push(sample_finding(
            "actions/unpinned-tag",
            Severity::Medium,
            vec![],
            ".github/workflows/ci.yml",
            Some(12),
        ));

        assert!(!report.exceeds_threshold(Severity::High));
        assert!(report.exceeds_threshold(Severity::Medium));
        assert!(report.exceeds_threshold(Severity::Low));
    }

    #[test]
    fn renders_valid_sarif_2_1_0() {
        let mut report = ScanReport::new(".", 1);
        report.findings.push(sample_finding(
            "unicode/tag-block",
            Severity::Critical,
            vec![],
            "AGENTS.md",
            Some(3),
        ));

        let raw = report.render(OutputFormat::Sarif).expect("sarif renders");
        let parsed: Value = serde_json::from_str(&raw).expect("valid json");

        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], TOOL_NAME);
        assert_eq!(
            parsed["runs"][0]["results"][0]["ruleId"],
            "unicode/tag-block"
        );
        assert_eq!(parsed["runs"][0]["results"][0]["level"], "error");
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "AGENTS.md"
        );
        assert_eq!(
            parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            3
        );
    }

    #[test]
    fn renders_clean_text_when_empty() {
        let report = ScanReport::new(".", 12);
        let text = report.render(OutputFormat::Text).expect("text renders");
        assert_eq!(text, "aegis-ci: 0 findings (12 files scanned)\n");
    }
}
