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
    Event,
    Workflow,
    SupplyChain,
}

impl CheckKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unicode => "unicode",
            Self::AiConfig => "ai_config",
            Self::Cve => "cve",
            Self::Event => "event",
            Self::Workflow => "workflow",
            Self::SupplyChain => "supply_chain",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Urgency {
    Malware,
    Kev,
    Epss,
    Recent,
}

impl Urgency {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Malware => "MALWARE",
            Self::Kev => "KEV",
            Self::Epss => "EPSS",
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
    Github,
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
pub struct SuppressedFinding {
    pub finding: Finding,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub target: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressedFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

pub(crate) fn cmp_findings(a: &Finding, b: &Finding) -> std::cmp::Ordering {
    b.severity
        .cmp(&a.severity)
        .then_with(|| {
            b.has_urgency(Urgency::Malware)
                .cmp(&a.has_urgency(Urgency::Malware))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Kev)
                .cmp(&a.has_urgency(Urgency::Kev))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Epss)
                .cmp(&a.has_urgency(Urgency::Epss))
        })
        .then_with(|| {
            b.has_urgency(Urgency::Recent)
                .cmp(&a.has_urgency(Urgency::Recent))
        })
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.line.cmp(&b.line))
        .then_with(|| a.column.cmp(&b.column))
        .then_with(|| a.rule_id.cmp(&b.rule_id))
}

impl ScanReport {
    pub fn new(target: impl Into<String>, files_scanned: usize) -> Self {
        Self {
            tool: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
            target: target.into(),
            files_scanned,
            findings: Vec::new(),
            suppressed: Vec::new(),
            warnings: Vec::new(),
        }
    }

    pub fn sort_findings(&mut self) {
        self.findings.sort_by(cmp_findings);
        self.suppressed
            .sort_by(|a, b| cmp_findings(&a.finding, &b.finding));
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
        self.render_with_options(format, false)
    }

    pub fn render_with_options(
        &self,
        format: OutputFormat,
        show_suppressed: bool,
    ) -> Result<String, serde_json::Error> {
        match format {
            OutputFormat::Text => Ok(self.render_text_with_options(show_suppressed)),
            OutputFormat::Json => self.render_json(),
            OutputFormat::Sarif => self.render_sarif(),
            OutputFormat::Github => Ok(self.render_github_annotations()),
        }
    }

    /// Render active findings as native GitHub Actions workflow annotation commands
    /// (`::error`, `::warning`, `::notice`) for inline PR diff comments.
    pub fn render_github_annotations(&self) -> String {
        let mut out = String::new();
        for finding in &self.findings {
            let level = match finding.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low => "notice",
            };

            let mut props = Vec::new();
            let is_virtual = finding.path.is_empty()
                || finding.path == "stdin"
                || finding.path.starts_with("github:");
            if !is_virtual {
                let normalized_file = finding.path.trim_start_matches("./").replace('\\', "/");
                props.push(format!("file={}", escape_github_property(&normalized_file)));
                if let Some(line) = finding.line.filter(|&l| l > 0) {
                    props.push(format!("line={line}"));
                    if let Some(col) = finding.column.filter(|&c| c > 0) {
                        props.push(format!("col={col}"));
                    }
                }
            }

            let mut title = format!("[{}]", finding.severity.label());
            for tag in &finding.urgency {
                title.push_str(&format!(" [{}]", tag.label()));
            }
            title.push_str(&format!(" {} — {}", finding.rule_id, finding.title));
            props.push(format!("title={}", escape_github_property(&title)));

            let mut body = finding.message.clone();
            if let Some(remediation) = &finding.remediation {
                body.push_str(" | Remediation: ");
                body.push_str(remediation);
            }

            out.push_str(&format!(
                "::{level} {}::{}\n",
                props.join(","),
                escape_github_data(&body)
            ));
        }
        out
    }

    pub fn render_text(&self) -> String {
        self.render_text_with_options(false)
    }

    pub fn render_text_with_options(&self, show_suppressed: bool) -> String {
        let mut out = String::new();
        if self.findings.is_empty() {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "{}: 0 findings ({} files scanned)\n",
                    self.tool, self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "{}: 0 findings ({} suppressed, {} files scanned)\n",
                    self.tool,
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }
        } else {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "{}: {} finding(s) across {} files scanned\n\n",
                    self.tool,
                    self.findings.len(),
                    self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "{}: {} finding(s) ({} suppressed) across {} files scanned\n\n",
                    self.tool,
                    self.findings.len(),
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }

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
        }

        if show_suppressed && !self.suppressed.is_empty() {
            out.push_str(&format!(
                "\nSuppressed findings ({}):\n",
                self.suppressed.len()
            ));
            for sup in &self.suppressed {
                let finding = &sup.finding;
                out.push_str(&format!(
                    "[SUPPRESSED] [{}] {} {} — {}\n",
                    finding.severity.label(),
                    finding.rule_id,
                    finding.location_display(),
                    finding.title
                ));
                match &sup.expires {
                    Some(exp) => {
                        out.push_str(&format!("  Reason: {} (expires {exp})\n", sup.reason))
                    }
                    None => out.push_str(&format!("  Reason: {}\n", sup.reason)),
                }
            }
        }

        out
    }

    pub fn render_json(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }

    /// Render a GitHub-Flavored Markdown job summary suitable for `$GITHUB_STEP_SUMMARY`.
    pub fn render_markdown_summary(&self, heading: &str) -> String {
        let mut out = String::new();
        out.push_str(&format!("### {heading}\n\n"));

        if self.findings.is_empty() {
            if self.suppressed.is_empty() {
                out.push_str(&format!(
                    "**0 findings** across {} item(s) scanned.\n",
                    self.files_scanned
                ));
            } else {
                out.push_str(&format!(
                    "**0 active findings** ({} suppressed) across {} item(s) scanned.\n",
                    self.suppressed.len(),
                    self.files_scanned
                ));
            }
            return out;
        }

        if self.suppressed.is_empty() {
            out.push_str(&format!(
                "**{} finding(s)** across {} item(s) scanned:\n\n",
                self.findings.len(),
                self.files_scanned
            ));
        } else {
            out.push_str(&format!(
                "**{} active finding(s)** ({} suppressed) across {} item(s) scanned:\n\n",
                self.findings.len(),
                self.suppressed.len(),
                self.files_scanned
            ));
        }

        out.push_str("| Severity | Urgency | Rule | Location | Summary |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");

        const MAX_SUMMARY_ROWS: usize = 50;
        for finding in self.findings.iter().take(MAX_SUMMARY_ROWS) {
            let urgency = if finding.urgency.is_empty() {
                "—".to_string()
            } else {
                finding
                    .urgency
                    .iter()
                    .map(|u| format!("`{}`", u.label()))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let loc = escape_md_cell(&finding.location_display());
            let title = escape_md_cell(&finding.title);
            let rule = escape_md_cell(&finding.rule_id);
            out.push_str(&format!(
                "| **{}** | {} | `{}` | `{}` | {} |\n",
                finding.severity.label(),
                urgency,
                rule,
                loc,
                title
            ));
        }

        if self.findings.len() > MAX_SUMMARY_ROWS {
            out.push_str(&format!(
                "\n*…and {} additional finding(s). See workflow logs or SARIF output for full details.*\n",
                self.findings.len() - MAX_SUMMARY_ROWS
            ));
        }

        out
    }

    pub fn render_sarif(&self) -> Result<String, serde_json::Error> {
        let mut rules_map: BTreeMap<&str, Value> = BTreeMap::new();
        for finding in self
            .findings
            .iter()
            .chain(self.suppressed.iter().map(|s| &s.finding))
        {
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
        let mut results: Vec<Value> = self
            .findings
            .iter()
            .map(|finding| finding_to_sarif_result(finding, None))
            .collect();
        results.extend(
            self.suppressed
                .iter()
                .map(|sup| finding_to_sarif_result(&sup.finding, Some(sup))),
        );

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

fn finding_to_sarif_result(finding: &Finding, suppression: Option<&SuppressedFinding>) -> Value {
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

    let mut result = json!({
        "ruleId": finding.rule_id,
        "level": finding.severity.sarif_level(),
        "message": {
            "text": message_text
        },
        "locations": [{
            "physicalLocation": physical_location
        }],
        "properties": props
    });

    if let Some(sup) = suppression {
        let justification = match &sup.expires {
            Some(exp) => format!("{} (expires {})", sup.reason, exp),
            None => sup.reason.clone(),
        };
        result["suppressions"] = json!([{
            "kind": "external",
            "status": "accepted",
            "justification": justification,
        }]);
    }

    result
}

fn escape_github_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_github_property(s: &str) -> String {
    escape_github_data(s)
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ").replace('\r', "")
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
            "cve/osv-epss",
            Severity::Critical,
            vec![Urgency::Epss],
            "Cargo.lock",
            Some(25),
        ));
        report.findings.push(sample_finding(
            "cve/osv",
            Severity::Critical,
            vec![Urgency::Kev, Urgency::Recent],
            "package-lock.json",
            Some(5),
        ));
        report.findings.push(sample_finding(
            "cve/MAL-2026-0001",
            Severity::Critical,
            vec![Urgency::Malware],
            "requirements.txt",
            Some(2),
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
                ("cve/MAL-2026-0001", Severity::Critical, "requirements.txt"),
                ("cve/osv", Severity::Critical, "package-lock.json"),
                ("cve/osv-epss", Severity::Critical, "Cargo.lock"),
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

    #[test]
    fn renders_suppressed_findings_in_text_json_and_sarif() {
        let mut report = ScanReport::new(".", 5);
        report.suppressed.push(SuppressedFinding {
            finding: sample_finding(
                "ai-config/mcp-unpinned-runner",
                Severity::High,
                vec![],
                ".mcp.json",
                Some(6),
            ),
            reason: "Internal registry pins versions".to_string(),
            expires: Some("2027-02-01".to_string()),
        });

        assert!(!report.exceeds_threshold(Severity::High));

        let text_default = report.render_text();
        assert_eq!(
            text_default,
            "aegis-ci: 0 findings (1 suppressed, 5 files scanned)\n"
        );

        let text_shown = report.render_text_with_options(true);
        assert!(text_shown.contains("Suppressed findings (1):"));
        assert!(
            text_shown.contains("[SUPPRESSED] [HIGH] ai-config/mcp-unpinned-runner .mcp.json:6")
        );
        assert!(
            text_shown.contains("Reason: Internal registry pins versions (expires 2027-02-01)")
        );

        let json_raw = report.render_json().expect("json renders");
        let json_val: Value = serde_json::from_str(&json_raw).expect("valid json");
        assert_eq!(json_val["findings"].as_array().unwrap().len(), 0);
        assert_eq!(json_val["suppressed"].as_array().unwrap().len(), 1);
        assert_eq!(
            json_val["suppressed"][0]["reason"],
            "Internal registry pins versions"
        );

        let sarif_raw = report.render_sarif().expect("sarif renders");
        let sarif_val: Value = serde_json::from_str(&sarif_raw).expect("valid sarif");
        assert_eq!(
            sarif_val["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let result = &sarif_val["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "ai-config/mcp-unpinned-runner");
        assert_eq!(result["suppressions"][0]["kind"], "external");
        assert_eq!(result["suppressions"][0]["status"], "accepted");
        assert_eq!(
            result["suppressions"][0]["justification"],
            "Internal registry pins versions (expires 2027-02-01)"
        );
    }

    #[test]
    fn renders_markdown_summary_for_empty_and_populated_reports() {
        let empty = ScanReport::new(".", 10);
        let md_empty = empty.render_markdown_summary("aegis-ci Scan");
        assert!(md_empty.contains("### aegis-ci Scan"));
        assert!(md_empty.contains("**0 findings** across 10 item(s) scanned."));

        let mut populated = ScanReport::new(".", 3);
        populated.findings.push(sample_finding(
            "cve/MAL-2026-0001",
            Severity::Critical,
            vec![Urgency::Malware],
            "package-lock.json",
            Some(12),
        ));
        let md = populated.render_markdown_summary("aegis-ci PR Diff");
        assert!(md.contains("| Severity | Urgency | Rule | Location | Summary |"));
        assert!(md.contains("| **CRITICAL** | `MALWARE` | `cve/MAL-2026-0001` | `package-lock.json:12` | Sample finding |"));
    }
}
