use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::finding::{CheckKind, Finding, Severity, TOOL_NAME, TOOL_VERSION, Urgency};
use crate::inventory::Component;

pub const DEFAULT_OSV_BASE_URL: &str = "https://api.osv.dev";
pub const DEFAULT_CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const OSV_BATCH_LIMIT: usize = 1000;
const DEFAULT_MAX_HYDRATION_CONCURRENCY: usize = 12;

#[derive(Debug, Clone)]
pub struct CveConfig {
    pub osv_base_url: String,
    pub cisa_kev_url: String,
    pub recent_days: u64,
    pub timeout: Duration,
    pub max_hydration_concurrency: usize,
}

impl Default for CveConfig {
    fn default() -> Self {
        Self {
            osv_base_url: DEFAULT_OSV_BASE_URL.to_string(),
            cisa_kev_url: DEFAULT_CISA_KEV_URL.to_string(),
            recent_days: 30,
            timeout: Duration::from_secs(10),
            max_hydration_concurrency: DEFAULT_MAX_HYDRATION_CONCURRENCY,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct KevCatalog {
    entries: HashMap<String, KevEntry>,
}

impl KevCatalog {
    pub fn get(&self, cve_id: &str) -> Option<&KevEntry> {
        self.entries.get(&cve_id.to_ascii_uppercase())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    #[serde(default)]
    pub date_added: Option<String>,
    #[serde(default)]
    pub known_ransomware_campaign_use: Option<String>,
    #[serde(default)]
    pub short_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KevFeed {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Default)]
pub struct CveScanResult {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub network_errors: usize,
}

/// Build a shared `reqwest::Client` configured with per-request timeout and rustls TLS.
pub fn build_http_client(timeout: Duration) -> Result<Client, reqwest::Error> {
    Client::builder()
        .timeout(timeout)
        .user_agent(format!("{TOOL_NAME}/{TOOL_VERSION}"))
        .build()
}

/// Fetch and parse the CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
pub async fn fetch_cisa_kev(client: &Client, url: &str) -> Result<KevCatalog, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("CISA KEV request failed: {e}"))?;

    let status = resp.status();
    if !status.is_success() {
        return Err(format!("CISA KEV endpoint returned HTTP {status}"));
    }

    let feed: KevFeed = resp
        .json()
        .await
        .map_err(|e| format!("failed to decode CISA KEV catalog: {e}"))?;

    let mut entries = HashMap::with_capacity(feed.vulnerabilities.len());
    for entry in feed.vulnerabilities {
        entries.insert(entry.cve_id.to_ascii_uppercase(), entry);
    }

    Ok(KevCatalog { entries })
}

/// Convenience entry point that fetches the CISA KEV catalog and audits components against OSV.
pub async fn run_cve_scan(components: &[Component], config: &CveConfig) -> CveScanResult {
    if components.is_empty() {
        return CveScanResult::default();
    }

    let client = match build_http_client(config.timeout) {
        Ok(c) => c,
        Err(err) => {
            return CveScanResult {
                findings: Vec::new(),
                warnings: vec![format!("failed to initialize HTTP client: {err}")],
                network_errors: 1,
            };
        }
    };

    let mut result = CveScanResult::default();
    let kev = match fetch_cisa_kev(&client, &config.cisa_kev_url).await {
        Ok(catalog) => catalog,
        Err(err) => {
            result
                .warnings
                .push(format!("{err}; continuing without CISA KEV enrichment"));
            result.network_errors += 1;
            KevCatalog::default()
        }
    };

    let osv_res = audit_components(&client, components, &kev, config).await;
    result.findings.extend(osv_res.findings);
    result.warnings.extend(osv_res.warnings);
    result.network_errors += osv_res.network_errors;
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum QueryKey {
    Commit(String),
    Package {
        ecosystem: &'static str,
        name: String,
        version: String,
    },
}

#[derive(Debug, Serialize)]
struct OsvBatchRequest {
    queries: Vec<OsvQuery>,
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum OsvQuery {
    Commit {
        commit: String,
    },
    Package {
        version: String,
        package: OsvPackageRef,
    },
}

#[derive(Debug, Serialize)]
struct OsvPackageRef {
    name: String,
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResultItem>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvBatchResultItem {
    #[serde(default)]
    vulns: Vec<OsvVulnStub>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnStub {
    id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvVulnDetail {
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    published: Option<String>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
    #[serde(default)]
    database_specific: Option<Value>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvSeverity {
    #[serde(rename = "type")]
    kind: String,
    score: String,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvAffectedPackage {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    ecosystem: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, Deserialize)]
struct OsvEvent {
    #[serde(default)]
    fixed: Option<String>,
}

/// Audit extracted components against OSV (`querybatch` + bounded concurrent `/v1/vulns/{id}`
/// hydration) and enrich matched advisories with CISA KEV & recent-disclosure urgency tags.
pub async fn audit_components(
    client: &Client,
    components: &[Component],
    kev: &KevCatalog,
    config: &CveConfig,
) -> CveScanResult {
    let mut result = CveScanResult::default();
    if components.is_empty() {
        return result;
    }

    // 1. Deduplicate queries across all components while preserving every lockfile location.
    let mut key_to_idx: HashMap<QueryKey, usize> = HashMap::new();
    let mut grouped: Vec<(QueryKey, Vec<&Component>)> = Vec::new();

    for comp in components {
        let key = if let Some(sha) = &comp.commit {
            QueryKey::Commit(sha.clone())
        } else {
            QueryKey::Package {
                ecosystem: comp.ecosystem.osv_name(),
                name: comp.name.clone(),
                version: comp.version.clone(),
            }
        };

        if let Some(&idx) = key_to_idx.get(&key) {
            grouped[idx].1.push(comp);
        } else {
            let idx = grouped.len();
            key_to_idx.insert(key.clone(), idx);
            grouped.push((key, vec![comp]));
        }
    }

    // 2. Query OSV `/v1/querybatch` in chunks of up to 1,000 queries.
    let batch_url = format!(
        "{}/v1/querybatch",
        config.osv_base_url.trim_end_matches('/')
    );
    let mut matches_per_group: Vec<Vec<String>> = vec![Vec::new(); grouped.len()];
    let mut unique_vuln_ids: BTreeSet<String> = BTreeSet::new();

    for (chunk_idx, chunk) in grouped.chunks(OSV_BATCH_LIMIT).enumerate() {
        let queries: Vec<OsvQuery> = chunk
            .iter()
            .map(|(key, _)| match key {
                QueryKey::Commit(sha) => OsvQuery::Commit {
                    commit: sha.clone(),
                },
                QueryKey::Package {
                    ecosystem,
                    name,
                    version,
                } => OsvQuery::Package {
                    version: version.clone(),
                    package: OsvPackageRef {
                        name: name.clone(),
                        ecosystem: (*ecosystem).to_string(),
                    },
                },
            })
            .collect();

        let req_body = OsvBatchRequest { queries };
        match client.post(&batch_url).json(&req_body).send().await {
            Ok(resp) => {
                let status = resp.status();
                if !status.is_success() {
                    result.warnings.push(format!(
                        "OSV querybatch (chunk {}) returned HTTP {status}",
                        chunk_idx + 1
                    ));
                    result.network_errors += 1;
                    continue;
                }
                match resp.json::<OsvBatchResponse>().await {
                    Ok(batch) => {
                        let base_offset = chunk_idx * OSV_BATCH_LIMIT;
                        for (i, item) in batch.results.into_iter().enumerate() {
                            if base_offset + i >= matches_per_group.len() {
                                break;
                            }
                            for stub in item.vulns {
                                unique_vuln_ids.insert(stub.id.clone());
                                matches_per_group[base_offset + i].push(stub.id);
                            }
                        }
                    }
                    Err(err) => {
                        result.warnings.push(format!(
                            "failed to decode OSV querybatch response (chunk {}): {err}",
                            chunk_idx + 1
                        ));
                        result.network_errors += 1;
                    }
                }
            }
            Err(err) => {
                result.warnings.push(format!(
                    "OSV querybatch request failed (chunk {}): {err}",
                    chunk_idx + 1
                ));
                result.network_errors += 1;
            }
        }
    }

    if unique_vuln_ids.is_empty() {
        return result;
    }

    // 3. Hydrate unique matched vulnerability IDs via bounded concurrent `GET /v1/vulns/{id}`.
    let hydrated = hydrate_vulns(
        client,
        &config.osv_base_url,
        &unique_vuln_ids,
        config.max_hydration_concurrency.max(1),
        &mut result.warnings,
        &mut result.network_errors,
    )
    .await;

    // 4. Build normalized findings enriched with CISA KEV, RECENT urgency, and fixed versions.
    let now = Utc::now();
    for ((_, comps), vuln_ids) in grouped.iter().zip(matches_per_group.into_iter()) {
        if vuln_ids.is_empty() {
            continue;
        }
        let mut seen_ids = HashSet::new();
        for vuln_id in vuln_ids {
            if !seen_ids.insert(vuln_id.clone()) {
                continue;
            }
            let detail = hydrated.get(&vuln_id);
            for comp in comps {
                result.findings.push(build_cve_finding(
                    comp,
                    &vuln_id,
                    detail,
                    kev,
                    now,
                    config.recent_days,
                ));
            }
        }
    }

    result
}

async fn hydrate_vulns(
    client: &Client,
    osv_base_url: &str,
    vuln_ids: &BTreeSet<String>,
    max_concurrency: usize,
    warnings: &mut Vec<String>,
    network_errors: &mut usize,
) -> HashMap<String, OsvVulnDetail> {
    let base = osv_base_url.trim_end_matches('/').to_string();
    let sem = Arc::new(Semaphore::new(max_concurrency));
    let mut join_set = JoinSet::new();

    for id in vuln_ids {
        let id_owned = id.clone();
        let url = format!("{base}/v1/vulns/{id_owned}");
        let client_cloned = client.clone();
        let sem_cloned = Arc::clone(&sem);

        join_set.spawn(async move {
            let _permit = sem_cloned.acquire_owned().await;
            let resp = match client_cloned.get(&url).send().await {
                Ok(r) => r,
                Err(err) => return (id_owned, Err(format!("request failed: {err}"))),
            };
            let status = resp.status();
            if !status.is_success() {
                return (id_owned, Err(format!("HTTP {status}")));
            }
            match resp.json::<OsvVulnDetail>().await {
                Ok(detail) => (id_owned, Ok(detail)),
                Err(err) => (id_owned, Err(format!("decode failed: {err}"))),
            }
        });
    }

    let mut map = HashMap::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((id, Ok(detail))) => {
                map.insert(id, detail);
            }
            Ok((id, Err(err))) => {
                warnings.push(format!("failed to hydrate OSV advisory {id}: {err}"));
                *network_errors += 1;
            }
            Err(err) => {
                warnings.push(format!("OSV hydration task failed: {err}"));
                *network_errors += 1;
            }
        }
    }

    map
}

fn build_cve_finding(
    comp: &Component,
    vuln_id: &str,
    detail: Option<&OsvVulnDetail>,
    kev: &KevCatalog,
    now: DateTime<Utc>,
    recent_days: u64,
) -> Finding {
    let aliases: Vec<String> = detail.map(|d| d.aliases.clone()).unwrap_or_default();

    let mut cve_ids: Vec<String> = Vec::new();
    if vuln_id.to_ascii_uppercase().starts_with("CVE-") {
        cve_ids.push(vuln_id.to_ascii_uppercase());
    }
    for alias in &aliases {
        let upper = alias.to_ascii_uppercase();
        if upper.starts_with("CVE-") && !cve_ids.contains(&upper) {
            cve_ids.push(upper);
        }
    }

    let kev_entry = cve_ids.iter().find_map(|cve| kev.get(cve));
    let published_dt = detail
        .and_then(|d| d.published.as_deref())
        .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc));

    let is_recent = published_dt.is_some_and(|pub_dt| {
        let age = now.signed_duration_since(pub_dt);
        age.num_seconds() >= 0 && age <= chrono::Duration::days(recent_days as i64)
    });

    let mut urgency = Vec::new();
    if kev_entry.is_some() {
        urgency.push(Urgency::Kev);
    }
    if is_recent {
        urgency.push(Urgency::Recent);
    }

    let mut severity = detail
        .and_then(extract_advisory_severity)
        .unwrap_or(Severity::Medium);
    if kev_entry.is_some() {
        severity = Severity::Critical;
    } else if is_recent && severity < Severity::High {
        severity = Severity::High;
    }

    let fixed_versions = detail
        .map(|d| extract_fixed_versions(d, comp))
        .unwrap_or_default();

    let display_id = if let Some(primary_cve) = cve_ids.first() {
        if primary_cve.eq_ignore_ascii_case(vuln_id) {
            vuln_id.to_string()
        } else {
            format!("{vuln_id} ({primary_cve})")
        }
    } else {
        vuln_id.to_string()
    };

    let summary = detail
        .and_then(|d| d.summary.as_deref().or(d.details.as_deref()))
        .map(|s| s.lines().next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("Known vulnerability reported by OSV");

    let mut message = format!(
        "{} ({}) version {} is affected by {}: {}",
        comp.name,
        comp.ecosystem.osv_name(),
        comp.version,
        display_id,
        summary
    );
    if let Some(kev_meta) = kev_entry {
        message.push_str(&format!(
            " [Actively exploited — listed in CISA KEV{}]",
            kev_meta
                .date_added
                .as_deref()
                .map(|d| format!(" since {d}"))
                .unwrap_or_default()
        ));
    }

    let remediation = if let Some(first_fixed) = fixed_versions.first() {
        Some(format!(
            "Upgrade {} from {} to {} (or later).",
            comp.name, comp.version, first_fixed
        ))
    } else {
        Some(format!(
            "Review advisory https://osv.dev/vulnerability/{vuln_id} for mitigation or patched releases."
        ))
    };

    Finding {
        rule_id: format!("cve/{vuln_id}"),
        check: CheckKind::Cve,
        severity,
        urgency,
        title: format!("Vulnerable dependency {}@{}", comp.name, comp.version),
        message,
        path: comp.path.clone(),
        line: comp.line,
        column: None,
        remediation,
        details: Some(json!({
            "id": vuln_id,
            "aliases": aliases,
            "cve_ids": cve_ids,
            "ecosystem": comp.ecosystem.osv_name(),
            "package": comp.name,
            "version": comp.version,
            "published": detail.and_then(|d| d.published.as_deref()),
            "fixed_versions": fixed_versions,
            "cisa_kev": kev_entry.is_some(),
            "kev_ransomware_use": kev_entry.and_then(|k| k.known_ransomware_campaign_use.as_deref()),
        })),
    }
}

fn extract_advisory_severity(detail: &OsvVulnDetail) -> Option<Severity> {
    if let Some(db_sev) = detail
        .database_specific
        .as_ref()
        .and_then(|v| v.get("severity"))
        .and_then(Value::as_str)
        && let Some(sev) = parse_severity_label(db_sev)
    {
        return Some(sev);
    }

    let mut max_sev: Option<Severity> = None;
    for entry in &detail.severity {
        let score_opt = entry
            .score
            .trim()
            .parse::<f64>()
            .ok()
            .or_else(|| cvss_v3_base_score(&entry.score));
        if let Some(score) = score_opt {
            let sev = cvss_score_to_severity(score);
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        } else if entry.kind.eq_ignore_ascii_case("CVSS_V4")
            && let Some(sev) = parse_severity_label(&entry.score)
        {
            max_sev = Some(max_sev.map_or(sev, |cur| cur.max(sev)));
        }
    }

    max_sev
}

fn parse_severity_label(label: &str) -> Option<Severity> {
    match label.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

fn cvss_score_to_severity(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Computes the CVSS v3.0 / v3.1 Base Score from a standard vector string
/// (e.g., `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`).
fn cvss_v3_base_score(vector: &str) -> Option<f64> {
    if !vector.starts_with("CVSS:3.") {
        return None;
    }

    let mut metrics: HashMap<&str, &str> = HashMap::new();
    for part in vector.split('/').skip(1) {
        if let Some((k, v)) = part.split_once(':') {
            metrics.insert(k, v);
        }
    }

    let av = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac = match *metrics.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let scope_changed = match *metrics.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr = match (*metrics.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let ui = match *metrics.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let impact_val = |k: &str| -> Option<f64> {
        match *metrics.get(k)? {
            "N" => Some(0.0),
            "L" => Some(0.22),
            "H" => Some(0.56),
            _ => None,
        }
    };

    let c = impact_val("C")?;
    let i = impact_val("I")?;
    let a = impact_val("A")?;

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }

    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };

    // CVSS v3.1 Roundup(x): round up to 1 decimal place
    let rounded = (raw * 10.0).ceil() / 10.0;
    Some(rounded)
}

fn extract_fixed_versions(detail: &OsvVulnDetail, comp: &Component) -> Vec<String> {
    let mut fixed = BTreeSet::new();
    let target_eco = comp.ecosystem.osv_name();

    for aff in &detail.affected {
        if let Some(pkg) = &aff.package {
            if let Some(eco) = &pkg.ecosystem
                && !eco.eq_ignore_ascii_case(target_eco)
            {
                continue;
            }
            if let Some(name) = &pkg.name
                && !name.eq_ignore_ascii_case(&comp.name)
            {
                continue;
            }
        }
        for range in &aff.ranges {
            for ev in &range.events {
                if let Some(ver) = &ev.fixed
                    && !ver.trim().is_empty()
                {
                    fixed.insert(ver.trim().to_string());
                }
            }
        }
    }

    fixed.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_cvss_v3_base_scores_accurately() {
        // Log4Shell vector -> 10.0 (Critical)
        let crit = cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H").unwrap();
        assert!((crit - 10.0).abs() < 0.01);
        assert_eq!(cvss_score_to_severity(crit), Severity::Critical);

        // Classic network high vector -> 7.5 (High)
        let high = cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N").unwrap();
        assert!((high - 7.5).abs() < 0.01);
        assert_eq!(cvss_score_to_severity(high), Severity::High);

        // Local low-impact vector -> 3.3 (Low)
        let low = cvss_v3_base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N").unwrap();
        assert!((low - 3.3).abs() < 0.01);
        assert_eq!(cvss_score_to_severity(low), Severity::Low);
    }
}
