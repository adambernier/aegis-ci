use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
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
pub const DEFAULT_FIRST_EPSS_URL: &str = "https://api.first.org/data/v1/epss";
pub const DEFAULT_EPSS_THRESHOLD: f64 = 0.50;

const OSV_BATCH_LIMIT: usize = 1000;
const EPSS_BATCH_LIMIT: usize = 80;
const DEFAULT_MAX_HYDRATION_CONCURRENCY: usize = 12;

#[derive(Debug, Clone)]
pub struct CveConfig {
    pub osv_base_url: String,
    pub cisa_kev_url: String,
    pub first_epss_url: Option<String>,
    pub epss_threshold: f64,
    pub recent_days: u64,
    pub timeout: Duration,
    pub max_hydration_concurrency: usize,
}

impl Default for CveConfig {
    fn default() -> Self {
        Self {
            osv_base_url: DEFAULT_OSV_BASE_URL.to_string(),
            cisa_kev_url: DEFAULT_CISA_KEV_URL.to_string(),
            first_epss_url: Some(DEFAULT_FIRST_EPSS_URL.to_string()),
            epss_threshold: DEFAULT_EPSS_THRESHOLD,
            recent_days: 30,
            timeout: Duration::from_secs(10),
            max_hydration_concurrency: DEFAULT_MAX_HYDRATION_CONCURRENCY,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EpssCatalog {
    entries: HashMap<String, EpssEntry>,
}

impl EpssCatalog {
    pub fn get(&self, cve_id: &str) -> Option<&EpssEntry> {
        self.entries.get(&cve_id.to_ascii_uppercase())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct EpssEntry {
    pub cve: String,
    pub epss: f64,
    pub percentile: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct EpssResponse {
    #[serde(default)]
    data: Vec<EpssRawItem>,
}

#[derive(Debug, Deserialize)]
struct EpssRawItem {
    cve: String,
    epss: Value,
    #[serde(default)]
    percentile: Option<Value>,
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

    // 4. Batch-query FIRST EPSS only for matched `CVE-*` IDs (0 requests when no CVEs matched).
    let mut matched_cves: BTreeSet<String> = BTreeSet::new();
    for id in &unique_vuln_ids {
        let upper = id.to_ascii_uppercase();
        if upper.starts_with("CVE-") {
            matched_cves.insert(upper);
        }
    }
    for detail in hydrated.values() {
        for alias in &detail.aliases {
            let upper = alias.to_ascii_uppercase();
            if upper.starts_with("CVE-") {
                matched_cves.insert(upper);
            }
        }
    }

    let epss = match config
        .first_epss_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(url) if !matched_cves.is_empty() => {
            fetch_first_epss(
                client,
                url,
                &matched_cves,
                &mut result.warnings,
                &mut result.network_errors,
            )
            .await
        }
        _ => EpssCatalog::default(),
    };

    // 5. Deduplicate mirror advisories (e.g. GHSA + RUSTSEC/PYSEC sharing a CVE alias)
    //    and build normalized findings enriched with MALWARE, KEV, EPSS, RECENT urgency, and fixes.
    let now = Timestamp::now();
    for ((_, comps), vuln_ids) in grouped.iter().zip(matches_per_group) {
        if vuln_ids.is_empty() {
            continue;
        }
        let mut unique_ids = Vec::new();
        let mut seen_ids = HashSet::new();
        for id in vuln_ids {
            if seen_ids.insert(id.clone()) {
                unique_ids.push(id);
            }
        }

        let clusters = cluster_advisories(&unique_ids, &hydrated);
        for cluster in clusters {
            for comp in comps {
                result.findings.push(build_merged_cve_finding(
                    comp,
                    &cluster,
                    &hydrated,
                    kev,
                    &epss,
                    now,
                    config.recent_days,
                    config.epss_threshold,
                ));
            }
        }
    }

    result
}

/// Batch-query the FIRST EPSS API (`?cve=CVE-...,CVE-...`) for exploitation probabilities.
pub async fn fetch_first_epss(
    client: &Client,
    base_url: &str,
    cve_ids: &BTreeSet<String>,
    warnings: &mut Vec<String>,
    network_errors: &mut usize,
) -> EpssCatalog {
    let mut entries = HashMap::new();
    let list: Vec<&str> = cve_ids.iter().map(String::as_str).collect();
    let sep = if base_url.contains('?') { '&' } else { '?' };

    for (chunk_idx, chunk) in list.chunks(EPSS_BATCH_LIMIT).enumerate() {
        let query = chunk.join(",");
        let url = format!("{base_url}{sep}cve={query}");
        match client.get(&url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if !status.is_success() {
                    warnings.push(format!(
                        "FIRST EPSS endpoint (chunk {}) returned HTTP {status}; continuing without EPSS enrichment",
                        chunk_idx + 1
                    ));
                    *network_errors += 1;
                    continue;
                }
                match resp.json::<EpssResponse>().await {
                    Ok(body) => {
                        for item in body.data {
                            let Some(score) = parse_json_f64(&item.epss) else {
                                continue;
                            };
                            let percentile = item.percentile.as_ref().and_then(parse_json_f64);
                            let cve = item.cve.trim().to_ascii_uppercase();
                            entries.insert(
                                cve.clone(),
                                EpssEntry {
                                    cve,
                                    epss: score,
                                    percentile,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to decode FIRST EPSS response (chunk {}): {err}; continuing without EPSS enrichment",
                            chunk_idx + 1
                        ));
                        *network_errors += 1;
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "FIRST EPSS request failed (chunk {}): {err}; continuing without EPSS enrichment",
                    chunk_idx + 1
                ));
                *network_errors += 1;
            }
        }
    }

    EpssCatalog { entries }
}

fn parse_json_f64(val: &Value) -> Option<f64> {
    let parsed = match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    (parsed.is_finite() && (0.0..=1.0).contains(&parsed)).then_some(parsed)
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

/// Group OSV advisory IDs that represent the same underlying vulnerability
/// (via shared CVE aliases or mutual alias cross-references).
fn cluster_advisories(
    vuln_ids: &[String],
    hydrated: &HashMap<String, OsvVulnDetail>,
) -> Vec<Vec<String>> {
    let identity_sets: Vec<HashSet<String>> = vuln_ids
        .iter()
        .map(|id| {
            let mut set = HashSet::new();
            set.insert(id.to_ascii_uppercase());
            if let Some(detail) = hydrated.get(id) {
                for alias in &detail.aliases {
                    set.insert(alias.to_ascii_uppercase());
                }
            }
            set
        })
        .collect();

    let n = vuln_ids.len();
    let mut visited = vec![false; n];
    let mut clusters = Vec::new();

    for i in 0..n {
        if visited[i] {
            continue;
        }
        visited[i] = true;
        let mut cluster_indices = vec![i];
        let mut queue = vec![i];

        while let Some(cur) = queue.pop() {
            for j in 0..n {
                if !visited[j] && !identity_sets[cur].is_disjoint(&identity_sets[j]) {
                    visited[j] = true;
                    cluster_indices.push(j);
                    queue.push(j);
                }
            }
        }

        cluster_indices.sort_unstable();
        clusters.push(
            cluster_indices
                .into_iter()
                .map(|idx| vuln_ids[idx].clone())
                .collect(),
        );
    }

    clusters
}

#[allow(clippy::too_many_arguments)]
fn build_merged_cve_finding(
    comp: &Component,
    cluster_ids: &[String],
    hydrated: &HashMap<String, OsvVulnDetail>,
    kev: &KevCatalog,
    epss: &EpssCatalog,
    now: Timestamp,
    recent_days: u64,
    epss_threshold: f64,
) -> Finding {
    // Pick the best primary advisory ID: MAL-* malware advisories first, then highest base
    // severity, then non-empty summary, then deterministic preference (MAL -> GHSA -> ecosystem -> CVE).
    let primary_id = cluster_ids
        .iter()
        .max_by(|a, b| {
            let da = hydrated.get(*a);
            let db = hydrated.get(*b);
            let sa = da.and_then(extract_advisory_severity);
            let sb = db.and_then(extract_advisory_severity);
            let has_sum_a = da
                .and_then(|d| d.summary.as_deref())
                .is_some_and(|s| !s.trim().is_empty());
            let has_sum_b = db
                .and_then(|d| d.summary.as_deref())
                .is_some_and(|s| !s.trim().is_empty());
            is_malware_advisory_id(a)
                .cmp(&is_malware_advisory_id(b))
                .then_with(|| sa.cmp(&sb))
                .then_with(|| has_sum_a.cmp(&has_sum_b))
                .then_with(|| advisory_source_rank(a).cmp(&advisory_source_rank(b)))
                .then_with(|| b.cmp(a))
        })
        .expect("cluster_ids is non-empty");

    let related_ids: Vec<String> = cluster_ids
        .iter()
        .filter(|id| *id != primary_id)
        .cloned()
        .collect();

    let mut all_aliases: BTreeSet<String> = BTreeSet::new();
    let mut cve_ids: BTreeSet<String> = BTreeSet::new();
    let mut all_fixed: BTreeSet<String> = BTreeSet::new();
    let mut max_base_severity: Option<Severity> = None;
    let mut earliest_published: Option<Timestamp> = None;
    let mut all_informational = true;
    let mut informational_kind: Option<&'static str> = None;
    let mut is_malware = false;

    for id in cluster_ids {
        if is_malware_advisory_id(id) {
            is_malware = true;
        }
        if id.to_ascii_uppercase().starts_with("CVE-") {
            cve_ids.insert(id.to_ascii_uppercase());
        }
        if id != primary_id {
            all_aliases.insert(id.clone());
        }
        if let Some(detail) = hydrated.get(id) {
            for alias in &detail.aliases {
                all_aliases.insert(alias.clone());
                if is_malware_advisory_id(alias) {
                    is_malware = true;
                }
                let upper = alias.to_ascii_uppercase();
                if upper.starts_with("CVE-") {
                    cve_ids.insert(upper);
                }
            }
            if let Some(sev) = extract_advisory_severity(detail) {
                max_base_severity = Some(max_base_severity.map_or(sev, |cur| cur.max(sev)));
            }
            if let Some(info) = detect_informational_kind(detail) {
                informational_kind.get_or_insert(info);
            } else {
                all_informational = false;
            }
            if let Some(pub_dt) = detail
                .published
                .as_deref()
                .and_then(|raw| raw.parse::<Timestamp>().ok())
            {
                earliest_published = Some(match earliest_published {
                    Some(cur) => cur.min(pub_dt),
                    None => pub_dt,
                });
            }
            for ver in extract_fixed_versions(detail, comp) {
                all_fixed.insert(ver);
            }
        } else {
            all_informational = false;
        }
    }

    if is_malware {
        all_informational = false;
    }

    let cve_vec: Vec<String> = cve_ids.into_iter().collect();
    let aliases_vec: Vec<String> = all_aliases.into_iter().collect();
    let kev_entry = cve_vec.iter().find_map(|cve| kev.get(cve));
    let epss_entry = cve_vec
        .iter()
        .filter_map(|cve| epss.get(cve))
        .max_by(|a, b| a.epss.total_cmp(&b.epss));
    let is_high_epss = !all_informational && epss_entry.is_some_and(|e| e.epss >= epss_threshold);

    let recent_window =
        SignedDuration::from_secs(recent_days.saturating_mul(86_400).min(i64::MAX as u64) as i64);
    let is_recent = !all_informational
        && earliest_published.is_some_and(|pub_dt| {
            let age = now.duration_since(pub_dt);
            age >= SignedDuration::ZERO && age <= recent_window
        });

    let mut urgency = Vec::new();
    if is_malware {
        urgency.push(Urgency::Malware);
    }
    if kev_entry.is_some() {
        urgency.push(Urgency::Kev);
    }
    if is_high_epss {
        urgency.push(Urgency::Epss);
    }
    if is_recent {
        urgency.push(Urgency::Recent);
    }

    let mut severity = if all_informational && max_base_severity.is_none() {
        Severity::Low
    } else {
        max_base_severity.unwrap_or(Severity::Medium)
    };
    if is_malware || kev_entry.is_some() {
        severity = Severity::Critical;
    } else if (is_high_epss || is_recent) && severity < Severity::High {
        severity = Severity::High;
    }

    let mut fixed_versions: Vec<String> = all_fixed.into_iter().collect();
    fixed_versions.sort_by(|a, b| compare_versions(a, b));
    let recommended_fixed = select_upgrade_version(&comp.version, &fixed_versions);

    let display_id = if let Some(primary_cve) = cve_vec.first() {
        if primary_cve.eq_ignore_ascii_case(primary_id) {
            primary_id.clone()
        } else {
            format!("{primary_id} ({primary_cve})")
        }
    } else {
        primary_id.clone()
    };

    let primary_detail = hydrated.get(primary_id);
    let default_summary = if is_malware {
        "Confirmed malicious package reported by OpenSSF Malicious Packages (OSV)"
    } else {
        "Known vulnerability reported by OSV"
    };
    let summary = primary_detail
        .and_then(|d| d.summary.as_deref().or(d.details.as_deref()))
        .or_else(|| {
            cluster_ids.iter().find_map(|id| {
                hydrated
                    .get(id)
                    .and_then(|d| d.summary.as_deref().or(d.details.as_deref()))
            })
        })
        .map(|s| s.lines().next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(default_summary);

    let mut message = format!(
        "{} ({}) version {} is affected by {}: {}",
        comp.name,
        comp.ecosystem.osv_name(),
        comp.version,
        display_id,
        summary
    );
    if is_malware {
        message.push_str(" [Confirmed malicious package — OpenSSF Malicious Packages]");
    }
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
    if is_high_epss && let Some(e) = epss_entry {
        match e.percentile {
            Some(pct) => message.push_str(&format!(
                " [EPSS: {:.1}% ({:.0}th pct)]",
                e.epss * 100.0,
                pct * 100.0
            )),
            None => message.push_str(&format!(" [EPSS: {:.1}%]", e.epss * 100.0)),
        }
    }

    let remediation = if is_malware {
        if let Some(target_ver) = recommended_fixed {
            Some(format!(
                "Remove malicious version {}@{} immediately (or upgrade to verified clean version {}+), audit affected environments, and rotate exposed credentials.",
                comp.name, comp.version, target_ver
            ))
        } else {
            Some(format!(
                "Remove {}@{} immediately, audit affected developer/CI environments, and rotate any potentially exposed credentials (https://osv.dev/vulnerability/{primary_id}).",
                comp.name, comp.version
            ))
        }
    } else if let Some(target_ver) = recommended_fixed {
        Some(format!(
            "Upgrade {} from {} to {} (or later).",
            comp.name, comp.version, target_ver
        ))
    } else {
        Some(format!(
            "Review advisory https://osv.dev/vulnerability/{primary_id} for mitigation or patched releases."
        ))
    };

    let title = if is_malware {
        format!("Malicious package {}@{}", comp.name, comp.version)
    } else if all_informational {
        match informational_kind {
            Some("unmaintained") => {
                format!("Unmaintained dependency {}@{}", comp.name, comp.version)
            }
            _ => format!("Informational advisory for {}@{}", comp.name, comp.version),
        }
    } else {
        format!("Vulnerable dependency {}@{}", comp.name, comp.version)
    };

    Finding {
        rule_id: format!("cve/{primary_id}"),
        check: CheckKind::Cve,
        severity,
        urgency,
        title,
        message,
        path: comp.path.clone(),
        line: comp.line,
        column: None,
        remediation,
        details: Some(json!({
            "id": primary_id,
            "related_ids": related_ids,
            "aliases": aliases_vec,
            "cve_ids": cve_vec,
            "ecosystem": comp.ecosystem.osv_name(),
            "package": comp.name,
            "version": comp.version,
            "published": earliest_published.map(|dt| dt.to_string()),
            "fixed_versions": fixed_versions,
            "recommended_fixed": recommended_fixed,
            "informational": all_informational,
            "malicious_package": is_malware,
            "cisa_kev": kev_entry.is_some(),
            "kev_ransomware_use": kev_entry.and_then(|k| k.known_ransomware_campaign_use.as_deref()),
            "epss": epss_entry.map(|e| e.epss),
            "epss_percentile": epss_entry.and_then(|e| e.percentile),
        })),
    }
}

fn is_malware_advisory_id(id: &str) -> bool {
    id.len() >= 4 && id[..4].eq_ignore_ascii_case("MAL-")
}

fn advisory_source_rank(id: &str) -> u8 {
    if is_malware_advisory_id(id) {
        4
    } else if id.starts_with("GHSA-") {
        3
    } else if id.starts_with("RUSTSEC-") || id.starts_with("GO-") || id.starts_with("PYSEC-") {
        2
    } else if id.starts_with("CVE-") {
        1
    } else {
        0
    }
}

fn detect_informational_kind(detail: &OsvVulnDetail) -> Option<&'static str> {
    if let Some(db) = &detail.database_specific {
        let info_str = db.get("informational").and_then(Value::as_str).or_else(|| {
            db.pointer("/advisory/informational")
                .and_then(Value::as_str)
        });
        if let Some(kind) = info_str {
            match kind.trim().to_ascii_lowercase().as_str() {
                "unmaintained" => return Some("unmaintained"),
                "notice" => return Some("notice"),
                _ => {}
            }
        }
    }

    // Fallback: RustSec unmaintained advisories without CVSS/severity metadata.
    if detail.severity.is_empty()
        && detail
            .database_specific
            .as_ref()
            .and_then(|v| v.get("severity"))
            .is_none()
        && let Some(summary) = detail.summary.as_deref()
    {
        let lower = summary.to_ascii_lowercase();
        if lower.contains("is unmaintained") || lower.contains("no longer maintained") {
            return Some("unmaintained");
        }
    }

    None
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct VersionKey {
    nums: Vec<u64>,
    prerelease: Option<String>,
}

fn parse_version_key(raw: &str) -> Option<VersionKey> {
    let trimmed = raw.trim().trim_start_matches('v');
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (without_build, None),
    };
    let mut nums = Vec::new();
    for seg in core.split('.') {
        if seg.is_empty() {
            return None;
        }
        nums.push(seg.parse::<u64>().ok()?);
    }
    if nums.is_empty() {
        return None;
    }
    Some(VersionKey {
        nums,
        prerelease: pre,
    })
}

fn compare_versions(a: &str, b: &str) -> Ordering {
    match (parse_version_key(a), parse_version_key(b)) {
        (Some(ka), Some(kb)) => {
            let max_len = ka.nums.len().max(kb.nums.len());
            for i in 0..max_len {
                let na = ka.nums.get(i).copied().unwrap_or(0);
                let nb = kb.nums.get(i).copied().unwrap_or(0);
                match na.cmp(&nb) {
                    Ordering::Equal => continue,
                    other => return other,
                }
            }
            match (&ka.prerelease, &kb.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(pa), Some(pb)) => pa.cmp(pb),
            }
        }
        _ => a.cmp(b),
    }
}

/// Select the earliest fixed version that is strictly newer than `installed`
/// so multi-branch advisories never recommend downgrading to an older release line.
fn select_upgrade_version<'a>(installed: &str, sorted_fixed: &'a [String]) -> Option<&'a str> {
    if sorted_fixed.is_empty() {
        return None;
    }
    if parse_version_key(installed).is_none() {
        return sorted_fixed.first().map(String::as_str);
    }

    sorted_fixed
        .iter()
        .find(|cand| {
            parse_version_key(cand).is_some()
                && compare_versions(cand, installed) == Ordering::Greater
        })
        .map(String::as_str)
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

    #[test]
    fn selects_earliest_upgrade_without_downgrading() {
        let mut cross_spawn = vec!["7.0.7".to_string(), "6.0.7".to_string()];
        cross_spawn.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(select_upgrade_version("7.0.6", &cross_spawn), Some("7.0.7"));
        assert_eq!(select_upgrade_version("6.0.6", &cross_spawn), Some("6.0.7"));

        let mut webpki = vec!["1.0.10".to_string(), "0.26.11".to_string()];
        webpki.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(select_upgrade_version("1.0.9", &webpki), Some("1.0.10"));

        let mut brace = vec![
            "5.0.10".to_string(),
            "1.1.19".to_string(),
            "2.0.9".to_string(),
        ];
        brace.sort_by(|a, b| compare_versions(a, b));
        assert_eq!(select_upgrade_version("5.0.9", &brace), Some("5.0.10"));
        assert_eq!(select_upgrade_version("1.1.18", &brace), Some("1.1.19"));

        // If all known fixes are older than installed, return None instead of recommending a downgrade
        let older_only = vec!["1.51.6".to_string()];
        assert_eq!(select_upgrade_version("1.53.1", &older_only), None);
    }
}
