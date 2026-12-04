use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::finding::{CheckKind, Finding, Severity};
use crate::inventory::{Component, Ecosystem};

pub const DEFAULT_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";
pub const DEFAULT_PYPI_URL: &str = "https://pypi.org";
pub const DEFAULT_CRATES_IO_URL: &str = "https://crates.io";
pub const DEFAULT_NEW_PACKAGE_DAYS: u64 = 14;

const DEFAULT_MAX_CONCURRENCY: usize = 8;
const DEFAULT_MAX_PACKAGES_PER_DIFF: usize = 60;

#[derive(Debug, Clone)]
pub struct PackageAgeConfig {
    pub npm_registry_url: Option<String>,
    pub pypi_url: Option<String>,
    pub crates_io_url: Option<String>,
    pub min_age_days: u64,
    pub timeout: Duration,
    pub max_concurrency: usize,
    pub max_packages: usize,
}

impl Default for PackageAgeConfig {
    fn default() -> Self {
        Self {
            npm_registry_url: Some(DEFAULT_NPM_REGISTRY_URL.to_string()),
            pypi_url: Some(DEFAULT_PYPI_URL.to_string()),
            crates_io_url: Some(DEFAULT_CRATES_IO_URL.to_string()),
            min_age_days: DEFAULT_NEW_PACKAGE_DAYS,
            timeout: Duration::from_secs(10),
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            max_packages: DEFAULT_MAX_PACKAGES_PER_DIFF,
        }
    }
}

#[derive(Debug, Default)]
pub struct PackageAgeResult {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub network_errors: usize,
}

enum LookupOutcome {
    Created(Timestamp, String),
    NotFound,
    Skipped,
    Error(String),
}

/// Query public registry metadata (npm, PyPI, crates.io) for newly introduced packages
/// in a git diff to warn on brand-new packages (`< min_age_days` old), catching potential
/// AI slopsquatting or typosquatting before `MAL-*` advisories exist.
pub async fn audit_new_packages(
    client: &Client,
    added_packages: &[Component],
    config: &PackageAgeConfig,
) -> PackageAgeResult {
    audit_new_packages_at(client, added_packages, config, Timestamp::now()).await
}

pub async fn audit_new_packages_at(
    client: &Client,
    added_packages: &[Component],
    config: &PackageAgeConfig,
    now: Timestamp,
) -> PackageAgeResult {
    let mut result = PackageAgeResult::default();
    if config.min_age_days == 0 || added_packages.is_empty() {
        return result;
    }

    // Deduplicate by (ecosystem, normalized_name) and keep only registries that are enabled.
    let mut seen: HashSet<(Ecosystem, String)> = HashSet::new();
    let mut targets: Vec<Component> = Vec::new();
    for comp in added_packages {
        if !registry_enabled(comp.ecosystem, config) {
            continue;
        }
        let norm = normalize_package_name(comp.ecosystem, &comp.name);
        if seen.insert((comp.ecosystem, norm)) {
            targets.push(comp.clone());
        }
    }

    if targets.is_empty() {
        return result;
    }

    let max_packages = config.max_packages.max(1);
    if targets.len() > max_packages {
        result.warnings.push(format!(
            "package-age check capped at {max_packages} newly added packages ({} total in diff)",
            targets.len()
        ));
        targets.truncate(max_packages);
    }

    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let mut set = JoinSet::new();

    for comp in targets {
        let sem = Arc::clone(&semaphore);
        let client = client.clone();
        let cfg = config.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let outcome = fetch_package_created_at(&client, &comp, &cfg).await;
            (comp, outcome)
        });
    }

    let threshold = SignedDuration::from_hours((config.min_age_days as i64).saturating_mul(24));

    while let Some(joined) = set.join_next().await {
        let Ok((comp, outcome)) = joined else {
            continue;
        };
        match outcome {
            LookupOutcome::Created(created_at, registry_url) => {
                let age = now.duration_since(created_at);
                if age < threshold {
                    let age_hours = age.as_hours().max(0);
                    let age_days = age_hours / 24;
                    let age_desc = if age_days >= 1 {
                        format!(
                            "{age_days} {} old",
                            if age_days == 1 { "day" } else { "days" }
                        )
                    } else {
                        format!(
                            "{age_hours} {} old",
                            if age_hours == 1 { "hour" } else { "hours" }
                        )
                    };

                    result.findings.push(Finding {
                        rule_id: "supply-chain/new-package-age".to_string(),
                        check: CheckKind::SupplyChain,
                        severity: Severity::Medium,
                        urgency: Vec::new(),
                        title: format!(
                            "Newly added {} package `{}` is only {age_desc} (slopsquatting risk)",
                            comp.ecosystem.osv_name(),
                            comp.name
                        ),
                        message: format!(
                            "Package `{}@{}` ({}) was first published on {} ({age_desc}, below the {}-day threshold). Newly created packages are a common vector for AI slopsquatting and typosquatting before malware advisories exist.",
                            comp.name,
                            comp.version,
                            comp.ecosystem.osv_name(),
                            created_at,
                            config.min_age_days
                        ),
                        path: comp.path,
                        line: comp.line,
                        column: None,
                        remediation: Some(format!(
                            "Verify `{}`'s publisher, source repository, and download history before merging. If intentional, suppress `supply-chain/new-package-age` for this package in `.aegis.toml`.",
                            comp.name
                        )),
                        details: Some(json!({
                            "ecosystem": comp.ecosystem.osv_name(),
                            "package": comp.name,
                            "version": comp.version,
                            "created_at": created_at.to_string(),
                            "age_days": age_days,
                            "age_hours": age_hours,
                            "threshold_days": config.min_age_days,
                            "registry_url": registry_url,
                        })),
                    });
                }
            }
            LookupOutcome::NotFound | LookupOutcome::Skipped => {}
            LookupOutcome::Error(err) => {
                result.warnings.push(err);
                result.network_errors += 1;
            }
        }
    }

    result
}

fn registry_enabled(ecosystem: Ecosystem, config: &PackageAgeConfig) -> bool {
    match ecosystem {
        Ecosystem::Npm => config.npm_registry_url.is_some(),
        Ecosystem::PyPi => config.pypi_url.is_some(),
        Ecosystem::CratesIo => config.crates_io_url.is_some(),
        Ecosystem::Go | Ecosystem::GitHubActions => false,
    }
}

pub fn normalize_package_name(ecosystem: Ecosystem, name: &str) -> String {
    match ecosystem {
        Ecosystem::PyPi => {
            // PEP 503 normalization: lowercase and collapse runs of [-_.] to '-'.
            let mut out = String::with_capacity(name.len());
            let mut prev_sep = false;
            for c in name.trim().chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !prev_sep {
                        out.push('-');
                        prev_sep = true;
                    }
                } else {
                    out.push(c.to_ascii_lowercase());
                    prev_sep = false;
                }
            }
            out
        }
        Ecosystem::CratesIo => name.trim().to_ascii_lowercase().replace('_', "-"),
        Ecosystem::Npm | Ecosystem::Go | Ecosystem::GitHubActions => name.trim().to_string(),
    }
}

async fn fetch_package_created_at(
    client: &Client,
    comp: &Component,
    config: &PackageAgeConfig,
) -> LookupOutcome {
    match comp.ecosystem {
        Ecosystem::Npm => {
            let Some(base) = config.npm_registry_url.as_deref() else {
                return LookupOutcome::Skipped;
            };
            let encoded = encode_npm_name(&comp.name);
            let url = format!("{}/{}", base.trim_end_matches('/'), encoded);
            fetch_and_extract(client, &url, "npm", &comp.name, parse_npm_created_at).await
        }
        Ecosystem::PyPi => {
            let Some(base) = config.pypi_url.as_deref() else {
                return LookupOutcome::Skipped;
            };
            let url = format!("{}/pypi/{}/json", base.trim_end_matches('/'), comp.name);
            fetch_and_extract(client, &url, "PyPI", &comp.name, parse_pypi_created_at).await
        }
        Ecosystem::CratesIo => {
            let Some(base) = config.crates_io_url.as_deref() else {
                return LookupOutcome::Skipped;
            };
            let url = format!("{}/api/v1/crates/{}", base.trim_end_matches('/'), comp.name);
            fetch_and_extract(
                client,
                &url,
                "crates.io",
                &comp.name,
                parse_crates_io_created_at,
            )
            .await
        }
        Ecosystem::Go | Ecosystem::GitHubActions => LookupOutcome::Skipped,
    }
}

async fn fetch_and_extract<F>(
    client: &Client,
    url: &str,
    registry_label: &str,
    pkg_name: &str,
    extractor: F,
) -> LookupOutcome
where
    F: Fn(&Value) -> Option<Timestamp>,
{
    let resp = match client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return LookupOutcome::Error(format!(
                "{registry_label} metadata lookup failed for `{pkg_name}`: {err}"
            ));
        }
    };

    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        // Private/internal packages routinely 404 on public registries — ignore silently.
        return LookupOutcome::NotFound;
    }
    if !status.is_success() {
        return LookupOutcome::Error(format!(
            "{registry_label} metadata lookup for `{pkg_name}` returned HTTP {status}"
        ));
    }

    let body: Value = match resp.json().await {
        Ok(v) => v,
        Err(err) => {
            return LookupOutcome::Error(format!(
                "failed to decode {registry_label} metadata for `{pkg_name}`: {err}"
            ));
        }
    };

    match extractor(&body) {
        Some(ts) => LookupOutcome::Created(ts, url.to_string()),
        None => LookupOutcome::Skipped,
    }
}

fn encode_npm_name(name: &str) -> String {
    name.replace('/', "%2F")
}

fn parse_npm_created_at(body: &Value) -> Option<Timestamp> {
    let time = body.get("time")?.as_object()?;
    if let Some(created) = time.get("created").and_then(Value::as_str)
        && let Some(ts) = parse_timestamp(created)
    {
        return Some(ts);
    }

    time.iter()
        .filter(|(k, _)| k.as_str() != "modified")
        .filter_map(|(_, v)| v.as_str().and_then(parse_timestamp))
        .min()
}

fn parse_pypi_created_at(body: &Value) -> Option<Timestamp> {
    let releases = body.get("releases")?.as_object()?;
    let mut earliest: Option<Timestamp> = None;

    for files in releases.values() {
        let Some(arr) = files.as_array() else {
            continue;
        };
        for file in arr {
            let ts = file
                .get("upload_time_iso_8601")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
                .or_else(|| {
                    file.get("upload_time")
                        .and_then(Value::as_str)
                        .and_then(parse_timestamp)
                });
            if let Some(t) = ts {
                earliest = Some(match earliest {
                    Some(curr) => curr.min(t),
                    None => t,
                });
            }
        }
    }

    earliest
}

fn parse_crates_io_created_at(body: &Value) -> Option<Timestamp> {
    body.pointer("/crate/created_at")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
}

fn parse_timestamp(raw: &str) -> Option<Timestamp> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ts) = trimmed.parse::<Timestamp>() {
        return Some(ts);
    }
    // PyPI's legacy `upload_time` omits the trailing `Z`.
    if !trimmed.ends_with('Z') && !trimmed.contains('+') {
        let with_z = format!("{trimmed}Z");
        if let Ok(ts) = with_z.parse::<Timestamp>() {
            return Some(ts);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_created_timestamps_from_npm_pypi_and_crates_io() {
        let npm = json!({
            "name": "@scope/pkg",
            "time": {
                "created": "2026-12-01T12:00:00.000Z",
                "modified": "2026-12-03T12:00:00.000Z",
                "0.1.0": "2026-12-01T12:00:00.000Z"
            }
        });
        assert_eq!(
            parse_npm_created_at(&npm).unwrap().to_string(),
            "2026-12-01T12:00:00Z"
        );

        let pypi = json!({
            "releases": {
                "0.2.0": [{ "upload_time_iso_8601": "2026-12-03T09:00:00Z" }],
                "0.1.0": [{ "upload_time": "2026-12-01T08:30:00" }]
            }
        });
        assert_eq!(
            parse_pypi_created_at(&pypi).unwrap().to_string(),
            "2026-12-01T08:30:00Z"
        );

        let crates = json!({
            "crate": {
                "name": "brand-new-crate",
                "created_at": "2026-12-02T15:45:00.123456+00:00"
            }
        });
        assert_eq!(
            parse_crates_io_created_at(&crates).unwrap().to_string(),
            "2026-12-02T15:45:00.123456Z"
        );
    }

    #[test]
    fn normalizes_package_names_per_ecosystem() {
        assert_eq!(
            normalize_package_name(Ecosystem::PyPi, "My_Cool.Pkg"),
            "my-cool-pkg"
        );
        assert_eq!(
            normalize_package_name(Ecosystem::CratesIo, "serde_json"),
            "serde-json"
        );
        assert_eq!(
            normalize_package_name(Ecosystem::Npm, "@scope/pkg"),
            "@scope/pkg"
        );
    }
}
