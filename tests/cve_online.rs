use std::fs;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use aegis_ci::checks::cve::{CveConfig, run_cve_scan};
use aegis_ci::finding::{Severity, Urgency};
use aegis_ci::inventory::{Component, Ecosystem};
use jiff::{SignedDuration, Timestamp};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type RouteHandler = Arc<dyn Fn(&str, &str) -> (u16, String) + Send + Sync>;

/// Spawns a lightweight local HTTP/1.1 mock server for deterministic offline integration tests.
async fn spawn_mock_server(handler: RouteHandler) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let Ok(n) = socket.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");

                let (status, body) = h(method, path);
                let reason = match status {
                    200 => "OK",
                    404 => "Not Found",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    format!("http://{addr}")
}

#[tokio::test]
async fn osv_hydration_and_cisa_kev_and_recent_enrichment() {
    let recent_published = (Timestamp::now() - SignedDuration::from_hours(5 * 24)).to_string();
    let old_published = (Timestamp::now() - SignedDuration::from_hours(400 * 24)).to_string();

    let base_url = spawn_mock_server(Arc::new(move |method, path| match (method, path) {
        ("GET", "/kev.json") => (
            200,
            json!({
                "vulnerabilities": [{
                    "cveID": "CVE-2025-9999",
                    "dateAdded": "2026-11-28",
                    "knownRansomwareCampaignUse": "Known"
                }]
            })
            .to_string(),
        ),
        ("POST", "/v1/querybatch") => (
            200,
            json!({
                "results": [
                    { "vulns": [{ "id": "GHSA-kev-1111" }] },
                    { "vulns": [{ "id": "RUSTSEC-2026-0001" }] },
                    { "vulns": [] }
                ]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-kev-1111") => (
            200,
            json!({
                "id": "GHSA-kev-1111",
                "summary": "Remote code execution in vulnerable-js",
                "aliases": ["CVE-2025-9999"],
                "published": old_published,
                "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "ecosystem": "npm", "name": "vulnerable-js" },
                    "ranges": [{
                        "events": [{ "introduced": "0" }, { "fixed": "2.4.1" }]
                    }]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/RUSTSEC-2026-0001") => (
            200,
            json!({
                "id": "RUSTSEC-2026-0001",
                "summary": "1-day memory safety issue in fast-parser",
                "aliases": ["CVE-2026-4242"],
                "published": recent_published,
                "severity": [{
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
                }],
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "fast-parser" },
                    "ranges": [{
                        "events": [{ "introduced": "0" }, { "fixed": "1.3.2" }]
                    }]
                }]
            })
            .to_string(),
        ),
        _ => (404, json!({ "error": "not found" }).to_string()),
    }))
    .await;

    let components = vec![
        Component {
            ecosystem: Ecosystem::Npm,
            name: "vulnerable-js".to_string(),
            version: "2.4.0".to_string(),
            commit: None,
            path: "package-lock.json".to_string(),
            line: Some(14),
        },
        Component {
            ecosystem: Ecosystem::CratesIo,
            name: "fast-parser".to_string(),
            version: "1.3.0".to_string(),
            commit: None,
            path: "Cargo.lock".to_string(),
            line: Some(42),
        },
        Component {
            ecosystem: Ecosystem::PyPi,
            name: "clean-pkg".to_string(),
            version: "3.0.0".to_string(),
            commit: None,
            path: "requirements.txt".to_string(),
            line: Some(1),
        },
    ];

    let cfg = CveConfig {
        osv_base_url: base_url.clone(),
        cisa_kev_url: format!("{base_url}/kev.json"),
        first_epss_url: None,
        recent_days: 30,
        timeout: Duration::from_secs(5),
        max_hydration_concurrency: 4,
        ..CveConfig::default()
    };

    let res = run_cve_scan(&components, &cfg).await;
    assert_eq!(res.network_errors, 0, "warnings: {:?}", res.warnings);
    assert!(res.warnings.is_empty(), "warnings: {:?}", res.warnings);
    assert_eq!(res.findings.len(), 2);

    let kev_finding = res
        .findings
        .iter()
        .find(|f| f.rule_id == "cve/GHSA-kev-1111")
        .expect("kev finding");
    assert_eq!(kev_finding.severity, Severity::Critical);
    assert_eq!(kev_finding.urgency, vec![Urgency::Kev]);
    assert!(
        kev_finding
            .remediation
            .as_deref()
            .unwrap()
            .contains("2.4.1")
    );
    assert!(kev_finding.message.contains("CVE-2025-9999"));

    let recent_finding = res
        .findings
        .iter()
        .find(|f| f.rule_id == "cve/RUSTSEC-2026-0001")
        .expect("recent finding");
    // Base CVSS 6.5 (Medium) is elevated to High because it is a RECENT 1-day
    assert_eq!(recent_finding.severity, Severity::High);
    assert_eq!(recent_finding.urgency, vec![Urgency::Recent]);
    assert!(
        recent_finding
            .remediation
            .as_deref()
            .unwrap()
            .contains("1.3.2")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graceful_degradation_and_strict_network_cli_behavior() {
    // Mock server always returns 503 for OSV and KEV
    let failing_url = spawn_mock_server(Arc::new(|_, _| {
        (503, json!({ "error": "down" }).to_string())
    }))
    .await;

    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("requirements.txt"), "requests==2.31.0\n").unwrap();

    // Without --strict-network: logs warnings to stderr, exits 0 (graceful degradation)
    let target = dir.path().to_path_buf();
    let url_clone = failing_url.clone();
    let graceful = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_aegis-ci"))
            .env("AEGIS_OSV_URL", &url_clone)
            .env("AEGIS_KEV_URL", format!("{url_clone}/kev.json"))
            .args(["scan", "--format", "json"])
            .arg(&target)
            .output()
            .expect("run")
    })
    .await
    .expect("join");

    assert_eq!(graceful.status.code(), Some(0));
    let stderr = String::from_utf8(graceful.stderr).unwrap();
    assert!(
        stderr.contains("HTTP 503"),
        "expected mock 503 warning, got: {stderr}"
    );
    let parsed: Value = serde_json::from_slice(&graceful.stdout).expect("valid json");
    assert!(!parsed["warnings"].as_array().unwrap().is_empty());

    // With --strict-network: exits with code 2 on network failure
    let target2 = dir.path().to_path_buf();
    let url_clone2 = failing_url.clone();
    let strict = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_aegis-ci"))
            .env("AEGIS_OSV_URL", &url_clone2)
            .env("AEGIS_KEV_URL", format!("{url_clone2}/kev.json"))
            .args(["scan", "--strict-network", "--format", "json"])
            .arg(&target2)
            .output()
            .expect("run")
    })
    .await
    .expect("join");

    assert_eq!(strict.status.code(), Some(2));
}

#[tokio::test]
async fn deduplicates_mirror_advisories_avoids_downgrades_and_rates_unmaintained_low() {
    let recent_published = (Timestamp::now() - SignedDuration::from_hours(3 * 24)).to_string();
    let old_published = (Timestamp::now() - SignedDuration::from_hours(120 * 24)).to_string();

    let base_url = spawn_mock_server(Arc::new(move |method, path| match (method, path) {
        ("GET", "/kev.json") => (200, json!({ "vulnerabilities": [] }).to_string()),
        ("POST", "/v1/querybatch") => (
            200,
            json!({
                "results": [
                    { "vulns": [{ "id": "GHSA-dup-1111" }, { "id": "PYSEC-2026-9999" }] },
                    { "vulns": [{ "id": "GHSA-multi-branch" }] },
                    { "vulns": [{ "id": "RUSTSEC-2026-0543" }] }
                ]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-dup-1111") => (
            200,
            json!({
                "id": "GHSA-dup-1111",
                "summary": "HTTPS proxy TLS configuration bypass",
                "aliases": ["CVE-2026-97687"],
                "published": old_published,
                "database_specific": { "severity": "HIGH" },
                "affected": [{
                    "package": { "ecosystem": "PyPI", "name": "urllib3" },
                    "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "2.8.0" }] }]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/PYSEC-2026-9999") => (
            200,
            json!({
                "id": "PYSEC-2026-9999",
                "summary": "Mirror advisory for urllib3",
                "aliases": ["CVE-2026-97687", "GHSA-dup-1111"],
                "published": old_published,
                "affected": [{
                    "package": { "ecosystem": "PyPI", "name": "urllib3" },
                    "ranges": [{ "events": [{ "introduced": "0" }, { "fixed": "2.8.0" }] }]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-multi-branch") => (
            200,
            json!({
                "id": "GHSA-multi-branch",
                "summary": "Command injection on Windows",
                "aliases": ["CVE-2026-137199"],
                "published": old_published,
                "database_specific": { "severity": "CRITICAL" },
                "affected": [{
                    "package": { "ecosystem": "npm", "name": "cross-spawn" },
                    "ranges": [
                        { "events": [{ "introduced": "6.0.0" }, { "fixed": "6.0.7" }] },
                        { "events": [{ "introduced": "7.0.0" }, { "fixed": "7.0.7" }] }
                    ]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/RUSTSEC-2026-0543") => (
            200,
            json!({
                "id": "RUSTSEC-2026-0543",
                "summary": "chrono is unmaintained",
                "aliases": [],
                "published": recent_published,
                "database_specific": { "informational": "unmaintained" },
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "chrono" }
                }]
            })
            .to_string(),
        ),
        _ => (404, json!({ "error": "not found" }).to_string()),
    }))
    .await;

    let components = vec![
        Component {
            ecosystem: Ecosystem::PyPi,
            name: "urllib3".to_string(),
            version: "2.7.0".to_string(),
            commit: None,
            path: "requirements.txt".to_string(),
            line: Some(150),
        },
        Component {
            ecosystem: Ecosystem::Npm,
            name: "cross-spawn".to_string(),
            version: "7.0.6".to_string(),
            commit: None,
            path: "package-lock.json".to_string(),
            line: Some(2944),
        },
        Component {
            ecosystem: Ecosystem::CratesIo,
            name: "chrono".to_string(),
            version: "0.4.45".to_string(),
            commit: None,
            path: "Cargo.lock".to_string(),
            line: Some(493),
        },
    ];

    let cfg = CveConfig {
        osv_base_url: base_url.clone(),
        cisa_kev_url: format!("{base_url}/kev.json"),
        first_epss_url: None,
        recent_days: 30,
        timeout: Duration::from_secs(5),
        max_hydration_concurrency: 4,
        ..CveConfig::default()
    };

    let res = run_cve_scan(&components, &cfg).await;
    assert_eq!(res.network_errors, 0, "warnings: {:?}", res.warnings);
    // GHSA-dup-1111 + PYSEC-2026-9999 merge into 1 finding => 3 total findings, not 4
    assert_eq!(res.findings.len(), 3);

    // 1. Deduplicated urllib3 advisory keeps HIGH severity and records related PYSEC ID
    let urllib = res
        .findings
        .iter()
        .find(|f| f.path == "requirements.txt")
        .expect("urllib finding");
    assert_eq!(urllib.rule_id, "cve/GHSA-dup-1111");
    assert_eq!(urllib.severity, Severity::High);
    assert_eq!(
        urllib.details.as_ref().unwrap()["related_ids"],
        json!(["PYSEC-2026-9999"])
    );

    // 2. Multi-branch cross-spawn@7.0.6 recommends 7.0.7, not downgrade 6.0.7
    let cross = res
        .findings
        .iter()
        .find(|f| f.path == "package-lock.json")
        .expect("cross-spawn finding");
    assert!(
        cross.remediation.as_deref().unwrap().contains("7.0.7"),
        "expected upgrade to 7.0.7, got: {:?}",
        cross.remediation
    );

    // 3. Unmaintained notice stays Low and is not elevated to High/RECENT
    let chrono_finding = res
        .findings
        .iter()
        .find(|f| f.path == "Cargo.lock")
        .expect("chrono finding");
    assert_eq!(chrono_finding.severity, Severity::Low);
    assert!(chrono_finding.urgency.is_empty());
    assert!(chrono_finding.title.starts_with("Unmaintained dependency"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_policy_suppresses_cve_by_alias_and_warns_on_kev() {
    let base_url = spawn_mock_server(Arc::new(|method, path| match (method, path) {
        ("GET", "/kev.json") => (
            200,
            json!({
                "vulnerabilities": [{
                    "cveID": "CVE-2026-7777",
                    "dateAdded": "2026-11-30"
                }]
            })
            .to_string(),
        ),
        ("POST", "/v1/querybatch") => (
            200,
            json!({
                "results": [{ "vulns": [{ "id": "GHSA-kev-7777" }] }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-kev-7777") => (
            200,
            json!({
                "id": "GHSA-kev-7777",
                "summary": "Server-only RCE in demo-pkg",
                "aliases": ["CVE-2026-7777"],
                "published": "2026-01-01T00:00:00Z",
                "database_specific": { "severity": "HIGH" }
            })
            .to_string(),
        ),
        _ => (404, "{}".to_string()),
    }))
    .await;

    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join("requirements.txt"), "demo-pkg==1.0.0\n").unwrap();
    fs::write(
        dir.path().join(".aegis.toml"),
        r#"
version = 1

[[suppress]]
id = "CVE-2026-7777"
package = "demo-pkg"
ecosystem = "python"
reason = "Server mode not enabled in CLI"
expires = "2099-12-31"
"#,
    )
    .unwrap();

    let target = dir.path().to_path_buf();
    let url_clone = base_url.clone();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_aegis-ci"))
            .env("AEGIS_OSV_URL", &url_clone)
            .env("AEGIS_KEV_URL", format!("{url_clone}/kev.json"))
            .env("AEGIS_EPSS_URL", "off")
            .args(["scan", "--format", "json"])
            .arg(&target)
            .output()
            .expect("run aegis-ci")
    })
    .await
    .expect("join");

    assert_eq!(
        out.status.code(),
        Some(0),
        "expected suppressed KEV to pass; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("suppressing CISA KEV finding cve/GHSA-kev-7777"),
        "expected KEV suppression warning in stderr, got: {stderr}"
    );

    let report: Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(report["findings"].as_array().unwrap().len(), 0);
    assert_eq!(report["suppressed"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["suppressed"][0]["finding"]["rule_id"],
        "cve/GHSA-kev-7777"
    );
}

#[tokio::test]
async fn elevates_osv_mal_advisories_to_critical_with_malware_urgency() {
    let base_url = spawn_mock_server(Arc::new(|method, path| match (method, path) {
        ("GET", "/kev.json") => (200, json!({ "vulnerabilities": [] }).to_string()),
        ("POST", "/v1/querybatch") => (
            200,
            json!({
                "results": [
                    { "vulns": [{ "id": "MAL-2026-1001" }] },
                    { "vulns": [{ "id": "GHSA-hijack-2002" }, { "id": "MAL-2026-2002" }] }
                ]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/MAL-2026-1001") => (
            200,
            json!({
                "id": "MAL-2026-1001",
                "summary": "Malicious code in slopsquat-pkg (npm)",
                "published": "2025-06-01T00:00:00Z"
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/MAL-2026-2002") => (
            200,
            json!({
                "id": "MAL-2026-2002",
                "summary": "Compromised release of hijacked-lib",
                "aliases": ["GHSA-hijack-2002"],
                "published": "2025-06-01T00:00:00Z",
                "affected": [{
                    "package": { "ecosystem": "PyPI", "name": "hijacked-lib" },
                    "ranges": [{
                        "events": [{ "introduced": "0" }, { "fixed": "2.0.1" }]
                    }]
                }]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-hijack-2002") => (
            200,
            json!({
                "id": "GHSA-hijack-2002",
                "summary": "Mirror GHSA for hijacked-lib",
                "aliases": ["MAL-2026-2002"],
                "published": "2025-06-01T00:00:00Z",
                "database_specific": { "severity": "HIGH" }
            })
            .to_string(),
        ),
        _ => (404, "{}".to_string()),
    }))
    .await;

    let components = vec![
        Component {
            ecosystem: Ecosystem::Npm,
            name: "slopsquat-pkg".to_string(),
            version: "0.1.0".to_string(),
            commit: None,
            path: "package-lock.json".to_string(),
            line: Some(42),
        },
        Component {
            ecosystem: Ecosystem::PyPi,
            name: "hijacked-lib".to_string(),
            version: "2.0.0".to_string(),
            commit: None,
            path: "requirements.txt".to_string(),
            line: Some(3),
        },
    ];

    let cfg = CveConfig {
        osv_base_url: base_url.clone(),
        cisa_kev_url: format!("{base_url}/kev.json"),
        first_epss_url: None,
        recent_days: 30,
        timeout: Duration::from_secs(5),
        max_hydration_concurrency: 4,
        ..CveConfig::default()
    };

    let res = run_cve_scan(&components, &cfg).await;
    assert_eq!(res.network_errors, 0, "warnings: {:?}", res.warnings);
    assert_eq!(res.findings.len(), 2);

    // 1. Pure MAL-* advisory without CVSS or CVE alias -> Critical + MALWARE urgency + remove/rotate guidance
    let pure_mal = res
        .findings
        .iter()
        .find(|f| f.path == "package-lock.json")
        .expect("pure malware finding");
    assert_eq!(pure_mal.rule_id, "cve/MAL-2026-1001");
    assert_eq!(pure_mal.severity, Severity::Critical);
    assert_eq!(pure_mal.urgency, vec![Urgency::Malware]);
    assert_eq!(pure_mal.title, "Malicious package slopsquat-pkg@0.1.0");
    assert!(
        pure_mal
            .remediation
            .as_deref()
            .unwrap()
            .contains("Remove slopsquat-pkg@0.1.0 immediately")
    );
    assert!(
        pure_mal
            .remediation
            .as_deref()
            .unwrap()
            .contains("rotate any potentially exposed credentials")
    );
    assert_eq!(
        pure_mal.details.as_ref().unwrap()["malicious_package"],
        json!(true)
    );

    // 2. Cluster containing MAL-* + GHSA-* prefers MAL-* as canonical primary ID,
    //    elevates to Critical + MALWARE, and still surfaces clean fixed version 2.0.1
    let hijacked = res
        .findings
        .iter()
        .find(|f| f.path == "requirements.txt")
        .expect("hijacked finding");
    assert_eq!(hijacked.rule_id, "cve/MAL-2026-2002");
    assert_eq!(hijacked.severity, Severity::Critical);
    assert_eq!(hijacked.urgency, vec![Urgency::Malware]);
    assert!(
        hijacked
            .remediation
            .as_deref()
            .unwrap()
            .contains("verified clean version 2.0.1+")
    );
    assert_eq!(
        hijacked.details.as_ref().unwrap()["related_ids"],
        json!(["GHSA-hijack-2002"])
    );
}

#[tokio::test]
async fn enriches_cves_with_first_epss_and_elevates_high_probability_findings() {
    let old_published = (Timestamp::now() - SignedDuration::from_hours(300 * 24)).to_string();

    let base_url = spawn_mock_server(Arc::new(move |method, path| match (method, path) {
        ("GET", "/kev.json") => (200, json!({ "vulnerabilities": [] }).to_string()),
        ("POST", "/v1/querybatch") => (
            200,
            json!({
                "results": [
                    { "vulns": [{ "id": "GHSA-epss-high" }] },
                    { "vulns": [{ "id": "GHSA-epss-low" }] }
                ]
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-epss-high") => (
            200,
            json!({
                "id": "GHSA-epss-high",
                "summary": "Actively weaponized medium-CVSS parser bug",
                "aliases": ["CVE-2025-8001"],
                "published": old_published,
                "database_specific": { "severity": "MODERATE" }
            })
            .to_string(),
        ),
        ("GET", "/v1/vulns/GHSA-epss-low") => (
            200,
            json!({
                "id": "GHSA-epss-low",
                "summary": "Rarely exploited moderate bug",
                "aliases": ["CVE-2025-8002"],
                "published": old_published,
                "database_specific": { "severity": "MODERATE" }
            })
            .to_string(),
        ),
        ("GET", p) if p.starts_with("/epss?cve=") => (
            200,
            json!({
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2025-8001",
                        "epss": "0.784000000",
                        "percentile": "0.991200000"
                    },
                    {
                        "cve": "CVE-2025-8002",
                        "epss": "0.015000000",
                        "percentile": "0.420000000"
                    }
                ]
            })
            .to_string(),
        ),
        _ => (404, "{}".to_string()),
    }))
    .await;

    let components = vec![
        Component {
            ecosystem: Ecosystem::Npm,
            name: "hot-pkg".to_string(),
            version: "1.0.0".to_string(),
            commit: None,
            path: "package-lock.json".to_string(),
            line: Some(10),
        },
        Component {
            ecosystem: Ecosystem::Npm,
            name: "cold-pkg".to_string(),
            version: "1.0.0".to_string(),
            commit: None,
            path: "package-lock.json".to_string(),
            line: Some(20),
        },
    ];

    let cfg = CveConfig {
        osv_base_url: base_url.clone(),
        cisa_kev_url: format!("{base_url}/kev.json"),
        first_epss_url: Some(format!("{base_url}/epss")),
        epss_threshold: 0.50,
        recent_days: 30,
        timeout: Duration::from_secs(5),
        max_hydration_concurrency: 4,
    };

    let res = run_cve_scan(&components, &cfg).await;
    assert_eq!(res.network_errors, 0, "warnings: {:?}", res.warnings);
    assert_eq!(res.findings.len(), 2);

    // High EPSS (78.4% >= 50%) elevates Medium -> High and tags [EPSS]
    let hot = res
        .findings
        .iter()
        .find(|f| f.rule_id == "cve/GHSA-epss-high")
        .expect("hot finding");
    assert_eq!(hot.severity, Severity::High);
    assert_eq!(hot.urgency, vec![Urgency::Epss]);
    assert!(
        hot.message.contains("[EPSS: 78.4% (99th pct)]"),
        "msg: {}",
        hot.message
    );
    assert_eq!(hot.details.as_ref().unwrap()["epss"], json!(0.784));
    assert_eq!(
        hot.details.as_ref().unwrap()["epss_percentile"],
        json!(0.9912)
    );

    // Low EPSS (1.5% < 50%) stays Medium, no [EPSS] tag, still records epss in details
    let cold = res
        .findings
        .iter()
        .find(|f| f.rule_id == "cve/GHSA-epss-low")
        .expect("cold finding");
    assert_eq!(cold.severity, Severity::Medium);
    assert!(cold.urgency.is_empty());
    assert_eq!(cold.details.as_ref().unwrap()["epss"], json!(0.015));

    // Graceful degradation when EPSS endpoint returns 503
    let bad_cfg = CveConfig {
        first_epss_url: Some(format!("{base_url}/missing-epss")),
        ..cfg
    };
    let degraded = run_cve_scan(&components, &bad_cfg).await;
    assert_eq!(degraded.findings.len(), 2);
    assert_eq!(degraded.network_errors, 1);
    assert!(
        degraded
            .warnings
            .iter()
            .any(|w| w.contains("FIRST EPSS endpoint") && w.contains("HTTP 404"))
    );
}
