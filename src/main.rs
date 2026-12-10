use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aegis_ci::checks::cve::{
    CveConfig, DEFAULT_CISA_KEV_URL, DEFAULT_EPSS_THRESHOLD, DEFAULT_FIRST_EPSS_URL,
    DEFAULT_OSV_BASE_URL, KevCatalog, audit_components, build_http_client, fetch_cisa_kev,
};
use aegis_ci::checks::event::{load_event_json, scan_github_event, scan_text};
use aegis_ci::checks::package_age::{
    DEFAULT_CRATES_IO_URL, DEFAULT_NEW_PACKAGE_DAYS, DEFAULT_NEW_VERSION_HOURS,
    DEFAULT_NPM_REGISTRY_URL, DEFAULT_PYPI_URL, PackageAgeConfig, audit_diff_packages,
    check_typosquatting,
};
use aegis_ci::checks::run_offline_checks;
use aegis_ci::finding::{OutputFormat, ScanReport, Severity};
use aegis_ci::git_diff::{load_base_policy, resolve_diff, run_local_diff_checks};
use aegis_ci::hook::{HookAgent, HookConfig, evaluate_hook_payload};
use aegis_ci::init::{InitOptions, hook_snippet, render_init_summary, run_init as execute_init};
use aegis_ci::inventory::{extract_inventory, has_inventory_files};
use aegis_ci::policy::{
    DEFAULT_POLICY_FILENAME, Policy, compute_expiry_date, filter_rules, generate_baseline_toml,
    load_policy, render_rules_table,
};
use aegis_ci::walk::{WalkOptions, walk_repo};
use clap::{Args, Parser, Subcommand, ValueEnum};

const EXIT_OK: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;
const DEFAULT_FAIL_ON: Severity = Severity::High;
const DEFAULT_RECENT_DAYS: u64 = 30;
const DEFAULT_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-ci",
    version,
    about = "Fast security scanner for AI-era repository threats and 1-day CVEs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a repository or file for AI-era threats and recent/exploited CVEs
    Scan(ScanArgs),
    /// Scan only newly introduced threats and newly added vulnerable dependencies in a git diff
    Diff(DiffArgs),
    /// Scan GitHub PR/issue/comment event metadata or stdin for prompt injections and hidden Unicode
    Event(EventArgs),
    /// Run as a local AI coding agent lifecycle hook (Claude Code, Gemini CLI, Cursor)
    Hook(HookArgs),
    /// List all built-in security rules, default severities, categories, and modes
    Rules(RulesArgs),
    /// Generate expiring [[suppress]] entries in .aegis.toml for pre-existing repository findings
    Baseline(BaselineArgs),
    /// Scaffold .github/workflows/aegis.yml and .aegis.toml for a repository
    Init(InitArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Path to the repository or file to scan
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output report format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Write formatted report to a file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Append a Markdown findings summary to a file (e.g., $GITHUB_STEP_SUMMARY)
    #[arg(long)]
    summary_file: Option<PathBuf>,

    /// Emit inline GitHub Actions workflow annotations (::error/::warning/::notice) alongside report output
    #[arg(long)]
    github_annotations: bool,

    /// Minimum severity level that causes a non-zero exit code (default: high, or .aegis.toml)
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,

    /// Mark CVEs published within this many days as RECENT (default: 30, or .aegis.toml)
    #[arg(long)]
    recent_days: Option<u64>,

    /// Mark CVEs with FIRST EPSS probability >= threshold (0.0..=1.0) as EPSS (default: 0.50, or .aegis.toml)
    #[arg(long)]
    epss_threshold: Option<f64>,

    /// Per-request network timeout in seconds (default: 10, or .aegis.toml)
    #[arg(long)]
    timeout: Option<u64>,

    /// Skip online CVE/KEV checks and run offline static checks only
    #[arg(long)]
    offline: bool,

    /// Exit with code 2 if an online advisory lookup fails
    #[arg(long)]
    strict_network: bool,

    /// Relative path prefixes to exclude from scanning (repeatable; merged with .aegis.toml)
    #[arg(long)]
    exclude: Vec<String>,

    /// Path to a policy configuration file (defaults to <PATH>/.aegis.toml if present)
    #[arg(long, conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Ignore any .aegis.toml policy configuration file
    #[arg(long)]
    no_config: bool,

    /// Ignore [[suppress]] entries from policy configuration
    #[arg(long)]
    no_suppressions: bool,

    /// Print details of suppressed findings in text output
    #[arg(long)]
    show_suppressed: bool,
}

#[derive(Debug, Args)]
struct DiffArgs {
    /// Git diff range (e.g., origin/main...HEAD, HEAD~1..HEAD, or <base-ref>; defaults to working tree vs HEAD)
    #[arg(conflicts_with = "staged")]
    range: Option<String>,

    /// Path inside the git repository to diff
    #[arg(long, default_value = ".")]
    path: PathBuf,

    /// Diff staged index changes against HEAD (ideal for pre-commit hooks)
    #[arg(long, conflicts_with = "range")]
    staged: bool,

    /// Output report format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Write formatted report to a file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Append a Markdown findings summary to a file (e.g., $GITHUB_STEP_SUMMARY)
    #[arg(long)]
    summary_file: Option<PathBuf>,

    /// Emit inline GitHub Actions workflow annotations (::error/::warning/::notice) alongside report output
    #[arg(long)]
    github_annotations: bool,

    /// Minimum severity level that causes a non-zero exit code (default: high, or .aegis.toml)
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,

    /// Mark CVEs published within this many days as RECENT (default: 30, or .aegis.toml)
    #[arg(long)]
    recent_days: Option<u64>,

    /// Mark CVEs with FIRST EPSS probability >= threshold (0.0..=1.0) as EPSS (default: 0.50, or .aegis.toml)
    #[arg(long)]
    epss_threshold: Option<f64>,

    /// Warn on newly added npm/PyPI/crates.io packages younger than this many days (0 disables; default: 14, or .aegis.toml)
    #[arg(long)]
    new_package_days: Option<u64>,

    /// Warn on newly added or upgraded npm/PyPI/crates.io versions published within this many hours (0 disables; default: 48, or .aegis.toml)
    #[arg(long)]
    new_version_hours: Option<u64>,

    /// Per-request network timeout in seconds (default: 10, or .aegis.toml)
    #[arg(long)]
    timeout: Option<u64>,

    /// Skip online CVE/KEV checks and run offline static diff checks only
    #[arg(long)]
    offline: bool,

    /// Exit with code 2 if an online advisory lookup fails
    #[arg(long)]
    strict_network: bool,

    /// Relative path prefixes to exclude from diff scanning (repeatable; merged with .aegis.toml)
    #[arg(long)]
    exclude: Vec<String>,

    /// Path to a policy configuration file (defaults to <repo>/.aegis.toml if present)
    #[arg(long, conflicts_with_all = ["no_config", "policy_from_base"])]
    config: Option<PathBuf>,

    /// Load .aegis.toml from the diff base commit instead of the working tree
    #[arg(long, conflicts_with_all = ["no_config", "config"])]
    policy_from_base: bool,

    /// Ignore any .aegis.toml policy configuration file
    #[arg(long)]
    no_config: bool,

    /// Ignore [[suppress]] entries from policy configuration
    #[arg(long)]
    no_suppressions: bool,

    /// Print details of suppressed findings in text output
    #[arg(long)]
    show_suppressed: bool,
}

#[derive(Debug, Args)]
struct EventArgs {
    /// Path to a GitHub Actions event JSON payload (defaults to $GITHUB_EVENT_PATH)
    #[arg(long, conflicts_with = "stdin")]
    event_json: Option<PathBuf>,

    /// GitHub event name (e.g., pull_request, issues, issue_comment; defaults to $GITHUB_EVENT_NAME)
    #[arg(long)]
    event_name: Option<String>,

    /// Read untrusted text from stdin instead of a GitHub event JSON file
    #[arg(long, conflicts_with = "event_json")]
    stdin: bool,

    /// Virtual path label used for findings when --stdin is set
    #[arg(long, default_value = "stdin")]
    label: String,

    /// Output report format
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,

    /// Write formatted report to a file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Append a Markdown findings summary to a file (e.g., $GITHUB_STEP_SUMMARY)
    #[arg(long)]
    summary_file: Option<PathBuf>,

    /// Emit inline GitHub Actions workflow annotations (::error/::warning/::notice) alongside report output
    #[arg(long)]
    github_annotations: bool,

    /// Minimum severity level that causes a non-zero exit code (default: high, or .aegis.toml)
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,

    /// Path to a policy configuration file (defaults to ./.aegis.toml if present)
    #[arg(long, conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Ignore any .aegis.toml policy configuration file
    #[arg(long)]
    no_config: bool,

    /// Ignore [[suppress]] entries from policy configuration
    #[arg(long)]
    no_suppressions: bool,

    /// Print details of suppressed findings in text output
    #[arg(long)]
    show_suppressed: bool,
}

#[derive(Debug, Args)]
struct HookArgs {
    /// Target AI coding agent whose JSON hook protocol is read on stdin
    #[arg(value_enum)]
    agent: HookAgent,

    /// Minimum severity level that blocks tool execution or emits a warning (default: high)
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,

    /// Never hard-block with exit code 2; emit warnings/additionalContext instead
    #[arg(long)]
    warn_only: bool,

    /// Explicit personal policy file path (repo-local .aegis.toml is intentionally ignored in hook mode)
    #[arg(long)]
    config: Option<PathBuf>,

    /// Ignore [[suppress]] entries from --config policy file
    #[arg(long)]
    no_suppressions: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RulesFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
struct RulesArgs {
    /// Output format (text|json)
    #[arg(long, value_enum, default_value_t = RulesFormat::Text)]
    format: RulesFormat,

    /// Filter by rule category (unicode|ai-config|actions|event|supply-chain|hook|cve)
    #[arg(long)]
    category: Option<String>,

    /// Filter by execution mode (offline|online)
    #[arg(long)]
    mode: Option<String>,
}

#[derive(Debug, Args)]
struct BaselineArgs {
    /// Path to the repository or file to baseline
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Write/append generated [[suppress]] entries directly to --output (or <PATH>/.aegis.toml)
    #[arg(short, long)]
    write: bool,

    /// Policy file path to write/append when --write is set (defaults to <PATH>/.aegis.toml)
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Minimum severity of findings to include in the baseline (default: low = all findings)
    #[arg(long, value_enum, default_value_t = Severity::Low)]
    min_severity: Severity,

    /// Number of days until baseline suppressions expire (default: 90)
    #[arg(long, default_value_t = 90)]
    expires_days: u64,

    /// Explicit YYYY-MM-DD (UTC) expiry date (overrides --expires-days)
    #[arg(long)]
    expires: Option<String>,

    /// Reason recorded in each generated [[suppress]] entry
    #[arg(
        long,
        default_value = "Pre-existing baseline finding; schedule remediation before expiry"
    )]
    reason: String,

    /// Skip online CVE/KEV checks and baseline offline static findings only
    #[arg(long)]
    offline: bool,

    /// Per-request network timeout in seconds
    #[arg(long)]
    timeout: Option<u64>,

    /// Relative path prefixes to exclude from scanning (repeatable; merged with .aegis.toml)
    #[arg(long)]
    exclude: Vec<String>,

    /// Path to an existing policy configuration file (defaults to <PATH>/.aegis.toml if present)
    #[arg(long, conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Ignore any existing .aegis.toml policy file when generating the baseline
    #[arg(long)]
    no_config: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Target repository directory (defaults to current directory)
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Overwrite existing .github/workflows/aegis.yml or .aegis.toml files
    #[arg(long)]
    force: bool,

    /// Preview files that would be created without writing anything to disk
    #[arg(long)]
    dry_run: bool,

    /// Skip generating .github/workflows/aegis.yml
    #[arg(long)]
    no_workflow: bool,

    /// Skip generating .aegis.toml
    #[arg(long)]
    no_policy: bool,

    /// Also generate .github/workflows/aegis-events.yml for least-privilege issue/comment prompt-injection guarding
    #[arg(long)]
    with_event_guard: bool,

    /// Action ref for adambernier/aegis-ci in the generated workflow (defaults to v<version>)
    #[arg(long)]
    action_ref: Option<String>,

    /// Print the global local-agent hook config snippet (claude|gemini|cursor) without writing files
    #[arg(long, value_enum)]
    print_hook: Option<HookAgent>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args).await,
        Command::Diff(args) => run_diff(args).await,
        Command::Event(args) => run_event(args),
        Command::Hook(args) => run_hook(args),
        Command::Rules(args) => run_rules(args),
        Command::Baseline(args) => run_baseline(args).await,
        Command::Init(args) => run_init(args),
    }
}

async fn run_scan(args: ScanArgs) -> ExitCode {
    let loaded_policy = match load_policy(&args.path, args.config.as_deref(), args.no_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let policy = loaded_policy
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();

    let fail_on = args
        .fail_on
        .or(policy.scan.fail_on)
        .unwrap_or(DEFAULT_FAIL_ON);
    let recent_days = args
        .recent_days
        .or(policy.scan.recent_days)
        .unwrap_or(DEFAULT_RECENT_DAYS);
    let epss_threshold =
        match resolve_epss_threshold(args.epss_threshold, policy.scan.epss_threshold) {
            Ok(v) => v,
            Err(msg) => {
                eprintln!("aegis-ci error: {msg}");
                return ExitCode::from(EXIT_ERROR);
            }
        };
    let timeout_secs = args
        .timeout
        .or(policy.scan.timeout)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let offline = args.offline || policy.scan.offline.unwrap_or(false);
    let strict_network = args.strict_network || policy.scan.strict_network.unwrap_or(false);

    let mut excludes = policy.scan.exclude.clone();
    excludes.extend(args.exclude.iter().cloned());

    let walk_opts = WalkOptions {
        excludes,
        ..WalkOptions::default()
    };
    let walk_result = match walk_repo(&args.path, &walk_opts) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut report = ScanReport::new(args.path.display().to_string(), walk_result.files.len());
    report.warnings.extend(walk_result.warnings);

    let run_online = !offline && has_inventory_files(&walk_result.files);
    let mut network_errors: usize = 0;

    let files = walk_result.files;
    if run_online {
        let cve_config = CveConfig {
            osv_base_url: env::var("AEGIS_OSV_URL")
                .unwrap_or_else(|_| DEFAULT_OSV_BASE_URL.to_string()),
            cisa_kev_url: env::var("AEGIS_KEV_URL")
                .unwrap_or_else(|_| DEFAULT_CISA_KEV_URL.to_string()),
            first_epss_url: resolve_epss_url(),
            epss_threshold,
            recent_days,
            timeout: Duration::from_secs(timeout_secs),
            ..CveConfig::default()
        };

        let client = match build_http_client(cve_config.timeout) {
            Ok(c) => Some(c),
            Err(err) => {
                report
                    .warnings
                    .push(format!("failed to initialize HTTP client: {err}"));
                network_errors += 1;
                None
            }
        };

        // Run local static checks + lockfile extraction concurrently with CISA KEV fetch.
        let local_handle = tokio::task::spawn_blocking(move || {
            let offline = run_offline_checks(&files);
            let inv = extract_inventory(&files);
            (offline, inv)
        });

        let kev_future = async {
            match &client {
                Some(c) => fetch_cisa_kev(c, &cve_config.cisa_kev_url).await,
                None => Err("HTTP client unavailable".to_string()),
            }
        };

        let (local_join, kev_res) = tokio::join!(local_handle, kev_future);

        let ((offline_findings, offline_warnings), inventory) = match local_join {
            Ok(res) => res,
            Err(err) => {
                eprintln!("aegis-ci error: local scan task failed: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        };

        report.findings.extend(offline_findings);
        report.warnings.extend(offline_warnings);
        report.findings.extend(inventory.findings);
        report.warnings.extend(inventory.warnings);

        let kev = match kev_res {
            Ok(catalog) => catalog,
            Err(err) => {
                report
                    .warnings
                    .push(format!("{err}; continuing without CISA KEV enrichment"));
                network_errors += 1;
                KevCatalog::default()
            }
        };

        if let Some(c) = &client
            && !inventory.components.is_empty()
        {
            let cve_res = audit_components(c, &inventory.components, &kev, &cve_config).await;
            report.findings.extend(cve_res.findings);
            report.warnings.extend(cve_res.warnings);
            network_errors += cve_res.network_errors;
        }
    } else {
        let (offline_findings, offline_warnings) = run_offline_checks(&files);
        report.findings.extend(offline_findings);
        report.warnings.extend(offline_warnings);

        let inventory = extract_inventory(&files);
        report.findings.extend(inventory.findings);
        report.warnings.extend(inventory.warnings);
    }

    if loaded_policy.is_some() {
        apply_policy_to_report(&policy, &mut report, !args.no_suppressions);
    }

    report.sort_findings();

    if let Err(code) = emit_report(
        &report,
        args.format,
        args.show_suppressed,
        args.github_annotations,
        args.output.as_deref(),
        args.summary_file.as_deref(),
        "aegis-ci Repository Scan Summary",
    ) {
        return code;
    }

    if strict_network && network_errors > 0 {
        ExitCode::from(EXIT_ERROR)
    } else if report.exceeds_threshold(fail_on) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

async fn run_diff(args: DiffArgs) -> ExitCode {
    let (resolved, resolve_warnings) =
        match resolve_diff(&args.path, args.range.as_deref(), args.staged) {
            Ok(res) => res,
            Err(err) => {
                eprintln!("aegis-ci error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        };

    let loaded_policy: Option<Policy> = if args.no_config {
        None
    } else if args.policy_from_base {
        match load_base_policy(&resolved) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("aegis-ci error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        }
    } else {
        match load_policy(&resolved.repo_root, args.config.as_deref(), false) {
            Ok(loaded) => loaded.map(|(_, p)| p),
            Err(err) => {
                eprintln!("aegis-ci error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        }
    };

    let policy = loaded_policy.clone().unwrap_or_default();
    let fail_on = args
        .fail_on
        .or(policy.scan.fail_on)
        .unwrap_or(DEFAULT_FAIL_ON);
    let recent_days = args
        .recent_days
        .or(policy.scan.recent_days)
        .unwrap_or(DEFAULT_RECENT_DAYS);
    let epss_threshold =
        match resolve_epss_threshold(args.epss_threshold, policy.scan.epss_threshold) {
            Ok(v) => v,
            Err(msg) => {
                eprintln!("aegis-ci error: {msg}");
                return ExitCode::from(EXIT_ERROR);
            }
        };
    let new_package_days = args
        .new_package_days
        .or(policy.scan.new_package_days)
        .unwrap_or(DEFAULT_NEW_PACKAGE_DAYS);
    let new_version_hours = args
        .new_version_hours
        .or(policy.scan.new_version_hours)
        .unwrap_or(DEFAULT_NEW_VERSION_HOURS);
    let timeout_secs = args
        .timeout
        .or(policy.scan.timeout)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let offline = args.offline || policy.scan.offline.unwrap_or(false);
    let strict_network = args.strict_network || policy.scan.strict_network.unwrap_or(false);

    let mut excludes = policy.scan.exclude.clone();
    excludes.extend(args.exclude.iter().cloned());

    let local_res = match run_local_diff_checks(&resolved, &excludes) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut report = ScanReport::new(resolved.display_target.clone(), local_res.files_scanned);
    report.warnings.extend(resolve_warnings);
    report.warnings.extend(local_res.warnings);
    report.findings.extend(local_res.findings);
    report
        .findings
        .extend(check_typosquatting(&local_res.added_packages));

    if args.policy_from_base && local_res.policy_file_modified {
        let short_base = &resolved.base_sha[..resolved.base_sha.len().min(8)];
        report.warnings.push(format!(
            ".aegis.toml was modified in this diff; enforcing policy from base commit ({short_base})"
        ));
    }

    let mut network_errors: usize = 0;
    let run_cve_audit = !offline && !local_res.new_components.is_empty();
    let run_registry_audit =
        !offline && (!local_res.added_packages.is_empty() || !local_res.new_components.is_empty());
    if run_cve_audit || run_registry_audit {
        let timeout = Duration::from_secs(timeout_secs);
        let cve_config = CveConfig {
            osv_base_url: env::var("AEGIS_OSV_URL")
                .unwrap_or_else(|_| DEFAULT_OSV_BASE_URL.to_string()),
            cisa_kev_url: env::var("AEGIS_KEV_URL")
                .unwrap_or_else(|_| DEFAULT_CISA_KEV_URL.to_string()),
            first_epss_url: resolve_optional_url("AEGIS_EPSS_URL", DEFAULT_FIRST_EPSS_URL),
            epss_threshold,
            recent_days,
            timeout,
            ..CveConfig::default()
        };
        let age_config = PackageAgeConfig {
            npm_registry_url: resolve_optional_url(
                "AEGIS_NPM_REGISTRY_URL",
                DEFAULT_NPM_REGISTRY_URL,
            ),
            pypi_url: resolve_optional_url("AEGIS_PYPI_URL", DEFAULT_PYPI_URL),
            crates_io_url: resolve_optional_url("AEGIS_CRATES_IO_URL", DEFAULT_CRATES_IO_URL),
            min_age_days: new_package_days,
            min_version_age_hours: new_version_hours,
            timeout,
            ..PackageAgeConfig::default()
        };

        match build_http_client(timeout) {
            Ok(client) => {
                let cve_fut = async {
                    if !run_cve_audit {
                        return (Vec::new(), Vec::new(), 0usize);
                    }
                    let mut warnings = Vec::new();
                    let mut errs = 0usize;
                    let kev = match fetch_cisa_kev(&client, &cve_config.cisa_kev_url).await {
                        Ok(catalog) => catalog,
                        Err(err) => {
                            warnings.push(format!("{err}; continuing without CISA KEV enrichment"));
                            errs += 1;
                            KevCatalog::default()
                        }
                    };
                    let cve_res =
                        audit_components(&client, &local_res.new_components, &kev, &cve_config)
                            .await;
                    warnings.extend(cve_res.warnings);
                    errs += cve_res.network_errors;
                    (cve_res.findings, warnings, errs)
                };

                let age_fut = async {
                    if !run_registry_audit {
                        return (Vec::new(), Vec::new(), 0usize);
                    }
                    let age_res = audit_diff_packages(
                        &client,
                        &local_res.added_packages,
                        &local_res.new_components,
                        &age_config,
                    )
                    .await;
                    (age_res.findings, age_res.warnings, age_res.network_errors)
                };

                let (
                    (cve_findings, cve_warnings, cve_errs),
                    (age_findings, age_warnings, age_errs),
                ) = tokio::join!(cve_fut, age_fut);

                report.findings.extend(cve_findings);
                report.warnings.extend(cve_warnings);
                network_errors += cve_errs;

                report.findings.extend(age_findings);
                report.warnings.extend(age_warnings);
                network_errors += age_errs;
            }
            Err(err) => {
                report
                    .warnings
                    .push(format!("failed to initialize HTTP client: {err}"));
                network_errors += 1;
            }
        }
    }

    if loaded_policy.is_some() {
        apply_policy_to_report(&policy, &mut report, !args.no_suppressions);
    }

    report.sort_findings();

    if let Err(code) = emit_report(
        &report,
        args.format,
        args.show_suppressed,
        args.github_annotations,
        args.output.as_deref(),
        args.summary_file.as_deref(),
        "aegis-ci PR Diff Scan Summary",
    ) {
        return code;
    }

    if strict_network && network_errors > 0 {
        ExitCode::from(EXIT_ERROR)
    } else if report.exceeds_threshold(fail_on) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

fn run_event(args: EventArgs) -> ExitCode {
    let loaded_policy = match load_policy(Path::new("."), args.config.as_deref(), args.no_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let policy = loaded_policy
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();

    let fail_on = args
        .fail_on
        .or(policy.scan.fail_on)
        .unwrap_or(DEFAULT_FAIL_ON);

    let mut report = if args.stdin {
        let mut buf = String::new();
        if let Err(err) = io::stdin().read_to_string(&mut buf) {
            eprintln!("aegis-ci error: failed to read stdin: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
        let mut r = ScanReport::new(args.label.clone(), 1);
        r.findings = scan_text(&args.label, &buf);
        r
    } else {
        let used_env_event_path = args.event_json.is_none();
        let event_path = match args.event_json.or_else(|| {
            env::var("GITHUB_EVENT_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        }) {
            Some(p) => p,
            None => {
                eprintln!(
                    "aegis-ci error: no event JSON provided (pass --event-json <PATH>, set $GITHUB_EVENT_PATH, or use --stdin)"
                );
                return ExitCode::from(EXIT_ERROR);
            }
        };

        let payload = match load_event_json(&event_path) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("aegis-ci error: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        };

        let event_name = args.event_name.or_else(|| {
            used_env_event_path
                .then(|| {
                    env::var("GITHUB_EVENT_NAME")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                })
                .flatten()
        });

        let (fields_scanned, findings) = scan_github_event(&payload, event_name.as_deref());
        let mut r = ScanReport::new(event_path.display().to_string(), fields_scanned);
        r.findings = findings;
        r
    };

    if loaded_policy.is_some() {
        apply_policy_to_report(&policy, &mut report, !args.no_suppressions);
    }

    report.sort_findings();

    if let Err(code) = emit_report(
        &report,
        args.format,
        args.show_suppressed,
        args.github_annotations,
        args.output.as_deref(),
        args.summary_file.as_deref(),
        "aegis-ci PR/Issue Metadata Scan Summary",
    ) {
        return code;
    }

    if report.exceeds_threshold(fail_on) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}

fn run_hook(args: HookArgs) -> ExitCode {
    let policy = match args.config.as_deref() {
        Some(path) => match load_policy(Path::new("."), Some(path), false) {
            Ok(loaded) => loaded.map(|(_, p)| p),
            Err(err) => {
                eprintln!(
                    "aegis-ci hook warning: failed to load --config {}: {err}; continuing with default policy",
                    path.display()
                );
                None
            }
        },
        None => None,
    };

    let fail_on = args
        .fail_on
        .or_else(|| policy.as_ref().and_then(|p| p.scan.fail_on))
        .unwrap_or(DEFAULT_FAIL_ON);

    let mut raw = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut raw) {
        eprintln!("aegis-ci hook warning: failed to read stdin: {err}");
        return ExitCode::from(EXIT_OK);
    }

    let config = HookConfig {
        agent: args.agent,
        fail_on,
        warn_only: args.warn_only,
        policy,
        no_suppressions: args.no_suppressions,
    };
    let outcome = evaluate_hook_payload(&raw, &config);

    if let Some(stdout) = &outcome.stdout {
        println!("{stdout}");
    }
    if let Some(stderr) = &outcome.stderr {
        eprint!("{stderr}");
        if !stderr.ends_with('\n') {
            eprintln!();
        }
    }

    ExitCode::from(outcome.exit_code)
}

fn run_rules(args: RulesArgs) -> ExitCode {
    let rules = filter_rules(args.category.as_deref(), args.mode.as_deref());
    match args.format {
        RulesFormat::Text => print!("{}", render_rules_table(&rules)),
        RulesFormat::Json => match serde_json::to_string_pretty(&rules) {
            Ok(json) => println!("{json}"),
            Err(err) => {
                eprintln!("aegis-ci error: failed to serialize rules: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        },
    }
    ExitCode::from(EXIT_OK)
}

async fn run_baseline(args: BaselineArgs) -> ExitCode {
    if args.reason.trim().is_empty() {
        eprintln!("aegis-ci error: --reason must be non-empty");
        return ExitCode::from(EXIT_ERROR);
    }

    let expires = match args.expires {
        Some(raw) => {
            if raw.trim().parse::<jiff::civil::Date>().is_err() {
                eprintln!(
                    "aegis-ci error: invalid --expires date '{}' (expected YYYY-MM-DD)",
                    raw.trim()
                );
                return ExitCode::from(EXIT_ERROR);
            }
            raw.trim().to_string()
        }
        None => compute_expiry_date(args.expires_days),
    };

    let loaded_policy = match load_policy(&args.path, args.config.as_deref(), args.no_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let policy = loaded_policy
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();

    let recent_days = policy.scan.recent_days.unwrap_or(DEFAULT_RECENT_DAYS);
    let epss_threshold = match resolve_epss_threshold(None, policy.scan.epss_threshold) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("aegis-ci error: {msg}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    let timeout_secs = args
        .timeout
        .or(policy.scan.timeout)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let offline = args.offline || policy.scan.offline.unwrap_or(false);

    let mut excludes = policy.scan.exclude.clone();
    excludes.extend(args.exclude.iter().cloned());

    let walk_opts = WalkOptions {
        excludes,
        ..WalkOptions::default()
    };
    let walk_result = match walk_repo(&args.path, &walk_opts) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut report = ScanReport::new(args.path.display().to_string(), walk_result.files.len());
    report.warnings.extend(walk_result.warnings);

    let run_online = !offline && has_inventory_files(&walk_result.files);
    let files = walk_result.files;
    if run_online {
        let cve_config = CveConfig {
            osv_base_url: env::var("AEGIS_OSV_URL")
                .unwrap_or_else(|_| DEFAULT_OSV_BASE_URL.to_string()),
            cisa_kev_url: env::var("AEGIS_KEV_URL")
                .unwrap_or_else(|_| DEFAULT_CISA_KEV_URL.to_string()),
            first_epss_url: resolve_epss_url(),
            epss_threshold,
            recent_days,
            timeout: Duration::from_secs(timeout_secs),
            ..CveConfig::default()
        };
        let client = build_http_client(cve_config.timeout).ok();
        let local_handle = tokio::task::spawn_blocking(move || {
            let offline = run_offline_checks(&files);
            let inv = extract_inventory(&files);
            (offline, inv)
        });
        let kev_future = async {
            match &client {
                Some(c) => fetch_cisa_kev(c, &cve_config.cisa_kev_url).await,
                None => Err("HTTP client unavailable".to_string()),
            }
        };
        let (local_join, kev_res) = tokio::join!(local_handle, kev_future);
        let ((offline_findings, offline_warnings), inventory) = match local_join {
            Ok(res) => res,
            Err(err) => {
                eprintln!("aegis-ci error: local scan task failed: {err}");
                return ExitCode::from(EXIT_ERROR);
            }
        };
        report.findings.extend(offline_findings);
        report.warnings.extend(offline_warnings);
        report.findings.extend(inventory.findings);
        report.warnings.extend(inventory.warnings);

        let kev = match kev_res {
            Ok(catalog) => catalog,
            Err(err) => {
                report
                    .warnings
                    .push(format!("{err}; continuing without CISA KEV enrichment"));
                KevCatalog::default()
            }
        };
        if let Some(c) = &client
            && !inventory.components.is_empty()
        {
            let cve_res = audit_components(c, &inventory.components, &kev, &cve_config).await;
            report.findings.extend(cve_res.findings);
            report.warnings.extend(cve_res.warnings);
        }
    } else {
        let (offline_findings, offline_warnings) = run_offline_checks(&files);
        report.findings.extend(offline_findings);
        report.warnings.extend(offline_warnings);
        let inventory = extract_inventory(&files);
        report.findings.extend(inventory.findings);
        report.warnings.extend(inventory.warnings);
    }

    if loaded_policy.is_some() {
        apply_policy_to_report(&policy, &mut report, true);
    }
    report.sort_findings();

    for warning in &report.warnings {
        eprintln!("aegis-ci warning: {warning}");
    }

    let eligible: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= args.min_severity)
        .cloned()
        .collect();

    if eligible.is_empty() {
        eprintln!(
            "aegis-ci baseline: 0 unsuppressed findings at or above {}; nothing to add.",
            args.min_severity
        );
        return ExitCode::from(EXIT_OK);
    }

    let target_file = args.output.clone().unwrap_or_else(|| {
        let base_dir = if args.path.is_dir() {
            args.path.as_path()
        } else {
            args.path.parent().unwrap_or_else(|| Path::new("."))
        };
        base_dir.join(DEFAULT_POLICY_FILENAME)
    });
    let file_exists = args.write && target_file.exists();

    let (snippet, count, baseline_warnings) =
        generate_baseline_toml(&eligible, args.reason.trim(), &expires, !file_exists);

    for w in baseline_warnings {
        eprintln!("aegis-ci warning: {w}");
    }

    if args.write {
        if let Some(parent) = target_file.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!(
                "aegis-ci error: failed to create directory {}: {err}",
                parent.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }

        if file_exists {
            let mut f = match OpenOptions::new().append(true).open(&target_file) {
                Ok(file) => file,
                Err(err) => {
                    eprintln!(
                        "aegis-ci error: failed to open {} for append: {err}",
                        target_file.display()
                    );
                    return ExitCode::from(EXIT_ERROR);
                }
            };
            if let Err(err) = f.write_all(snippet.as_bytes()) {
                eprintln!(
                    "aegis-ci error: failed to append baseline to {}: {err}",
                    target_file.display()
                );
                return ExitCode::from(EXIT_ERROR);
            }
        } else if let Err(err) = fs::write(&target_file, &snippet) {
            eprintln!(
                "aegis-ci error: failed to write {}: {err}",
                target_file.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }

        if let Err(err) = Policy::load_file(&target_file) {
            eprintln!(
                "aegis-ci error: generated policy {} failed validation: {err}",
                target_file.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }

        eprintln!(
            "aegis-ci baseline: wrote {count} expiring suppression(s) (expires {expires}) to {}",
            target_file.display()
        );
    } else {
        print!("{snippet}");
        eprintln!(
            "aegis-ci baseline: generated {count} expiring suppression(s) (expires {expires}). Re-run with --write to save to {}.",
            target_file.display()
        );
    }

    ExitCode::from(EXIT_OK)
}

fn emit_report(
    report: &ScanReport,
    format: OutputFormat,
    show_suppressed: bool,
    github_annotations: bool,
    output: Option<&Path>,
    summary_file: Option<&Path>,
    summary_heading: &str,
) -> Result<(), ExitCode> {
    for warning in &report.warnings {
        eprintln!("aegis-ci warning: {warning}");
    }

    let rendered = match report.render_with_options(format, show_suppressed) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("aegis-ci error: failed to render report: {err}");
            return Err(ExitCode::from(EXIT_ERROR));
        }
    };

    if let Some(output_path) = output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!(
                "aegis-ci error: failed to create output directory {}: {err}",
                parent.display()
            );
            return Err(ExitCode::from(EXIT_ERROR));
        }
        if let Err(err) = fs::write(output_path, &rendered) {
            eprintln!(
                "aegis-ci error: failed to write output file {}: {err}",
                output_path.display()
            );
            return Err(ExitCode::from(EXIT_ERROR));
        }
        if report.suppressed.is_empty() {
            eprintln!(
                "aegis-ci: wrote {} findings ({} files scanned) to {}",
                report.findings.len(),
                report.files_scanned,
                output_path.display()
            );
        } else {
            eprintln!(
                "aegis-ci: wrote {} findings ({} suppressed, {} files scanned) to {}",
                report.findings.len(),
                report.suppressed.len(),
                report.files_scanned,
                output_path.display()
            );
        }
    } else {
        print!("{rendered}");
    }

    if github_annotations && format != OutputFormat::Github {
        let annotations = report.render_github_annotations();
        if !annotations.is_empty() {
            if output.is_some() || format == OutputFormat::Text {
                print!("{annotations}");
            } else {
                eprint!("{annotations}");
            }
        }
    }

    if let Some(summary_path) = summary_file {
        if let Some(parent) = summary_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!(
                "aegis-ci error: failed to create summary directory {}: {err}",
                parent.display()
            );
            return Err(ExitCode::from(EXIT_ERROR));
        }
        let mut md = report.render_markdown_summary(summary_heading);
        md.push('\n');
        let res = OpenOptions::new()
            .create(true)
            .append(true)
            .open(summary_path)
            .and_then(|mut f| f.write_all(md.as_bytes()));
        if let Err(err) = res {
            eprintln!(
                "aegis-ci error: failed to write summary file {}: {err}",
                summary_path.display()
            );
            return Err(ExitCode::from(EXIT_ERROR));
        }
    }

    Ok(())
}

fn apply_policy_to_report(policy: &Policy, report: &mut ScanReport, apply_suppressions: bool) {
    let raw_findings = std::mem::take(&mut report.findings);
    let outcome = policy.apply(raw_findings, apply_suppressions);
    report.findings = outcome.active;
    report.suppressed = outcome.suppressed;
    report.warnings.extend(outcome.warnings);
}

fn resolve_epss_threshold(cli: Option<f64>, policy: Option<f64>) -> Result<f64, String> {
    let val = cli.or(policy).unwrap_or(DEFAULT_EPSS_THRESHOLD);
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(format!(
            "--epss-threshold '{val}' must be between 0.0 and 1.0 inclusive"
        ));
    }
    Ok(val)
}

fn resolve_epss_url() -> Option<String> {
    resolve_optional_url("AEGIS_EPSS_URL", DEFAULT_FIRST_EPSS_URL)
}

fn run_init(args: InitArgs) -> ExitCode {
    if let Some(agent) = args.print_hook {
        let (target_path, snippet) = hook_snippet(agent);
        println!("# Add to {target_path} (global hook config — keep outside target repos):");
        println!("{snippet}");
        return ExitCode::from(EXIT_OK);
    }

    if args.no_workflow && args.no_policy {
        eprintln!("aegis-ci error: --no-workflow and --no-policy cannot both be set");
        return ExitCode::from(EXIT_ERROR);
    }

    let options = InitOptions {
        path: args.path,
        force: args.force,
        dry_run: args.dry_run,
        write_workflow: !args.no_workflow,
        write_policy: !args.no_policy,
        with_event_guard: args.with_event_guard,
        action_ref: args.action_ref,
    };

    match execute_init(&options) {
        Ok(result) => {
            print!("{}", render_init_summary(&result, args.dry_run));
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn resolve_optional_url(env_var: &str, default_url: &str) -> Option<String> {
    match env::var(env_var) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("off") {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Err(_) => Some(default_url.to_string()),
    }
}
