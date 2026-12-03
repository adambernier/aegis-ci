use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use aegis_ci::checks::run_offline_checks;
use aegis_ci::finding::{OutputFormat, ScanReport, Severity};
use aegis_ci::inventory::extract_inventory;
use aegis_ci::walk::{WalkOptions, walk_repo};
use clap::{Args, Parser, Subcommand};

const EXIT_OK: u8 = 0;
const EXIT_FINDINGS: u8 = 1;
const EXIT_ERROR: u8 = 2;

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

    /// Minimum severity level that causes a non-zero exit code
    #[arg(long, value_enum, default_value_t = Severity::High)]
    fail_on: Severity,

    /// Mark CVEs published within this many days as RECENT
    #[arg(long, default_value_t = 30)]
    recent_days: u64,

    /// Per-request network timeout in seconds
    #[arg(long, default_value_t = 10)]
    timeout: u64,

    /// Skip online CVE/KEV checks and run offline static checks only
    #[arg(long)]
    offline: bool,

    /// Exit with code 2 if an online advisory lookup fails
    #[arg(long)]
    strict_network: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args),
    }
}

fn run_scan(args: ScanArgs) -> ExitCode {
    let walk_result = match walk_repo(&args.path, &WalkOptions::default()) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("aegis-ci error: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut report = ScanReport::new(args.path.display().to_string(), walk_result.files.len());
    report.warnings.extend(walk_result.warnings);

    let (offline_findings, offline_warnings) = run_offline_checks(&walk_result.files);
    report.findings.extend(offline_findings);
    report.warnings.extend(offline_warnings);

    let inventory = extract_inventory(&walk_result.files);
    report.findings.extend(inventory.findings);
    report.warnings.extend(inventory.warnings);

    // Note: online CVE/KEV checks (`checks::cve`) will consume `inventory.components` in Milestone 4.
    let _ = (
        inventory.components.len(),
        args.recent_days,
        args.timeout,
        args.offline,
        args.strict_network,
    );

    report.sort_findings();

    for warning in &report.warnings {
        eprintln!("aegis-ci warning: {warning}");
    }

    let rendered = match report.render(args.format) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("aegis-ci error: failed to render report: {err}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if let Some(output_path) = &args.output {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!(
                "aegis-ci error: failed to create output directory {}: {err}",
                parent.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }
        if let Err(err) = fs::write(output_path, &rendered) {
            eprintln!(
                "aegis-ci error: failed to write output file {}: {err}",
                output_path.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }
        eprintln!(
            "aegis-ci: wrote {} findings ({} files scanned) to {}",
            report.findings.len(),
            report.files_scanned,
            output_path.display()
        );
    } else {
        print!("{rendered}");
    }

    if report.exceeds_threshold(args.fail_on) {
        ExitCode::from(EXIT_FINDINGS)
    } else {
        ExitCode::from(EXIT_OK)
    }
}
