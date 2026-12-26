use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::audit::rattle_pipeline::SlmRunPolicy;
use crate::audit::standalone_report::{
    ClippyRunMode, ReportFailMode, ReportFormat, StandaloneReportOptions, run_standalone_report,
};
use crate::workspace::{self, WorkspacePaths};

use super::analysis_args::{CliGitMode, CliScipMode, network_mode};

pub(super) struct ReportOutput {
    pub(super) exit_code: u8,
    pub(super) stdout: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliReportFormat {
    Markdown,
    Json,
    Text,
}

impl From<CliReportFormat> for ReportFormat {
    fn from(value: CliReportFormat) -> Self {
        match value {
            CliReportFormat::Markdown => Self::Markdown,
            CliReportFormat::Json => Self::Json,
            CliReportFormat::Text => Self::Text,
        }
    }
}

#[derive(Debug, Args)]
struct ReportSlmFlags {
    #[arg(long)]
    with_local_slm: bool,
    #[arg(long)]
    require_slm: bool,
}

#[derive(Debug, Args)]
struct ReportBehaviorFlags {
    #[arg(long)]
    no_autostart_slm: bool,
    #[arg(long)]
    with_clippy: bool,
}

#[derive(Debug, Args)]
struct ReportOutputFlags {
    #[arg(long)]
    no_cache: bool,
    #[arg(long)]
    fail_on_issues: bool,
}

#[derive(Debug, Args)]
pub(super) struct ReportArgs {
    #[arg(value_name = "PATH")]
    pub(super) path: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = CliReportFormat::Markdown)]
    format: CliReportFormat,
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    #[command(flatten)]
    slm: ReportSlmFlags,
    #[command(flatten)]
    behavior: ReportBehaviorFlags,
    #[command(flatten)]
    output: ReportOutputFlags,
    #[arg(long, default_value_t = 8, value_name = "N")]
    max_slm_slices: usize,
    #[arg(long, value_enum, default_value_t = CliScipMode::Off)]
    scip: CliScipMode,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl ReportArgs {
    pub(super) const fn no_cache(&self) -> bool {
        self.output.no_cache
    }
}

pub(super) fn run_report(
    paths: &WorkspacePaths,
    args: &ReportArgs,
    offline: bool,
) -> Result<ReportOutput, String> {
    let slm_policy = match (
        args.slm.with_local_slm,
        args.slm.require_slm,
        args.behavior.no_autostart_slm,
    ) {
        (_, true, true) => SlmRunPolicy::RequiredNoAutostart,
        (_, true, false) => SlmRunPolicy::RequiredAutostart,
        (true, false, true) => SlmRunPolicy::OptionalNoAutostart,
        (true, false, false) => SlmRunPolicy::OptionalAutostart,
        (false, false, _) => SlmRunPolicy::Disabled,
    };
    let report_opts = StandaloneReportOptions::default()
        .with_git_mode(args.git.into())
        .with_scip_mode(args.scip.into())
        .with_network(network_mode(offline))
        .with_clippy_mode(if args.behavior.with_clippy {
            ClippyRunMode::On
        } else {
            ClippyRunMode::Off
        })
        .with_slm_policy(slm_policy)
        .with_max_slm_slices(args.max_slm_slices)
        .with_format(args.format.into())
        .with_fail_mode(if args.output.fail_on_issues {
            ReportFailMode::FailOnIssues
        } else {
            ReportFailMode::ReportOnly
        });
    let outcome = run_standalone_report(paths, &report_opts)?;
    if let Some(out_path) = &args.out {
        workspace::write_bytes_atomic(out_path, outcome.rendered().as_bytes())
            .map_err(|err| format!("error: failed to write report: {err}"))?;
        let summary_line = format!(
            "REPORT_WRITTEN path={} issues={} slm=\"{}\"\n",
            out_path.display(),
            outcome.report().summary.total_issues,
            outcome.report().slm_status
        );
        return Ok(ReportOutput {
            exit_code: outcome.exit_code(),
            stdout: summary_line,
        });
    }
    Ok(ReportOutput {
        exit_code: outcome.exit_code(),
        stdout: outcome.rendered().to_owned(),
    })
}
