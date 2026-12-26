use std::path::PathBuf;

use clap::{Args, ValueEnum};

use crate::audit::rattle_pipeline::{
    ArchWarnPolicy, RattleOutputFormat, RattleReviewOptions, RattleRunOutput, SlmRunPolicy,
    run_rattle_review_with_base,
};
use crate::policy::NetworkMode;
use crate::workspace::WorkspacePaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliReviewFormat {
    Compact,
    Json,
    Markdown,
}

impl From<CliReviewFormat> for RattleOutputFormat {
    fn from(value: CliReviewFormat) -> Self {
        match value {
            CliReviewFormat::Compact => Self::Compact,
            CliReviewFormat::Json => Self::Json,
            CliReviewFormat::Markdown => Self::Markdown,
        }
    }
}

#[derive(Debug, Args)]
struct ReviewSlmFlags {
    #[arg(long)]
    with_local_slm: bool,
    #[arg(long)]
    require_slm: bool,
}

#[derive(Debug, Args)]
struct ReviewBehaviorFlags {
    #[arg(long)]
    no_autostart_slm: bool,
    #[arg(long)]
    fail_on_escalation: bool,
}

#[derive(Debug, Args)]
pub(super) struct ReviewArgs {
    #[command(flatten)]
    slm: ReviewSlmFlags,
    #[command(flatten)]
    behavior: ReviewBehaviorFlags,
    #[arg(long)]
    skip_mutants: bool,
    #[arg(long)]
    fail_on_arch_warn: bool,
    #[arg(long, value_name = "DIR")]
    emit_packet: Option<PathBuf>,
    #[arg(long, value_name = "REV")]
    base_ref: Option<String>,
    #[arg(long, value_enum, default_value_t = CliReviewFormat::Compact)]
    format: CliReviewFormat,
}

pub(super) fn run_review_cmd(
    paths: &WorkspacePaths,
    args: &ReviewArgs,
    offline: bool,
) -> Result<RattleRunOutput, String> {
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
    let network = if offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    };
    run_rattle_review_with_base(
        paths,
        &RattleReviewOptions {
            slm_policy,
            skip_mutants: args.skip_mutants,
            fail_on_escalation: args.behavior.fail_on_escalation,
            arch_warn_policy: if args.fail_on_arch_warn {
                ArchWarnPolicy::Fail
            } else {
                ArchWarnPolicy::ReportOnly
            },
            emit_packet_dir: args.emit_packet.clone(),
            format: args.format.into(),
            network,
        },
        args.base_ref.as_deref(),
    )
}
