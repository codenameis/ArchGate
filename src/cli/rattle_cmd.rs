use std::path::PathBuf;

use clap::Args;

use crate::audit::rattle_pipeline::{RattleRunOutput, run_rattle_spec_lock};
use crate::workspace::WorkspacePaths;

#[derive(Debug, Args)]
pub(super) struct SpecLockArgs {
    #[arg(value_name = "SPECS")]
    specs: Vec<PathBuf>,
}

pub(super) fn run_spec_lock_cmd(
    paths: &WorkspacePaths,
    args: &SpecLockArgs,
) -> Result<RattleRunOutput, String> {
    run_rattle_spec_lock(paths, &args.specs)
}
