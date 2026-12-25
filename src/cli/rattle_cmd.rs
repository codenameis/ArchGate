use std::path::PathBuf;

use clap::Args;

use crate::audit::rattle_pipeline::{RattleRunOutput, run_rattle_spec_lock};
use crate::policy::RattleExitCode;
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

pub(super) fn rattle_out(res: Result<RattleRunOutput, String>) -> (u8, String, String) {
    match res {
        Ok(out) => (out.exit_code, out.stdout, String::new()),
        Err(msg) => {
            let code = if msg.starts_with("config error:") {
                RattleExitCode::ConfigOrCliError.code()
            } else if msg.contains("missing required tool") || msg.contains("not installed") {
                RattleExitCode::ToolMissing.code()
            } else {
                1
            };
            let mut stderr = msg;
            if !stderr.ends_with('\n') {
                stderr.push('\n');
            }
            (code, String::new(), stderr)
        }
    }
}
