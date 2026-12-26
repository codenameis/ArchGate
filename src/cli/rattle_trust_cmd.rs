use clap::Args;

use crate::audit::rattle_pipeline::{RattleRunOutput, run_rattle_trust_lock_with_tty};
use crate::workspace::{AgentEnv, TerminalMode, WorkspacePaths};

#[derive(Debug, Args)]
pub(super) struct TrustLockArgs {
    #[arg(long, value_name = "FILE::FN")]
    approve_test_removal: Vec<String>,
}

pub(super) fn run_trust_lock_cmd(
    paths: &WorkspacePaths,
    args: &TrustLockArgs,
    agent_env: AgentEnv,
    terminal_mode: TerminalMode,
) -> Result<RattleRunOutput, String> {
    run_rattle_trust_lock_with_tty(paths, agent_env, terminal_mode, &args.approve_test_removal)
}
