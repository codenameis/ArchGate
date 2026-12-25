use clap::Args;

use crate::audit::rattle_pipeline::{RattleRunOutput, run_rattle_trust_lock};
use crate::workspace::{AgentEnv, WorkspacePaths};

#[derive(Debug, Args)]
pub(super) struct TrustLockArgs {
    #[arg(long, value_name = "FILE::FN")]
    approve_test_removal: Vec<String>,
}

pub(super) fn run_trust_lock_cmd(
    paths: &WorkspacePaths,
    args: &TrustLockArgs,
    agent_env: AgentEnv,
) -> Result<RattleRunOutput, String> {
    run_rattle_trust_lock(paths, agent_env, &args.approve_test_removal)
}
