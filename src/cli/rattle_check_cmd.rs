use clap::Args;

use crate::audit::rattle_pipeline::{
    RattleCheckOptions, RattleRunOutput, RattleScopeMode, run_rattle_check,
};
use crate::workspace::WorkspacePaths;

#[derive(Debug, Args)]
struct CheckScopeDiffArgs {
    #[arg(long, conflicts_with_all = ["staged", "full"])]
    diff: bool,
    #[arg(long, conflicts_with_all = ["diff", "full"])]
    staged: bool,
}

#[derive(Debug, Args)]
struct CheckScopeFlags {
    #[command(flatten)]
    partial: CheckScopeDiffArgs,
    #[arg(long, conflicts_with_all = ["diff", "staged"])]
    full: bool,
}

#[derive(Debug, Args)]
pub(super) struct CheckArgs {
    #[command(flatten)]
    scope: CheckScopeFlags,
    #[arg(long)]
    fast_ast_only: bool,
    #[arg(long, value_name = "CODE")]
    hook_exit_code: Option<u8>,
}

pub(super) fn run_check_cmd(
    paths: &WorkspacePaths,
    args: &CheckArgs,
    offline: bool,
) -> Result<RattleRunOutput, String> {
    let scope = if args.scope.full {
        RattleScopeMode::Full
    } else if args.scope.partial.staged {
        RattleScopeMode::Staged
    } else {
        RattleScopeMode::Diff
    };
    run_rattle_check(
        paths,
        &RattleCheckOptions {
            scope,
            fast_ast_only: args.fast_ast_only,
            hook_exit_code: args.hook_exit_code,
            offline,
        },
    )
}
