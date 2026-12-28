use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand};

use crate::boundary::{
    BoundaryBaselineAction, BoundaryMode, BoundaryOptions, ConfigLockRequest, ScopeEnforce,
    SnapshotAction,
};
use crate::guard::GuardOptions;
use crate::scaffold::{OverwritePolicy, ScaffoldMode, ScaffoldOptions};
use crate::workspace::AgentEnv;

use super::analysis_args::{
    AuditArgs, CliGitMode, DenyArgs, FastArgs, MutantsArgs, VerifyArgs, cli_git_to_git,
    network_mode, tool_strictness,
};

#[derive(Debug, Args)]
struct PersistenceFlags {
    #[arg(long, global = true)]
    stateless: bool,
    #[arg(long, global = true)]
    no_cache: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "archgate",
    version,
    about = "Rust Edition 2024 deterministic harness orchestrator"
)]
pub(super) struct Cli {
    #[arg(long, global = true, value_name = "DIR", default_value = ".")]
    root: PathBuf,
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[arg(long, global = true, value_name = "FILE")]
    baseline: Option<PathBuf>,
    #[arg(long, global = true)]
    offline: bool,
    #[command(flatten)]
    persistence: PersistenceFlags,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    pub(super) fn root(&self) -> &Path {
        &self.root
    }

    pub(super) const fn config(&self) -> Option<&PathBuf> {
        self.config.as_ref()
    }

    pub(super) const fn baseline(&self) -> Option<&PathBuf> {
        self.baseline.as_ref()
    }

    pub(super) const fn offline(&self) -> bool {
        self.offline
    }

    pub(super) const fn force_stateless(&self) -> bool {
        self.persistence.stateless || self.persistence.no_cache
    }

    pub(super) const fn command(&self) -> &Command {
        &self.command
    }
}

#[derive(Debug, Subcommand)]
pub(super) enum Command {
    Scan(super::scan_cmd::ScanArgs),
    Report(super::report_cmd::ReportArgs),
    Infer(super::intel_cmd::InferArgs),
    Vet(super::intel_cmd::VetArgs),
    Contract(super::intel_cmd::ContractArgs),
    Map(super::intel_cmd::MapArgs),
    Hook(HookArgs),
    Init(InitArgs),
    Boundary(BoundaryArgs),
    Fast(FastArgs),
    Verify(VerifyArgs),
    Mutants(MutantsArgs),
    Audit(AuditArgs),
    Deny(DenyArgs),
    Check(super::rattle_check_cmd::CheckArgs),
    SpecLock(super::rattle_cmd::SpecLockArgs),
    TrustLock(super::rattle_trust_cmd::TrustLockArgs),
    Review(super::rattle_review_cmd::ReviewArgs),
}

#[derive(Debug, Args)]
pub(super) struct HookArgs {
    #[arg(long, global = true, default_value_t = 2, value_name = "CODE")]
    block_exit_code: u8,
    #[arg(long, global = true, value_name = "FILE")]
    input: Option<PathBuf>,
    #[command(subcommand)]
    event: HookCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Subcommand)]
pub(super) enum HookCommand {
    PreEdit,
    PreCmd,
    PostAudit,
    SessionStart,
    Stop,
}

impl HookArgs {
    pub(super) const fn event(&self) -> HookCommand {
        self.event
    }

    pub(super) const fn block_exit_code(&self) -> u8 {
        self.block_exit_code
    }

    pub(super) const fn input_path(&self) -> Option<&PathBuf> {
        self.input.as_ref()
    }

    pub(super) const fn to_guard_options(&self, agent_env: AgentEnv) -> GuardOptions {
        GuardOptions {
            block_exit_code: self.block_exit_code,
            lock_tests: true,
            lock_config: true,
            agent_env,
        }
    }
}

#[derive(Debug, Args)]
struct InitModeFlags {
    #[arg(long, conflicts_with_all = ["dry_run", "force"])]
    check: bool,
    #[arg(long, conflicts_with = "check")]
    dry_run: bool,
}

#[derive(Debug, Args)]
pub(super) struct InitArgs {
    #[command(flatten)]
    mode: InitModeFlags,
    #[arg(long)]
    force: bool,
    #[arg(long)]
    infer: bool,
    #[arg(long, value_name = "VER", default_value = "stable")]
    toolchain: String,
}

impl InitArgs {
    pub(super) const fn infer_boundaries(&self) -> bool {
        self.infer
    }

    pub(super) fn to_scaffold_options(&self, agent_env: AgentEnv) -> ScaffoldOptions {
        let mode = if self.mode.check {
            ScaffoldMode::Check
        } else if self.mode.dry_run {
            ScaffoldMode::DryRun
        } else {
            ScaffoldMode::Write
        };
        let overwrite = if self.force {
            OverwritePolicy::Force
        } else {
            OverwritePolicy::PreserveExisting
        };
        ScaffoldOptions {
            mode,
            overwrite,
            toolchain: self.toolchain.clone(),
            agent_env,
        }
    }
}

#[derive(Debug, Args)]
struct BoundaryScopeFlags {
    #[arg(long, conflicts_with = "full")]
    diff: bool,
    #[arg(long, conflicts_with = "diff")]
    full: bool,
}

#[derive(Debug, Args)]
struct BoundaryConfigLockFlags {
    #[arg(long, conflicts_with = "unlock_config")]
    lock_config: bool,
    #[arg(long, conflicts_with = "lock_config")]
    unlock_config: bool,
}

#[derive(Debug, Args)]
struct BoundaryBaselineFlags {
    #[arg(long, conflicts_with = "ignore_baseline")]
    write_baseline: bool,
    #[arg(long, conflicts_with = "write_baseline")]
    ignore_baseline: bool,
}

#[derive(Debug, Args)]
pub(super) struct BoundaryArgs {
    #[command(flatten)]
    scope_flags: BoundaryScopeFlags,
    #[arg(long, default_value_t = 12, value_name = "N")]
    max_issues: usize,
    #[arg(long, value_name = "FILE")]
    scope: Option<PathBuf>,
    #[command(flatten)]
    config_lock: BoundaryConfigLockFlags,
    #[arg(long)]
    snapshot_update: bool,
    #[command(flatten)]
    baseline: BoundaryBaselineFlags,
    #[arg(long)]
    strict_tools: bool,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl BoundaryArgs {
    pub(super) const fn scope_path(&self) -> Option<&PathBuf> {
        self.scope.as_ref()
    }

    pub(super) const fn snapshot_update_requested(&self) -> bool {
        self.snapshot_update
    }

    pub(super) const fn baseline_action(&self) -> BoundaryBaselineAction {
        if self.baseline.write_baseline {
            BoundaryBaselineAction::Write
        } else if self.baseline.ignore_baseline {
            BoundaryBaselineAction::Ignore
        } else {
            BoundaryBaselineAction::Apply
        }
    }

    pub(super) const fn to_boundary_options(
        &self,
        agent_env: AgentEnv,
        offline: bool,
    ) -> BoundaryOptions {
        let mode = if self.scope_flags.full {
            BoundaryMode::Full
        } else if self.scope_flags.diff {
            BoundaryMode::Diff
        } else if agent_env.is_full_scan() {
            BoundaryMode::Full
        } else {
            BoundaryMode::Diff
        };
        let config_lock = if self.config_lock.unlock_config {
            ConfigLockRequest::Unlock
        } else if self.config_lock.lock_config {
            ConfigLockRequest::Lock
        } else {
            ConfigLockRequest::DefaultLocked
        };
        let snapshot = if self.snapshot_update {
            SnapshotAction::Update
        } else {
            SnapshotAction::Keep
        };
        BoundaryOptions {
            mode,
            max_issues: self.max_issues,
            scope: if self.scope.is_some() {
                ScopeEnforce::On
            } else {
                ScopeEnforce::Off
            },
            lock_tests: true,
            config_lock,
            snapshot,
            strict_tools: tool_strictness(self.strict_tools),
            network: network_mode(offline),
            git_mode: cli_git_to_git(self.git),
            agent_env,
        }
    }
}
