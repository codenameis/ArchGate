use clap::{Args, ValueEnum};

use crate::audit::{
    AuditBaselineMode, AuditFormat, AuditNetworkMode, AuditOptions, AuditScopeMode,
    AuditToolStrictness,
};
use crate::boundary::{
    BoundaryMode, BoundaryOptions, ConfigLockRequest, NetworkMode as BoundaryNetworkMode,
    ScopeEnforce, SnapshotAction, ToolStrictness as BoundaryToolStrictness,
};
use crate::compressor::{
    DenyOptions, FastOptions, MutantsOptions, NetworkMode as CompressorNetworkMode,
    StrictVerifyMode, ToolStrictness as CompressorToolStrictness, VerifyOptions,
    WorkspaceScopeMode,
};
use crate::scip::ScipMode;
use crate::vcs::GitMode;
use crate::workspace::AgentEnv;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliGitMode {
    Auto,
    On,
    Off,
}

impl From<CliGitMode> for GitMode {
    fn from(value: CliGitMode) -> Self {
        match value {
            CliGitMode::Auto => Self::Auto,
            CliGitMode::On => Self::On,
            CliGitMode::Off => Self::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliScipMode {
    Auto,
    On,
    Off,
}

impl From<CliScipMode> for ScipMode {
    fn from(value: CliScipMode) -> Self {
        match value {
            CliScipMode::Auto => Self::Auto,
            CliScipMode::On => Self::On,
            CliScipMode::Off => Self::Off,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliAuditFormat {
    Agent,
    Human,
}

impl From<CliAuditFormat> for AuditFormat {
    fn from(value: CliAuditFormat) -> Self {
        match value {
            CliAuditFormat::Agent => Self::Agent,
            CliAuditFormat::Human => Self::Human,
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct FastArgs {
    #[arg(long)]
    workspace: bool,
    #[arg(long, default_value_t = 12, value_name = "N")]
    max_issues: usize,
    #[arg(long)]
    strict_tools: bool,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl FastArgs {
    pub(super) const fn to_boundary_options(
        &self,
        agent_env: AgentEnv,
        offline: bool,
    ) -> BoundaryOptions {
        let full = self.workspace || agent_env.is_full_scan();
        composite_boundary_options(
            boundary_mode_from_flag(full),
            self.max_issues,
            boundary_strictness(self.strict_tools),
            self.git,
            agent_env,
            boundary_network(offline),
        )
    }

    pub(super) fn to_fast_options(&self, agent_env: AgentEnv, offline: bool) -> FastOptions {
        let full = self.workspace || agent_env.is_full_scan();
        FastOptions {
            max_issues: self.max_issues,
            scope_mode: scope_mode_from_flag(full),
            git_mode: self.git.into(),
            strict_tools: comp_strictness(self.strict_tools),
            network: comp_network(offline),
            enable_ast_grep: true,
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct VerifyArgs {
    #[arg(long)]
    workspace: bool,
    #[arg(long, default_value_t = 15, value_name = "N")]
    max_fail_lines: usize,
    #[arg(long, default_value_t = 200, value_name = "N")]
    max_assert_chars: usize,
    #[arg(long, default_value_t = 12, value_name = "N")]
    max_issues: usize,
    #[arg(long)]
    strict_tools: bool,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl VerifyArgs {
    pub(super) const fn to_boundary_options(
        &self,
        agent_env: AgentEnv,
        offline: bool,
    ) -> BoundaryOptions {
        let full = self.workspace || agent_env.is_full_scan();
        composite_boundary_options(
            boundary_mode_from_flag(full),
            self.max_issues,
            boundary_strictness(self.strict_tools),
            self.git,
            agent_env,
            boundary_network(offline),
        )
    }

    pub(super) fn to_fast_options(&self, agent_env: AgentEnv, offline: bool) -> FastOptions {
        let full = self.workspace || agent_env.is_full_scan();
        FastOptions {
            max_issues: self.max_issues,
            scope_mode: scope_mode_from_flag(full),
            git_mode: self.git.into(),
            strict_tools: comp_strictness(self.strict_tools),
            network: comp_network(offline),
            enable_ast_grep: true,
        }
    }

    pub(super) fn to_verify_options(&self, agent_env: AgentEnv, offline: bool) -> VerifyOptions {
        let full = self.workspace || agent_env.is_full_scan();
        VerifyOptions {
            max_issues: self.max_issues,
            max_fail_lines: self.max_fail_lines,
            max_assert_chars: self.max_assert_chars,
            scope_mode: scope_mode_from_flag(full),
            git_mode: self.git.into(),
            strict_tools: comp_strictness(self.strict_tools),
            network: comp_network(offline),
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct MutantsArgs {
    #[arg(long, value_name = "N")]
    mutants_jobs: Option<usize>,
    #[arg(long, default_value_t = 60, value_name = "SECS")]
    mutants_timeout: u64,
    #[arg(long, default_value_t = 0, value_name = "N")]
    max_mutants: usize,
    #[arg(long)]
    strict_verify: bool,
    #[arg(long)]
    strict_tools: bool,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
}

impl MutantsArgs {
    pub(super) fn to_mutants_options(&self, offline: bool) -> MutantsOptions {
        MutantsOptions {
            jobs: self.mutants_jobs,
            timeout_secs: self.mutants_timeout,
            max_mutants: self.max_mutants,
            strict_tools: comp_strictness(self.strict_tools),
            strict_verify: if self.strict_verify {
                StrictVerifyMode::Strict
            } else {
                StrictVerifyMode::Lenient
            },
            network: comp_network(offline),
            git_mode: self.git.into(),
        }
    }
}

#[derive(Debug, Args)]
struct AuditScopeFlags {
    #[arg(long, conflicts_with = "full_repo")]
    touched_only: bool,
    #[arg(long, conflicts_with = "touched_only")]
    full_repo: bool,
}

#[derive(Debug, Args)]
struct AuditBaselineFlags {
    #[arg(long, conflicts_with = "diff_baseline")]
    write_baseline: bool,
    #[arg(long, conflicts_with = "write_baseline")]
    diff_baseline: bool,
}

#[derive(Debug, Args)]
struct AuditPrivilegeFlags {
    #[arg(long)]
    unlock_config: bool,
    #[arg(long)]
    strict_tools: bool,
}

#[derive(Debug, Args)]
pub(super) struct AuditArgs {
    #[command(flatten)]
    scope: AuditScopeFlags,
    #[arg(long, default_value_t = 5, value_name = "N")]
    top: usize,
    #[arg(long, default_value_t = 10, value_name = "N")]
    max_hygiene: usize,
    #[arg(long, default_value_t = 90, value_name = "DAYS")]
    window_days: u32,
    #[arg(long, value_enum, default_value_t = CliScipMode::Auto)]
    scip: CliScipMode,
    #[command(flatten)]
    baseline: AuditBaselineFlags,
    #[command(flatten)]
    privileged: AuditPrivilegeFlags,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
    #[arg(long, value_enum, default_value_t = CliAuditFormat::Agent)]
    format: CliAuditFormat,
}

impl AuditArgs {
    pub(super) const fn unlock_requested(&self) -> bool {
        self.privileged.unlock_config
    }

    pub(super) fn to_audit_options(&self, agent_env: AgentEnv, offline: bool) -> AuditOptions {
        let scope_mode = if self.scope.full_repo {
            AuditScopeMode::FullRepo
        } else if self.scope.touched_only {
            AuditScopeMode::TouchedOnly
        } else if agent_env.is_full_scan() {
            AuditScopeMode::FullRepo
        } else {
            AuditScopeMode::TouchedOnly
        };
        let baseline_mode = if self.baseline.write_baseline {
            AuditBaselineMode::Write
        } else if self.baseline.diff_baseline {
            AuditBaselineMode::Diff
        } else {
            AuditBaselineMode::None
        };
        AuditOptions {
            scope_mode,
            top: self.top,
            max_hygiene: self.max_hygiene,
            window_days: self.window_days,
            scip_mode: self.scip.into(),
            baseline_mode,
            unlock_config: self.privileged.unlock_config,
            strict_tools: if self.privileged.strict_tools {
                AuditToolStrictness::Strict
            } else {
                AuditToolStrictness::Lenient
            },
            git_mode: self.git.into(),
            network: if offline {
                AuditNetworkMode::Offline
            } else {
                AuditNetworkMode::Online
            },
            format: self.format.into(),
            agent_env,
            now_unix_secs: None,
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct DenyArgs {
    #[arg(long)]
    strict_tools: bool,
}

impl DenyArgs {
    pub(super) const fn to_deny_options(&self, offline: bool) -> DenyOptions {
        DenyOptions {
            strict_tools: comp_strictness(self.strict_tools),
            network: comp_network(offline),
        }
    }
}

pub(super) const fn cli_git_to_git(git: CliGitMode) -> GitMode {
    match git {
        CliGitMode::Auto => GitMode::Auto,
        CliGitMode::On => GitMode::On,
        CliGitMode::Off => GitMode::Off,
    }
}

pub(super) const fn boundary_strictness(strict: bool) -> BoundaryToolStrictness {
    if strict {
        BoundaryToolStrictness::Strict
    } else {
        BoundaryToolStrictness::Lenient
    }
}

pub(super) const fn boundary_network(offline: bool) -> BoundaryNetworkMode {
    if offline {
        BoundaryNetworkMode::Offline
    } else {
        BoundaryNetworkMode::Online
    }
}

const fn boundary_mode_from_flag(workspace: bool) -> BoundaryMode {
    if workspace {
        BoundaryMode::Full
    } else {
        BoundaryMode::Diff
    }
}

const fn composite_boundary_options(
    mode: BoundaryMode,
    max_issues: usize,
    strict_tools: BoundaryToolStrictness,
    git: CliGitMode,
    agent_env: AgentEnv,
    network: BoundaryNetworkMode,
) -> BoundaryOptions {
    BoundaryOptions {
        mode,
        max_issues,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools,
        network,
        git_mode: cli_git_to_git(git),
        agent_env,
    }
}

const fn scope_mode_from_flag(workspace: bool) -> WorkspaceScopeMode {
    if workspace {
        WorkspaceScopeMode::FullWorkspace
    } else {
        WorkspaceScopeMode::DiffDirty
    }
}

const fn comp_strictness(strict: bool) -> CompressorToolStrictness {
    if strict {
        CompressorToolStrictness::Strict
    } else {
        CompressorToolStrictness::Lenient
    }
}

const fn comp_network(offline: bool) -> CompressorNetworkMode {
    if offline {
        CompressorNetworkMode::Offline
    } else {
        CompressorNetworkMode::Online
    }
}
