use clap::{Args, ValueEnum};

use crate::audit::{AuditBaselineMode, AuditFormat, AuditOptions, AuditScopeMode};
use crate::boundary::{
    BoundaryMode, BoundaryOptions, ConfigLockRequest, ScopeEnforce, SnapshotAction,
};
use crate::compressor::{
    DenyOptions, FastOptions, MutantsOptions, StrictVerifyMode, VerifyOptions, WorkspaceScopeMode,
};
use crate::policy::{NetworkMode, ToolStrictness};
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
        composite_boundary_options(CompositeBoundarySpec {
            mode: boundary_mode_from_flag(full),
            max_issues: self.max_issues,
            strict_tools: tool_strictness(self.strict_tools),
            git: self.git,
            agent_env,
            network: network_mode(offline),
        })
    }

    pub(super) fn to_fast_options(&self, agent_env: AgentEnv, offline: bool) -> FastOptions {
        let full = self.workspace || agent_env.is_full_scan();
        FastOptions {
            max_issues: self.max_issues,
            scope_mode: scope_mode_from_flag(full),
            git_mode: self.git.into(),
            strict_tools: tool_strictness(self.strict_tools),
            network: network_mode(offline),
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
        composite_boundary_options(CompositeBoundarySpec {
            mode: boundary_mode_from_flag(full),
            max_issues: self.max_issues,
            strict_tools: tool_strictness(self.strict_tools),
            git: self.git,
            agent_env,
            network: network_mode(offline),
        })
    }

    pub(super) fn to_fast_options(&self, agent_env: AgentEnv, offline: bool) -> FastOptions {
        let full = self.workspace || agent_env.is_full_scan();
        FastOptions {
            max_issues: self.max_issues,
            scope_mode: scope_mode_from_flag(full),
            git_mode: self.git.into(),
            strict_tools: tool_strictness(self.strict_tools),
            network: network_mode(offline),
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
            strict_tools: tool_strictness(self.strict_tools),
            network: network_mode(offline),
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
            timeout_multiplier_hundredths: None,
            max_mutants: self.max_mutants,
            strict_tools: tool_strictness(self.strict_tools),
            strict_verify: if self.strict_verify {
                StrictVerifyMode::Strict
            } else {
                StrictVerifyMode::Lenient
            },
            network: network_mode(offline),
            git_mode: self.git.into(),
            base_ref: None,
            flag_redundant_zero_kill_tests: false,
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
struct AuditRattleSlmFlags {
    #[arg(long)]
    rattle: bool,
    #[arg(long)]
    with_local_slm: bool,
}

#[derive(Debug, Args)]
struct AuditRattleBehaviorFlags {
    #[arg(long)]
    require_slm: bool,
    #[arg(long)]
    fail_on_escalation: bool,
}

#[derive(Debug, Args)]
struct AuditRattleArgs {
    #[command(flatten)]
    slm: AuditRattleSlmFlags,
    #[command(flatten)]
    behavior: AuditRattleBehaviorFlags,
    #[arg(long)]
    fail_on_arch_warn: bool,
    #[arg(long, value_name = "DIR")]
    emit_packet: Option<std::path::PathBuf>,
    #[arg(long, value_name = "REV")]
    base_ref: Option<String>,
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
    #[arg(long)]
    unlock_config: bool,
    #[arg(long)]
    strict_tools: bool,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
    #[arg(long, value_enum, default_value_t = CliAuditFormat::Agent)]
    format: CliAuditFormat,
    #[command(flatten)]
    rattle: AuditRattleArgs,
}

impl AuditArgs {
    pub(super) const fn unlock_requested(&self) -> bool {
        self.unlock_config
    }

    pub(super) const fn writes_baseline(&self) -> bool {
        self.baseline.write_baseline
    }

    pub(super) const fn wants_rattle_review(&self) -> bool {
        self.rattle.slm.rattle
            || self.rattle.slm.with_local_slm
            || self.rattle.behavior.require_slm
            || self.rattle.behavior.fail_on_escalation
            || self.rattle.fail_on_arch_warn
            || self.rattle.emit_packet.is_some()
    }

    pub(super) fn base_ref_override(&self) -> Option<&str> {
        self.rattle.base_ref.as_deref()
    }

    pub(super) fn to_rattle_review_options(
        &self,
        offline: bool,
    ) -> crate::audit::rattle_pipeline::RattleReviewOptions {
        use crate::audit::rattle_pipeline::{
            ArchWarnPolicy, RattleOutputFormat, RattleReviewOptions, SlmRunPolicy,
        };
        let slm_policy = if self.rattle.behavior.require_slm {
            SlmRunPolicy::RequiredAutostart
        } else if self.rattle.slm.with_local_slm {
            SlmRunPolicy::OptionalAutostart
        } else {
            SlmRunPolicy::Disabled
        };
        let format = match self.format {
            CliAuditFormat::Agent => RattleOutputFormat::Compact,
            CliAuditFormat::Human => RattleOutputFormat::Markdown,
        };
        RattleReviewOptions {
            slm_policy,
            skip_mutants: false,
            fail_on_escalation: self.rattle.behavior.fail_on_escalation,
            arch_warn_policy: if self.rattle.fail_on_arch_warn {
                ArchWarnPolicy::Fail
            } else {
                ArchWarnPolicy::ReportOnly
            },
            emit_packet_dir: self.rattle.emit_packet.clone(),
            format,
            network: network_mode(offline),
        }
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
            unlock_config: self.unlock_config,
            strict_tools: tool_strictness(self.strict_tools),
            git_mode: self.git.into(),
            network: network_mode(offline),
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
            strict_tools: tool_strictness(self.strict_tools),
            network: network_mode(offline),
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

pub(super) const fn tool_strictness(strict: bool) -> ToolStrictness {
    if strict {
        ToolStrictness::Strict
    } else {
        ToolStrictness::Lenient
    }
}

pub(super) const fn network_mode(offline: bool) -> NetworkMode {
    if offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    }
}

const fn boundary_mode_from_flag(workspace: bool) -> BoundaryMode {
    if workspace {
        BoundaryMode::Full
    } else {
        BoundaryMode::Diff
    }
}

#[derive(Clone, Copy)]
struct CompositeBoundarySpec {
    mode: BoundaryMode,
    max_issues: usize,
    strict_tools: ToolStrictness,
    git: CliGitMode,
    agent_env: AgentEnv,
    network: NetworkMode,
}

const fn composite_boundary_options(spec: CompositeBoundarySpec) -> BoundaryOptions {
    BoundaryOptions {
        mode: spec.mode,
        max_issues: spec.max_issues,
        scope: ScopeEnforce::Off,
        lock_tests: true,
        config_lock: ConfigLockRequest::DefaultLocked,
        snapshot: SnapshotAction::Keep,
        strict_tools: spec.strict_tools,
        network: spec.network,
        git_mode: cli_git_to_git(spec.git),
        agent_env: spec.agent_env,
    }
}

const fn scope_mode_from_flag(workspace: bool) -> WorkspaceScopeMode {
    if workspace {
        WorkspaceScopeMode::FullWorkspace
    } else {
        WorkspaceScopeMode::DiffDirty
    }
}
