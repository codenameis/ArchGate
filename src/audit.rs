mod arch_audit_signals;
mod baseline;
pub mod contract;
mod expr_signals;
pub mod frontier_packet;
mod graph_signals;
mod hygiene;
mod hygiene_rules;
pub mod infer;
mod lint_gov;
mod match_cqs_signals;
mod mod_index;
mod prod_stream;
pub mod rattle_pipeline;
mod report;
mod rm_signals;
mod shotgun;
mod signals;
pub mod slm_sidecar;
pub mod standalone_report;
mod survivability_signals;
mod triangle_filter;
mod truncate_flow;
mod truncate_signal;
mod unsafe_signals;
pub mod vet;

use std::collections::BTreeSet;

use thiserror::Error;

use crate::cohesion::CohesionFinding;
use crate::git_history::{self, GitHistoryError, GitHistoryOptions};
use crate::graph::{self, GraphError, WorkspaceGraph};
use crate::policy::{self, PolicyError, PolicyMode};
use crate::scip::{self, ScipError, ScipIndex, ScipMode, ScipRunOptions, ScipStatus};
use crate::vcs::{self, GitMode, VcsError, WorkspaceContext};
use crate::workspace::{AgentEnv, PrivilegedAction, WorkspaceError, WorkspacePaths};

pub use crate::policy::{NetworkMode as AuditNetworkMode, ToolStrictness as AuditToolStrictness};
pub use baseline::{BaselineDoc, RatchetSummary};
pub use hygiene::HygieneFinding;
pub use shotgun::{HotFnEntry, ShotgunFinding};
pub use signals::SignalFinding;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Scip(#[from] ScipError),
    #[error(transparent)]
    GitHistory(#[from] GitHistoryError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("--write-baseline requires --unlock-config and non-agent mode")]
    UnlockConfigRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFormat {
    Agent,
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditScopeMode {
    TouchedOnly,
    FullRepo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditBaselineMode {
    None,
    Write,
    Diff,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOptions {
    pub scope_mode: AuditScopeMode,
    pub top: usize,
    pub max_hygiene: usize,
    pub window_days: u32,
    pub scip_mode: ScipMode,
    pub baseline_mode: AuditBaselineMode,
    pub unlock_config: bool,
    pub strict_tools: AuditToolStrictness,
    pub git_mode: GitMode,
    pub network: AuditNetworkMode,
    pub format: AuditFormat,
    pub agent_env: AgentEnv,
    pub now_unix_secs: Option<i64>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            scope_mode: AuditScopeMode::TouchedOnly,
            top: 5,
            max_hygiene: 10,
            window_days: 90,
            scip_mode: ScipMode::Auto,
            baseline_mode: AuditBaselineMode::None,
            unlock_config: false,
            strict_tools: AuditToolStrictness::Lenient,
            git_mode: GitMode::Auto,
            network: AuditNetworkMode::Offline,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::from_process_env(),
            now_unix_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuditReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub touched: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_mode: Option<PolicyMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_mode: Option<String>,
    pub scip: String,
    pub skipped: Vec<String>,
    pub cohesion: Vec<CohesionFinding>,
    pub shotgun: Vec<ShotgunFinding>,
    pub hygiene: Vec<HygieneFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hygiene_total: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signals: Option<Vec<SignalFinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsafe_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratchet: Option<RatchetSummary>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditResult {
    pub exit_code: u8,
    pub output: String,
    pub report: AuditReport,
}

struct PreparedAudit {
    graph: WorkspaceGraph,
    dirty_all: Option<BTreeSet<String>>,
    dirty_prod: Option<BTreeSet<String>>,
}

fn prepare_audit_context_with_ctx(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    ctx: &WorkspaceContext,
) -> Result<Option<PreparedAudit>, AuditError> {
    if opts.baseline_mode == AuditBaselineMode::Write {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::WriteBaseline)?;
        if !opts.unlock_config {
            return Err(AuditError::UnlockConfigRequired);
        }
    }

    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)?;
    let (dirty_all, dirty_prod) = if opts.scope_mode == AuditScopeMode::TouchedOnly {
        let all = ctx.vcs.dirty_files(paths)?;
        let prod = report::filter_dirty_prod(&all, &graph);
        if all.is_empty() && opts.baseline_mode != AuditBaselineMode::Write {
            return Ok(None);
        }
        (Some(all), Some(prod))
    } else {
        (None, None)
    };
    Ok(Some(PreparedAudit {
        graph,
        dirty_all,
        dirty_prod,
    }))
}

pub fn run_audit(paths: &WorkspacePaths, opts: &AuditOptions) -> Result<AuditResult, AuditError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    run_audit_with_ctx(paths, opts, &ctx)
}

pub(crate) fn run_audit_with_ctx(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    ctx: &WorkspaceContext,
) -> Result<AuditResult, AuditError> {
    let Some(PreparedAudit {
        graph,
        dirty_all,
        dirty_prod,
    }) = prepare_audit_context_with_ctx(paths, opts, ctx)?
    else {
        return report::build_zero_touched_result(opts.format);
    };

    let scip_status = scip::run_rust_analyzer_scip(
        paths,
        &ScipRunOptions {
            mode: opts.scip_mode,
            strict_tools: opts.strict_tools,
            network: opts.network,
        },
    )?;
    let scip_exec = match &scip_status {
        ScipStatus::Loaded(idx) => AuditScipExec {
            index: Some(idx),
            label: "loaded",
            skipped: Vec::new(),
        },
        ScipStatus::SkippedNoScip { .. } => AuditScipExec {
            index: None,
            label: "skipped_no_scip",
            skipped: if opts.scip_mode == ScipMode::Off {
                Vec::new()
            } else {
                vec!["rust-analyzer".to_owned()]
            },
        },
    };
    execute_audit_core(
        &AuditCoreEnv {
            paths,
            opts,
            ctx,
            graph: &graph,
        },
        &AuditScope {
            prod: dirty_prod.as_ref(),
            all: dirty_all.as_ref(),
        },
        scip_exec,
    )
}

pub fn run_audit_with_scip(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    injected_scip: Option<&ScipIndex>,
) -> Result<AuditResult, AuditError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    let Some(PreparedAudit {
        graph,
        dirty_all,
        dirty_prod,
    }) = prepare_audit_context_with_ctx(paths, opts, &ctx)?
    else {
        return report::build_zero_touched_result(opts.format);
    };
    execute_audit_core(
        &AuditCoreEnv {
            paths,
            opts,
            ctx: &ctx,
            graph: &graph,
        },
        &AuditScope {
            prod: dirty_prod.as_ref(),
            all: dirty_all.as_ref(),
        },
        AuditScipExec {
            index: injected_scip,
            label: if injected_scip.is_some() {
                "loaded"
            } else {
                "skipped_no_scip"
            },
            skipped: Vec::new(),
        },
    )
}

struct AuditScope<'a> {
    prod: Option<&'a BTreeSet<String>>,
    all: Option<&'a BTreeSet<String>>,
}

struct AuditScipExec<'a> {
    index: Option<&'a ScipIndex>,
    label: &'a str,
    skipped: Vec<String>,
}

pub(in crate::audit) use prod_stream::stream_prod_files;

struct AuditCoreEnv<'a> {
    paths: &'a WorkspacePaths,
    opts: &'a AuditOptions,
    ctx: &'a WorkspaceContext,
    graph: &'a WorkspaceGraph,
}

struct HygieneCollectCtx<'a> {
    env: &'a AuditCoreEnv<'a>,
    policy: &'a policy::BoundariesPolicy,
    mod_idx: &'a mod_index::WorkspaceModIndex<'a>,
    scip_lookup: Option<&'a scip::ScipSymbolLookup<'a>>,
    vis_leaks: &'a [crate::cohesion::VisibilityLeakFinding],
    restricted_mods: &'a std::collections::BTreeMap<String, String>,
    scope: &'a AuditScope<'a>,
}

fn collect_hygiene_findings(
    c: &HygieneCollectCtx<'_>,
) -> Result<Vec<hygiene::HygieneFinding>, AuditError> {
    let mut hygiene = hygiene::analyze_hygiene(&hygiene::HygieneInput {
        paths: c.env.paths,
        vcs: &c.env.ctx.vcs,
        graph: c.env.graph,
        visibility_leaks: c.vis_leaks,
        restricted_mods: c.restricted_mods,
        scope_files: c.scope.prod,
        now_unix_secs: c
            .env
            .opts
            .now_unix_secs
            .unwrap_or_else(report::current_unix_seconds),
        git_mode: c.env.opts.git_mode,
        policy_mode: c.policy.policy_mode,
    })?;
    hygiene_rules::append_v61_hygiene(
        c.env.paths,
        &hygiene_rules::V61HygieneCtx {
            graph: c.env.graph,
            metadata: &c.env.ctx.metadata,
            mod_idx: c.mod_idx,
            scip_lookup: c.scip_lookup,
            scope_files: c.scope.prod,
        },
        &mut hygiene,
    )?;
    report::append_v03_hygiene(
        c.env.paths,
        &c.env.ctx.metadata,
        c.env.graph,
        c.scope.all,
        &mut hygiene,
    );
    hygiene.sort_by(|a, b| {
        (&a.kind, &a.file, a.line, &a.symbol).cmp(&(&b.kind, &b.file, b.line, &b.symbol))
    });
    Ok(hygiene)
}

fn execute_audit_core(
    env: &AuditCoreEnv<'_>,
    scope: &AuditScope<'_>,
    scip_exec: AuditScipExec<'_>,
) -> Result<AuditResult, AuditError> {
    let AuditCoreEnv {
        paths,
        opts,
        ctx,
        graph,
    } = *env;
    let policy = baseline::load_policy_with_metadata(paths, &ctx.metadata)?;
    let mod_idx = mod_index::WorkspaceModIndex::new(paths, graph, &ctx.metadata);
    let scip_lookup = scip_exec.index.map(scip::ScipSymbolLookup::new);
    let scip_pair = scip_exec.index.zip(scip_lookup.as_ref());
    let (cohesion_rep, restricted_mods, mut signals, extra_skipped) =
        stream_prod_files(paths, graph, &mod_idx, scope.prod, scip_pair);
    graph_signals::append_graph_signals(graph, &mod_idx, scope.prod, &mut signals);
    report::append_graph_cqs_and_test_locks(graph, scope.prod, &mut signals);
    arch_audit_signals::append_workspace_audit_signals(
        &arch_audit_signals::WorkspaceAuditInput {
            paths,
            metadata: &ctx.metadata,
            graph,
            mod_idx: &mod_idx,
            policy: &policy,
            scope_files: scope.all,
        },
        &mut signals,
    );
    let unsafe_count = unsafe_signals::collect_unsafe_signals(
        paths,
        ctx,
        graph,
        (&mod_idx, &policy, scope.prod),
        &mut signals,
    )?;
    signals::sort_signals(&mut signals);
    signals.dedup();
    let hist_opts = GitHistoryOptions {
        window_days: opts.window_days,
        git_mode: opts.git_mode,
        ..GitHistoryOptions::default()
    };
    let history = git_history::collect_git_history_with_vcs(paths, &ctx.vcs, &hist_opts)?;
    let coh003 = baseline::extract_coh003_pairs(&cohesion_rep.findings);
    let shotgun =
        shotgun::analyze_shotgun(paths, &ctx.metadata, graph, &history, &coh003, scope.prod);
    let hygiene = collect_hygiene_findings(&HygieneCollectCtx {
        env,
        policy: &policy,
        mod_idx: &mod_idx,
        scip_lookup: scip_lookup.as_ref(),
        vis_leaks: &cohesion_rep.visibility_leaks,
        restricted_mods: &restricted_mods,
        scope,
    })?;
    let collected = report::CollectedAuditFindings {
        cohesion: cohesion_rep.findings,
        shotgun,
        hygiene,
        signals,
        unsafe_count,
        skipped: report::merge_skipped(scip_exec.skipped, extra_skipped),
        policy_mode: policy.policy_mode,
        git_status: history.status,
    };
    let fin = report::FinalizeCtx {
        paths,
        opts,
        vcs: &ctx.vcs,
        hist_opts: &hist_opts,
        scip_label: scip_exec.label,
        policy: &policy,
        today: policy::today_ymd_utc(),
    };
    report::finalize_audit_report(&fin, collected)
}

#[cfg(test)]
mod tests {
    use super::{AuditOptions, AuditScopeMode, run_audit};
    use crate::vcs::GitMode;
    use crate::workspace::{AgentEnv, WorkspacePaths};
    use tempfile::TempDir;

    #[test]
    fn touched_only_with_zero_dirty_prod_files_short_circuits_cleanly() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"clean_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        crate::vcs::save_nogit_snapshot(&paths).unwrap();
        let res = run_audit(
            &paths,
            &AuditOptions {
                scope_mode: AuditScopeMode::TouchedOnly,
                git_mode: GitMode::Off,
                agent_env: AgentEnv::new(true),
                ..AuditOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            res.output,
            "{\"status\":\"ok\",\"touched\":0,\"scip\":\"skipped_no_changes\",\"skipped\":[],\"cohesion\":[],\"shotgun\":[],\"hygiene\":[]}\n"
        );
    }
}
