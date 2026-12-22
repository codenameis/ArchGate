mod baseline;
pub mod contract;
mod expr_signals;
mod graph_signals;
mod hygiene;
mod hygiene_rules;
pub mod infer;
mod match_cqs_signals;
mod mod_index;
mod report;
mod rm_signals;
mod shotgun;
mod signals;
mod triangle_filter;
mod truncate_flow;
mod truncate_signal;
mod unsafe_signals;
pub mod vet;

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::cohesion::{self, CohesionFinding};
use crate::git_history::{self, GitHistoryError, GitHistoryOptions};
use crate::graph::{self, GraphError, WorkspaceGraph};
use crate::policy::{self, FileRole, PolicyError, PolicyMode};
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
    if opts.scope_mode == AuditScopeMode::TouchedOnly {
        let dirty = ctx.vcs.dirty_files(paths)?;
        let prod = filter_dirty_prod(&dirty, &graph);
        if prod.is_empty() && opts.baseline_mode != AuditBaselineMode::Write {
            return Ok(None);
        }
        Ok(Some(PreparedAudit {
            graph,
            dirty_prod: Some(prod),
        }))
    } else {
        Ok(Some(PreparedAudit {
            graph,
            dirty_prod: None,
        }))
    }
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
    let Some(PreparedAudit { graph, dirty_prod }) =
        prepare_audit_context_with_ctx(paths, opts, ctx)?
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
    execute_audit_core(paths, opts, ctx, &graph, dirty_prod.as_ref(), scip_exec)
}

pub fn run_audit_with_scip(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    injected_scip: Option<&ScipIndex>,
) -> Result<AuditResult, AuditError> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)?;
    let Some(PreparedAudit { graph, dirty_prod }) =
        prepare_audit_context_with_ctx(paths, opts, &ctx)?
    else {
        return report::build_zero_touched_result(opts.format);
    };
    let label = if injected_scip.is_some() {
        "loaded"
    } else {
        "skipped_no_scip"
    };
    let scip_exec = AuditScipExec {
        index: injected_scip,
        label,
        skipped: Vec::new(),
    };
    execute_audit_core(paths, opts, &ctx, &graph, dirty_prod.as_ref(), scip_exec)
}

struct AuditScipExec<'a> {
    index: Option<&'a ScipIndex>,
    label: &'a str,
    skipped: Vec<String>,
}

type StreamedProd = (
    cohesion::CohesionReport,
    std::collections::BTreeMap<String, String>,
    Vec<SignalFinding>,
    BTreeSet<String>,
);

pub(in crate::audit) fn stream_prod_files(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    mod_idx: &mod_index::WorkspaceModIndex<'_>,
    scope_files: Option<&BTreeSet<String>>,
    scip_ctx: Option<(&ScipIndex, &scip::ScipSymbolLookup<'_>)>,
) -> StreamedProd {
    let scip_index = scip_ctx.map(|(idx, _)| idx);
    let scip_lookup = scip_ctx.map(|(_, lk)| lk);
    let mut cohesion_stream = cohesion::CohesionStream::new(graph, scip_index, scope_files);
    let mut restricted_mods = std::collections::BTreeMap::new();
    let mut signals = Vec::new();
    let mut extra_skipped = BTreeSet::new();
    let ret_table = mod_index::WorkspaceReturnTable::new(graph, mod_idx);
    let result_table = match_cqs_signals::WorkspaceResultTable::new(graph, mod_idx);
    let need_all_prod = scip_index.is_some();

    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let in_scope = scope_files.is_none_or(|s| s.contains(rel_path));
        let is_lib = rel_path == "src/lib.rs" || rel_path.ends_with("/lib.rs");
        if !in_scope && !is_lib && !need_all_prod {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        if need_all_prod || in_scope {
            cohesion_stream.visit_prod_file(rel_path, &ast);
        }
        if is_lib {
            hygiene::collect_lib_restricted_mods(rel_path, &ast, graph, &mut restricted_mods);
        }
        if in_scope {
            if analyzed.summary.short_duration_consts.is_empty() {
                signals::inspect_file_signals(rel_path, &ast, &mut signals);
            } else {
                signals::inspect_file_signals_with_consts(
                    rel_path,
                    &ast,
                    &analyzed.summary.short_duration_consts,
                    &mut signals,
                );
            }
            rm_signals::inspect_rm_signals(rel_path, &ast, &mut signals);
            match_cqs_signals::inspect_file_match_and_err_signals(
                rel_path,
                &ast,
                &result_table,
                &mut signals,
            );
            expr_signals::inspect_file_expr_signals(
                rel_path,
                &ast,
                &ret_table,
                scip_lookup,
                &mut signals,
                &mut extra_skipped,
            );
        }
    }

    (
        cohesion_stream.finish(),
        restricted_mods,
        signals,
        extra_skipped,
    )
}

fn execute_audit_core(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    ctx: &WorkspaceContext,
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
    scip_exec: AuditScipExec<'_>,
) -> Result<AuditResult, AuditError> {
    let policy = baseline::load_policy_with_metadata(paths, &ctx.metadata)?;
    let mod_idx = mod_index::WorkspaceModIndex::new(paths, graph, &ctx.metadata);
    let scip_lookup = scip_exec.index.map(scip::ScipSymbolLookup::new);
    let scip_pair = scip_exec.index.zip(scip_lookup.as_ref());
    let (cohesion_rep, restricted_mods, mut signals, extra_skipped) =
        stream_prod_files(paths, graph, &mod_idx, scope_files, scip_pair);
    graph_signals::append_graph_signals(graph, &mod_idx, scope_files, &mut signals);
    report::append_graph_cqs_and_test_locks(graph, scope_files, &mut signals);
    let sig_scope = (&mod_idx, &policy, scope_files);
    let unsafe_count =
        unsafe_signals::collect_unsafe_signals(paths, ctx, graph, sig_scope, &mut signals)?;
    signals::sort_signals(&mut signals);
    let hist_opts = GitHistoryOptions {
        window_days: opts.window_days,
        git_mode: opts.git_mode,
        ..GitHistoryOptions::default()
    };
    let history = git_history::collect_git_history_with_vcs(paths, &ctx.vcs, &hist_opts)?;
    let coh003_pairs = baseline::extract_coh003_pairs(&cohesion_rep.findings);
    let shotgun = shotgun::analyze_shotgun(
        paths,
        &ctx.metadata,
        graph,
        &history,
        &coh003_pairs,
        scope_files,
    );
    let mut hygiene = hygiene::analyze_hygiene(&hygiene::HygieneInput {
        paths,
        vcs: &ctx.vcs,
        graph,
        visibility_leaks: &cohesion_rep.visibility_leaks,
        restricted_mods: &restricted_mods,
        scope_files,
        now_unix_secs: opts.now_unix_secs.unwrap_or_else(current_unix_seconds),
        git_mode: opts.git_mode,
        policy_mode: policy.policy_mode,
    })?;
    let v61_ctx = hygiene_rules::V61HygieneCtx {
        graph,
        metadata: &ctx.metadata,
        mod_idx: &mod_idx,
        scip_lookup: scip_lookup.as_ref(),
        scope_files,
    };
    hygiene_rules::append_v61_hygiene(paths, &v61_ctx, &mut hygiene)?;
    report::append_v03_hygiene(paths, graph, scope_files, &mut hygiene);
    hygiene.sort_by(|a, b| {
        (&a.kind, &a.file, a.line, &a.symbol).cmp(&(&b.kind, &b.file, b.line, &b.symbol))
    });
    let skipped = merge_skipped(scip_exec.skipped, extra_skipped);
    report::finalize_audit_report(
        &report::FinalizeCtx {
            paths,
            opts,
            vcs: &ctx.vcs,
            hist_opts: &hist_opts,
            scip_label: scip_exec.label,
            policy: &policy,
            today: policy::today_ymd_utc(),
        },
        report::CollectedAuditFindings {
            cohesion: cohesion_rep.findings,
            shotgun,
            hygiene,
            signals,
            unsafe_count,
            skipped,
            policy_mode: policy.policy_mode,
            git_status: history.status,
        },
    )
}

fn merge_skipped(mut base: Vec<String>, extra: BTreeSet<String>) -> Vec<String> {
    for item in extra {
        if !base.contains(&item) {
            base.push(item);
        }
    }
    base
}

fn filter_dirty_prod(dirty: &BTreeSet<String>, graph: &WorkspaceGraph) -> BTreeSet<String> {
    let keep = |r: &&String| {
        graph
            .files
            .get(*r)
            .is_some_and(|f| f.role == FileRole::Prod)
    };
    dirty.iter().filter(keep).cloned().collect()
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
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
