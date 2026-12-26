use std::collections::{BTreeMap, BTreeSet};

use crate::boundary::{self, trust_lock};
use crate::compressor::{self, MutantsOptions, StrictVerifyMode, clippy_force};
use crate::graph::{self, WorkspaceGraph};
use crate::policy::{NetworkMode, RattleExitCode, RattleGateConfig, ToolStrictness};
use crate::scip::{ScipMode, ScipRunOptions, ScipStatus, ScipSymbolLookup, run_rust_analyzer_scip};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::WorkspacePaths;

use super::super::frontier_packet::MutationSummary;
use super::collectors::{
    Tier2RunInput, exit_code_from_u8, format_failure_output, run_mermaid_diff_checks,
    run_tier2_static,
};
use super::{
    RattleCheckOptions, RattleReviewOptions, RattleRunOutput, RattleScopeMode,
    empty_mutation_summary,
};

struct Tier2GateCtx<'a> {
    paths: &'a WorkspacePaths,
    ctx: &'a WorkspaceContext,
    cfg: &'a RattleGateConfig,
    graph: &'a WorkspaceGraph,
    pkg_map: &'a BTreeMap<String, (String, String)>,
    diff_lines_by_file: &'a BTreeMap<String, BTreeSet<usize>>,
    opts: &'a RattleCheckOptions,
    target_files: &'a BTreeSet<String>,
    scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
    defer_slm_swallows: bool,
}

pub(super) struct CheckGateOutcome {
    pub(super) output: RattleRunOutput,
    pub(super) specs_checked: Vec<String>,
    pub(super) target_files: BTreeSet<String>,
    pub(super) graph: Option<WorkspaceGraph>,
    pub(super) pkg_map: BTreeMap<String, (String, String)>,
    pub(super) diff_lines_by_file: BTreeMap<String, BTreeSet<usize>>,
    pub(super) scip_idx: Option<crate::scip::ScipIndex>,
    pub(super) deferred_swallow_diags: Vec<crate::policy::RattleDiagnostic>,
}

pub(super) fn run_check_gates_with_ctx(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    opts: &RattleCheckOptions,
    base_ref: &str,
    defer_slm_swallows: bool,
) -> Result<CheckGateOutcome, String> {
    let target_files = match opts.scope {
        RattleScopeMode::Staged => ctx
            .vcs
            .staged_files(paths)
            .map_err(|err| format!("error: {err}"))?,
        RattleScopeMode::Diff | RattleScopeMode::Full => ctx
            .vcs
            .dirty_files_since(paths, base_ref)
            .map_err(|err| format!("error: {err}"))?,
    };
    if let Some(fail) = run_tier0_and_tier1(paths, ctx, cfg, opts, base_ref, &target_files)? {
        return Ok(CheckGateOutcome {
            output: fail,
            specs_checked: Vec::new(),
            target_files,
            graph: None,
            pkg_map: BTreeMap::new(),
            diff_lines_by_file: BTreeMap::new(),
            scip_idx: None,
            deferred_swallow_diags: Vec::new(),
        });
    }
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let pkg_map = boundary::resolve_file_packages(&paths.root, &ctx.metadata, &graph);
    let diff_lines_by_file = ctx
        .vcs
        .changed_lines_by_file_since(paths, base_ref, &target_files)
        .map_err(|err| format!("error: {err}"))?;
    let net = if opts.offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    };
    let scip_idx = load_optional_scip(paths, opts.fast_ast_only, net);
    let scip_lookup = scip_idx.as_ref().map(ScipSymbolLookup::new);
    let t2_ctx = Tier2GateCtx {
        paths,
        ctx,
        cfg,
        graph: &graph,
        pkg_map: &pkg_map,
        diff_lines_by_file: &diff_lines_by_file,
        opts,
        target_files: &target_files,
        scip_lookup: scip_lookup.as_ref(),
        defer_slm_swallows,
    };
    let (tier2_fail, deferred_swallow_diags) = run_tier2_gates(&t2_ctx);
    let mmd_outcome = tier2_fail
        .is_none()
        .then(|| run_mermaid_diff_checks(&paths.root, &pkg_map, cfg, &graph, scip_lookup.as_ref()));
    drop(scip_lookup);
    let state = GateBuildState {
        specs_checked: Vec::new(),
        target_files,
        graph: Some(graph),
        pkg_map,
        diff_lines_by_file,
        scip_idx,
        deferred_swallow_diags,
    };
    Ok(finalize_gate_outcome(
        paths,
        cfg,
        opts.hook_exit_code,
        state,
        tier2_fail,
        mmd_outcome,
    ))
}

fn finalize_gate_outcome(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    hook_exit_code: Option<u8>,
    state: GateBuildState,
    tier2_fail: Option<RattleRunOutput>,
    mmd_outcome: Option<(Vec<crate::policy::RattleDiagnostic>, Vec<String>)>,
) -> CheckGateOutcome {
    if let Some(fail) = tier2_fail {
        return GateBuildState {
            deferred_swallow_diags: Vec::new(),
            ..state
        }
        .with_output(fail);
    }
    let (mmd_diags, specs_checked) = mmd_outcome.unwrap_or_default();
    if !mmd_diags.is_empty() {
        let out = format_failure_output(
            paths,
            cfg,
            RattleExitCode::MermaidMismatch,
            hook_exit_code,
            &mmd_diags,
        );
        return GateBuildState {
            specs_checked,
            deferred_swallow_diags: Vec::new(),
            ..state
        }
        .with_output(out);
    }
    GateBuildState {
        specs_checked,
        ..state
    }
    .with_output(RattleRunOutput {
        exit_code: RattleExitCode::Pass.code(),
        stdout: "OK\n".to_owned(),
    })
}

struct GateBuildState {
    specs_checked: Vec<String>,
    target_files: BTreeSet<String>,
    graph: Option<WorkspaceGraph>,
    pkg_map: BTreeMap<String, (String, String)>,
    diff_lines_by_file: BTreeMap<String, BTreeSet<usize>>,
    scip_idx: Option<crate::scip::ScipIndex>,
    deferred_swallow_diags: Vec<crate::policy::RattleDiagnostic>,
}

impl GateBuildState {
    fn with_output(self, output: RattleRunOutput) -> CheckGateOutcome {
        CheckGateOutcome {
            output,
            specs_checked: self.specs_checked,
            target_files: self.target_files,
            graph: self.graph,
            pkg_map: self.pkg_map,
            diff_lines_by_file: self.diff_lines_by_file,
            scip_idx: self.scip_idx,
            deferred_swallow_diags: self.deferred_swallow_diags,
        }
    }
}

fn run_tier0_and_tier1(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    opts: &RattleCheckOptions,
    base_ref: &str,
    target_files: &BTreeSet<String>,
) -> Result<Option<RattleRunOutput>, String> {
    let tier0 =
        trust_lock::verify_trust_substrate_with_base(paths, &ctx.vcs, cfg, base_ref, target_files);
    if !tier0.is_empty() {
        return Ok(Some(format_failure_output(
            paths,
            cfg,
            RattleExitCode::TrustViolation,
            opts.hook_exit_code,
            &tier0,
        )));
    }
    if opts.fast_ast_only {
        return Ok(None);
    }
    let pkgs = if opts.scope == RattleScopeMode::Full {
        Vec::new()
    } else {
        vcs::dirty_packages_and_rdeps_with_metadata(paths, &ctx.metadata, target_files)
            .map_or_default(|dp| dp.dirty_pkgs.into_iter().collect())
    };
    let clippy_diags =
        clippy_force::run_forced_clippy(&paths.root, cfg.clippy_force(), &pkgs, opts.offline)?;
    if !clippy_diags.is_empty() {
        return Ok(Some(format_failure_output(
            paths,
            cfg,
            RattleExitCode::ClippyForbid,
            opts.hook_exit_code,
            &clippy_diags,
        )));
    }
    Ok(None)
}

fn run_tier2_gates(
    t2: &Tier2GateCtx<'_>,
) -> (
    Option<RattleRunOutput>,
    Vec<crate::policy::RattleDiagnostic>,
) {
    let scope_opt = (t2.opts.scope != RattleScopeMode::Full).then_some(t2.target_files);
    let dag_diags = boundary::check_rattle_dag_and_sccs(
        &t2.paths.root,
        &t2.ctx.metadata,
        t2.cfg,
        t2.graph,
        scope_opt,
    );
    let (mut tier2, _) = run_tier2_static(&Tier2RunInput {
        paths: t2.paths,
        pkg_map: t2.pkg_map,
        cfg: t2.cfg,
        graph: t2.graph,
        scope: t2.opts.scope,
        target_files: t2.target_files,
        diff_lines_by_file: t2.diff_lines_by_file,
        scip_lookup: t2.scip_lookup,
    });
    let mut deferred_swallow_diags = Vec::new();
    if t2.defer_slm_swallows {
        let mut kept = Vec::with_capacity(tier2.len());
        for d in tier2 {
            if d.rule_id == "RG-HACK-005" {
                deferred_swallow_diags.push(d);
            } else {
                kept.push(d);
            }
        }
        tier2 = kept;
    }
    tier2.extend(dag_diags);
    tier2.sort_by_key(|d| (d.exit_code, d.file.clone(), d.line, d.rule_id.clone()));
    let fail = tier2.first().map(|first| {
        let code = exit_code_from_u8(first.exit_code);
        format_failure_output(t2.paths, t2.cfg, code, t2.opts.hook_exit_code, &tier2)
    });
    (fail, deferred_swallow_diags)
}

fn load_optional_scip(
    paths: &WorkspacePaths,
    skip: bool,
    network: NetworkMode,
) -> Option<crate::scip::ScipIndex> {
    if skip {
        return None;
    }
    let scip_opts = ScipRunOptions {
        mode: ScipMode::Auto,
        network,
        strict_tools: ToolStrictness::Lenient,
    };
    match run_rust_analyzer_scip(paths, &scip_opts) {
        Ok(ScipStatus::Loaded(idx)) => Some(idx),
        Ok(ScipStatus::SkippedNoScip { .. }) | Err(_) => None,
    }
}

pub(super) fn run_review_mutants(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    opts: &RattleReviewOptions,
    base_ref: &str,
) -> Result<Result<MutationSummary, RattleRunOutput>, String> {
    if opts.skip_mutants || !cfg.mutation().enabled_in_audit {
        return Ok(Ok(empty_mutation_summary()));
    }
    let mult_hundredths = multiplier_to_hundredths(cfg.mutation().timeout_multiplier);
    let mut_res = compressor::run_mutants_summary(
        paths,
        &MutantsOptions {
            jobs: None,
            timeout_secs: 60,
            timeout_multiplier_hundredths: mult_hundredths,
            max_mutants: 0,
            strict_tools: ToolStrictness::Lenient,
            strict_verify: StrictVerifyMode::Strict,
            network: opts.network,
            git_mode: GitMode::Auto,
            base_ref: Some(base_ref.to_owned()),
            flag_redundant_zero_kill_tests: cfg.mutation().flag_redundant_zero_kill_tests,
        },
        &cfg.mutant_exceptions,
    )
    .map_err(|err| format!("error: {err}"))?;
    if mut_res.tool_missing {
        return Ok(Err(RattleRunOutput {
            exit_code: RattleExitCode::ToolMissing.code(),
            stdout: "[RG-TEST-004] cargo-mutants:1:1: cargo-mutants not installed | fix: cargo install cargo-mutants or pass --skip-mutants\n".to_owned(),
        }));
    }
    if mut_res.survived > 0 || mut_res.redundant_new_tests > 0 {
        return Ok(Err(RattleRunOutput {
            exit_code: RattleExitCode::MutationFailure.code(),
            stdout: mut_res.output,
        }));
    }
    Ok(Ok(MutationSummary {
        total_mutants: mut_res.total,
        caught: mut_res.caught,
        excepted: mut_res.excepted,
        survived: mut_res.survived,
        redundant_new_tests: mut_res.redundant_new_tests,
    }))
}

fn multiplier_to_hundredths(mult: f64) -> Option<u32> {
    if !mult.is_finite() || mult <= 0.0 {
        return None;
    }
    let scaled = (mult * 100.0).round();
    let clamped = scaled.clamp(10.0, 10_000.0);
    format!("{clamped:.0}").parse::<u32>().ok()
}
