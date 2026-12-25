use std::collections::BTreeSet;
use std::path::Path;

use crate::boundary::{self, trust_lock};
use crate::compressor::{self, MutantsOptions, StrictVerifyMode, clippy_force};
use crate::graph::rattle_rules::check_baseline_test_monotonicity;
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
    opts: &'a RattleCheckOptions,
    target_files: &'a BTreeSet<String>,
    defer_slm_swallows: bool,
}

pub(super) struct CheckGateOutcome {
    pub(super) output: RattleRunOutput,
    pub(super) specs_checked: Vec<String>,
    pub(super) target_files: BTreeSet<String>,
    pub(super) graph: Option<WorkspaceGraph>,
}

pub(super) fn run_check_gates_with_ctx(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    opts: &RattleCheckOptions,
    defer_slm_swallows: bool,
) -> Result<CheckGateOutcome, String> {
    let target_files = match opts.scope {
        RattleScopeMode::Staged => ctx
            .vcs
            .staged_files(paths)
            .map_err(|err| format!("error: {err}"))?,
        RattleScopeMode::Diff | RattleScopeMode::Full => ctx
            .vcs
            .dirty_files(paths)
            .map_err(|err| format!("error: {err}"))?,
    };
    if let Some(fail) = run_tier0_and_tier1(paths, ctx, cfg, opts, &target_files)? {
        return Ok(CheckGateOutcome {
            output: fail,
            specs_checked: Vec::new(),
            target_files,
            graph: None,
        });
    }
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let t2_ctx = Tier2GateCtx {
        paths,
        ctx,
        cfg,
        graph: &graph,
        opts,
        target_files: &target_files,
        defer_slm_swallows,
    };
    if let Some(fail) = run_tier2_gates(&t2_ctx) {
        return Ok(CheckGateOutcome {
            output: fail,
            specs_checked: Vec::new(),
            target_files,
            graph: Some(graph),
        });
    }
    let (mmd_diags, specs_checked) = run_mermaid_diff_checks(&paths.root, ctx, cfg, &graph);
    if !mmd_diags.is_empty() {
        return Ok(CheckGateOutcome {
            output: format_failure_output(
                paths,
                cfg,
                RattleExitCode::MermaidMismatch,
                opts.hook_exit_code,
                &mmd_diags,
            ),
            specs_checked,
            target_files,
            graph: Some(graph),
        });
    }
    Ok(CheckGateOutcome {
        output: RattleRunOutput {
            exit_code: RattleExitCode::Pass.code(),
            stdout: "OK\n".to_owned(),
        },
        specs_checked,
        target_files,
        graph: Some(graph),
    })
}

fn run_tier0_and_tier1(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    opts: &RattleCheckOptions,
    target_files: &BTreeSet<String>,
) -> Result<Option<RattleRunOutput>, String> {
    let mut tier0 = trust_lock::verify_trust_substrate(paths, &ctx.vcs, cfg, target_files);
    if cfg.trust_boundary().lock_existing_tests && ctx.vcs.has_baseline(paths) {
        for rel in target_files {
            if Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
                && let Ok(Some(before)) = ctx.vcs.head_file_contents(paths, rel)
                && let Ok(after) = std::fs::read_to_string(paths.root.join(rel))
            {
                tier0.extend(check_baseline_test_monotonicity(rel, &before, &after));
            }
        }
    }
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

fn run_tier2_gates(t2: &Tier2GateCtx<'_>) -> Option<RattleRunOutput> {
    let scope_opt = (t2.opts.scope != RattleScopeMode::Full).then_some(t2.target_files);
    let dag_diags = boundary::check_rattle_dag_and_sccs(
        &t2.paths.root,
        &t2.ctx.metadata,
        t2.cfg,
        t2.graph,
        scope_opt,
    );
    let diff_lines_by_file = t2
        .ctx
        .vcs
        .changed_lines_by_file(t2.paths, t2.target_files)
        .unwrap_or_default();
    let net = if t2.opts.offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    };
    let scip_idx = load_optional_scip(t2.paths, t2.opts.fast_ast_only, net);
    let scip_lookup = scip_idx.as_ref().map(ScipSymbolLookup::new);
    let (mut tier2, _) = run_tier2_static(&Tier2RunInput {
        paths: t2.paths,
        ctx: t2.ctx,
        cfg: t2.cfg,
        graph: t2.graph,
        scope: t2.opts.scope,
        target_files: t2.target_files,
        diff_lines_by_file: &diff_lines_by_file,
        scip_lookup: scip_lookup.as_ref(),
    });
    if t2.defer_slm_swallows {
        tier2.retain(|d| d.rule_id != "RG-HACK-005");
    }
    tier2.extend(dag_diags);
    tier2.sort_by_key(|d| (d.exit_code, d.file.clone(), d.line, d.rule_id.clone()));
    tier2.first().map(|first| {
        let code = exit_code_from_u8(first.exit_code);
        format_failure_output(t2.paths, t2.cfg, code, t2.opts.hook_exit_code, &tier2)
    })
}

pub(super) fn load_optional_scip(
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
) -> Result<Result<MutationSummary, RattleRunOutput>, String> {
    if opts.skip_mutants {
        return Ok(Ok(empty_mutation_summary()));
    }
    let mut_res = compressor::run_mutants_summary(
        paths,
        &MutantsOptions {
            jobs: None,
            timeout_secs: 60,
            max_mutants: 0,
            strict_tools: ToolStrictness::Lenient,
            strict_verify: StrictVerifyMode::Strict,
            network: opts.network,
            git_mode: GitMode::Auto,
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
    if mut_res.survived > 0 {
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
        redundant_new_tests: 0,
    }))
}
