mod collectors;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::boundary::{mermaid_spec, trust_lock};
use crate::compressor::clippy_force;
use crate::graph::rattle_rules::check_baseline_test_monotonicity;
use crate::graph::slice_facts::SlmSliceCandidate;
use crate::graph::{self, WorkspaceGraph};
use crate::policy::{FileRole, NetworkMode, RattleExitCode, RattleGateConfig, load_rattle_config};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{AgentEnv, WorkspacePaths, summarize_packages};

use super::frontier_packet::{
    MutationSummary, PacketBuildInput, build_frontier_packet, write_packet_bundle,
};
use super::slm_sidecar;
use collectors::{
    collect_slm_candidates_and_context, evaluate_diff_mutants_summary, exit_code_from_u8,
    format_compact_review_summary, format_failure_output, resolve_spec_list,
    run_mermaid_diff_checks, run_tier2_static,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RattleScopeMode {
    Diff,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlmRunPolicy {
    Disabled,
    OptionalAutostart,
    OptionalNoAutostart,
    RequiredAutostart,
    RequiredNoAutostart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RattleOutputFormat {
    Compact,
    Json,
    Markdown,
}

pub struct RattleCheckOptions {
    pub scope: RattleScopeMode,
    pub fast_ast_only: bool,
    pub hook_exit_code: Option<u8>,
    pub offline: bool,
}

pub struct RattleReviewOptions {
    pub slm_policy: SlmRunPolicy,
    pub skip_mutants: bool,
    pub fail_on_escalation: bool,
    pub emit_packet_dir: Option<PathBuf>,
    pub format: RattleOutputFormat,
    pub network: NetworkMode,
}

pub struct RattleRunOutput {
    pub exit_code: u8,
    pub stdout: String,
}

pub fn run_rattle_trust_lock(
    paths: &WorkspacePaths,
    agent_env: AgentEnv,
    approved_removals: &[String],
) -> Result<RattleRunOutput, String> {
    let cfg = load_cfg(paths)?;
    let doc = trust_lock::seal_trust_substrate(paths, &cfg, agent_env, approved_removals)?;
    Ok(RattleRunOutput {
        exit_code: RattleExitCode::Pass.code(),
        stdout: format!(
            "OK sealed {} protected file(s) and {} spec(s) at {}\n",
            doc.file_hashes.len(),
            doc.locked_specs.len(),
            cfg.workspace().lock_file
        ),
    })
}

pub fn run_rattle_spec_lock(
    paths: &WorkspacePaths,
    spec_args: &[PathBuf],
) -> Result<RattleRunOutput, String> {
    let cfg = load_cfg(paths)?;
    let specs = resolve_spec_list(&paths.root, &cfg, spec_args);
    if specs.is_empty() {
        return Err("no Mermaid .mmd files found to lock".to_owned());
    }
    match mermaid_spec::verify_and_lock_specs(&paths.root, &cfg, &specs, &BTreeMap::new()) {
        Ok(_) => Ok(RattleRunOutput {
            exit_code: RattleExitCode::Pass.code(),
            stdout: format!("OK locked {} spec(s)\n", specs.len()),
        }),
        Err(diags) => Ok(format_failure_output(
            paths,
            &cfg,
            RattleExitCode::MermaidMismatch,
            None,
            &diags,
        )),
    }
}

pub fn run_rattle_check(
    paths: &WorkspacePaths,
    opts: &RattleCheckOptions,
) -> Result<RattleRunOutput, String> {
    let net = if opts.offline {
        NetworkMode::Offline
    } else {
        NetworkMode::Online
    };
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, net)
        .map_err(|err| format!("error: {err}"))?;
    let cfg = load_cfg_with_ctx(paths, &ctx)?;
    let dirty = ctx
        .vcs
        .dirty_files(paths)
        .map_err(|err| format!("error: {err}"))?;

    // Tier 0: Trust boundary & existing test integrity.
    let mut tier0 = trust_lock::verify_trust_substrate(paths, &ctx.vcs, &cfg, &dirty);
    if cfg.trust_boundary().lock_existing_tests && ctx.vcs.has_baseline(paths) {
        for rel in &dirty {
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
        return Ok(format_failure_output(
            paths,
            &cfg,
            RattleExitCode::TrustViolation,
            opts.hook_exit_code,
            &tier0,
        ));
    }

    // Tier 1: Forced `-F` Clippy controller.
    if !opts.fast_ast_only {
        let clippy_diags =
            clippy_force::run_forced_clippy(&paths.root, cfg.clippy_force(), &[], opts.offline)?;
        if !clippy_diags.is_empty() {
            return Ok(format_failure_output(
                paths,
                &cfg,
                RattleExitCode::ClippyForbid,
                opts.hook_exit_code,
                &clippy_diags,
            ));
        }
    }

    // Tier 2-A/B/C: Static AST rules.
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let (tier2, _) = run_tier2_static(paths, &ctx, &cfg, &graph, opts.scope, &dirty);
    if let Some(first) = tier2.first() {
        let code = exit_code_from_u8(first.exit_code);
        return Ok(format_failure_output(
            paths,
            &cfg,
            code,
            opts.hook_exit_code,
            &tier2,
        ));
    }

    // Tier 2-D: Mermaid Graph Diff.
    let mmd_diags = run_mermaid_diff_checks(&paths.root, &cfg, &graph);
    if !mmd_diags.is_empty() {
        return Ok(format_failure_output(
            paths,
            &cfg,
            RattleExitCode::MermaidMismatch,
            opts.hook_exit_code,
            &mmd_diags,
        ));
    }

    Ok(RattleRunOutput {
        exit_code: RattleExitCode::Pass.code(),
        stdout: "OK\n".to_owned(),
    })
}

pub fn run_rattle_review(
    paths: &WorkspacePaths,
    opts: &RattleReviewOptions,
) -> Result<RattleRunOutput, String> {
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, opts.network)
        .map_err(|err| format!("error: {err}"))?;
    let cfg = load_cfg_with_ctx(paths, &ctx)?;
    let dirty = ctx
        .vcs
        .dirty_files(paths)
        .map_err(|err| format!("error: {err}"))?;
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let target_files = select_review_target_files(&graph, &dirty);
    let (candidates, sig_dict, biz_units) =
        collect_slm_candidates_and_context(paths, &cfg, &graph, &target_files);
    let (slm_status, slm_records) =
        match run_optional_slm_triage(&paths.root, &cfg, &candidates, opts.slm_policy) {
            Ok(pair) => pair,
            Err(early_out) => return Ok(early_out),
        };
    let mut_summary = if opts.skip_mutants {
        empty_mutation_summary()
    } else {
        evaluate_diff_mutants_summary(paths)
    };
    let head_oid = paths.read_head_oid().unwrap_or_else(|_| "nogit".to_owned());
    let lock_sha = trust_lock::load_trust_lock(&paths.root, &cfg)
        .ok()
        .flatten()
        .map_or_else(
            || "unlocked".to_owned(),
            |d| format!("{}:{}", d.schema_version, d.file_hashes.len()),
        );
    let any_escalated = slm_records.iter().any(|r| r.escalated);
    let packet = build_frontier_packet(PacketBuildInput {
        base_oid: cfg.workspace().base_ref.clone(),
        head_oid,
        trust_lock_sha256: lock_sha,
        touched_files: target_files.into_iter().collect(),
        slm_status,
        mutation_summary: mut_summary,
        mermaid_specs_checked: resolve_spec_list(&paths.root, &cfg, &[]),
        resolved_signatures: sig_dict,
        slm_records,
        business_logic_review_units: biz_units,
    });
    if let Some(dir) = &opts.emit_packet_dir {
        write_packet_bundle(dir, &packet)?;
    }
    let stdout = render_review_stdout(&packet, opts.format)?;
    let exit_code = if opts.fail_on_escalation && any_escalated {
        RattleExitCode::SlmEscalation.code()
    } else {
        RattleExitCode::Pass.code()
    };
    Ok(RattleRunOutput { exit_code, stdout })
}

fn select_review_target_files(
    graph: &WorkspaceGraph,
    dirty: &BTreeSet<String>,
) -> BTreeSet<String> {
    if dirty.is_empty() {
        graph
            .files
            .iter()
            .filter(|(_, a)| a.role == FileRole::Prod)
            .map(|(k, _)| k.clone())
            .collect()
    } else {
        dirty
            .iter()
            .filter(|f| {
                Path::new(f.as_str())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            })
            .cloned()
            .collect()
    }
}

fn run_optional_slm_triage(
    root: &Path,
    cfg: &RattleGateConfig,
    candidates: &[SlmSliceCandidate],
    slm_policy: SlmRunPolicy,
) -> Result<(String, Vec<slm_sidecar::SlmTriageRecord>), RattleRunOutput> {
    if slm_policy == SlmRunPolicy::Disabled {
        return Ok(("DISABLED".to_owned(), Vec::new()));
    }
    let autostart = matches!(
        slm_policy,
        SlmRunPolicy::OptionalAutostart | SlmRunPolicy::RequiredAutostart
    );
    let required = matches!(
        slm_policy,
        SlmRunPolicy::RequiredAutostart | SlmRunPolicy::RequiredNoAutostart
    );
    match slm_sidecar::triage_candidates(root, cfg.slm_sidecar(), candidates, autostart) {
        Ok(recs) => {
            let any_esc = recs.iter().any(|r| r.escalated);
            Ok((
                if any_esc { "ESCALATED" } else { "PASSED" }.to_owned(),
                recs,
            ))
        }
        Err(err) if required => Err(RattleRunOutput {
            exit_code: RattleExitCode::SlmUnreachable.code(),
            stdout: format!(
                "[RG-SLM-000] sidecar:1:1: {err} | fix: start models/start-sidecar.ps1 or verify SHA-256\n"
            ),
        }),
        Err(_) => Ok(("DEGRADED".to_owned(), Vec::new())),
    }
}

const fn empty_mutation_summary() -> MutationSummary {
    MutationSummary {
        total_mutants: 0,
        caught: 0,
        excepted: 0,
        survived: 0,
        redundant_new_tests: 0,
    }
}

fn render_review_stdout(
    packet: &super::frontier_packet::FrontierReviewPacket,
    format: RattleOutputFormat,
) -> Result<String, String> {
    match format {
        RattleOutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(packet).map_err(|e| e.to_string())?;
            s.push('\n');
            Ok(s)
        }
        RattleOutputFormat::Markdown => Ok(super::frontier_packet::render_packet_markdown(packet)),
        RattleOutputFormat::Compact => Ok(format_compact_review_summary(packet)),
    }
}

fn load_cfg(paths: &WorkspacePaths) -> Result<RattleGateConfig, String> {
    load_rattle_config(&paths.root, paths.explicit_config.as_deref(), &[])
        .map_err(|err| format!("config error: {err}"))
}

fn load_cfg_with_ctx(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
) -> Result<RattleGateConfig, String> {
    let summaries = summarize_packages(&ctx.metadata);
    load_rattle_config(&paths.root, paths.explicit_config.as_deref(), &summaries)
        .map_err(|err| format!("config error: {err}"))
}
