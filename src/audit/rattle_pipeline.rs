mod collectors;
mod gates;
mod packet_collect;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::boundary::{mermaid_spec, trust_lock};
use crate::graph::WorkspaceGraph;
use crate::graph::slice_facts::SlmSliceCandidate;
use crate::policy::{FileRole, NetworkMode, RattleExitCode, RattleGateConfig, load_rattle_config};
use crate::scip::ScipSymbolLookup;
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{AgentEnv, WorkspacePaths, summarize_packages};

use super::frontier_packet::{
    ArchitectureSummary, BusinessLogicUnit, FrontierReviewPacket, MutationSummary,
    PacketBuildInput, ResolvedSignature, build_frontier_packet_with_budget, write_packet_bundle,
};
use super::slm_sidecar;
use collectors::{format_compact_review_summary, format_failure_output, resolve_spec_list};
use gates::{load_optional_scip, run_check_gates_with_ctx, run_review_mutants};
use packet_collect::{PacketCollectInput, collect_slm_candidates_and_context};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RattleScopeMode {
    Diff,
    Staged,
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
        return Err("config error: no Mermaid .mmd files found to lock".to_owned());
    }
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, NetworkMode::Offline)
        .map_err(|err| format!("error: {err}"))?;
    let mut baseline_specs = BTreeMap::new();
    for rel in &specs {
        if let Ok(Some(before_raw)) = ctx.vcs.head_file_contents(paths, rel)
            && let Ok(parsed) = mermaid_spec::parse_mermaid_spec(rel, &before_raw)
        {
            baseline_specs.insert(rel.clone(), parsed);
        }
    }
    match mermaid_spec::verify_and_lock_specs(&paths.root, &cfg, &specs, &baseline_specs) {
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
    Ok(run_check_gates_with_ctx(paths, &ctx, &cfg, opts, false)?.output)
}

pub fn run_rattle_review(
    paths: &WorkspacePaths,
    opts: &RattleReviewOptions,
) -> Result<RattleRunOutput, String> {
    run_rattle_review_with_base(paths, opts, None)
}

pub fn run_rattle_review_with_base(
    paths: &WorkspacePaths,
    opts: &RattleReviewOptions,
    base_ref_override: Option<&str>,
) -> Result<RattleRunOutput, String> {
    let ctx = vcs::build_workspace_context(paths, GitMode::Auto, opts.network)
        .map_err(|err| format!("error: {err}"))?;
    let cfg = load_cfg_with_ctx(paths, &ctx)?;
    let defer_swallows = opts.slm_policy != SlmRunPolicy::Disabled;
    let check_opts = RattleCheckOptions {
        scope: RattleScopeMode::Full,
        fast_ast_only: false,
        hook_exit_code: None,
        offline: opts.network == NetworkMode::Offline,
    };
    let gate_res = run_check_gates_with_ctx(paths, &ctx, &cfg, &check_opts, defer_swallows)?;
    if gate_res.output.exit_code != RattleExitCode::Pass.code() {
        return Ok(gate_res.output);
    }
    let Some(graph) = gate_res.graph else {
        return Err("error: missing workspace graph after passing gates".to_owned());
    };
    let specs_checked = gate_res.specs_checked;
    let dirty = gate_res.target_files;
    let target_files = select_review_target_files(&graph, &dirty);
    let diff_lines = ctx
        .vcs
        .changed_lines_by_file(paths, &target_files)
        .unwrap_or_default();
    let scip_idx = load_optional_scip(paths, false, opts.network);
    let scip_lookup = scip_idx.as_ref().map(ScipSymbolLookup::new);
    let (candidates, sig_dict, biz_units) =
        collect_slm_candidates_and_context(&PacketCollectInput {
            paths,
            ctx: &ctx,
            cfg: &cfg,
            graph: &graph,
            target_files: &target_files,
            diff_lines_by_file: &diff_lines,
            scip_lookup: scip_lookup.as_ref(),
        });
    let (slm_status, slm_records) =
        match run_optional_slm_triage(&paths.root, &cfg, &candidates, opts.slm_policy) {
            Ok(pair) => pair,
            Err(early_out) => return Ok(early_out),
        };
    let mut_summary = match run_review_mutants(paths, &cfg, opts)? {
        Ok(summary) => summary,
        Err(early_out) => return Ok(early_out),
    };
    let any_escalated = slm_records.iter().any(|r| r.escalated);
    let packet = assemble_review_packet(&ReviewPacketInput {
        paths,
        cfg: &cfg,
        base_ref_override,
        target_files,
        specs_checked,
        payload: (slm_status, slm_records, mut_summary, sig_dict, biz_units),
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

type PacketPayload = (
    String,
    Vec<slm_sidecar::SlmTriageRecord>,
    MutationSummary,
    Vec<ResolvedSignature>,
    Vec<BusinessLogicUnit>,
);

struct ReviewPacketInput<'a> {
    paths: &'a WorkspacePaths,
    cfg: &'a RattleGateConfig,
    base_ref_override: Option<&'a str>,
    target_files: BTreeSet<String>,
    specs_checked: Vec<String>,
    payload: PacketPayload,
}

fn assemble_review_packet(input: &ReviewPacketInput<'_>) -> FrontierReviewPacket {
    let paths = input.paths;
    let cfg = input.cfg;
    let base_ref_override = input.base_ref_override;
    let target_files = input.target_files.clone();
    let specs_checked = input.specs_checked.clone();
    let (slm_status, slm_records, mut_summary, sig_dict, biz_units) = input.payload.clone();
    let head_oid = paths.read_head_oid().unwrap_or_else(|_| "nogit".to_owned());
    let lock_sha = trust_lock::load_trust_lock(&paths.root, cfg)
        .ok()
        .flatten()
        .map_or_else(
            || "unlocked".to_owned(),
            |d| format!("{}:{}", d.schema_version, d.file_hashes.len()),
        );
    let base_oid =
        base_ref_override.map_or_else(|| cfg.workspace().base_ref.clone(), str::to_owned);
    build_frontier_packet_with_budget(
        PacketBuildInput {
            base_oid,
            head_oid,
            trust_lock_sha256: lock_sha,
            touched_files: target_files.into_iter().collect(),
            slm_status,
            mutation_summary: mut_summary,
            mermaid_specs_checked: specs_checked.clone(),
            resolved_signatures: sig_dict,
            slm_records,
            business_logic_review_units: biz_units,
        },
        cfg.frontier_packet().max_packet_tokens,
        ArchitectureSummary {
            layer_edges_added: Vec::new(),
            mermaid_specs_checked: specs_checked,
            spec_minus_code: Vec::new(),
            code_minus_spec: Vec::new(),
        },
        ("PASSED", "PASSED", "PASSED"),
    )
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
    match slm_sidecar::triage_candidates_with_log(
        root,
        cfg.slm_sidecar(),
        candidates,
        autostart,
        &cfg.workspace().slm_audit_log,
    ) {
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
