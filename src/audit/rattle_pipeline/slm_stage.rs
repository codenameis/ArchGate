use std::collections::BTreeSet;
use std::path::Path;

use crate::boundary::{self, trust_lock};
use crate::graph::slice_facts::{SlmSliceCandidate, SlmTaskKind, StaticFacts};
use crate::policy::{self, RattleDiagnostic, RattleExitCode, RattleGateConfig};
use crate::workspace::WorkspacePaths;

use super::super::frontier_packet::{
    ApprovedGovernanceNote, ArchitectureSummary, ArchitectureWarning, BusinessLogicUnit,
    FrontierReviewPacket, MutationSummary, PacketBuildInput, ResolvedSignature,
    build_frontier_packet_for_review, write_packet_bundle_with_formats,
};
use super::super::slm_sidecar::{self, SlmTriageRecord, SlmTriageResponse, SlmVerdict};
use super::collectors::{exit_code_from_u8, format_compact_review_summary, format_failure_output};
use super::{RattleOutputFormat, RattleReviewOptions, RattleRunOutput, SlmRunPolicy};

pub(super) type SlmStageResult = Result<(String, Vec<SlmTriageRecord>), RattleRunOutput>;

pub(super) type PacketPayload = (
    String,
    Vec<SlmTriageRecord>,
    MutationSummary,
    Vec<ResolvedSignature>,
    Vec<BusinessLogicUnit>,
);

pub(super) struct ReviewPacketInput<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) base_oid: &'a str,
    pub(super) target_files: BTreeSet<String>,
    pub(super) specs_checked: Vec<String>,
    pub(super) layer_edges_added: Vec<String>,
    pub(super) arch_warnings: Vec<ArchitectureWarning>,
    pub(super) approved_governance: Vec<ApprovedGovernanceNote>,
    pub(super) biz_meta: Vec<(StaticFacts, Vec<String>)>,
    pub(super) payload: PacketPayload,
}

pub(super) fn run_slm_stage(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    candidates: &[SlmSliceCandidate],
    diff_scout_candidates: &[SlmSliceCandidate],
    deferred_swallows: &[RattleDiagnostic],
    slm_policy: SlmRunPolicy,
) -> SlmStageResult {
    let cap = cfg.slm_sidecar().max_slices_per_audit;
    let split_at = cap.min(candidates.len());
    let triaged = candidates.get(..split_at).unwrap_or(&[]);
    let overflow = candidates.get(split_at..).unwrap_or(&[]);
    let scout_cap = cfg
        .slm_sidecar()
        .max_diff_scout_slices
        .saturating_add(cfg.slm_sidecar().max_test_scout_slices)
        .min(diff_scout_candidates.len());
    let scout_batch = diff_scout_candidates.get(..scout_cap).unwrap_or(&[]);
    let mut combined = Vec::with_capacity(triaged.len() + scout_batch.len());
    combined.extend(triaged.iter().cloned());
    combined.extend(scout_batch.iter().cloned());
    let (mut slm_status, mut slm_records) =
        run_optional_slm_triage(paths, cfg, &combined, slm_policy)?;
    if let Some(block_out) =
        evaluate_slm_overflow_fallback(paths, cfg, &slm_status, triaged, deferred_swallows)
    {
        return Err(block_out);
    }
    if slm_status != "DISABLED" && slm_status != "DEGRADED" {
        let blocked_sites: BTreeSet<(&str, usize)> = deferred_swallows
            .iter()
            .map(|d| (d.file.as_str(), d.line))
            .collect();
        let mut escalated_overflow = false;
        for cand in overflow {
            if cand.task_kind == SlmTaskKind::ErrSwallowVsFallback
                && blocked_sites.contains(&(cand.code_slice.file.as_str(), cand.target_line))
            {
                continue;
            }
            escalated_overflow = true;
            slm_records.push(SlmTriageRecord {
                candidate: cand.clone(),
                response: SlmTriageResponse {
                    request_id: cand.request_id.clone(),
                    task_kind: cand.task_kind,
                    cited_lines: vec![cand.target_line.max(1)],
                    rationale: format!(
                        "SLM slice cap ({cap}) exceeded; escalated for frontier review"
                    ),
                    verdict: SlmVerdict::Uncertain,
                    confidence: 0.0,
                },
                escalated: true,
            });
        }
        if escalated_overflow {
            "ESCALATED".clone_into(&mut slm_status);
        }
    }
    Ok((slm_status, slm_records))
}

fn evaluate_slm_overflow_fallback(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    slm_status: &str,
    triaged: &[SlmSliceCandidate],
    deferred_swallows: &[RattleDiagnostic],
) -> Option<RattleRunOutput> {
    if slm_status == "DISABLED" {
        return None;
    }
    let mut blocks = Vec::new();
    if slm_status == "DEGRADED" {
        blocks.extend(deferred_swallows.iter().cloned());
    } else {
        let triaged_sites: BTreeSet<(&str, usize)> = triaged
            .iter()
            .map(|c| (c.code_slice.file.as_str(), c.target_line))
            .collect();
        for d in deferred_swallows {
            if !triaged_sites.contains(&(d.file.as_str(), d.line)) {
                blocks.push(d.clone());
            }
        }
    }
    if blocks.is_empty() {
        return None;
    }
    blocks.sort_by_key(|d| (d.exit_code, d.file.clone(), d.line, d.rule_id.clone()));
    let code = blocks.first().map_or(RattleExitCode::HackOrWeakTest, |d| {
        exit_code_from_u8(d.exit_code)
    });
    Some(format_failure_output(paths, cfg, code, None, &blocks))
}

fn run_optional_slm_triage(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    candidates: &[SlmSliceCandidate],
    slm_policy: SlmRunPolicy,
) -> SlmStageResult {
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
    let audit_log = paths
        .should_write_repo_logs()
        .then_some(cfg.workspace().slm_audit_log.as_str());
    match slm_sidecar::triage_candidates_optional_log(
        &paths.root,
        cfg.slm_sidecar(),
        candidates,
        autostart,
        audit_log,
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

pub(super) fn assemble_review_packet(input: &ReviewPacketInput<'_>) -> FrontierReviewPacket {
    let paths = input.paths;
    let cfg = input.cfg;
    let base_oid = input.base_oid.to_owned();
    let target_files = input.target_files.clone();
    let specs_checked = if cfg.frontier_packet().include_mermaid_diff {
        input.specs_checked.clone()
    } else {
        Vec::new()
    };
    let layer_edges_added = input.layer_edges_added.clone();
    let biz_meta = input.biz_meta.clone();
    let (slm_status, slm_records, mut_summary, sig_dict, biz_units) = input.payload.clone();
    let head_oid = paths.read_head_oid().unwrap_or_else(|_| "nogit".to_owned());
    let lock_sha = trust_lock::load_trust_lock(&paths.root, cfg)
        .ok()
        .flatten()
        .map_or_else(
            || "unlocked".to_owned(),
            |d| format!("{}:{}", d.schema_version, d.file_hashes.len()),
        );
    let mut packet = build_frontier_packet_for_review(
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
        biz_meta,
        cfg.frontier_packet().max_packet_tokens,
        ArchitectureSummary {
            layer_edges_added,
            mermaid_specs_checked: specs_checked,
            spec_minus_code: Vec::new(),
            code_minus_spec: Vec::new(),
        },
        ("PASSED", "PASSED", "PASSED"),
    );
    packet.apply_governance_and_rebudget(
        input.arch_warnings.clone(),
        input.approved_governance.clone(),
        cfg.frontier_packet().max_packet_tokens,
    );
    packet
}

pub(crate) struct ArchGovernanceBundle {
    pub(crate) arch_warnings: Vec<ArchitectureWarning>,
    pub(crate) approved_governance: Vec<ApprovedGovernanceNote>,
    pub(crate) expired_waivers: Vec<crate::policy::Diagnostic>,
}

pub(crate) fn collect_arch_governance_for_packet(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    graph: &crate::graph::WorkspaceGraph,
    target_files: &BTreeSet<String>,
    dirty_all: &BTreeSet<String>,
) -> Result<ArchGovernanceBundle, String> {
    let pol = load_review_governance_policy(paths, cfg)?;
    let scope_opt = (!target_files.is_empty()).then_some(target_files);
    let dirty_opt = (!dirty_all.is_empty()).then_some(dirty_all);
    let warn_report = boundary::collect_architecture_warnings(&boundary::ArchWarningInput {
        root: &paths.root,
        policy: &pol,
        graph,
        scope_files: scope_opt,
        dirty_files: dirty_opt,
    });
    let arch_warnings = warn_report
        .warnings
        .into_iter()
        .map(|d| ArchitectureWarning {
            category: classify_warning_category(&d.rule_id).to_owned(),
            rule_id: d.rule_id,
            file: d.file,
            line: d.line,
            message: d.message,
        })
        .collect();
    let approved_governance = collect_approved_governance_notes(&pol);
    Ok(ArchGovernanceBundle {
        arch_warnings,
        approved_governance,
        expired_waivers: warn_report.expired_waivers,
    })
}

fn load_review_governance_policy(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
) -> Result<policy::BoundariesPolicy, String> {
    let explicit_b = paths.explicit_config.as_deref().filter(|p| {
        p.file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("boundaries.toml"))
    });
    let mut pol = if explicit_b.is_some() || paths.boundaries_toml.is_file() {
        policy::load_or_synthesize_policy(explicit_b, &paths.boundaries_toml, &[])
            .map_err(|err| format!("config error: {err}"))?
    } else {
        cfg.to_boundaries_policy()
    };
    let cfg_pol = cfg.to_boundaries_policy();
    // [Domain Why]: Union `rattle-gate.toml` zones into `pol.zones` so `forbid_crates`
    // enforced by `rattle_dag` are never silently dropped during `deny.toml` sync checks.
    for cfg_zone in cfg_pol.zones {
        if let Some(existing) = pol.zones.iter_mut().find(|z| z.name == cfg_zone.name) {
            for crate_name in cfg_zone.forbid_crates {
                if !existing.forbid_crates.contains(&crate_name) {
                    existing.forbid_crates.push(crate_name);
                }
            }
        } else {
            pol.zones.push(cfg_zone);
        }
    }
    Ok(pol)
}

fn collect_approved_governance_notes(
    pol: &policy::BoundariesPolicy,
) -> Vec<ApprovedGovernanceNote> {
    let today = policy::today_ymd_utc();
    let mut notes = Vec::new();
    for dec in &pol.decisions {
        let summary = if dec.rationale.trim().is_empty() {
            dec.statement.clone()
        } else {
            format!("{} ({})", dec.statement, dec.rationale.trim())
        };
        notes.push(ApprovedGovernanceNote {
            kind: "decision".to_owned(),
            id: dec.id.clone(),
            scope: "workspace".to_owned(),
            summary,
        });
    }
    for waiver in &pol.waivers {
        if policy::is_waiver_expired(waiver, today) {
            continue;
        }
        let exp = waiver
            .expires
            .as_deref()
            .map_or_else(String::new, |d| format!(" [expires {d}]"));
        notes.push(ApprovedGovernanceNote {
            kind: "waiver".to_owned(),
            id: waiver.id.clone(),
            scope: format!("{} @ {}", waiver.rule, waiver.scope),
            summary: format!("{}{exp}", waiver.reason),
        });
    }
    notes
}

pub(super) fn format_expired_waiver_failure(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    expired: &[crate::policy::Diagnostic],
) -> RattleRunOutput {
    let diags: Vec<RattleDiagnostic> = expired
        .iter()
        .map(|d| RattleDiagnostic {
            rule_id: d.rule_id.clone(),
            exit_code: RattleExitCode::ArchOrAntipattern.code(),
            file: d.file.clone(),
            line: d.line.max(1),
            col: 1,
            message: d.message.clone(),
            fix: "renew or remove expired waiver in boundaries.toml via human review".to_owned(),
        })
        .collect();
    format_failure_output(paths, cfg, RattleExitCode::ArchOrAntipattern, None, &diags)
}

fn classify_warning_category(rule_id: &str) -> &'static str {
    match rule_id {
        "ARCH-WARN-PASSTHROUGH" => "Shallow Pass-Through",
        "ARCH-WARN-ACCESSOR-FACADE" => "Accessor Facade Bloat",
        "ARCH-WARN-CQS-MUT-QUERY" => "CQS Mutating Query",
        "ARCH-WARN-BOUNDARY-SYNC" | "ARCH-WARN-BOUNDARY-DYN" => "DOD / Boundary Sync-Dyn",
        "ARCH-WARN-TEMPORAL-CHAIN" => "Temporal Decomposition",
        "ARCH-DENY-SYNC" => "Deny Transitive Sync",
        "WAIVER-EXPIRED" => "Expired Waiver",
        _ => "Architecture Warning",
    }
}

pub(super) fn finalize_review_output(
    opts: &RattleReviewOptions,
    cfg: &RattleGateConfig,
    packet: &FrontierReviewPacket,
    any_escalated: bool,
) -> Result<RattleRunOutput, String> {
    if let Some(dir) = &opts.emit_packet_dir {
        write_packet_bundle_with_formats(dir, packet, &cfg.frontier_packet().output_formats)?;
    }
    let stdout = render_review_stdout(packet, opts.format)?;
    let exit_code = if opts.fail_on_escalation && any_escalated {
        RattleExitCode::SlmEscalation.code()
    } else if opts.arch_warn_policy == super::ArchWarnPolicy::Fail
        && !packet.architecture_warnings.is_empty()
    {
        RattleExitCode::ArchOrAntipattern.code()
    } else {
        RattleExitCode::Pass.code()
    };
    Ok(RattleRunOutput { exit_code, stdout })
}

fn render_review_stdout(
    packet: &FrontierReviewPacket,
    format: RattleOutputFormat,
) -> Result<String, String> {
    match format {
        RattleOutputFormat::Json => {
            let mut s = serde_json::to_string_pretty(packet).map_err(|e| e.to_string())?;
            s.push('\n');
            Ok(s)
        }
        RattleOutputFormat::Markdown => Ok(super::super::frontier_packet::render_packet_markdown(
            packet,
        )),
        RattleOutputFormat::Compact => Ok(format_compact_review_summary(packet)),
    }
}

pub(super) const fn empty_mutation_summary() -> MutationSummary {
    MutationSummary {
        total_mutants: 0,
        caught: 0,
        excepted: 0,
        survived: 0,
        redundant_new_tests: 0,
    }
}

pub(super) fn select_review_target_files(
    graph: &crate::graph::WorkspaceGraph,
    dirty: &BTreeSet<String>,
) -> BTreeSet<String> {
    if dirty.is_empty() {
        graph
            .files
            .iter()
            .filter(|(_, a)| a.role == crate::policy::FileRole::Prod)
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
