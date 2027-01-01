use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::audit::frontier_packet::ArchitectureWarning;
use crate::audit::rattle_pipeline::{
    ArchGovernanceBundle, PacketCollectInput, SlmRunPolicy, collect_arch_governance_for_packet,
    collect_slm_candidates_and_context, collect_slm_candidates_and_context_with_vcs,
};
use crate::audit::slm_sidecar::{self, SlmTriageRecord, SlmVerdict};
use crate::audit::{AuditReport, HygieneFinding, SignalFinding};
use crate::graph::WorkspaceGraph;
use crate::policy::{Diagnostic, FileRole, RattleDiagnostic, RattleGateConfig};
use crate::workspace::WorkspacePaths;

use super::{FileIssueSummary, ReportPassCtx, ReportSummary, SlmFindingSummary};

const TOP_PROBLEM_FILES_LIMIT: usize = 15;
const TOP_ENUM_HOTSPOTS_LIMIT: usize = 10;
const MAX_ENUM_SAMPLE_FILES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnumBranchingSummary {
    pub enum_name: String,
    pub defined_in: String,
    pub distinct_files: usize,
    pub branch_sites: usize,
    pub sample_files: Vec<String>,
}

pub(super) fn collect_report_governance(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
) -> Result<ArchGovernanceBundle, String> {
    let prod_files = collect_prod_rs_files(graph);
    let empty_dirty = BTreeSet::new();
    collect_arch_governance_for_packet(paths, cfg, graph, &prod_files, &empty_dirty)
}

pub(super) fn merge_unique_violations(dst: &mut Vec<Diagnostic>, extra: Vec<Diagnostic>) {
    let mut seen: BTreeSet<(String, String, usize, String)> = dst
        .iter()
        .map(|d| (d.rule_id.clone(), d.file.clone(), d.line, d.message.clone()))
        .collect();
    for diag in extra {
        let key = (
            diag.rule_id.clone(),
            diag.file.clone(),
            diag.line,
            diag.message.clone(),
        );
        if seen.insert(key) {
            dst.push(diag);
        }
    }
}

pub(super) fn collect_enum_branching_hotspots(
    rattle: &[RattleDiagnostic],
) -> Vec<EnumBranchingSummary> {
    let mut grouped: BTreeMap<(String, String), (usize, BTreeSet<String>)> = BTreeMap::new();
    for d in rattle.iter().filter(|d| d.rule_id == "RG-COH-004") {
        let Some(rest) = d
            .message
            .strip_prefix("external branching on domain enum '")
        else {
            continue;
        };
        let Some((enum_name, tail)) = rest.split_once("' outside '") else {
            continue;
        };
        let Some(defined_in) = tail.strip_suffix('\'') else {
            continue;
        };
        let entry = grouped
            .entry((enum_name.to_owned(), defined_in.to_owned()))
            .or_insert_with(|| (0, BTreeSet::new()));
        entry.0 += 1;
        if !d.file.is_empty() {
            entry.1.insert(d.file.clone());
        }
    }
    let mut items: Vec<EnumBranchingSummary> = grouped
        .into_iter()
        .map(
            |((enum_name, defined_in), (branch_sites, files))| EnumBranchingSummary {
                enum_name,
                defined_in,
                distinct_files: files.len(),
                branch_sites,
                sample_files: files.into_iter().take(MAX_ENUM_SAMPLE_FILES).collect(),
            },
        )
        .collect();
    items.sort_by(|a, b| {
        b.distinct_files
            .cmp(&a.distinct_files)
            .then_with(|| b.branch_sites.cmp(&a.branch_sites))
            .then_with(|| a.enum_name.cmp(&b.enum_name))
            .then_with(|| a.defined_in.cmp(&b.defined_in))
    });
    items.into_iter().take(TOP_ENUM_HOTSPOTS_LIMIT).collect()
}

pub(super) struct ReportSummaryInput<'a> {
    pub(super) boundary: &'a [Diagnostic],
    pub(super) arch_warnings: &'a [ArchitectureWarning],
    pub(super) rattle: &'a [RattleDiagnostic],
    pub(super) audit: &'a AuditReport,
    pub(super) slm: &'a [SlmFindingSummary],
    pub(super) packages_count: usize,
    pub(super) files_scanned: usize,
}

pub(super) fn summarize_and_rank(
    input: &ReportSummaryInput<'_>,
) -> (ReportSummary, Vec<FileIssueSummary>) {
    let summary = build_summary(input);
    let top_files = rank_problem_files(
        input.boundary,
        input.arch_warnings,
        input.rattle,
        &input.audit.hygiene,
        input.audit.signals.as_deref().unwrap_or(&[]),
        input.slm,
    );
    (summary, top_files)
}

fn build_summary(input: &ReportSummaryInput<'_>) -> ReportSummary {
    let signal_findings = input
        .audit
        .signals
        .as_deref()
        .map_or(0, <[SignalFinding]>::len);
    let slm_escalated = input.slm.iter().filter(|f| f.escalated).count();
    let total_issues = input.boundary.len()
        + input.arch_warnings.len()
        + input.rattle.len()
        + input.audit.cohesion.len()
        + input.audit.shotgun.len()
        + input.audit.hygiene.len()
        + signal_findings
        + slm_escalated;
    ReportSummary {
        total_issues,
        blocking_or_arch: input.boundary.len(),
        arch_warnings: input.arch_warnings.len(),
        rattle_diagnostics: input.rattle.len(),
        cohesion_findings: input.audit.cohesion.len(),
        shotgun_findings: input.audit.shotgun.len(),
        hygiene_findings: input.audit.hygiene.len(),
        signal_findings,
        slm_escalated,
        slm_total_checked: input.slm.len(),
        packages_count: input.packages_count,
        files_scanned: input.files_scanned,
    }
}

fn rank_problem_files(
    boundary: &[Diagnostic],
    arch_warnings: &[ArchitectureWarning],
    rattle: &[RattleDiagnostic],
    hygiene: &[HygieneFinding],
    signals: &[SignalFinding],
    slm: &[SlmFindingSummary],
) -> Vec<FileIssueSummary> {
    let mut counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut bump = |file: &str, cat: &str| {
        if file.is_empty() {
            return;
        }
        let entry = counts
            .entry(file.to_owned())
            .or_insert_with(|| (0, BTreeSet::new()));
        entry.0 += 1;
        entry.1.insert(cat.to_owned());
    };
    for d in boundary {
        bump(&d.file, "boundary");
    }
    for w in arch_warnings {
        bump(&w.file, "arch-warn");
    }
    for d in rattle {
        bump(&d.file, "rattle");
    }
    for h in hygiene {
        bump(&h.file, "hygiene");
    }
    for s in signals {
        bump(&s.file, "signal");
    }
    for f in slm.iter().filter(|x| x.escalated) {
        bump(&f.file, "slm-xhigh");
    }
    let mut items: Vec<FileIssueSummary> = counts
        .into_iter()
        .map(|(file, (count, cats))| FileIssueSummary {
            file,
            count,
            categories: cats.into_iter().collect(),
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.file.cmp(&b.file)));
    items.into_iter().take(TOP_PROBLEM_FILES_LIMIT).collect()
}

pub(super) struct SlmReviewOutcome {
    pub(super) status: String,
    pub(super) findings: Vec<SlmFindingSummary>,
    pub(super) unreachable_required: bool,
}

fn collect_prod_rs_files(graph: &WorkspaceGraph) -> BTreeSet<String> {
    graph
        .files
        .iter()
        .filter(|(rel, meta)| {
            meta.role == FileRole::Prod
                && Path::new(rel.as_str())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        })
        .map(|(rel, _)| rel.clone())
        .collect()
}

pub(super) fn run_optional_slm_pass(
    input: &ReportPassCtx<'_>,
    notes: &mut Vec<String>,
) -> SlmReviewOutcome {
    if input.opts.slm_policy == SlmRunPolicy::Disabled {
        return SlmReviewOutcome {
            status: "DISABLED (opt-in via --with-local-slm)".to_owned(),
            findings: Vec::new(),
            unreachable_required: false,
        };
    }
    let prod_files = collect_prod_rs_files(input.graph);
    let diff_scope: BTreeSet<String> = input
        .graph
        .files
        .iter()
        .filter(|(rel, meta)| {
            matches!(meta.role, FileRole::Prod | FileRole::Test)
                && Path::new(rel.as_str())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        })
        .map(|(rel, _)| rel.clone())
        .collect();
    let diff_lines = input
        .ctx
        .vcs
        .changed_lines_by_file_since(input.paths, "HEAD", &diff_scope)
        .unwrap_or_default();
    let pkt_in = PacketCollectInput {
        paths: input.paths,
        cfg: input.cfg,
        graph: input.graph,
        pkg_map: input.pkg_map,
        target_files: &prod_files,
        diff_lines_by_file: &diff_lines,
        scip_lookup: input.scip_lookup,
    };
    let bundle = if diff_lines.is_empty() {
        collect_slm_candidates_and_context(&pkt_in)
    } else {
        collect_slm_candidates_and_context_with_vcs(&pkt_in, Some(&input.ctx.vcs), "HEAD")
    };
    let max_total = input.opts.max_slm_slices.max(1);
    let scout_budget = input
        .cfg
        .slm_sidecar()
        .max_diff_scout_slices
        .saturating_add(input.cfg.slm_sidecar().max_test_scout_slices);
    let scout_take = scout_budget
        .min(max_total)
        .min(bundle.diff_scout_candidates.len());
    let rest_take = max_total
        .saturating_sub(scout_take)
        .min(bundle.candidates.len());
    let mut batch_vec = Vec::with_capacity(scout_take + rest_take);
    batch_vec.extend(
        bundle
            .diff_scout_candidates
            .iter()
            .take(scout_take)
            .cloned(),
    );
    batch_vec.extend(bundle.candidates.iter().take(rest_take).cloned());
    let batch = batch_vec.as_slice();
    if batch.is_empty() {
        return SlmReviewOutcome {
            status: "PASSED (xhigh, 0 candidates)".to_owned(),
            findings: Vec::new(),
            unreachable_required: false,
        };
    }
    let mut slm_cfg = input.cfg.slm_sidecar().clone();
    slm_cfg.max_slices_per_audit = max_total;
    triage_batch_outcome(
        &input.paths.root,
        &slm_cfg,
        batch,
        input.opts.slm_policy,
        notes,
    )
}

fn triage_batch_outcome(
    root: &Path,
    slm_cfg: &crate::policy::SlmSidecarCfg,
    batch: &[crate::graph::slice_facts::SlmSliceCandidate],
    slm_policy: SlmRunPolicy,
    notes: &mut Vec<String>,
) -> SlmReviewOutcome {
    let autostart = matches!(
        slm_policy,
        SlmRunPolicy::OptionalAutostart | SlmRunPolicy::RequiredAutostart
    );
    let required = matches!(
        slm_policy,
        SlmRunPolicy::RequiredAutostart | SlmRunPolicy::RequiredNoAutostart
    );
    match slm_sidecar::triage_candidates_optional_log(root, slm_cfg, batch, autostart, None) {
        Ok(records) => {
            let any_escalated = records.iter().any(|r| r.escalated);
            SlmReviewOutcome {
                status: if any_escalated {
                    "ESCALATED (xhigh)"
                } else {
                    "PASSED (xhigh)"
                }
                .to_owned(),
                findings: records.iter().map(record_to_summary).collect(),
                unreachable_required: false,
            }
        }
        Err(err) => {
            notes.push(format!("DEGRADED: local SLM unavailable ({err})"));
            SlmReviewOutcome {
                status: if required {
                    "UNREACHABLE (xhigh)"
                } else {
                    "DEGRADED (xhigh)"
                }
                .to_owned(),
                findings: Vec::new(),
                unreachable_required: required,
            }
        }
    }
}

fn record_to_summary(rec: &SlmTriageRecord) -> SlmFindingSummary {
    let verdict = match rec.response.verdict {
        SlmVerdict::Violation => "VIOLATION",
        SlmVerdict::Benign => "BENIGN",
        SlmVerdict::Uncertain => "UNCERTAIN",
    };
    SlmFindingSummary {
        request_id: rec.response.request_id.clone(),
        task_kind: rec.candidate.task_kind.as_str().to_owned(),
        file: rec.candidate.code_slice.file.clone(),
        start_line: rec.candidate.code_slice.start_line,
        end_line: rec.candidate.code_slice.end_line,
        target_line: rec.candidate.target_line,
        verdict: verdict.to_owned(),
        confidence: rec.response.confidence,
        escalated: rec.escalated,
        cited_lines: rec.response.cited_lines.clone(),
        rationale: rec.response.rationale.clone(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn enum_branching_hotspots_rank_by_distinct_files_then_sites_and_cap_samples() {
        use super::collect_enum_branching_hotspots;
        use crate::policy::RattleDiagnostic;

        let mk_coh4 = |file: &str, enum_name: &str, defined_in: &str| RattleDiagnostic {
            rule_id: "RG-COH-004".to_owned(),
            exit_code: 12,
            file: file.to_owned(),
            line: 1,
            col: 1,
            message: format!(
                "external branching on domain enum '{enum_name}' outside '{defined_in}'"
            ),
            fix: "delegate".to_owned(),
        };
        let mut diags = vec![
            mk_coh4("src/a.rs", "SingleFile", "m"),
            mk_coh4("src/a.rs", "SingleFile", "m"),
            mk_coh4("src/a.rs", "SingleFile", "m"),
        ];
        for i in 0..7 {
            diags.push(mk_coh4(&format!("src/f{i}.rs"), "Wide", "core"));
        }
        let hotspots = collect_enum_branching_hotspots(&diags);
        assert_eq!(hotspots.len(), 2);
        assert_eq!(hotspots[0].enum_name, "Wide");
        assert_eq!(hotspots[0].defined_in, "core");
        assert_eq!(hotspots[0].distinct_files, 7);
        assert_eq!(hotspots[0].branch_sites, 7);
        assert_eq!(hotspots[0].sample_files.len(), 5);
        assert_eq!(hotspots[1].enum_name, "SingleFile");
        assert_eq!(hotspots[1].distinct_files, 1);
        assert_eq!(hotspots[1].branch_sites, 3);
    }
}
