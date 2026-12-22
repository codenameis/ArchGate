use crate::cohesion::CohesionFinding;
use crate::git_history::{self, GitHistoryOptions};
use crate::graph::WorkspaceGraph;
use crate::policy::{self, BoundariesPolicy, PolicyMode, WaiverConfig};
use crate::vcs::{GitMode, VcsBackend, WorkspaceContext};
use crate::workspace::WorkspacePaths;

use super::baseline;
use super::graph_signals;
use super::hygiene::{self, HygieneFinding};
use super::hygiene_rules;
use super::mod_index;
use super::shotgun::{self, ShotgunFinding};
use super::signals::SignalFinding;
use super::unsafe_signals;
use super::{
    AuditBaselineMode, AuditError, AuditFormat, AuditOptions, AuditReport, AuditResult,
    stream_prod_files,
};

pub(super) struct CollectedAuditFindings {
    pub(super) cohesion: Vec<CohesionFinding>,
    pub(super) shotgun: Vec<ShotgunFinding>,
    pub(super) hygiene: Vec<HygieneFinding>,
    pub(super) signals: Vec<SignalFinding>,
    pub(super) unsafe_count: usize,
    pub(super) skipped: Vec<String>,
    pub(super) policy_mode: PolicyMode,
    pub(super) git_status: git_history::GitHistoryStatus,
}

pub(super) struct FinalizeCtx<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) opts: &'a AuditOptions,
    pub(super) vcs: &'a VcsBackend,
    pub(super) hist_opts: &'a GitHistoryOptions,
    pub(super) scip_label: &'a str,
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) today: Option<(u32, u8, u8)>,
}

pub(super) fn finalize_audit_report(
    ctx: &FinalizeCtx<'_>,
    mut collected: CollectedAuditFindings,
) -> Result<AuditResult, AuditError> {
    apply_audit_waivers(ctx.policy, ctx.today, &mut collected);
    let ratchet = match ctx.opts.baseline_mode {
        AuditBaselineMode::Write => {
            baseline::write_baseline(
                ctx.paths,
                &collected.cohesion,
                &collected.shotgun,
                &collected.hygiene,
                &collected.signals,
            )?;
            None
        }
        AuditBaselineMode::Diff => Some(baseline::apply_baseline_diff(
            ctx.paths,
            &mut collected.cohesion,
            &mut collected.shotgun,
            &mut collected.hygiene,
            &mut collected.signals,
        )?),
        AuditBaselineMode::None => None,
    };
    let has_blocking_issues = !(collected.cohesion.is_empty()
        && collected.shotgun.is_empty()
        && collected.hygiene.iter().all(|h| {
            matches!(
                h.kind.as_str(),
                "file_bloat"
                    | "HYG-TEST-ONLY-IMPORT-001"
                    | "HYG-DEAD-UNDERSCORE-USE-001"
                    | "HYG-UNUSED-PRIV-PARAM-001"
                    | "HYG-HARNESS-ORPHAN-001"
                    | "HYG-DUP-MOD-001"
                    | "HYG-STRUCT-EXPECT-001"
                    | "HYG-LINTS-GAP-001"
            )
        }));
    let has_any_findings =
        has_blocking_issues || !collected.hygiene.is_empty() || !collected.signals.is_empty();
    collected.shotgun.truncate(ctx.opts.top);
    let hygiene_total =
        (collected.hygiene.len() > ctx.opts.max_hygiene).then_some(collected.hygiene.len());
    collected.hygiene.truncate(ctx.opts.max_hygiene);
    shotgun::attach_hot_fns(ctx.paths, ctx.vcs, &mut collected.shotgun, ctx.hist_opts)?;
    let report = AuditReport {
        status: if has_any_findings { "issues" } else { "ok" }.to_owned(),
        touched: None,
        policy_mode: Some(collected.policy_mode),
        git_mode: Some(git_mode_label(collected.git_status).to_owned()),
        scip: ctx.scip_label.to_owned(),
        skipped: collected.skipped,
        cohesion: collected.cohesion,
        shotgun: collected.shotgun,
        hygiene: collected.hygiene,
        hygiene_total,
        signals: Some(collected.signals),
        unsafe_count: Some(collected.unsafe_count),
        ratchet,
    };
    let output = format_audit_output(&report, ctx.opts.format)?;
    Ok(AuditResult {
        exit_code: u8::from(has_blocking_issues),
        output,
        report,
    })
}

fn apply_audit_waivers(
    policy: &BoundariesPolicy,
    today: Option<(u32, u8, u8)>,
    collected: &mut CollectedAuditFindings,
) {
    let active: Vec<&WaiverConfig> = policy
        .waivers
        .iter()
        .filter(|w| !policy::is_waiver_expired(w, today))
        .collect();
    if active.is_empty() {
        return;
    }
    let waived = |rule: &str, sub: Option<&str>, file: &str| {
        active
            .iter()
            .any(|w| policy::waiver_matches_target(w, rule, sub, file))
    };
    collected
        .cohesion
        .retain(|f| !waived(f.rule_id(), None, f.primary_file()));
    collected
        .shotgun
        .retain(|f| !f.files.iter().any(|file| waived(&f.rule_id, None, file)));
    collected
        .hygiene
        .retain(|h| !waived(&h.kind, Some(&h.symbol), &h.file));
    collected
        .signals
        .retain(|s| !waived(&s.rule_id, Some(&s.detail), &s.file));
}

pub(super) fn collect_unwaived_audit_targets(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    policy: &BoundariesPolicy,
    graph: &WorkspaceGraph,
) -> Result<Vec<(String, Option<String>, String)>, AuditError> {
    let mod_idx = mod_index::WorkspaceModIndex::new(paths, graph, &ctx.metadata);
    let (cohesion_rep, restricted_mods, mut signals, _) =
        stream_prod_files(paths, graph, &mod_idx, None, None);
    graph_signals::append_graph_signals(graph, &mod_idx, None, &mut signals);
    append_graph_cqs_and_test_locks(graph, None, &mut signals);
    unsafe_signals::append_unsafe_surface_signals(
        graph,
        &mod_idx,
        policy,
        None,
        None,
        &mut signals,
    );
    let mut hygiene = hygiene::analyze_hygiene(&hygiene::HygieneInput {
        paths,
        vcs: &ctx.vcs,
        graph,
        visibility_leaks: &cohesion_rep.visibility_leaks,
        restricted_mods: &restricted_mods,
        scope_files: None,
        now_unix_secs: 0,
        git_mode: GitMode::Off,
        policy_mode: policy.policy_mode,
    })?;
    let v61_ctx = hygiene_rules::V61HygieneCtx {
        graph,
        metadata: &ctx.metadata,
        mod_idx: &mod_idx,
        scip_lookup: None,
        scope_files: None,
    };
    hygiene_rules::append_v61_hygiene(paths, &v61_ctx, &mut hygiene)?;
    append_v03_hygiene(paths, graph, None, &mut hygiene);
    let mut out = Vec::new();
    out.extend(
        cohesion_rep
            .findings
            .into_iter()
            .map(|f| (f.rule_id().to_owned(), None, f.primary_file().to_owned())),
    );
    out.extend(
        hygiene
            .into_iter()
            .map(|h| (h.kind, Some(h.symbol), h.file)),
    );
    out.extend(
        signals
            .into_iter()
            .map(|s| (s.rule_id, Some(s.detail), s.file)),
    );
    Ok(out)
}

pub(super) fn build_zero_touched_result(format: AuditFormat) -> Result<AuditResult, AuditError> {
    let report = AuditReport {
        status: "ok".to_owned(),
        touched: Some(0),
        policy_mode: None,
        git_mode: None,
        scip: "skipped_no_changes".to_owned(),
        skipped: Vec::new(),
        cohesion: Vec::new(),
        shotgun: Vec::new(),
        hygiene: Vec::new(),
        hygiene_total: None,
        signals: None,
        unsafe_count: None,
        ratchet: None,
    };
    let output = format_audit_output(&report, format)?;
    Ok(AuditResult {
        exit_code: 0,
        output,
        report,
    })
}

fn format_audit_output(report: &AuditReport, format: AuditFormat) -> Result<String, AuditError> {
    match format {
        AuditFormat::Agent => {
            let mut line = serde_json::to_string(report)?;
            line.push('\n');
            Ok(line)
        }
        AuditFormat::Human => Ok(format!(
            "status={} scip={} cohesion={} shotgun={} hygiene={} signals={} unsafe={}\n",
            report.status,
            report.scip,
            report.cohesion.len(),
            report.shotgun.len(),
            report.hygiene.len(),
            report.signals.as_ref().map_or(0, Vec::len),
            report.unsafe_count.unwrap_or(0),
        )),
    }
}

pub(super) fn append_v03_hygiene(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    scope_files: Option<&std::collections::BTreeSet<String>>,
    findings: &mut Vec<HygieneFinding>,
) {
    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != crate::policy::FileRole::Prod
            || scope_files.is_some_and(|s| !s.contains(rel_path))
        {
            continue;
        }
        for ts in &analyzed.summary.tuple_smuggles {
            let sym = format!("{}({})", ts.symbol, ts.reason);
            let msg = format!(
                "anonymous tuple smuggling in `{}` ({}); extract a named context struct instead",
                ts.symbol, ts.reason
            );
            findings.push(hygiene_rules::simple_hyg(
                "HYG-TUPLE-SMUGGLE-001",
                rel_path,
                ts.line,
                sym,
                None,
                msg,
            ));
        }
        for ds in &analyzed.summary.dead_silencers {
            let sym = format!("{}:{}", ds.kind, ds.symbol);
            let msg = format!(
                "dead warning-silencer `{}` (`{}`); remove dead code or wire it genuinely",
                ds.kind, ds.symbol
            );
            findings.push(hygiene_rules::simple_hyg(
                "HYG-DEAD-SILENCER-001",
                rel_path,
                ds.line,
                sym,
                None,
                msg,
            ));
        }
        for se in &analyzed.summary.structural_expects {
            let msg = format!(
                "structural `#[expect({})]` debt; replace with cohesive types or single-point router",
                se.lint
            );
            findings.push(hygiene_rules::simple_hyg(
                "HYG-STRUCT-EXPECT-001",
                rel_path,
                se.line,
                se.lint.clone(),
                None,
                msg,
            ));
        }
    }
    if scope_files.is_none_or(|s| s.contains("Cargo.toml")) {
        append_workspace_lint_gaps(paths, findings);
    }
}

fn append_workspace_lint_gaps(paths: &WorkspacePaths, findings: &mut Vec<HygieneFinding>) {
    let Ok(raw) = std::fs::read_to_string(paths.root.join("Cargo.toml")) else {
        return;
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return;
    };
    let Some(lints_tbl) = val
        .get("workspace")
        .and_then(|w| w.get("lints"))
        .or_else(|| val.get("lints"))
    else {
        return;
    };
    let rust_tbl = lints_tbl.get("rust").and_then(toml::Value::as_table);
    let clippy_tbl = lints_tbl.get("clippy").and_then(toml::Value::as_table);
    let has_lint = |tbl: Option<&toml::map::Map<String, toml::Value>>, name: &str| {
        tbl.is_some_and(|m| m.contains_key(name))
    };
    let mut missing = Vec::new();
    for lint in ["unused_must_use", "let_underscore_drop"] {
        if !has_lint(rust_tbl, lint) {
            missing.push(lint);
        }
    }
    for lint in ["let_underscore_must_use", "allow_attributes"] {
        if !has_lint(clippy_tbl, lint) {
            missing.push(lint);
        }
    }
    if !has_lint(clippy_tbl, "indexing_slicing") && !has_lint(clippy_tbl, "string_slice") {
        missing.push("indexing_slicing|string_slice");
    }
    if !missing.is_empty() {
        let joined = missing.join(",");
        let msg = format!(
            "Cargo.toml is missing core type-safety lints: {} (enable to prevent UTF-8/indexing/silent-drop bugs)",
            missing.join(", ")
        );
        findings.push(hygiene_rules::simple_hyg(
            "HYG-LINTS-GAP-001",
            "Cargo.toml",
            1,
            joined,
            None,
            msg,
        ));
    }
}

pub(super) fn append_graph_cqs_and_test_locks(
    graph: &WorkspaceGraph,
    scope_files: Option<&std::collections::BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    for (rel_path, analyzed) in &graph.files {
        if scope_files.is_some_and(|s| !s.contains(rel_path)) {
            continue;
        }
        if analyzed.role == crate::policy::FileRole::Prod {
            for f in &analyzed.summary.prod_fns {
                if f.effects.self_receiver != crate::graph::SelfReceiverKind::Ref {
                    continue;
                }
                let label = f
                    .owner_type
                    .as_ref()
                    .map_or_else(|| f.name.clone(), |o| format!("{o}::{}", f.name));
                if f.effects.calls_borrow_mut && is_query_method_name(&f.name) {
                    let msg = format!(
                        "`&self` query method `{label}` mutates state via `borrow_mut()`/`try_borrow_mut()`"
                    );
                    super::match_cqs_signals::push_sig(
                        findings,
                        "SIG-CQS-EFFECT-001",
                        rel_path,
                        f.line,
                        label.clone(),
                        msg,
                    );
                }
                if f.name.starts_with("validate_")
                    && f.direct_calls.iter().any(|c| {
                        c.is_self_method
                            && c.segments.first().is_some_and(|m| {
                                matches!(m.as_str(), "call" | "execute") || m.starts_with("apply")
                            })
                    })
                {
                    let msg = format!(
                        "`validate_*` method `{label}` invokes mutating command (`call`/`execute`/`apply*`)"
                    );
                    super::match_cqs_signals::push_sig(
                        findings,
                        "SIG-CQS-EFFECT-001",
                        rel_path,
                        f.line,
                        label.clone(),
                        msg,
                    );
                }
            }
        } else if analyzed.role == crate::policy::FileRole::Test {
            for lock in &analyzed.summary.test_ast_locks {
                let msg = format!(
                    "test reads production source `{}` directly (brittle source-grep lock blocks valid refactors)",
                    lock.target
                );
                super::match_cqs_signals::push_sig(
                    findings,
                    "SIG-TEST-AST-LOCK-001",
                    rel_path,
                    lock.line,
                    lock.target.clone(),
                    msg,
                );
            }
        }
    }
}

fn is_query_method_name(name: &str) -> bool {
    name.starts_with("is_")
        || name.starts_with("has_")
        || name.starts_with("can_")
        || name.starts_with("should_")
        || name.starts_with("check_")
        || name.starts_with("validate_")
        || name.ends_with("_count")
        || name.ends_with("_len")
}

const fn git_mode_label(status: git_history::GitHistoryStatus) -> &'static str {
    match status {
        git_history::GitHistoryStatus::Available => "git",
        git_history::GitHistoryStatus::NoGit => "nogit",
        git_history::GitHistoryStatus::UnbornHead => "unborn",
        git_history::GitHistoryStatus::Disabled => "off",
    }
}
