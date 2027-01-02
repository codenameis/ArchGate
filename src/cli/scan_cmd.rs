use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::audit::rattle_pipeline::{
    PacketCollectInput, build_cross_file_diff_packet, collect_slm_candidates_and_context_with_vcs,
};
use crate::audit::slm_sidecar::{self, CrossFileAuditResult, SlmTriageRecord, SlmVerdict};
use crate::audit::{
    self, AuditBaselineMode, AuditFormat, AuditOptions, AuditReport, AuditScopeMode,
};
use crate::boundary::{
    self, BoundaryBaselineAction, BoundaryMode, BoundaryOptions, ConfigLockRequest, ScopeEnforce,
    SnapshotAction, ToolStrictness,
};
use crate::graph;
use crate::policy::{Diagnostic, FileRole, RattleExitCode, load_rattle_config};
use crate::vcs;
use crate::workspace::{AgentEnv, WorkspacePaths, summarize_packages};

use super::analysis_args::{CliGitMode, CliScipMode, network_mode};

pub(super) struct ScanOutput {
    pub(super) exit_code: u8,
    pub(super) stdout: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum ScanFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum ScanChecks {
    All,
    Boundary,
    Audit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum ScanClippyMode {
    Off,
    On,
}

#[derive(Debug, Args)]
struct ScanSlmFlags {
    #[arg(long)]
    with_local_slm: bool,
    #[arg(long)]
    require_slm: bool,
}

#[derive(Debug, Args)]
struct ScanSlmOpts {
    #[arg(long)]
    no_autostart_slm: bool,
    #[arg(long, default_value_t = 8)]
    max_slm_slices: usize,
}

#[derive(Debug, Args)]
pub(super) struct ScanArgs {
    #[arg(value_name = "PATH")]
    pub(super) path: Option<PathBuf>,
    #[arg(long)]
    diff: bool,
    #[arg(long, value_enum, default_value_t = ScanFormat::Text)]
    format: ScanFormat,
    #[arg(long, value_enum, default_value_t = ScanChecks::All)]
    checks: ScanChecks,
    #[arg(long, value_enum, default_value_t = CliScipMode::Off)]
    scip: CliScipMode,
    #[arg(long, value_enum, default_value_t = CliGitMode::Auto)]
    git: CliGitMode,
    #[arg(
        long,
        value_enum,
        default_value_t = ScanClippyMode::Off,
        default_missing_value = "on",
        num_args = 0..=1
    )]
    clippy: ScanClippyMode,
    #[command(flatten)]
    slm: ScanSlmFlags,
    #[command(flatten)]
    slm_opts: ScanSlmOpts,
}

#[derive(Serialize)]
struct ScanSlmFinding {
    rule_id: String,
    file: String,
    line: usize,
    severity: String,
    verdict: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    confidence: Option<f64>,
    rationale: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<String>,
}

#[derive(Serialize)]
struct ScanSlmReport {
    status: String,
    candidates_evaluated: usize,
    escalated_count: usize,
    cross_file_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    cross_file_summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    findings: Vec<ScanSlmFinding>,
}

#[derive(Serialize)]
struct ScanJsonReport {
    status: &'static str,
    root: String,
    scope: &'static str,
    boundary_errors: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    boundary_skipped: Vec<String>,
    boundary: Vec<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit: Option<AuditReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clippy: Option<String>,
    clippy_errors: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    slm: Option<ScanSlmReport>,
}

pub(super) fn run_scan(
    paths: &WorkspacePaths,
    args: &ScanArgs,
    offline: bool,
) -> Result<ScanOutput, String> {
    let git_mode = args.git.into();
    let net_mode = network_mode(offline);
    let ctx = vcs::build_workspace_context(paths, git_mode, net_mode)
        .map_err(|err| format!("error: {err}"))?;

    // Match BoundaryArgs/AuditArgs precedence: explicit `--diff` wins over env default.
    let scope_mode = if args.diff {
        BoundaryMode::Diff
    } else {
        BoundaryMode::Full
    };
    let (boundary, boundary_skipped) =
        if matches!(args.checks, ScanChecks::All | ScanChecks::Boundary) {
            run_scan_boundary(paths, scope_mode, &ctx, git_mode, net_mode)
                .map_err(|err| format!("error: {err}"))?
        } else {
            (Vec::new(), Vec::new())
        };
    let audit = if matches!(args.checks, ScanChecks::All | ScanChecks::Audit) {
        Some(
            run_scan_audit(&ScanAuditInput {
                paths,
                mode: scope_mode,
                scip_mode: args.scip.into(),
                ctx: &ctx,
                git_mode,
                net_mode,
            })
            .map_err(|err| format!("error: {err}"))?,
        )
    } else {
        None
    };

    let (clippy, clippy_errors) = if args.clippy == ScanClippyMode::On {
        run_scan_clippy(paths, scope_mode, &ctx, offline)?
    } else {
        (None, 0)
    };

    let (slm, slm_exit_override) = if args.slm.with_local_slm || args.slm.require_slm {
        run_scan_slm(paths, args, scope_mode, &ctx)?
    } else {
        (None, None)
    };

    let boundary_errors = boundary.len();
    let hard_failed = boundary_errors > 0 || clippy_errors > 0;
    let has_audit_issues = audit.as_ref().is_some_and(|rep| rep.status == "issues");
    let has_slm_issues = slm.as_ref().is_some_and(|s| {
        s.escalated_count > 0 || s.cross_file_count > 0 || s.status == "UNREACHABLE"
    });
    let report = ScanJsonReport {
        status: if hard_failed || has_audit_issues || has_slm_issues {
            "issues"
        } else {
            "ok"
        },
        root: paths.root.display().to_string(),
        scope: if scope_mode == BoundaryMode::Diff {
            "diff"
        } else {
            "full"
        },
        boundary_errors,
        boundary_skipped,
        boundary,
        audit,
        clippy,
        clippy_errors,
        slm,
    };

    let stdout = match args.format {
        ScanFormat::Json => {
            let mut line = serde_json::to_string(&report).map_err(|err| format!("error: {err}"))?;
            line.push('\n');
            line
        }
        ScanFormat::Text => render_text_report(&report).map_err(|err| format!("error: {err}"))?,
    };

    Ok(ScanOutput {
        exit_code: slm_exit_override.unwrap_or_else(|| u8::from(hard_failed)),
        stdout,
    })
}

fn run_scan_boundary(
    paths: &WorkspacePaths,
    mode: BoundaryMode,
    ctx: &vcs::WorkspaceContext,
    git_mode: crate::vcs::GitMode,
    net_mode: crate::policy::NetworkMode,
) -> Result<(Vec<Diagnostic>, Vec<String>), boundary::BoundaryError> {
    let b_opts = BoundaryOptions {
        mode,
        max_issues: usize::MAX,
        scope: ScopeEnforce::Off,
        lock_tests: false,
        config_lock: ConfigLockRequest::Unlock,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: net_mode,
        git_mode,
        agent_env: AgentEnv::new(false),
    };
    let res = boundary::run_standalone_boundary_with_ctx(
        paths,
        &b_opts,
        BoundaryBaselineAction::Apply,
        ctx,
    )?;
    Ok((res.violations, res.skipped_tools))
}

struct ScanAuditInput<'a> {
    paths: &'a WorkspacePaths,
    mode: BoundaryMode,
    scip_mode: crate::scip::ScipMode,
    ctx: &'a vcs::WorkspaceContext,
    git_mode: crate::vcs::GitMode,
    net_mode: crate::policy::NetworkMode,
}

fn run_scan_audit(input: &ScanAuditInput<'_>) -> Result<AuditReport, audit::AuditError> {
    let a_opts = AuditOptions {
        scope_mode: if input.mode == BoundaryMode::Diff {
            AuditScopeMode::TouchedOnly
        } else {
            AuditScopeMode::FullRepo
        },
        top: 20,
        max_hygiene: 50,
        scip_mode: input.scip_mode,
        baseline_mode: if input.paths.baseline.is_file() {
            AuditBaselineMode::Diff
        } else {
            AuditBaselineMode::None
        },
        git_mode: input.git_mode,
        network: input.net_mode,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(false),
        ..AuditOptions::default()
    };
    let res = audit::run_audit_with_ctx(input.paths, &a_opts, input.ctx)?;
    Ok(res.report)
}

fn run_scan_clippy(
    paths: &WorkspacePaths,
    mode: BoundaryMode,
    ctx: &vcs::WorkspaceContext,
    offline: bool,
) -> Result<(Option<String>, usize), String> {
    let mut cmd_args = vec!["clippy".to_owned(), "--all-targets".to_owned()];
    if mode == BoundaryMode::Diff {
        let dirty_files = ctx
            .vcs
            .dirty_files(paths)
            .map_err(|err| format!("error: {err}"))?;
        let dirty_pkgs =
            vcs::dirty_packages_and_rdeps_with_metadata(paths, &ctx.metadata, &dirty_files)
                .map_err(|err| format!("error: {err}"))?;
        if dirty_pkgs.dirty_pkgs.is_empty() {
            cmd_args.push("--workspace".to_owned());
        } else {
            for pkg in &dirty_pkgs.dirty_pkgs {
                cmd_args.push("-p".to_owned());
                cmd_args.push(pkg.clone());
            }
        }
    } else {
        cmd_args.push("--workspace".to_owned());
    }
    cmd_args.push("--message-format=json".to_owned());
    if offline {
        cmd_args.push("--offline".to_owned());
        cmd_args.push("--locked".to_owned());
    }
    cmd_args.extend(
        [
            "--",
            "-D",
            "clippy::string_slice",
            "-D",
            "clippy::indexing_slicing",
            "-D",
            "clippy::let_underscore_must_use",
            "-D",
            "clippy::let_underscore_drop",
            "-D",
            "unused_must_use",
            "-W",
            "clippy::wildcard_enum_match_arm",
        ]
        .map(str::to_owned),
    );
    let out = std::process::Command::new("cargo")
        .args(&cmd_args)
        .current_dir(&paths.root)
        .output()
        .map_err(|err| format!("error: failed to spawn cargo clippy: {err}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let compressed = crate::compressor::compress_cargo_json(&stdout, 40);
    let err_count = if out.status.success() && !compressed.has_errors {
        0
    } else {
        compressed.total_entries.max(1)
    };
    let text = if err_count == 0 {
        None
    } else {
        Some(compressed.rendered)
    };
    Ok((text, err_count))
}

fn render_text_report(report: &ScanJsonReport) -> Result<String, std::fmt::Error> {
    let (coh_n, shot_n, hyg_n, hyg_total, sig_n, unsafe_n) =
        report.audit.as_ref().map_or((0, 0, 0, None, 0, 0), |a| {
            (
                a.cohesion.len(),
                a.shotgun.len(),
                a.hygiene.len(),
                a.hygiene_total,
                a.signals.as_ref().map_or(0, Vec::len),
                a.unsafe_count.unwrap_or(0),
            )
        });
    let hyg_label = hyg_total.map_or_else(|| hyg_n.to_string(), |tot| format!("{hyg_n}/{tot}"));

    let mut out = String::new();
    writeln!(
        out,
        "archgate scan: status={} root={} scope={} boundary={} cohesion={} shotgun={} hygiene={} signals={} unsafe={}{}",
        report.status,
        report.root,
        report.scope,
        report.boundary_errors,
        coh_n,
        shot_n,
        hyg_label,
        sig_n,
        unsafe_n,
        report
            .slm
            .as_ref()
            .map_or_else(String::new, |s| format!(" slm={}", s.status)),
    )?;

    if !report.boundary.is_empty() {
        writeln!(out, "[boundary]")?;
        for d in &report.boundary {
            writeln!(
                out,
                "  - [{}] {}:{} - {}",
                d.rule_id, d.file, d.line, d.message
            )?;
        }
    }

    if let Some(audit) = &report.audit {
        render_audit_sections(&mut out, audit)?;
    }

    if !report.boundary_skipped.is_empty() {
        writeln!(out, "[skipped]")?;
        for item in &report.boundary_skipped {
            writeln!(out, "  - {item}")?;
        }
    }
    if let Some(clippy_out) = &report.clippy {
        writeln!(out, "[clippy]")?;
        for line in clippy_out.lines() {
            writeln!(out, "  {line}")?;
        }
    }
    if let Some(slm) = &report.slm {
        render_slm_section(&mut out, slm)?;
    }

    Ok(out)
}

fn empty_scan_slm_report(status: &str) -> ScanSlmReport {
    ScanSlmReport {
        status: status.to_owned(),
        candidates_evaluated: 0,
        escalated_count: 0,
        cross_file_count: 0,
        cross_file_summary: None,
        error: None,
        findings: Vec::new(),
    }
}

fn collect_scan_slm_candidates(
    paths: &WorkspacePaths,
    cfg: &crate::policy::RattleGateConfig,
    scope_mode: BoundaryMode,
    ctx: &vcs::WorkspaceContext,
    base_ref: &str,
    dirty: Option<&BTreeSet<String>>,
) -> Result<
    (
        Vec<crate::graph::slice_facts::SlmSliceCandidate>,
        Option<graph::WorkspaceGraph>,
    ),
    String,
> {
    let rs_targets: BTreeSet<String> = dirty.map_or_else(BTreeSet::new, |files| {
        files
            .iter()
            .filter(|f| {
                std::path::Path::new(f.as_str())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            })
            .cloned()
            .collect()
    });
    if scope_mode != BoundaryMode::Full && rs_targets.is_empty() {
        return Ok((Vec::new(), None));
    }
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let pkg_map = boundary::resolve_file_packages(&paths.root, &ctx.metadata, &graph);
    let targets = if scope_mode == BoundaryMode::Full {
        graph
            .files
            .iter()
            .filter(|(_, a)| a.role == FileRole::Prod)
            .map(|(k, _)| k.clone())
            .collect()
    } else {
        rs_targets
    };
    let diff_lines_by_file = if scope_mode == BoundaryMode::Diff {
        ctx.vcs
            .changed_lines_by_file_since(paths, base_ref, &targets)
            .map_err(|err| format!("error: {err}"))?
    } else {
        BTreeMap::new()
    };
    let bundle = collect_slm_candidates_and_context_with_vcs(
        &PacketCollectInput {
            paths,
            cfg,
            graph: &graph,
            pkg_map: &pkg_map,
            target_files: &targets,
            diff_lines_by_file: &diff_lines_by_file,
            scip_lookup: None,
        },
        Some(&ctx.vcs),
        base_ref,
    );
    let scout_fns: BTreeSet<(String, String)> = bundle
        .diff_scout_candidates
        .iter()
        .map(|c| {
            (
                c.code_slice.file.clone(),
                c.static_facts.enclosing_fn.clone(),
            )
        })
        .collect();
    let mut combined = Vec::new();
    let mut rest = Vec::new();
    for c in bundle
        .candidates
        .into_iter()
        .filter(|c| scope_mode != BoundaryMode::Diff || c.in_diff)
    {
        if c.task_kind == crate::graph::slice_facts::SlmTaskKind::UnsafeSafetyCommentAlignment {
            combined.push(c);
        } else if !(c.task_kind == crate::graph::slice_facts::SlmTaskKind::SemanticHollowStub
            && scout_fns.contains(&(
                c.code_slice.file.clone(),
                c.static_facts.enclosing_fn.clone(),
            )))
        {
            rest.push(c);
        }
    }
    combined.extend(bundle.diff_scout_candidates);
    combined.extend(rest);
    let max_total = cfg.slm_sidecar().max_diff_scout_slices;
    Ok((combined.into_iter().take(max_total).collect(), Some(graph)))
}

fn run_scan_slm(
    paths: &WorkspacePaths,
    args: &ScanArgs,
    scope_mode: BoundaryMode,
    ctx: &vcs::WorkspaceContext,
) -> Result<(Option<ScanSlmReport>, Option<u8>), String> {
    let pkgs = summarize_packages(&ctx.metadata);
    let mut cfg = load_rattle_config(&paths.root, None, &pkgs).unwrap_or_default();
    let base_ref = cfg.workspace().base_ref.clone();
    {
        let slm_cfg = cfg.slm_sidecar_mut();
        let total_budget = args.slm_opts.max_slm_slices.clamp(1, 64);
        slm_cfg.max_diff_scout_slices = total_budget;
        slm_cfg.max_slices_per_audit = total_budget;
        slm_cfg.max_test_scout_slices = (total_budget / 3).min(2);
        slm_cfg.max_linked_context_lines = slm_cfg.max_linked_context_lines.max(280);
        slm_cfg.max_input_tokens = slm_cfg.max_input_tokens.max(10_240);
        if let Ok(ep) = std::env::var("ARCHGATE_SLM_ENDPOINT")
            && !ep.trim().is_empty()
        {
            ep.trim().clone_into(&mut slm_cfg.endpoint);
        }
    }

    let dirty = if scope_mode == BoundaryMode::Diff {
        let files = ctx
            .vcs
            .dirty_files(paths)
            .map_err(|err| format!("error: {err}"))?;
        if !files
            .iter()
            .any(|f| crate::audit::rattle_pipeline::is_rust_or_manifest_path(f))
        {
            return Ok((
                Some(empty_scan_slm_report("PASSED (0 diff candidates)")),
                None,
            ));
        }
        Some(files)
    } else {
        None
    };

    let (combined, graph_opt) =
        collect_scan_slm_candidates(paths, &cfg, scope_mode, ctx, &base_ref, dirty.as_ref())?;
    let mut diff_packet = if scope_mode == BoundaryMode::Diff {
        build_cross_file_diff_packet(paths, &ctx.vcs, &base_ref, Vec::new(), 28_000)
    } else {
        None
    };
    if let (Some(pkt), Some(g)) = (diff_packet.as_mut(), graph_opt.as_ref()) {
        crate::audit::rattle_pipeline::attach_cross_file_obligations(paths, g, pkt);
    }
    if combined.is_empty() && diff_packet.is_none() {
        return Ok((
            Some(empty_scan_slm_report("PASSED (0 diff candidates)")),
            None,
        ));
    }

    let autostart = !args.slm_opts.no_autostart_slm;
    match slm_sidecar::triage_and_audit_diff(
        &paths.root,
        cfg.slm_sidecar(),
        &combined,
        diff_packet.as_ref(),
        autostart,
        None,
    ) {
        Ok((records, cross)) => Ok((Some(build_slm_report(&records, cross.as_ref())), None)),
        Err(err) if args.slm.require_slm => {
            let mut rep = empty_scan_slm_report("UNREACHABLE");
            rep.candidates_evaluated = combined.len();
            rep.error = Some(err.to_string());
            Ok((Some(rep), Some(RattleExitCode::SlmUnreachable.code())))
        }
        Err(err) => {
            let mut rep = empty_scan_slm_report("DEGRADED");
            rep.candidates_evaluated = combined.len();
            rep.error = Some(err.to_string());
            Ok((Some(rep), None))
        }
    }
}

fn build_slm_report(
    records: &[SlmTriageRecord],
    cross: Option<&CrossFileAuditResult>,
) -> ScanSlmReport {
    let mut findings = Vec::new();
    let mut escalated_count = 0usize;
    for rec in records.iter().filter(|r| r.escalated) {
        escalated_count += 1;
        let severity = if rec.response.verdict == SlmVerdict::Violation {
            "MAJOR"
        } else {
            "MINOR"
        };
        findings.push(ScanSlmFinding {
            rule_id: rec.candidate.candidate_rule_id.clone(),
            file: rec.candidate.code_slice.file.clone(),
            line: rec.candidate.target_line,
            severity: severity.to_owned(),
            verdict: rec.response.verdict.as_str().to_owned(),
            confidence: Some(rec.response.confidence),
            rationale: rec.response.rationale.clone(),
            fix: None,
        });
    }
    let mut cross_file_count = 0usize;
    let cross_file_summary = cross.map(|c| {
        for f in &c.findings {
            cross_file_count += 1;
            findings.push(ScanSlmFinding {
                rule_id: c.rule_id.clone(),
                file: f.file.clone(),
                line: f.line,
                severity: f.severity.clone(),
                verdict: "VIOLATION".to_owned(),
                confidence: None,
                rationale: format!("[{}] {}", f.bug_class, f.rationale),
                fix: Some(f.fix.clone()),
            });
        }
        c.summary.clone()
    });
    let status = if escalated_count > 0 || cross_file_count > 0 {
        "ESCALATED"
    } else {
        "PASSED"
    };
    ScanSlmReport {
        status: status.to_owned(),
        candidates_evaluated: records.len(),
        escalated_count,
        cross_file_count,
        cross_file_summary,
        error: None,
        findings,
    }
}

fn render_slm_section(out: &mut String, slm: &ScanSlmReport) -> Result<(), std::fmt::Error> {
    writeln!(out, "[slm]")?;
    if let Some(err) = &slm.error {
        writeln!(out, "  - status={} error={err}", slm.status)?;
        return Ok(());
    }
    writeln!(
        out,
        "  - status={} evaluated={} escalated={} cross_file={}",
        slm.status, slm.candidates_evaluated, slm.escalated_count, slm.cross_file_count
    )?;
    if let Some(summary) = &slm.cross_file_summary
        && !summary.trim().is_empty()
    {
        writeln!(out, "  - summary: {summary}")?;
    }
    for f in &slm.findings {
        let conf = f
            .confidence
            .map_or_else(String::new, |c| format!(" conf={c:.2}"));
        let fix_sfx = f
            .fix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map_or_else(String::new, |s| format!(" | fix: {s}"));
        writeln!(
            out,
            "  - [{}][{}] {}:{} ({}{conf}) - {}{fix_sfx}",
            f.severity, f.rule_id, f.file, f.line, f.verdict, f.rationale
        )?;
    }
    Ok(())
}

fn severity_tag(severity: crate::policy::Severity) -> &'static str {
    match severity {
        crate::policy::Severity::Error => "ERR",
        crate::policy::Severity::Warning => "WARN",
        crate::policy::Severity::Info => "INFO",
    }
}

fn render_audit_sections(out: &mut String, audit: &AuditReport) -> Result<(), std::fmt::Error> {
    if !audit.cohesion.is_empty() {
        writeln!(out, "[cohesion]")?;
        for f in &audit.cohesion {
            writeln!(out, "  - [{}] {}", f.rule_id(), f.primary_file())?;
        }
    }
    if !audit.shotgun.is_empty() {
        writeln!(out, "[shotgun]")?;
        for f in &audit.shotgun {
            writeln!(
                out,
                "  - [{}][{}] {} (score={:.1}, co_changes={})",
                severity_tag(f.severity),
                f.rule_id,
                f.files.join(", "),
                f.score,
                f.co_change_count
            )?;
        }
    }
    if !audit.hygiene.is_empty() {
        writeln!(out, "[hygiene]")?;
        for f in &audit.hygiene {
            writeln!(
                out,
                "  - [{}] {}:{} ({}) - {}",
                f.kind, f.file, f.line, f.symbol, f.message
            )?;
        }
    }
    if let Some(signals) = &audit.signals
        && !signals.is_empty()
    {
        writeln!(out, "[signals]")?;
        for f in signals {
            writeln!(
                out,
                "  - [{}][{}] {}:{} ({}) - {}",
                severity_tag(f.severity),
                f.rule_id,
                f.file,
                f.line,
                f.detail,
                f.message
            )?;
        }
    }
    if !audit.skipped.is_empty() {
        writeln!(out, "[audit_skipped]")?;
        for item in &audit.skipped {
            writeln!(out, "  - {item}")?;
        }
    }
    Ok(())
}
