mod render;
mod summary;

pub use summary::EnumBranchingSummary;

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::audit::frontier_packet::{ApprovedGovernanceNote, ArchitectureWarning};
use crate::audit::rattle_pipeline::{
    RattleScopeMode, SlmRunPolicy, Tier2RunInput, run_mermaid_diff_checks, run_tier2_static,
};
use crate::audit::{
    AuditBaselineMode, AuditFormat, AuditOptions, AuditReport, AuditScopeMode, run_audit_with_ctx,
};
use crate::boundary::{
    self, BoundaryBaselineAction, BoundaryMode, BoundaryOptions, ConfigLockRequest, ScopeEnforce,
    SnapshotAction,
};
use crate::compressor::clippy_force;
use crate::graph::{self, WorkspaceGraph};
use crate::policy::{
    Diagnostic, NetworkMode, RattleDiagnostic, RattleExitCode, RattleGateConfig, ToolStrictness,
    load_rattle_config,
};
use crate::scip::{ScipMode, ScipRunOptions, ScipStatus, ScipSymbolLookup, run_rust_analyzer_scip};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{AgentEnv, WorkspacePaths, summarize_packages};

const DEFAULT_MAX_SLM_SLICES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Markdown,
    Json,
    Text,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClippyRunMode {
    Off,
    On,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFailMode {
    ReportOnly,
    FailOnIssues,
}

#[derive(Debug, Clone)]
pub struct StandaloneReportOptions {
    git_mode: GitMode,
    scip_mode: ScipMode,
    network: NetworkMode,
    clippy_mode: ClippyRunMode,
    slm_policy: SlmRunPolicy,
    max_slm_slices: usize,
    format: ReportFormat,
    fail_mode: ReportFailMode,
}

impl StandaloneReportOptions {
    #[must_use]
    pub const fn with_git_mode(mut self, git_mode: GitMode) -> Self {
        self.git_mode = git_mode;
        self
    }

    #[must_use]
    pub const fn with_scip_mode(mut self, scip_mode: ScipMode) -> Self {
        self.scip_mode = scip_mode;
        self
    }

    #[must_use]
    pub const fn with_network(mut self, network: NetworkMode) -> Self {
        self.network = network;
        self
    }

    #[must_use]
    pub const fn with_clippy_mode(mut self, clippy_mode: ClippyRunMode) -> Self {
        self.clippy_mode = clippy_mode;
        self
    }

    #[must_use]
    pub const fn with_slm_policy(mut self, slm_policy: SlmRunPolicy) -> Self {
        self.slm_policy = slm_policy;
        self
    }

    #[must_use]
    pub const fn with_max_slm_slices(mut self, max_slm_slices: usize) -> Self {
        self.max_slm_slices = max_slm_slices;
        self
    }

    #[must_use]
    pub const fn with_format(mut self, format: ReportFormat) -> Self {
        self.format = format;
        self
    }

    #[must_use]
    pub const fn with_fail_mode(mut self, fail_mode: ReportFailMode) -> Self {
        self.fail_mode = fail_mode;
        self
    }
}

impl Default for StandaloneReportOptions {
    fn default() -> Self {
        Self {
            git_mode: GitMode::Auto,
            scip_mode: ScipMode::Off,
            network: NetworkMode::Offline,
            clippy_mode: ClippyRunMode::Off,
            slm_policy: SlmRunPolicy::Disabled,
            max_slm_slices: DEFAULT_MAX_SLM_SLICES,
            format: ReportFormat::Markdown,
            fail_mode: ReportFailMode::ReportOnly,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportSummary {
    pub total_issues: usize,
    pub blocking_or_arch: usize,
    #[serde(default)]
    pub arch_warnings: usize,
    pub rattle_diagnostics: usize,
    pub cohesion_findings: usize,
    pub shotgun_findings: usize,
    pub hygiene_findings: usize,
    pub signal_findings: usize,
    pub slm_escalated: usize,
    pub slm_total_checked: usize,
    pub packages_count: usize,
    pub files_scanned: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SlmFindingSummary {
    pub request_id: String,
    pub task_kind: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub target_line: usize,
    pub verdict: String,
    pub confidence: f64,
    pub escalated: bool,
    pub cited_lines: Vec<usize>,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileIssueSummary {
    pub file: String,
    pub count: usize,
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StandaloneReport {
    pub root: String,
    pub mode: String,
    pub read_only: bool,
    pub config_source: String,
    pub clippy_status: String,
    pub scip_status: String,
    pub slm_status: String,
    pub mermaid_specs_checked: Vec<String>,
    pub summary: ReportSummary,
    pub boundary_violations: Vec<Diagnostic>,
    #[serde(default)]
    pub architecture_warnings: Vec<ArchitectureWarning>,
    #[serde(default)]
    pub approved_governance: Vec<ApprovedGovernanceNote>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enum_branching_hotspots: Vec<EnumBranchingSummary>,
    pub rattle_diagnostics: Vec<RattleDiagnostic>,
    pub audit: AuditReport,
    pub slm_findings: Vec<SlmFindingSummary>,
    pub top_files: Vec<FileIssueSummary>,
    pub notes: Vec<String>,
}

pub struct StandaloneReportOutput {
    exit_code: u8,
    rendered: String,
    report: StandaloneReport,
}

impl StandaloneReportOutput {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.exit_code
    }

    #[must_use]
    pub fn rendered(&self) -> &str {
        &self.rendered
    }

    #[must_use]
    pub const fn report(&self) -> &StandaloneReport {
        &self.report
    }
}

struct ReportPassCtx<'a> {
    paths: &'a WorkspacePaths,
    ctx: &'a WorkspaceContext,
    cfg: &'a RattleGateConfig,
    graph: &'a WorkspaceGraph,
    pkg_map: &'a BTreeMap<String, (String, String)>,
    scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
    opts: &'a StandaloneReportOptions,
}

pub fn run_standalone_report(
    paths: &WorkspacePaths,
    opts: &StandaloneReportOptions,
) -> Result<StandaloneReportOutput, String> {
    let ctx = vcs::build_workspace_context(paths, opts.git_mode, opts.network)
        .map_err(|err| format!("error: {err}"))?;
    let summaries = summarize_packages(&ctx.metadata);
    let cfg = load_rattle_config(&paths.root, paths.explicit_config.as_deref(), &summaries)
        .map_err(|err| format!("config error: {err}"))?;
    let config_source = describe_config_source(paths, &cfg);
    let mut notes = Vec::new();

    let mut boundary_res = run_boundary_pass(paths, opts, &ctx)?;
    notes.extend(
        boundary_res
            .skipped_tools
            .iter()
            .map(|t| format!("boundary skipped tool: {t}")),
    );
    let audit_res = run_audit_pass(paths, opts, &ctx)?;
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)
        .map_err(|err| format!("error: {err}"))?;
    let pkg_map = boundary::resolve_file_packages(&paths.root, &ctx.metadata, &graph);
    let (scip_idx, scip_status) = load_optional_scip(paths, opts.scip_mode, opts.network);
    let scip_lookup = scip_idx.as_ref().map(ScipSymbolLookup::new);

    let pass_ctx = ReportPassCtx {
        paths,
        ctx: &ctx,
        cfg: &cfg,
        graph: &graph,
        pkg_map: &pkg_map,
        scip_lookup: scip_lookup.as_ref(),
        opts,
    };
    let (mut rattle_diags, files_scanned, specs_checked, clippy_status) =
        collect_rattle_and_clippy(&pass_ctx, &mut notes);
    rattle_diags.sort_by_key(|d| (d.exit_code, d.file.clone(), d.line, d.rule_id.clone()));

    let gov = summary::collect_report_governance(paths, &cfg, &graph)?;
    summary::merge_unique_violations(&mut boundary_res.violations, gov.expired_waivers);
    let enum_branching_hotspots = summary::collect_enum_branching_hotspots(&rattle_diags);

    let slm_out = summary::run_optional_slm_pass(&pass_ctx, &mut notes);
    drop(scip_lookup);

    let (report_summary, top_files) = summary::summarize_and_rank(&summary::ReportSummaryInput {
        boundary: &boundary_res.violations,
        arch_warnings: &gov.arch_warnings,
        rattle: &rattle_diags,
        audit: &audit_res.report,
        slm: &slm_out.findings,
        packages_count: summaries.len(),
        files_scanned,
    });
    let report = StandaloneReport {
        root: paths.root.display().to_string(),
        mode: "standalone-report-only".to_owned(),
        read_only: true,
        config_source,
        clippy_status,
        scip_status,
        slm_status: slm_out.status,
        mermaid_specs_checked: specs_checked,
        summary: report_summary,
        boundary_violations: boundary_res.violations,
        architecture_warnings: gov.arch_warnings,
        approved_governance: gov.approved_governance,
        enum_branching_hotspots,
        rattle_diagnostics: rattle_diags,
        audit: audit_res.report,
        slm_findings: slm_out.findings,
        top_files,
        notes,
    };
    let rendered = render::render_report(&report, opts.format)?;
    let exit_code = if slm_out.unreachable_required {
        RattleExitCode::SlmUnreachable.code()
    } else {
        u8::from(opts.fail_mode == ReportFailMode::FailOnIssues && report.summary.total_issues > 0)
    };
    Ok(StandaloneReportOutput {
        exit_code,
        rendered,
        report,
    })
}

fn describe_config_source(paths: &WorkspacePaths, cfg: &RattleGateConfig) -> String {
    if let Some(explicit) = &paths.explicit_config {
        return explicit.display().to_string();
    }
    if paths.root.join("rattle-gate.toml").is_file() {
        return "rattle-gate.toml".to_owned();
    }
    if let Some(alias) = cfg.workspace().legacy_alias.as_deref() {
        return alias.to_owned();
    }
    "zero-config (auto-inferred)".to_owned()
}

fn run_boundary_pass(
    paths: &WorkspacePaths,
    opts: &StandaloneReportOptions,
    ctx: &WorkspaceContext,
) -> Result<boundary::BoundaryResult, String> {
    let b_opts = BoundaryOptions {
        mode: BoundaryMode::Full,
        max_issues: usize::MAX,
        scope: ScopeEnforce::Off,
        lock_tests: false,
        config_lock: ConfigLockRequest::Unlock,
        snapshot: SnapshotAction::Keep,
        strict_tools: ToolStrictness::Lenient,
        network: opts.network,
        git_mode: opts.git_mode,
        agent_env: AgentEnv::new(false),
    };
    boundary::run_standalone_boundary_with_ctx(paths, &b_opts, BoundaryBaselineAction::Ignore, ctx)
        .map_err(|err| format!("error: {err}"))
}

fn run_audit_pass(
    paths: &WorkspacePaths,
    opts: &StandaloneReportOptions,
    ctx: &WorkspaceContext,
) -> Result<crate::audit::AuditResult, String> {
    let a_opts = AuditOptions {
        scope_mode: AuditScopeMode::FullRepo,
        top: 20,
        max_hygiene: 100,
        scip_mode: opts.scip_mode,
        baseline_mode: AuditBaselineMode::None,
        git_mode: opts.git_mode,
        network: opts.network,
        format: AuditFormat::Agent,
        agent_env: AgentEnv::new(false),
        ..AuditOptions::default()
    };
    run_audit_with_ctx(paths, &a_opts, ctx).map_err(|err| format!("error: {err}"))
}

fn load_optional_scip(
    paths: &WorkspacePaths,
    mode: ScipMode,
    network: NetworkMode,
) -> (Option<crate::scip::ScipIndex>, String) {
    if mode == ScipMode::Off {
        return (None, "OFF".to_owned());
    }
    let scip_opts = ScipRunOptions {
        mode,
        network,
        strict_tools: ToolStrictness::Lenient,
    };
    match run_rust_analyzer_scip(paths, &scip_opts) {
        Ok(ScipStatus::Loaded(idx)) => (Some(idx), "LOADED".to_owned()),
        Ok(ScipStatus::SkippedNoScip { .. }) => {
            (None, "SKIPPED (rust-analyzer missing)".to_owned())
        }
        Err(err) => (None, format!("DEGRADED ({err})")),
    }
}

fn collect_rattle_and_clippy(
    rc: &ReportPassCtx<'_>,
    notes: &mut Vec<String>,
) -> (Vec<RattleDiagnostic>, usize, Vec<String>, String) {
    let mut diags = boundary::check_rattle_dag_and_sccs(
        &rc.paths.root,
        &rc.ctx.metadata,
        rc.cfg,
        rc.graph,
        None,
    );
    let empty_targets = BTreeSet::new();
    let empty_diffs = BTreeMap::new();
    let (tier2, files_scanned) = run_tier2_static(&Tier2RunInput {
        paths: rc.paths,
        pkg_map: rc.pkg_map,
        cfg: rc.cfg,
        graph: rc.graph,
        scope: RattleScopeMode::Full,
        target_files: &empty_targets,
        diff_lines_by_file: &empty_diffs,
        scip_lookup: rc.scip_lookup,
    });
    diags.extend(tier2);
    let (mmd_diags, specs_checked) =
        run_mermaid_diff_checks(&rc.paths.root, rc.pkg_map, rc.cfg, rc.graph, rc.scip_lookup);
    diags.extend(mmd_diags);
    let clippy_status = match rc.opts.clippy_mode {
        ClippyRunMode::Off => "SKIPPED (pass --with-clippy)".to_owned(),
        ClippyRunMode::On => match clippy_force::run_forced_clippy(
            &rc.paths.root,
            rc.cfg.clippy_force(),
            &[],
            rc.opts.network == NetworkMode::Offline,
        ) {
            Ok(clippy_diags) => {
                let n = clippy_diags.len();
                diags.extend(clippy_diags);
                format!("RAN ({n} diagnostics)")
            }
            Err(err) => {
                notes.push(format!("DEGRADED: clippy failed ({err})"));
                "DEGRADED".to_owned()
            }
        },
    };
    (diags, files_scanned, specs_checked, clippy_status)
}
