use std::fmt::Write as _;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use serde::Serialize;

use crate::audit::{
    self, AuditBaselineMode, AuditFormat, AuditOptions, AuditReport, AuditScopeMode,
};
use crate::boundary::{
    self, BoundaryBaselineAction, BoundaryMode, BoundaryOptions, ConfigLockRequest, ScopeEnforce,
    SnapshotAction, ToolStrictness,
};
use crate::policy::Diagnostic;
use crate::vcs;
use crate::workspace::{AgentEnv, WorkspacePaths};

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

    let boundary_errors = boundary.len();
    let hard_failed = boundary_errors > 0 || clippy_errors > 0;
    let has_audit_issues = audit.as_ref().is_some_and(|rep| rep.status == "issues");
    let report = ScanJsonReport {
        status: if hard_failed || has_audit_issues {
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
        exit_code: u8::from(hard_failed),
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
        "archgate scan: status={} root={} scope={} boundary={} cohesion={} shotgun={} hygiene={} signals={} unsafe={}",
        report.status,
        report.root,
        report.scope,
        report.boundary_errors,
        coh_n,
        shot_n,
        hyg_label,
        sig_n,
        unsafe_n,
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

    Ok(out)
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
