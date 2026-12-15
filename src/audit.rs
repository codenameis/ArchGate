mod baseline;
mod hygiene;
mod shotgun;
mod signals;

use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::cohesion::{self, CohesionFinding};
use crate::git_history::{self, GitHistoryError, GitHistoryOptions};
use crate::graph::{self, GraphError, WorkspaceGraph};
use crate::policy::{self, PolicyError, PolicyMode};
use crate::scip::{
    self, ScipError, ScipIndex, ScipMode, ScipNetworkMode, ScipRunOptions, ScipStatus,
    ScipToolStrictness,
};
use crate::vcs::{self, GitMode, VcsError};
use crate::workspace::{AgentEnv, PrivilegedAction, WorkspaceError, WorkspacePaths};

pub use baseline::{BaselineDoc, RatchetSummary};
pub use hygiene::HygieneFinding;
pub use shotgun::{HotFnEntry, ShotgunFinding};
pub use signals::SignalFinding;

#[must_use]
pub const fn zone_name() -> &'static str {
    "L3a_analysis"
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Scip(#[from] ScipError),
    #[error(transparent)]
    GitHistory(#[from] GitHistoryError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("--write-baseline requires --unlock-config and non-agent mode")]
    UnlockConfigRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFormat {
    Agent,
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditScopeMode {
    TouchedOnly,
    FullRepo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditBaselineMode {
    None,
    Write,
    Diff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditNetworkMode {
    Online,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditToolStrictness {
    Lenient,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditOptions {
    pub scope_mode: AuditScopeMode,
    pub top: usize,
    pub max_hygiene: usize,
    pub window_days: u32,
    pub scip_mode: ScipMode,
    pub baseline_mode: AuditBaselineMode,
    pub unlock_config: bool,
    pub strict_tools: AuditToolStrictness,
    pub git_mode: GitMode,
    pub network: AuditNetworkMode,
    pub format: AuditFormat,
    pub agent_env: AgentEnv,
    pub now_unix_secs: Option<i64>,
}

impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            scope_mode: AuditScopeMode::TouchedOnly,
            top: 5,
            max_hygiene: 10,
            window_days: 90,
            scip_mode: ScipMode::Auto,
            baseline_mode: AuditBaselineMode::None,
            unlock_config: false,
            strict_tools: AuditToolStrictness::Lenient,
            git_mode: GitMode::Auto,
            network: AuditNetworkMode::Offline,
            format: AuditFormat::Agent,
            agent_env: AgentEnv::from_process_env(),
            now_unix_secs: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuditReport {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub touched: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_mode: Option<PolicyMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git_mode: Option<String>,
    pub scip: String,
    pub skipped: Vec<String>,
    pub cohesion: Vec<CohesionFinding>,
    pub shotgun: Vec<ShotgunFinding>,
    pub hygiene: Vec<HygieneFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signals: Option<Vec<SignalFinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratchet: Option<RatchetSummary>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditResult {
    pub exit_code: u8,
    pub output: String,
    pub report: AuditReport,
}

enum AuditContext {
    ZeroTouched(Box<AuditResult>),
    Ready {
        graph: WorkspaceGraph,
        dirty_prod: Option<BTreeSet<String>>,
    },
}

fn prepare_audit_context(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
) -> Result<AuditContext, AuditError> {
    if opts.baseline_mode == AuditBaselineMode::Write {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::WriteBaseline)?;
        if !opts.unlock_config {
            return Err(AuditError::UnlockConfigRequired);
        }
    }

    let graph = graph::analyze_workspace(paths)?;
    if opts.scope_mode == AuditScopeMode::TouchedOnly {
        let dirty = vcs::probe_vcs(paths, opts.git_mode)?.dirty_files(paths)?;
        let prod = filter_dirty_prod(&dirty, &graph);
        if prod.is_empty() && opts.baseline_mode != AuditBaselineMode::Write {
            return Ok(AuditContext::ZeroTouched(Box::new(
                build_zero_touched_result(opts.format)?,
            )));
        }
        Ok(AuditContext::Ready {
            graph,
            dirty_prod: Some(prod),
        })
    } else {
        Ok(AuditContext::Ready {
            graph,
            dirty_prod: None,
        })
    }
}

pub fn run_audit(paths: &WorkspacePaths, opts: &AuditOptions) -> Result<AuditResult, AuditError> {
    let (graph, dirty_prod) = match prepare_audit_context(paths, opts)? {
        AuditContext::ZeroTouched(early) => return Ok(*early),
        AuditContext::Ready { graph, dirty_prod } => (graph, dirty_prod),
    };

    let scip_status = scip::run_rust_analyzer_scip(
        paths,
        &ScipRunOptions {
            mode: opts.scip_mode,
            strict_tools: match opts.strict_tools {
                AuditToolStrictness::Lenient => ScipToolStrictness::Lenient,
                AuditToolStrictness::Strict => ScipToolStrictness::Strict,
            },
            network: match opts.network {
                AuditNetworkMode::Online => ScipNetworkMode::Online,
                AuditNetworkMode::Offline => ScipNetworkMode::Offline,
            },
        },
    )?;

    let scip_exec = match &scip_status {
        ScipStatus::Loaded(idx) => AuditScipExec {
            index: Some(idx),
            label: "loaded",
            skipped: Vec::new(),
        },
        ScipStatus::SkippedNoScip { .. } => AuditScipExec {
            index: None,
            label: "skipped_no_scip",
            skipped: if opts.scip_mode == ScipMode::Off {
                Vec::new()
            } else {
                vec!["rust-analyzer".to_owned()]
            },
        },
    };
    execute_audit_core(paths, opts, &graph, dirty_prod.as_ref(), scip_exec)
}

pub fn run_audit_with_scip(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    injected_scip: Option<&ScipIndex>,
) -> Result<AuditResult, AuditError> {
    let (graph, dirty_prod) = match prepare_audit_context(paths, opts)? {
        AuditContext::ZeroTouched(early) => return Ok(*early),
        AuditContext::Ready { graph, dirty_prod } => (graph, dirty_prod),
    };

    let scip_exec = AuditScipExec {
        index: injected_scip,
        label: if injected_scip.is_some() {
            "loaded"
        } else {
            "skipped_no_scip"
        },
        skipped: Vec::new(),
    };
    execute_audit_core(paths, opts, &graph, dirty_prod.as_ref(), scip_exec)
}

struct AuditScipExec<'a> {
    index: Option<&'a ScipIndex>,
    label: &'a str,
    skipped: Vec<String>,
}

fn execute_audit_core(
    paths: &WorkspacePaths,
    opts: &AuditOptions,
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
    scip_exec: AuditScipExec<'_>,
) -> Result<AuditResult, AuditError> {
    let policy_mode = baseline::resolve_policy_mode(paths)?;
    let cohesion_rep = cohesion::analyze_cohesion(&paths.root, graph, scip_exec.index, scope_files);
    let coh003_pairs = baseline::extract_coh003_pairs(&cohesion_rep.findings);

    let hist_opts = GitHistoryOptions {
        window_days: opts.window_days,
        git_mode: opts.git_mode,
        ..GitHistoryOptions::default()
    };
    let history = git_history::collect_git_history(paths, &hist_opts)?;
    let mut shotgun = shotgun::analyze_shotgun(paths, graph, &history, &coh003_pairs);

    let now_secs = opts.now_unix_secs.unwrap_or_else(current_unix_seconds);
    let mut hygiene = hygiene::analyze_hygiene(&hygiene::HygieneInput {
        paths,
        graph,
        visibility_leaks: &cohesion_rep.visibility_leaks,
        scope_files,
        now_unix_secs: now_secs,
        git_mode: opts.git_mode,
    })?;

    let mut signals = signals::analyze_signals(&paths.root, graph, scope_files);
    let mut cohesion = cohesion_rep.findings;
    let ratchet = match opts.baseline_mode {
        AuditBaselineMode::Write => {
            baseline::write_baseline(paths, &cohesion, &shotgun, &hygiene, &signals)?;
            None
        }
        AuditBaselineMode::Diff => Some(baseline::apply_baseline_diff(
            paths,
            &mut cohesion,
            &mut shotgun,
            &mut hygiene,
            &mut signals,
        )?),
        AuditBaselineMode::None => None,
    };

    let has_blocking_issues = !(cohesion.is_empty()
        && shotgun.is_empty()
        && hygiene.iter().all(|h| h.kind == "file_bloat"));
    let has_any_findings = has_blocking_issues || !hygiene.is_empty() || !signals.is_empty();

    shotgun.truncate(opts.top);
    hygiene.truncate(opts.max_hygiene);
    shotgun::attach_hot_fns(paths, &mut shotgun, &hist_opts)?;
    let report = AuditReport {
        status: if has_any_findings { "issues" } else { "ok" }.to_owned(),
        touched: None,
        policy_mode: Some(policy_mode),
        git_mode: Some(git_mode_label(history.status).to_owned()),
        scip: scip_exec.label.to_owned(),
        skipped: scip_exec.skipped,
        cohesion,
        shotgun,
        hygiene,
        signals: Some(signals),
        ratchet,
    };

    let exit_code = u8::from(has_blocking_issues);
    let output = format_audit_output(&report, opts.format)?;
    Ok(AuditResult {
        exit_code,
        output,
        report,
    })
}

fn build_zero_touched_result(format: AuditFormat) -> Result<AuditResult, AuditError> {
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
        signals: None,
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
            "status={} scip={} cohesion={} shotgun={} hygiene={} signals={}\n",
            report.status,
            report.scip,
            report.cohesion.len(),
            report.shotgun.len(),
            report.hygiene.len(),
            report.signals.as_ref().map_or(0, Vec::len),
        )),
    }
}

fn filter_dirty_prod(dirty: &BTreeSet<String>, graph: &WorkspaceGraph) -> BTreeSet<String> {
    dirty
        .iter()
        .filter(|rel| {
            graph
                .files
                .get(*rel)
                .is_some_and(|f| f.role == policy::FileRole::Prod)
        })
        .cloned()
        .collect()
}

const fn git_mode_label(status: git_history::GitHistoryStatus) -> &'static str {
    match status {
        git_history::GitHistoryStatus::Available => "git",
        git_history::GitHistoryStatus::NoGit => "nogit",
        git_history::GitHistoryStatus::UnbornHead => "unborn",
        git_history::GitHistoryStatus::Disabled => "off",
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{AuditOptions, AuditScopeMode, run_audit};
    use crate::vcs::GitMode;
    use crate::workspace::{AgentEnv, WorkspacePaths};
    use tempfile::TempDir;

    #[test]
    fn touched_only_with_zero_dirty_prod_files_short_circuits_cleanly() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"clean_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        crate::vcs::save_nogit_snapshot(&paths).unwrap();
        let res = run_audit(
            &paths,
            &AuditOptions {
                scope_mode: AuditScopeMode::TouchedOnly,
                git_mode: GitMode::Off,
                agent_env: AgentEnv::new(true),
                ..AuditOptions::default()
            },
        )
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(
            res.output,
            "{\"status\":\"ok\",\"touched\":0,\"scip\":\"skipped_no_changes\",\"skipped\":[],\"cohesion\":[],\"shotgun\":[],\"hygiene\":[]}\n"
        );
    }
}
