mod arch;
mod cycles;
mod layout;
mod scope;

use std::collections::BTreeSet;
use std::io::ErrorKind;

use serde::Serialize;
use thiserror::Error;

use crate::graph::{self, GraphError};
use crate::policy::{self, Diagnostic, PolicyError, Severity};
use crate::vcs::{self, GitMode, VcsError, WorkspaceContext};
use crate::workspace::{
    self, AgentEnv, LockPolicyFlags, PrivilegedAction, WorkspaceError, WorkspacePaths,
};

pub use crate::policy::{NetworkMode, ToolStrictness};
use arch::ArchCheckInput;

#[derive(Debug, Error)]
pub enum BoundaryError {
    #[error("boundary I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("--write-baseline requires --unlock-config and non-agent mode")]
    UnlockConfigRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryBaselineAction {
    Apply,
    Write,
    Ignore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryMode {
    Diff,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeEnforce {
    Off,
    On,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigLockRequest {
    DefaultLocked,
    Lock,
    Unlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotAction {
    Keep,
    Update,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryOptions {
    pub mode: BoundaryMode,
    pub max_issues: usize,
    pub scope: ScopeEnforce,
    pub lock_tests: bool,
    pub config_lock: ConfigLockRequest,
    pub snapshot: SnapshotAction,
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
    pub git_mode: GitMode,
    pub agent_env: AgentEnv,
}

impl Default for BoundaryOptions {
    fn default() -> Self {
        Self {
            mode: BoundaryMode::Diff,
            max_issues: 12,
            scope: ScopeEnforce::Off,
            lock_tests: true,
            config_lock: ConfigLockRequest::DefaultLocked,
            snapshot: SnapshotAction::Keep,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
            git_mode: GitMode::Auto,
            agent_env: AgentEnv::from_process_env(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryResult {
    pub exit_code: u8,
    pub output: String,
    pub violations: Vec<Diagnostic>,
    pub skipped_tools: Vec<String>,
    pub dirty_files: BTreeSet<String>,
    pub receipt_extra_globs: Vec<String>,
}

#[derive(Serialize)]
struct CompactReport<'a> {
    passed: bool,
    total: usize,
    issues: &'a [Diagnostic],
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw: Option<&'static str>,
}

#[derive(Debug)]
pub(crate) struct BoundaryPermit {
    _private: (),
}

pub fn run_boundary(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
) -> Result<BoundaryResult, BoundaryError> {
    run_boundary_with_baseline(paths, opts, BoundaryBaselineAction::Apply)
}

pub fn run_boundary_with_baseline(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
) -> Result<BoundaryResult, BoundaryError> {
    let (permit, ctx) = prepare_boundary_context(paths, opts, baseline_action)?;
    run_boundary_with_ctx(paths, opts, baseline_action, &ctx, &permit)
}

pub(crate) fn prepare_boundary_context(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
) -> Result<(BoundaryPermit, WorkspaceContext), BoundaryError> {
    prepare_boundary_context_with(
        paths,
        opts,
        baseline_action,
        vcs::save_nogit_snapshot,
        vcs::build_workspace_context,
    )
}

fn prepare_boundary_context_with<S, B>(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
    mut save_snapshot: S,
    build_ctx: B,
) -> Result<(BoundaryPermit, WorkspaceContext), BoundaryError>
where
    S: FnMut(&WorkspacePaths) -> Result<(), VcsError>,
    B: FnOnce(&WorkspacePaths, GitMode, NetworkMode) -> Result<WorkspaceContext, VcsError>,
{
    let permit = validate_boundary_privileges(opts, baseline_action)?;
    if opts.snapshot == SnapshotAction::Update {
        save_snapshot(paths)?;
    }
    let ctx = build_ctx(paths, opts.git_mode, opts.network)?;
    Ok((permit, ctx))
}

pub(crate) fn run_boundary_with_ctx(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
    ctx: &WorkspaceContext,
    permit: &BoundaryPermit,
) -> Result<BoundaryResult, BoundaryError> {
    let _ = permit;

    let metadata = &ctx.metadata;
    let pkg_summaries = workspace::summarize_packages(metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;

    let dirty_files = ctx.vcs.dirty_files(paths)?;
    let ast_graph = graph::analyze_workspace_with_metadata(paths, metadata)?;

    let effective_mode = if baseline_action == BoundaryBaselineAction::Write {
        BoundaryMode::Full
    } else {
        opts.mode
    };
    let scope_filter = match effective_mode {
        BoundaryMode::Diff => Some(&dirty_files),
        BoundaryMode::Full => None,
    };

    let mut violations = arch::check_arch_and_ddd(&ArchCheckInput {
        root: &paths.root,
        metadata,
        policy: &policy,
        graph: &ast_graph,
        scope_files: scope_filter,
    });

    let mut skipped_tools = Vec::new();
    violations.extend(cycles::run_cargo_modules_acyclic(
        paths,
        metadata,
        opts.strict_tools,
        opts.network,
        &mut skipped_tools,
    ));

    let requested_locks = LockPolicyFlags {
        lock_tests: opts.lock_tests,
        lock_config: opts.config_lock != ConfigLockRequest::Unlock,
    };
    let effective_locks = opts.agent_env.effective_locks(requested_locks);
    violations.extend(scope::check_scope_and_integrity(
        paths,
        &ctx.vcs,
        &ast_graph,
        &dirty_files,
        effective_locks,
        effective_mode == BoundaryMode::Full,
    )?);

    if opts.scope == ScopeEnforce::On {
        enforce_scope_contract_or_cap(paths, &dirty_files, &mut violations)?;
    }

    violations = apply_boundary_baseline(paths, violations, baseline_action)?;

    let (exit_code, output) = if violations.is_empty() {
        clear_last_fail_log(&paths.last_fail_log)?;
        (0, "OK\n".to_owned())
    } else {
        (
            1,
            write_and_format_failure(paths, opts.max_issues, &violations)?,
        )
    };

    Ok(BoundaryResult {
        exit_code,
        output,
        violations,
        skipped_tools,
        dirty_files,
        receipt_extra_globs: policy.receipt_extra_globs,
    })
}

fn write_and_format_failure(
    paths: &WorkspacePaths,
    max_issues: usize,
    violations: &[Diagnostic],
) -> Result<String, BoundaryError> {
    workspace::write_json_atomic(&paths.last_fail_log, &violations)?;
    let limit = max_issues.min(violations.len());
    let shown = violations.get(..limit).unwrap_or(&[]);
    let truncated = (violations.len() > limit).then_some(violations.len() - limit);
    let raw = truncated.map(|_| ".archgate/last_fail.log");

    let compact = CompactReport {
        passed: false,
        total: violations.len(),
        issues: shown,
        truncated,
        raw,
    };
    let mut output = serde_json::to_string(&compact)?;
    output.push('\n');
    Ok(output)
}

fn enforce_scope_contract_or_cap(
    paths: &WorkspacePaths,
    dirty_files: &BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), BoundaryError> {
    if paths.scope_contract.is_file() {
        let current_head = paths.read_head_oid()?;
        let Ok(raw) = std::fs::read_to_string(&paths.scope_contract) else {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "failed to read scope_contract.json (fail-closed)".to_owned(),
            ));
            return Ok(());
        };
        let Ok(contract) = serde_json::from_str::<policy::ScopeContract>(&raw) else {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "scope_contract.json is corrupt (fail-closed)".to_owned(),
            ));
            return Ok(());
        };
        if contract.head_oid.trim().is_empty() || contract.head_oid != current_head {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                format!(
                    "scope_contract head_oid `{}` does not match current HEAD `{current_head}`",
                    contract.head_oid
                ),
            ));
            return Ok(());
        }
        if contract.allowed_files.iter().any(|p| p.contains('*')) {
            diagnostics.push(scope001_diag(
                ".agents/.state/scope_contract.json",
                "wildcard globs are forbidden in scope_contract allowed_files".to_owned(),
            ));
            return Ok(());
        }
        let allowed: BTreeSet<String> = contract
            .allowed_files
            .iter()
            .map(|p| policy::normalize_contract_entry(p))
            .collect();
        for dirty in dirty_files {
            if !allowed.contains(dirty) {
                diagnostics.push(scope001_diag(
                    dirty,
                    format!("dirty file `{dirty}` is outside scope_contract allowed_files"),
                ));
            }
        }
    } else if dirty_files.len() > 5 {
        diagnostics.push(scope001_diag(
            ".agents/.state/scope_contract.json",
            format!(
                "uncontracted dirty file count {} exceeds 5-file cap",
                dirty_files.len()
            ),
        ));
    }
    Ok(())
}

fn scope001_diag(file: &str, message: String) -> Diagnostic {
    Diagnostic {
        rule_id: "SCOPE-001".to_owned(),
        severity: Severity::Error,
        file: file.to_owned(),
        line: 1,
        message,
        baseline_key: None,
    }
}

fn validate_boundary_privileges(
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
) -> Result<BoundaryPermit, BoundaryError> {
    if baseline_action == BoundaryBaselineAction::Write {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::WriteBaseline)?;
        if opts.config_lock != ConfigLockRequest::Unlock {
            return Err(BoundaryError::UnlockConfigRequired);
        }
    }
    if opts.config_lock == ConfigLockRequest::Unlock {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::UnlockConfig)?;
    }
    if opts.snapshot == SnapshotAction::Update {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::SnapshotUpdate)?;
    }
    Ok(BoundaryPermit { _private: () })
}

fn apply_boundary_baseline(
    paths: &WorkspacePaths,
    violations: Vec<Diagnostic>,
    baseline_action: BoundaryBaselineAction,
) -> Result<Vec<Diagnostic>, BoundaryError> {
    match baseline_action {
        BoundaryBaselineAction::Ignore => Ok(violations),
        BoundaryBaselineAction::Apply => {
            let Some(doc) = workspace::read_baseline_doc(&paths.baseline)? else {
                return Ok(violations);
            };
            Ok(policy::filter_boundary_violations(&doc, violations))
        }
        BoundaryBaselineAction::Write => {
            let counts = policy::build_boundary_counts(&violations);
            workspace::merge_and_write_boundary_baseline(&paths.baseline, counts.clone())?;
            let doc = policy::BaselineDoc {
                boundary: counts,
                ..policy::BaselineDoc::default()
            };
            Ok(policy::filter_boundary_violations(&doc, violations))
        }
    }
}

fn clear_last_fail_log(path: &std::path::Path) -> Result<(), BoundaryError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BoundaryError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn r2_boundary_permit_is_zero_sized_and_snapshot_runs_once_before_context() {
        use std::cell::Cell;

        use super::{
            BoundaryBaselineAction, BoundaryOptions, BoundaryPermit, SnapshotAction,
            prepare_boundary_context_with, validate_boundary_privileges,
        };
        use crate::vcs::GitMode;
        use crate::workspace::{AgentEnv, WorkspacePaths};
        use tempfile::TempDir;

        assert_eq!(std::mem::size_of::<BoundaryPermit>(), 0);

        let agent_opts = BoundaryOptions {
            snapshot: SnapshotAction::Update,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        };
        assert!(validate_boundary_privileges(&agent_opts, BoundaryBaselineAction::Apply).is_err());

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"snap_once\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();

        let events: std::cell::RefCell<Vec<&'static str>> = std::cell::RefCell::new(Vec::new());
        let save_count = Cell::new(0_usize);
        let update_opts = BoundaryOptions {
            snapshot: SnapshotAction::Update,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(false),
            ..BoundaryOptions::default()
        };
        let (_permit, _ctx) = prepare_boundary_context_with(
            &paths,
            &update_opts,
            BoundaryBaselineAction::Apply,
            |p| {
                save_count.set(save_count.get() + 1);
                events.borrow_mut().push("save");
                crate::vcs::save_nogit_snapshot(p)
            },
            |p, mode, net| {
                events.borrow_mut().push("ctx");
                crate::vcs::build_workspace_context(p, mode, net)
            },
        )
        .unwrap();
        assert_eq!(save_count.get(), 1);
        assert_eq!(*events.borrow(), vec!["save", "ctx"]);

        let keep_opts = BoundaryOptions {
            snapshot: SnapshotAction::Keep,
            ..update_opts
        };
        let keep_saves = Cell::new(0_usize);
        let _keep_ctx = prepare_boundary_context_with(
            &paths,
            &keep_opts,
            BoundaryBaselineAction::Apply,
            |_| {
                keep_saves.set(keep_saves.get() + 1);
                Ok(())
            },
            crate::vcs::build_workspace_context,
        )
        .unwrap();
        assert_eq!(keep_saves.get(), 0);
    }
}
