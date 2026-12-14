mod arch;
mod cycles;
mod layout;
mod scope;

use std::collections::BTreeSet;
use std::io::ErrorKind;

use cargo_metadata::{MetadataCommand, Package, PackageId, TargetKind};
use serde::Serialize;
use thiserror::Error;

use crate::graph::{self, GraphError};
use crate::policy::{self, Diagnostic, PackageTargetSummary, PolicyError, Severity};
use crate::vcs::{self, GitMode, VcsError};
use crate::workspace::{
    self, AgentEnv, LockPolicyFlags, PrivilegedAction, WorkspaceError, WorkspacePaths,
};

use arch::ArchCheckInput;
pub use cycles::ToolStrictness;

#[must_use]
pub const fn zone_name() -> &'static str {
    "L2_engines"
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Online,
    Offline,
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

pub fn run_boundary(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
) -> Result<BoundaryResult, BoundaryError> {
    if opts.config_lock == ConfigLockRequest::Unlock {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::UnlockConfig)?;
    }
    if opts.snapshot == SnapshotAction::Update {
        opts.agent_env
            .check_privileged_action(PrivilegedAction::SnapshotUpdate)?;
        vcs::save_nogit_snapshot(paths)?;
    }

    let metadata = MetadataCommand::new()
        .no_deps()
        .current_dir(&paths.root)
        .exec()?;
    let pkg_summaries = summarize_packages(&metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;

    let vcs_backend = vcs::probe_vcs(paths, opts.git_mode)?;
    let dirty_files = vcs_backend.dirty_files(paths)?;
    let ast_graph = graph::analyze_workspace(paths)?;

    let scope_filter = match opts.mode {
        BoundaryMode::Diff => Some(&dirty_files),
        BoundaryMode::Full => None,
    };

    let mut violations = arch::check_arch_and_ddd(&ArchCheckInput {
        root: &paths.root,
        metadata: &metadata,
        policy: &policy,
        graph: &ast_graph,
        scope_files: scope_filter,
    });

    let mut skipped_tools = Vec::new();
    violations.extend(cycles::run_cargo_modules_acyclic(
        paths,
        &metadata,
        opts.strict_tools,
        &mut skipped_tools,
    ));

    let requested_locks = LockPolicyFlags {
        lock_tests: opts.lock_tests,
        lock_config: opts.config_lock != ConfigLockRequest::Unlock,
    };
    let effective_locks = opts.agent_env.effective_locks(requested_locks);
    violations.extend(scope::check_scope_and_integrity(
        paths,
        &vcs_backend,
        &ast_graph,
        &dirty_files,
        effective_locks,
        opts.mode == BoundaryMode::Full,
    )?);

    if opts.scope == ScopeEnforce::On {
        enforce_scope_contract_or_cap(paths, &dirty_files, &mut violations)?;
    }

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

fn summarize_packages(metadata: &cargo_metadata::Metadata) -> Vec<PackageTargetSummary> {
    let ws_ids: BTreeSet<&PackageId> = metadata.workspace_members.iter().collect();
    metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .map(|pkg: &Package| {
            let has_lib = pkg.targets.iter().any(|t| {
                t.kind
                    .iter()
                    .any(|k| matches!(k, TargetKind::Lib | TargetKind::ProcMacro))
            });
            PackageTargetSummary {
                name: pkg.name.as_str().to_owned(),
                has_lib_or_proc_macro: has_lib,
            }
        })
        .collect()
}

fn enforce_scope_contract_or_cap(
    paths: &WorkspacePaths,
    dirty_files: &BTreeSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<(), BoundaryError> {
    #[derive(serde::Deserialize)]
    struct Contract {
        allowed_files: Vec<String>,
    }

    if paths.scope_contract.is_file() {
        let raw = std::fs::read_to_string(&paths.scope_contract)?;
        let contract: Contract = serde_json::from_str(&raw)?;
        let allowed: BTreeSet<String> = contract
            .allowed_files
            .into_iter()
            .map(|p| p.replace('\\', "/").trim_start_matches("./").to_owned())
            .collect();
        for dirty in dirty_files {
            if !allowed.contains(dirty) {
                diagnostics.push(Diagnostic {
                    rule_id: "SCOPE-001".to_owned(),
                    severity: Severity::Error,
                    file: dirty.clone(),
                    line: 1,
                    message: format!(
                        "dirty file `{dirty}` is outside scope_contract allowed_files"
                    ),
                });
            }
        }
    } else if dirty_files.len() > 5 {
        diagnostics.push(Diagnostic {
            rule_id: "SCOPE-001".to_owned(),
            severity: Severity::Error,
            file: ".agents/.state/scope_contract.json".to_owned(),
            line: 1,
            message: format!(
                "uncontracted dirty file count {} exceeds 5-file cap",
                dirty_files.len()
            ),
        });
    }
    Ok(())
}

fn clear_last_fail_log(path: &std::path::Path) -> Result<(), BoundaryError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BoundaryError::Io(err)),
    }
}
