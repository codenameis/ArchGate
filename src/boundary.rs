mod arch;
mod cycles;
mod layout;
mod scope;
mod unsafe_gate;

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

#[derive(Clone, Copy)]
enum LockEnforcement {
    Harness,
    Standalone,
}

pub(crate) fn run_boundary_with_ctx(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
    ctx: &WorkspaceContext,
    permit: &BoundaryPermit,
) -> Result<BoundaryResult, BoundaryError> {
    let _ = permit;
    execute_boundary_with_ctx(paths, opts, baseline_action, ctx, LockEnforcement::Harness)
}

pub(crate) fn run_standalone_boundary_with_ctx(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
    ctx: &WorkspaceContext,
) -> Result<BoundaryResult, BoundaryError> {
    execute_boundary_with_ctx(
        paths,
        opts,
        baseline_action,
        ctx,
        LockEnforcement::Standalone,
    )
}

fn execute_boundary_with_ctx(
    paths: &WorkspacePaths,
    opts: &BoundaryOptions,
    baseline_action: BoundaryBaselineAction,
    ctx: &WorkspaceContext,
    locks: LockEnforcement,
) -> Result<BoundaryResult, BoundaryError> {
    let metadata = &ctx.metadata;
    let pkg_summaries = workspace::summarize_packages(metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;
    let dirty_files = ctx.vcs.dirty_files(paths)?;
    let ast_graph = graph::analyze_workspace_with_metadata(paths, metadata)?;
    let full = baseline_action == BoundaryBaselineAction::Write || opts.mode == BoundaryMode::Full;
    let mut violations = arch::check_arch_and_ddd(&ArchCheckInput {
        root: &paths.root,
        metadata,
        policy: &policy,
        graph: &ast_graph,
        scope_files: (!full).then_some(&dirty_files),
    });
    let mut skipped_tools = Vec::new();
    violations.extend(cycles::run_cargo_modules_acyclic(
        paths,
        metadata,
        opts.strict_tools,
        opts.network,
        &mut skipped_tools,
    ));
    let effective_locks = match locks {
        LockEnforcement::Harness => opts.agent_env.effective_locks(LockPolicyFlags {
            lock_tests: opts.lock_tests,
            lock_config: opts.config_lock != ConfigLockRequest::Unlock,
        }),
        LockEnforcement::Standalone => LockPolicyFlags {
            lock_tests: false,
            lock_config: false,
        },
    };
    violations.extend(scope::check_scope_and_integrity(
        paths,
        &ctx.vcs,
        &ast_graph,
        &dirty_files,
        effective_locks,
        full,
    )?);
    if matches!(locks, LockEnforcement::Harness) && opts.scope == ScopeEnforce::On {
        enforce_scope_contract_or_cap(paths, &dirty_files, &mut violations)?;
    }
    violations = apply_boundary_baseline(paths, violations, baseline_action)?;
    let (exit_code, output) = if violations.is_empty() {
        if paths.should_write_repo_logs() {
            clear_last_fail_log(&paths.last_fail_log)?;
        }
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
    let write_log = paths.should_write_repo_logs();
    if write_log {
        workspace::write_json_atomic(&paths.last_fail_log, &violations)?;
    }
    let limit = max_issues.min(violations.len());
    let shown = violations.get(..limit).unwrap_or(&[]);
    let truncated = (violations.len() > limit).then_some(violations.len() - limit);
    let raw = (truncated.is_some() && write_log).then_some(".archgate/last_fail.log");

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

    #[test]
    fn v62_allow_unsafe_default_compat_and_blocks_unsafe_or_relaxed_lint() {
        use std::path::Path;
        use tempfile::TempDir;

        use super::{BoundaryMode, BoundaryOptions, run_boundary};
        use crate::policy::parse_boundaries_toml;
        use crate::vcs::GitMode;
        use crate::workspace::{AgentEnv, WorkspacePaths};

        let write_f = |root: &Path, rel: &str, body: &str| {
            let p = root.join(rel);
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::write(p, body).unwrap();
        };
        let leg = "[[zones]]\nname = \"app\"\nprofile = \"application\"\nmodules = [\"lib\"]\n";
        let legacy = parse_boundaries_toml(leg).unwrap();
        assert!(!legacy.zones[0].allow_unsafe);
        assert_eq!(legacy.zones[0].crates, Vec::<String>::new());

        let repo = TempDir::new().unwrap();
        let pkg = "[package]\nname = \"v62_safe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";
        let test_ok = "#[cfg(test)]\nmod t { #[test] fn ok() { let x = 2_i32; let p: *const i32 = &x; let v = unsafe { p.read() }; assert_eq!(v, 2); } }\npub fn ok() {}\n";
        write_f(repo.path(), "Cargo.toml", pkg);
        write_f(repo.path(), "src/lib.rs", test_ok);
        let paths = WorkspacePaths::new(repo.path(), None).unwrap();
        let opts = BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        };
        let r0 = run_boundary(&paths, &opts).unwrap();
        assert_eq!(r0.exit_code, 0, "{}", r0.output);

        write_f(
            repo.path(),
            "src/lib.rs",
            "pub fn bad() { let _ = unsafe { 1_u8 }; }\n",
        );
        let ast_bad = run_boundary(&paths, &opts).unwrap();
        assert_eq!(ast_bad.exit_code, 1);
        assert!(
            ast_bad
                .violations
                .iter()
                .any(|d| d.rule_id == "ARCH-UNSAFE-001")
        );

        write_f(repo.path(), "src/lib.rs", "pub fn ok() {}\n");
        for lvl in ["allow", "warn"] {
            let toml = format!("{pkg}[lints.rust]\nunsafe_code = \"{lvl}\"\n");
            write_f(repo.path(), "Cargo.toml", &toml);
            let lint_bad = run_boundary(&paths, &opts).unwrap();
            assert_eq!(lint_bad.exit_code, 1);
            assert!(
                lint_bad
                    .violations
                    .iter()
                    .any(|d| d.rule_id == "ARCH-UNSAFE-001")
            );
        }
    }

    #[test]
    fn v62_allow_unsafe_on_module_zone_is_rejected_by_policy() {
        use tempfile::TempDir;

        use super::{BoundaryError, BoundaryMode, BoundaryOptions, run_boundary};
        use crate::policy::PolicyError;
        use crate::vcs::GitMode;
        use crate::workspace::{AgentEnv, WorkspacePaths};

        for cfg in [
            "[[zones]]\nname = \"m\"\nprofile = \"application\"\nmodules = [\"foo\"]\nallow_unsafe = true\n",
            "[[zones]]\nname = \"x\"\nprofile = \"application\"\ncrates = [\"a\"]\nmodules = [\"b\"]\nallow_unsafe = true\n",
            "[[zones]]\nname = \"e\"\nprofile = \"application\"\nallow_unsafe = true\n",
        ] {
            let repo = TempDir::new().unwrap();
            std::fs::create_dir_all(repo.path().join("src")).unwrap();
            std::fs::write(
                repo.path().join("Cargo.toml"),
                "[package]\nname = \"v62_rej\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .unwrap();
            std::fs::write(repo.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
            std::fs::write(repo.path().join("boundaries.toml"), cfg).unwrap();
            let paths = WorkspacePaths::new(repo.path(), None).unwrap();
            let opts = BoundaryOptions {
                mode: BoundaryMode::Full,
                git_mode: GitMode::Off,
                agent_env: AgentEnv::new(true),
                ..BoundaryOptions::default()
            };
            let err = run_boundary(&paths, &opts).unwrap_err();
            assert!(matches!(
                err,
                BoundaryError::Policy(PolicyError::InvalidPolicy(_))
            ));
        }
    }

    #[test]
    fn v62_multicrate_allow_unsafe_boundary_dag_and_required_lints() {
        use std::path::Path;
        use tempfile::TempDir;

        use super::{BoundaryMode, BoundaryOptions, run_boundary};
        use crate::policy::check_cargo_toml_lock;
        use crate::vcs::GitMode;
        use crate::workspace::{AgentEnv, WorkspacePaths};

        let write_f = |root: &Path, rel: &str, body: &str| {
            let p = root.join(rel);
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::write(p, body).unwrap();
        };
        let lints = "[lints.rust]\nunsafe_code = \"allow\"\nunsafe_op_in_unsafe_fn = \"deny\"\nunused_must_use = \"deny\"\nunfulfilled_lint_expectations = \"deny\"\n[lints.clippy]\nundocumented_unsafe_blocks = \"deny\"\nmultiple_unsafe_ops_per_block = \"deny\"\nmissing_safety_doc = \"deny\"\ncast_ptr_alignment = \"deny\"\nptr_as_ptr = \"deny\"\nallow_attributes = \"deny\"\nallow_attributes_without_reason = \"deny\"\nunwrap_used = \"deny\"\nexpect_used = \"deny\"\npanic = \"deny\"\ntodo = \"deny\"\nunimplemented = \"deny\"\nunreachable = \"deny\"\n";
        let simd_ok = format!(
            "[package]\nname = \"foo-simd\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nfoo-core = {{ path = \"../foo-core\" }}\n{lints}"
        );
        let pol = "[[zones]]\nname = \"core\"\nprofile = \"application\"\ncrates = [\"foo-core\"]\n[[zones]]\nname = \"simd\"\nprofile = \"application\"\ncrates = [\"foo-simd\"]\nallow_depends_on = [\"core\"]\nallow_unsafe = true\n";
        let simd_src = "use foo_core::Val;\nunsafe extern \"C\" { fn ext(v: i32) -> i32; }\npub unsafe trait RawOp { unsafe fn step(&self); }\npub unsafe fn kernel(v: Val) -> i32 { unsafe { ext(v.0) } }\n";
        let repo = TempDir::new().unwrap();
        for (rel, body) in [
            (
                "Cargo.toml",
                "[workspace]\nmembers = [\"crates/foo-core\", \"crates/foo-simd\"]\nresolver = \"2\"\n",
            ),
            ("boundaries.toml", pol),
            (
                "crates/foo-core/Cargo.toml",
                "[package]\nname = \"foo-core\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            ("crates/foo-core/src/lib.rs", "pub struct Val(pub i32);\n"),
            ("crates/foo-simd/Cargo.toml", simd_ok.as_str()),
            ("crates/foo-simd/src/lib.rs", simd_src),
        ] {
            write_f(repo.path(), rel, body);
        }
        let paths = WorkspacePaths::new(repo.path(), None).unwrap();
        let opts = BoundaryOptions {
            mode: BoundaryMode::Full,
            git_mode: GitMode::Off,
            agent_env: AgentEnv::new(true),
            ..BoundaryOptions::default()
        };
        let ok = run_boundary(&paths, &opts).unwrap();
        assert_eq!(ok.exit_code, 0, "{}", ok.output);
        assert_eq!(ok.output, "OK\n");

        for miss in [
            "undocumented_unsafe_blocks = \"deny\"\n",
            "allow_attributes = \"deny\"\n",
        ] {
            write_f(
                repo.path(),
                "crates/foo-simd/Cargo.toml",
                &simd_ok.replace(miss, ""),
            );
            let res = run_boundary(&paths, &opts).unwrap();
            assert_eq!(res.exit_code, 1);
            assert!(
                res.violations
                    .iter()
                    .any(|d| d.rule_id == "ARCH-UNSAFE-001")
            );
        }
        let unlocked = simd_ok.replace(
            "allow_attributes = \"deny\"",
            "allow_attributes = \"allow\"",
        );
        assert!(check_cargo_toml_lock(Some(&simd_ok), &unlocked).is_err());
    }
}
