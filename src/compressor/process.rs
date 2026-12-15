use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cargo_metadata::{Metadata, MetadataCommand};
use thiserror::Error;

use crate::graph::GraphError;
use crate::policy::{self, BoundariesPolicy, PolicyError};
use crate::vcs::{self, GitMode, VcsError};
use crate::workspace::{self, WorkspaceError, WorkspacePaths};

use super::mutants::{MutantOutcome, parse_mutants_outcomes_json};

use super::scope::{
    CargoScope, NetworkMode, ScopeInput, ScopeKind, StrictVerifyMode, ToolStrictness,
    WorkspaceScopeMode, resolve_cargo_scope, summarize_packages,
};

#[derive(Debug, Error)]
pub enum CompressorError {
    #[error("compressor I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Graph(#[from] GraphError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("glob error: {0}")]
    Glob(#[from] globset::Error),
    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cargo mutants did not produce outcomes.json at {path}: {stderr}")]
    MutantsOutputMissing { path: PathBuf, stderr: String },
    #[error("command `{cmd}` failed to start: {source}")]
    Spawn {
        cmd: String,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FastOptions {
    pub max_issues: usize,
    pub scope_mode: WorkspaceScopeMode,
    pub git_mode: GitMode,
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
    pub enable_ast_grep: bool,
}

impl Default for FastOptions {
    fn default() -> Self {
        Self {
            max_issues: 12,
            scope_mode: WorkspaceScopeMode::DiffDirty,
            git_mode: GitMode::Auto,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
            enable_ast_grep: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOptions {
    pub max_issues: usize,
    pub max_fail_lines: usize,
    pub max_assert_chars: usize,
    pub scope_mode: WorkspaceScopeMode,
    pub git_mode: GitMode,
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            max_issues: 12,
            max_fail_lines: 15,
            max_assert_chars: 200,
            scope_mode: WorkspaceScopeMode::DiffDirty,
            git_mode: GitMode::Auto,
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutantsOptions {
    pub jobs: Option<usize>,
    pub timeout_secs: u64,
    pub max_mutants: usize,
    pub strict_tools: ToolStrictness,
    pub strict_verify: StrictVerifyMode,
    pub network: NetworkMode,
    pub git_mode: GitMode,
}

impl Default for MutantsOptions {
    fn default() -> Self {
        Self {
            jobs: None,
            timeout_secs: 60,
            max_mutants: 0,
            strict_tools: ToolStrictness::Lenient,
            strict_verify: StrictVerifyMode::Lenient,
            network: NetworkMode::Offline,
            git_mode: GitMode::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyOptions {
    pub strict_tools: ToolStrictness,
    pub network: NetworkMode,
}

impl Default for DenyOptions {
    fn default() -> Self {
        Self {
            strict_tools: ToolStrictness::Lenient,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressorResult {
    pub exit_code: u8,
    pub output: String,
    pub skipped_tools: Vec<String>,
}

pub(super) fn resolve_context(
    paths: &WorkspacePaths,
    git_mode: GitMode,
    scope_mode: WorkspaceScopeMode,
    kind: ScopeKind,
) -> Result<(BoundariesPolicy, Metadata, CargoScope), CompressorError> {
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
    let vcs_backend = vcs::probe_vcs(paths, git_mode)?;
    let dirty_files = vcs_backend.dirty_files(paths)?;
    let dirty_pkgs = vcs::dirty_packages_and_rdeps(paths, &dirty_files)?;
    let scope = resolve_cargo_scope(&ScopeInput {
        kind,
        scope_mode,
        dirty_files: &dirty_files,
        dirty_packages: &dirty_pkgs,
        receipt_extra_globs: &policy.receipt_extra_globs,
    })?;
    Ok((policy, metadata, scope))
}

pub(super) fn probe_tool_ok(root: &Path, program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(super) fn run_cmd(
    paths: &WorkspacePaths,
    program: &str,
    args: &[&str],
) -> Result<Output, CompressorError> {
    Command::new(program)
        .args(args)
        .current_dir(&paths.root)
        .output()
        .map_err(|source| CompressorError::Spawn {
            cmd: format!("{program} {}", args.join(" ")),
            source,
        })
}

pub(super) fn run_cmd_owned(
    paths: &WorkspacePaths,
    program: &str,
    args: &[String],
    rustdocflags: Option<&str>,
) -> Result<Output, CompressorError> {
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(&paths.root);
    if let Some(flags) = rustdocflags {
        cmd.env("RUSTDOCFLAGS", flags);
    }
    cmd.output().map_err(|source| CompressorError::Spawn {
        cmd: format!("{program} {}", args.join(" ")),
        source,
    })
}

pub(super) fn combined_output(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.into_owned(),
        (true, false) => stderr.into_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    }
}

pub(super) fn write_fail_log(paths: &WorkspacePaths, raw: &str) -> Result<(), CompressorError> {
    workspace::write_bytes_atomic(&paths.last_fail_log, raw.as_bytes()).map_err(Into::into)
}

pub(super) fn clear_fail_log(paths: &WorkspacePaths) -> Result<(), CompressorError> {
    match std::fs::remove_file(&paths.last_fail_log) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(CompressorError::Io {
            path: paths.last_fail_log.clone(),
            source,
        }),
    }
}

pub(super) fn ensure_trailing_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

pub(super) fn escape_regex_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub(super) fn read_mutants_outcomes(
    out_dir: &Path,
    out: &Output,
) -> Result<Vec<MutantOutcome>, CompressorError> {
    let nested = out_dir.join("mutants.out").join("outcomes.json");
    let direct = out_dir.join("outcomes.json");
    let target = if nested.is_file() { nested } else { direct };
    let raw = match std::fs::read_to_string(&target) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let detail = if stderr.is_empty() {
                let comb = combined_output(out);
                if comb.trim().is_empty() {
                    format!("exit status: {}", out.status)
                } else {
                    comb.trim().to_owned()
                }
            } else {
                stderr
            };
            return Err(CompressorError::MutantsOutputMissing {
                path: target,
                stderr: detail,
            });
        }
        Err(source) => {
            return Err(CompressorError::Io {
                path: target,
                source,
            });
        }
    };
    Ok(parse_mutants_outcomes_json(&raw)?)
}
