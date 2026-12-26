use std::path::PathBuf;

use thiserror::Error;

use crate::graph::GraphError;
use crate::policy::{NetworkMode, PolicyError, ToolStrictness};
use crate::vcs::{GitMode, VcsError};
use crate::workspace::WorkspaceError;

use super::scope::WorkspaceScopeMode;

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
    #[error("cargo mutants --list failed (status {status:?}): {output}")]
    MutantsListFailed { status: Option<i32>, output: String },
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
