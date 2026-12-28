mod cargo_meta;
mod integrity;

use std::collections::BTreeMap;
use std::io::{ErrorKind, IsTerminal};
use std::path::{Component, Path, PathBuf};

use crate::policy::BaselineDoc;

pub use crate::policy::normalize_rel_path;
pub(crate) use cargo_meta::WorkspaceDepIndex;
pub use cargo_meta::{
    is_child_super_target, is_dedicated_test_file, is_same_component_pair, load_workspace_metadata,
    summarize_packages, workspace_packages,
};
pub use integrity::{
    PrivilegedAction, WorkspaceError, encode_hex, has_receipt_tracked_change,
    is_receipt_tracked_path, path_to_slash_string, write_bytes_atomic, write_json_atomic,
};

const MAX_SYMLINK_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicyFlags {
    pub lock_tests: bool,
    pub lock_config: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalMode {
    InteractiveTty,
    NonInteractive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentEnv {
    agent_mode: bool,
    full_scan: bool,
    terminal_mode: TerminalMode,
}

impl AgentEnv {
    #[must_use]
    pub fn from_process_env() -> Self {
        let terminal_mode = if std::io::stdin().is_terminal() {
            TerminalMode::InteractiveTty
        } else {
            TerminalMode::NonInteractive
        };
        Self {
            agent_mode: read_truthy_env("ARCHGATE_AGENT") || read_truthy_env("CI_AGENT"),
            full_scan: read_truthy_env("ARCHGATE_FULL_SCAN"),
            terminal_mode,
        }
    }

    #[must_use]
    pub const fn new(agent_mode: bool) -> Self {
        Self {
            agent_mode,
            full_scan: false,
            terminal_mode: if agent_mode {
                TerminalMode::NonInteractive
            } else {
                TerminalMode::InteractiveTty
            },
        }
    }

    #[must_use]
    pub const fn with_terminal_mode(mut self, terminal_mode: TerminalMode) -> Self {
        self.terminal_mode = terminal_mode;
        self
    }

    #[must_use]
    pub const fn terminal_mode(self) -> TerminalMode {
        self.terminal_mode
    }

    #[must_use]
    pub const fn with_full_scan(mut self, full_scan: bool) -> Self {
        self.full_scan = full_scan;
        self
    }

    #[must_use]
    pub const fn is_agent(self) -> bool {
        self.agent_mode
    }

    #[must_use]
    pub const fn is_full_scan(self) -> bool {
        self.full_scan
    }

    #[must_use]
    pub const fn effective_locks(self, requested: LockPolicyFlags) -> LockPolicyFlags {
        if self.agent_mode {
            LockPolicyFlags {
                lock_tests: true,
                lock_config: true,
            }
        } else {
            requested
        }
    }

    pub const fn check_privileged_action(
        self,
        action: PrivilegedAction,
    ) -> Result<(), WorkspaceError> {
        if self.agent_mode {
            return Err(WorkspaceError::AgentForbiddenFlag(action));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactPersistence {
    RepoLocal,
    ExternalCache,
    Stateless,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    pub root: PathBuf,
    pub explicit_config: Option<PathBuf>,
    pub explicit_baseline: Option<PathBuf>,
    pub persistence: ArtifactPersistence,
    pub boundaries_toml: PathBuf,
    pub audit_log: PathBuf,
    pub scope_contract: PathBuf,
    pub escalation: PathBuf,
    pub ast_cache: PathBuf,
    pub baseline: PathBuf,
    pub last_fail_log: PathBuf,
    pub stop_state: PathBuf,
    pub verified_receipt: PathBuf,
    pub nogit_state: PathBuf,
    pub nogit_snapshots_dir: PathBuf,
}

impl WorkspacePaths {
    pub fn new(root: &Path, explicit_config: Option<PathBuf>) -> Result<Self, WorkspaceError> {
        let canonical_root = std::fs::canonicalize(root).map_err(|source| WorkspaceError::Io {
            path: root.to_path_buf(),
            source,
        })?;
        let root = strip_windows_verbatim_prefix(canonical_root);
        let explicit_config = explicit_config.map(|cfg| resolve_cfg_path(&root, cfg));
        let agents_state = root.join(".agents").join(".state");
        let archgate_dir = root.join(".archgate");
        Ok(Self {
            boundaries_toml: root.join("boundaries.toml"),
            audit_log: agents_state.join("audit_log.jsonl"),
            scope_contract: agents_state.join("scope_contract.json"),
            escalation: agents_state.join("ESCALATION.json"),
            ast_cache: archgate_dir.join("ast_cache.json"),
            baseline: archgate_dir.join("baseline.json"),
            last_fail_log: archgate_dir.join("last_fail.log"),
            stop_state: archgate_dir.join("stop_state.json"),
            verified_receipt: archgate_dir.join("verified_receipt.json"),
            nogit_state: archgate_dir.join("state.json"),
            nogit_snapshots_dir: archgate_dir.join("snapshots"),
            root,
            explicit_config,
            explicit_baseline: None,
            persistence: ArtifactPersistence::RepoLocal,
        })
    }

    pub fn standalone(
        root: &Path,
        explicit_config: Option<PathBuf>,
        explicit_baseline: Option<PathBuf>,
        cache_mode: ArtifactPersistence,
    ) -> Result<Self, WorkspaceError> {
        let mut paths = Self::new(root, explicit_config)?.with_baseline(explicit_baseline);
        paths.persistence = match cache_mode {
            ArtifactPersistence::RepoLocal | ArtifactPersistence::Stateless => {
                ArtifactPersistence::Stateless
            }
            ArtifactPersistence::ExternalCache => match default_user_cache_dir(&paths.root) {
                Some(cache_dir) => {
                    paths.ast_cache = cache_dir.join("ast_cache.json");
                    ArtifactPersistence::ExternalCache
                }
                None => ArtifactPersistence::Stateless,
            },
        };
        Ok(paths)
    }

    #[must_use]
    pub const fn should_write_ast_cache(&self) -> bool {
        matches!(
            self.persistence,
            ArtifactPersistence::RepoLocal | ArtifactPersistence::ExternalCache
        )
    }

    #[must_use]
    pub const fn should_write_repo_logs(&self) -> bool {
        matches!(self.persistence, ArtifactPersistence::RepoLocal)
    }

    #[must_use]
    pub fn is_harness_initialized(&self) -> bool {
        self.root.join(".archgate").is_dir()
            || self.boundaries_toml.is_file()
            || self.root.join("rattle-gate.toml").is_file()
            || self.root.join(".agents").join("hooks.json").is_file()
    }

    #[must_use]
    pub fn env_forces_stateless() -> bool {
        read_truthy_env("ARCHGATE_STATELESS") || read_truthy_env("ARCHGATE_NO_CACHE")
    }

    #[must_use]
    pub fn with_baseline(mut self, explicit_baseline: Option<PathBuf>) -> Self {
        let resolved = explicit_baseline.map(|path| resolve_cfg_path(&self.root, path));
        if let Some(ref baseline_path) = resolved {
            self.baseline.clone_from(baseline_path);
        }
        self.explicit_baseline = resolved;
        self
    }

    #[must_use]
    pub const fn with_persistence(mut self, persistence: ArtifactPersistence) -> Self {
        self.persistence = persistence;
        self
    }

    pub fn resolve_jailed_path(&self, raw_path: &Path) -> Result<String, WorkspaceError> {
        let combined = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            self.root.join(raw_path)
        };
        let resolved = resolve_with_symlinks(&combined, 0)?;
        let rel = resolved
            .strip_prefix(&self.root)
            .map_err(|_strip_err| WorkspaceError::PathEscape(raw_path.to_path_buf()))?;
        path_to_slash_string(rel)
    }

    pub fn read_head_oid(&self) -> Result<String, WorkspaceError> {
        integrity::read_head_oid(&self.root)
    }

    pub fn compute_tree_sha256(&self, extra_globs: &[String]) -> Result<String, WorkspaceError> {
        integrity::compute_tree_sha256(&self.root, extra_globs)
    }
}

pub fn read_baseline_doc(path: &Path) -> Result<Option<BaselineDoc>, WorkspaceError> {
    match std::fs::read_to_string(path) {
        Ok(raw) => Ok(Some(serde_json::from_str::<BaselineDoc>(&raw)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(WorkspaceError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub fn merge_and_write_boundary_baseline(
    path: &Path,
    boundary: BTreeMap<String, usize>,
) -> Result<usize, WorkspaceError> {
    let mut doc = read_baseline_doc(path)?.unwrap_or_default();
    doc.merge_boundary(boundary);
    let count = doc.boundary.len();
    write_json_atomic(path, &doc)?;
    Ok(count)
}

pub fn merge_and_write_audit_baseline(
    path: &Path,
    fingerprints: BTreeMap<String, usize>,
) -> Result<usize, WorkspaceError> {
    let mut doc = read_baseline_doc(path)?.unwrap_or_default();
    doc.merge_audit(fingerprints);
    let count = doc.audit.fingerprints.values().sum();
    write_json_atomic(path, &doc)?;
    Ok(count)
}

#[must_use]
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str()
            && let Some(stripped) = raw.strip_prefix(r"\\?\")
        {
            if let Some(unc) = stripped.strip_prefix(r"UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(stripped);
        }
    }
    path
}

fn resolve_with_symlinks(path: &Path, depth: usize) -> Result<PathBuf, WorkspaceError> {
    if depth > MAX_SYMLINK_DEPTH {
        return Err(WorkspaceError::SymlinkLoop(path.to_path_buf()));
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() {
                    return Err(WorkspaceError::PathEscape(path.to_path_buf()));
                }
            }
            Component::Normal(part) => {
                cur.push(part);
                cur = resolve_existing_prefix(cur, depth)?;
            }
        }
    }
    Ok(strip_windows_verbatim_prefix(cur))
}

fn resolve_existing_prefix(cur: PathBuf, depth: usize) -> Result<PathBuf, WorkspaceError> {
    match std::fs::symlink_metadata(&cur) {
        Ok(meta) => match std::fs::canonicalize(&cur) {
            Ok(canon) => Ok(strip_windows_verbatim_prefix(canon)),
            Err(err) if meta.file_type().is_symlink() && err.kind() == ErrorKind::NotFound => {
                let target = std::fs::read_link(&cur).map_err(|source| WorkspaceError::Io {
                    path: cur.clone(),
                    source,
                })?;
                let joined = if target.is_absolute() {
                    target
                } else {
                    cur.parent().unwrap_or_else(|| Path::new(".")).join(target)
                };
                resolve_with_symlinks(&joined, depth + 1)
            }
            Err(source) => Err(WorkspaceError::Io { path: cur, source }),
        },
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(cur),
        Err(source) => Err(WorkspaceError::Io { path: cur, source }),
    }
}

fn resolve_cfg_path(root: &Path, path: PathBuf) -> PathBuf {
    if path.is_relative() {
        root.join(path)
    } else {
        path
    }
}

fn default_user_cache_dir(canonical_root: &Path) -> Option<PathBuf> {
    let base = user_cache_root()?;
    let root_key = integrity::hash_str_prefix16(&canonical_root.to_string_lossy());
    Some(base.join("archgate").join("cache").join(root_key))
}

fn user_cache_root() -> Option<PathBuf> {
    #[cfg(windows)]
    if let Some(dir) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".cache"))
}

fn read_truthy_env(name: &str) -> bool {
    std::env::var_os(name)
        .and_then(|val| val.into_string().ok())
        .is_some_and(|raw| is_truthy_env_value(&raw))
}

fn is_truthy_env_value(raw: &str) -> bool {
    let trimmed = raw.trim();
    ["1", "true", "yes", "on", "full"]
        .iter()
        .any(|expected| trimmed.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::{AgentEnv, LockPolicyFlags, WorkspacePaths, encode_hex, write_json_atomic};
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn agent_env_non_agent_preserves_requested_locks_and_atomic_write_works() {
        let non_agent = AgentEnv::new(false);
        assert!(!non_agent.is_agent());
        let flags = non_agent.effective_locks(LockPolicyFlags {
            lock_tests: false,
            lock_config: true,
        });
        assert!(!flags.lock_tests);
        assert!(flags.lock_config);
        assert_eq!(encode_hex(&[0x0f, 0xa0]), "0fa0");

        let tmp = TempDir::new().unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        write_json_atomic(&paths.ast_cache, &json!({ "ok": true })).unwrap();
        let saved = std::fs::read_to_string(&paths.ast_cache).unwrap();
        assert!(saved.contains("\"ok\": true"));
    }

    #[test]
    fn agent_env_full_scan_flag_parses_truthy_values() {
        assert!(super::is_truthy_env_value("1"));
        assert!(super::is_truthy_env_value(" TRUE "));
        assert!(super::is_truthy_env_value("full"));
        assert!(!super::is_truthy_env_value("0"));
        assert!(!super::is_truthy_env_value("false"));

        let base = AgentEnv::new(false);
        assert!(!base.is_full_scan());
        let full = base.with_full_scan(true);
        assert!(full.is_full_scan());
        assert!(!full.is_agent());
    }
}
