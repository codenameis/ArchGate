mod nogit;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use cargo_metadata::{Metadata, Package};
use tempfile::TempDir;
use thiserror::Error;

use crate::policy::NetworkMode;
use crate::workspace::{
    WorkspaceDepIndex, WorkspaceError, WorkspacePaths, load_workspace_metadata, normalize_rel_path,
    path_to_slash_string, strip_windows_verbatim_prefix,
};

use nogit::{deepest_owning_package, is_excluded_vcs_path};

pub fn save_nogit_snapshot(paths: &WorkspacePaths) -> Result<(), VcsError> {
    nogit::save_nogit_snapshot(paths).map_err(VcsError::from)
}

pub const EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

const DIFF_PATHSPEC_EXCLUDES: [&str; 6] = [
    ":(exclude).archgate/ast_cache.json",
    ":(exclude).archgate/last_fail.log",
    ":(exclude).archgate/stop_state.json",
    ":(exclude).archgate/verified_receipt.json",
    ":(exclude)target",
    ":(glob,exclude)**/target/**",
];

#[derive(Debug, Error)]
pub enum VcsError {
    #[error("VCS I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("git repository required for --git on")]
    GitRequired,
    #[error("git command `{cmd}` failed (status {status:?}): {stderr}")]
    GitCommand {
        cmd: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("git output contained invalid UTF-8")]
    NonUtf8Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitMode {
    Auto,
    On,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitEnv {
    pub is_shallow: bool,
    pub is_unborn: bool,
    pub index_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VcsBackend {
    Git(GitEnv),
    NoGit,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirtyPackages {
    pub dirty_pkgs: BTreeSet<String>,
    pub transitive_workspace_rdeps: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceContext {
    pub metadata: Metadata,
    pub vcs: VcsBackend,
}

pub fn build_workspace_context(
    paths: &WorkspacePaths,
    git_mode: GitMode,
    network: NetworkMode,
) -> Result<WorkspaceContext, VcsError> {
    let metadata = load_workspace_metadata(&paths.root, network)?;
    let vcs = probe_vcs(paths, git_mode)?;
    Ok(WorkspaceContext { metadata, vcs })
}

pub fn probe_vcs(paths: &WorkspacePaths, mode: GitMode) -> Result<VcsBackend, VcsError> {
    if mode == GitMode::Off {
        return Ok(VcsBackend::NoGit);
    }

    let inside = run_git(&paths.root, &["rev-parse", "--is-inside-work-tree"], None);
    let inside_ok = inside.as_ref().is_ok_and(|out| {
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
    });
    if !inside_ok {
        return match mode {
            GitMode::On => Err(VcsError::GitRequired),
            GitMode::Auto | GitMode::Off => Ok(VcsBackend::NoGit),
        };
    }

    let shallow_out =
        run_git_checked(&paths.root, &["rev-parse", "--is-shallow-repository"], None)?;
    let is_shallow = shallow_out.trim() == "true";

    let index_raw = run_git_checked(&paths.root, &["rev-parse", "--git-path", "index"], None)?;
    let index_rel = Path::new(index_raw.trim());
    let index_path = if index_rel.is_absolute() {
        index_rel.to_path_buf()
    } else {
        paths.root.join(index_rel)
    };

    let head_out = run_git(&paths.root, &["rev-parse", "--verify", "HEAD"], None)?;
    let is_unborn = !head_out.status.success();

    Ok(VcsBackend::Git(GitEnv {
        is_shallow,
        is_unborn,
        index_path,
    }))
}

impl VcsBackend {
    #[must_use]
    pub fn has_baseline(&self, paths: &WorkspacePaths) -> bool {
        match self {
            Self::Git(env) => !env.is_unborn,
            Self::NoGit => paths.nogit_state.is_file(),
        }
    }

    pub fn dirty_files(&self, paths: &WorkspacePaths) -> Result<BTreeSet<String>, VcsError> {
        match self {
            Self::Git(_) => git_dirty_files(&paths.root),
            Self::NoGit => nogit::nogit_dirty_files(paths).map_err(VcsError::from),
        }
    }

    pub fn dirty_files_since(
        &self,
        paths: &WorkspacePaths,
        base_ref: &str,
    ) -> Result<BTreeSet<String>, VcsError> {
        let trimmed = base_ref.trim();
        if trimmed.is_empty() || trimmed == "HEAD" {
            return self.dirty_files(paths);
        }
        match self {
            Self::Git(_) => git_dirty_files_since(&paths.root, trimmed),
            Self::NoGit => nogit::nogit_dirty_files(paths).map_err(VcsError::from),
        }
    }

    pub fn staged_files(&self, paths: &WorkspacePaths) -> Result<BTreeSet<String>, VcsError> {
        match self {
            Self::Git(_) => git_staged_files(&paths.root),
            Self::NoGit => nogit::nogit_dirty_files(paths).map_err(VcsError::from),
        }
    }

    pub fn head_file_contents(
        &self,
        paths: &WorkspacePaths,
        rel_path: &str,
    ) -> Result<Option<String>, VcsError> {
        self.ref_file_contents(paths, "HEAD", rel_path)
    }

    pub fn ref_file_contents(
        &self,
        paths: &WorkspacePaths,
        base_ref: &str,
        rel_path: &str,
    ) -> Result<Option<String>, VcsError> {
        let norm = normalize_rel(rel_path);
        match self {
            Self::Git(env) => {
                if env.is_unborn {
                    return Ok(None);
                }
                let rev = if base_ref.trim().is_empty() {
                    "HEAD"
                } else {
                    base_ref.trim()
                };
                git_ref_file_contents(&paths.root, rev, &norm)
            }
            Self::NoGit => nogit::read_optional_utf8(&paths.nogit_snapshots_dir.join(&norm))
                .map_err(VcsError::from),
        }
    }

    pub fn resolve_ref_oid(&self, paths: &WorkspacePaths, rev: &str) -> Result<String, VcsError> {
        match self {
            Self::Git(env) => {
                if env.is_unborn {
                    return Ok(EMPTY_TREE_OID.to_owned());
                }
                let target = if rev.trim().is_empty() {
                    "HEAD"
                } else {
                    rev.trim()
                };
                git_resolve_oid(&paths.root, target)
            }
            Self::NoGit => Ok("nogit".to_owned()),
        }
    }

    pub fn unified_diff(&self, paths: &WorkspacePaths) -> Result<String, VcsError> {
        match self {
            Self::Git(env) => git_unified_diff(&paths.root, env),
            Self::NoGit => nogit::nogit_unified_diff(paths).map_err(VcsError::from),
        }
    }

    pub fn unified_diff_since(
        &self,
        paths: &WorkspacePaths,
        base_ref: &str,
    ) -> Result<String, VcsError> {
        let trimmed = base_ref.trim();
        if trimmed.is_empty() || trimmed == "HEAD" {
            return self.unified_diff(paths);
        }
        match self {
            Self::Git(env) => {
                let effective = if env.is_unborn {
                    EMPTY_TREE_OID
                } else {
                    trimmed
                };
                git_unified_diff_since(&paths.root, env, effective)
            }
            Self::NoGit => nogit::nogit_unified_diff(paths).map_err(VcsError::from),
        }
    }

    pub fn changed_lines_by_file(
        &self,
        paths: &WorkspacePaths,
        target_files: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, BTreeSet<usize>>, VcsError> {
        self.changed_lines_by_file_since(paths, "HEAD", target_files)
    }

    pub fn changed_lines_by_file_since(
        &self,
        paths: &WorkspacePaths,
        base_ref: &str,
        target_files: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, BTreeSet<usize>>, VcsError> {
        nogit::collect_changed_lines(&paths.root, target_files, |norm| {
            self.ref_file_contents(paths, base_ref, norm)
        })
    }
}

pub fn dirty_packages_and_rdeps(
    paths: &WorkspacePaths,
    dirty_files: &BTreeSet<String>,
) -> Result<DirtyPackages, VcsError> {
    let metadata = load_workspace_metadata(&paths.root, NetworkMode::Online)?;
    dirty_packages_and_rdeps_with_metadata(paths, &metadata, dirty_files)
}

pub(crate) fn dirty_packages_and_rdeps_with_metadata(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    dirty_files: &BTreeSet<String>,
) -> Result<DirtyPackages, VcsError> {
    let dep_index = WorkspaceDepIndex::new(metadata);
    let ws_pkgs = dep_index.packages();
    let mut pkg_dirs: Vec<(String, String)> = Vec::with_capacity(ws_pkgs.len());
    for pkg in ws_pkgs {
        let manifest_dir = strip_windows_verbatim_prefix(
            pkg.manifest_path
                .parent()
                .map_or_else(|| paths.root.clone(), |p| p.as_std_path().to_path_buf()),
        );
        let rel_dir = manifest_dir
            .strip_prefix(&paths.root)
            .ok()
            .map(path_to_slash_string)
            .transpose()?
            .unwrap_or_default();
        pkg_dirs.push((rel_dir, pkg.name.as_str().to_owned()));
    }

    let mut dirty_pkgs = BTreeSet::new();
    for file in dirty_files {
        if let Some(owner) = deepest_owning_package(&pkg_dirs, file) {
            dirty_pkgs.insert(owner);
        }
    }

    let rdeps_adj = build_rdeps_adj(ws_pkgs, &dep_index);
    let transitive_workspace_rdeps = collect_transitive_rdeps(&dirty_pkgs, &rdeps_adj);
    Ok(DirtyPackages {
        dirty_pkgs,
        transitive_workspace_rdeps,
    })
}

fn build_rdeps_adj(
    ws_pkgs: &[&Package],
    dep_index: &WorkspaceDepIndex<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut rdeps_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pkg in ws_pkgs {
        for dep in &pkg.dependencies {
            if let Some(target_pkg) = dep_index.resolve(dep) {
                rdeps_adj
                    .entry(target_pkg.name.as_str().to_owned())
                    .or_default()
                    .insert(pkg.name.as_str().to_owned());
            }
        }
    }
    rdeps_adj
}

fn collect_transitive_rdeps(
    dirty_pkgs: &BTreeSet<String>,
    rdeps_adj: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut transitive = BTreeSet::new();
    let mut queue: VecDeque<String> = dirty_pkgs.iter().cloned().collect();
    while let Some(current) = queue.pop_front() {
        if let Some(dependents) = rdeps_adj.get(&current) {
            for dep_name in dependents {
                if transitive.insert(dep_name.clone()) {
                    queue.push_back(dep_name.clone());
                }
            }
        }
    }
    transitive
}

fn git_staged_files(root: &Path) -> Result<BTreeSet<String>, VcsError> {
    let out = run_git(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--name-only",
            "-z",
        ],
        None,
    )?;
    if !out.status.success() {
        return Err(VcsError::GitCommand {
            cmd: "git diff --cached --name-only".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    let mut files = BTreeSet::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_err| VcsError::NonUtf8Output)?;
        let norm = normalize_rel(s);
        if !is_excluded_vcs_path(&norm) {
            files.insert(norm);
        }
    }
    Ok(files)
}

fn git_dirty_files(root: &Path) -> Result<BTreeSet<String>, VcsError> {
    let out = run_git(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
        ],
        None,
    )?;
    if !out.status.success() {
        return Err(VcsError::GitCommand {
            cmd: "git status".to_owned(),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }

    let mut dirty = BTreeSet::new();
    let mut parts = out.stdout.split(|&b| b == 0);
    while let Some(rec) = parts.next() {
        if rec.is_empty() {
            continue;
        }
        let rec_str = std::str::from_utf8(rec).map_err(|_utf8_err| VcsError::NonUtf8Output)?;
        let Some((status, raw_path)) = rec_str.split_at_checked(3) else {
            continue;
        };
        let mut status_chars = status.chars();
        let x = status_chars.next().unwrap_or(' ');
        let y = status_chars.next().unwrap_or(' ');
        let path_norm = normalize_rel(raw_path);
        if !is_excluded_vcs_path(&path_norm) {
            dirty.insert(path_norm);
        }
        if (matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C'))
            && let Some(orig) = parts.next()
            && !orig.is_empty()
        {
            let orig_str =
                std::str::from_utf8(orig).map_err(|_utf8_err| VcsError::NonUtf8Output)?;
            let orig_norm = normalize_rel(orig_str);
            if !is_excluded_vcs_path(&orig_norm) {
                dirty.insert(orig_norm);
            }
        }
    }
    Ok(dirty)
}

fn git_unified_diff(root: &Path, env: &GitEnv) -> Result<String, VcsError> {
    let tmp = TempDir::new().map_err(|source| VcsError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let tmp_index = tmp.path().join("index");
    if env.index_path.is_file() {
        std::fs::copy(&env.index_path, &tmp_index).map_err(|source| VcsError::Io {
            path: env.index_path.clone(),
            source,
        })?;
    }

    let mut add_args = vec!["-c", "core.quotepath=false", "add", "-A", "--", "."];
    add_args.extend(DIFF_PATHSPEC_EXCLUDES);
    drop(run_git_checked(root, &add_args, Some(&tmp_index))?);

    let base = if env.is_unborn {
        EMPTY_TREE_OID
    } else {
        "HEAD"
    };
    let mut diff_args = vec![
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        base,
        "--",
        ".",
    ];
    diff_args.extend(DIFF_PATHSPEC_EXCLUDES);
    run_git_checked(root, &diff_args, Some(&tmp_index))
}

fn run_git(root: &Path, args: &[&str], git_index: Option<&Path>) -> Result<Output, VcsError> {
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(root);
    if let Some(idx) = git_index {
        cmd.env("GIT_INDEX_FILE", idx);
    }
    cmd.output().map_err(|source| VcsError::Io {
        path: root.to_path_buf(),
        source,
    })
}

fn run_git_checked(
    root: &Path,
    args: &[&str],
    git_index: Option<&Path>,
) -> Result<String, VcsError> {
    let out = run_git(root, args, git_index)?;
    if !out.status.success() {
        return Err(VcsError::GitCommand {
            cmd: format!("git {}", args.join(" ")),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    String::from_utf8(out.stdout).map_err(|_utf8_err| VcsError::NonUtf8Output)
}

fn normalize_rel(rel: &str) -> String {
    normalize_rel_path(rel).trim_end_matches('/').to_owned()
}

fn git_resolve_oid(root: &Path, rev: &str) -> Result<String, VcsError> {
    let out = run_git_checked(root, &["rev-parse", "--verify", rev], None)?;
    Ok(out.trim().to_owned())
}

fn git_dirty_files_since(root: &Path, base_ref: &str) -> Result<BTreeSet<String>, VcsError> {
    if base_ref != EMPTY_TREE_OID {
        let _verified = git_resolve_oid(root, base_ref)?;
    }
    let out = run_git(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            base_ref,
            "--",
        ],
        None,
    )?;
    if !out.status.success() {
        return Err(VcsError::GitCommand {
            cmd: format!("git diff --name-only {base_ref}"),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    let mut files = git_dirty_files(root)?;
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(raw).map_err(|_err| VcsError::NonUtf8Output)?;
        let norm = normalize_rel(s);
        if !is_excluded_vcs_path(&norm) {
            files.insert(norm);
        }
    }
    Ok(files)
}

fn git_ref_file_contents(
    root: &Path,
    base_ref: &str,
    norm: &str,
) -> Result<Option<String>, VcsError> {
    if base_ref == EMPTY_TREE_OID {
        return Ok(None);
    }
    let _verified = git_resolve_oid(root, base_ref)?;
    let ls = run_git(
        root,
        &[
            "-c",
            "core.quotepath=false",
            "ls-tree",
            "-z",
            "--name-only",
            base_ref,
            "--",
            norm,
        ],
        None,
    )?;
    if !ls.status.success() {
        return Err(VcsError::GitCommand {
            cmd: format!("git ls-tree {base_ref} -- {norm}"),
            status: ls.status.code(),
            stderr: String::from_utf8_lossy(&ls.stderr).into_owned(),
        });
    }
    if ls.stdout.is_empty() {
        return Ok(None);
    }
    let spec = format!("{base_ref}:{norm}");
    let text = run_git_checked(root, &["show", &spec], None)?;
    Ok(Some(text))
}

fn git_unified_diff_since(root: &Path, env: &GitEnv, base_ref: &str) -> Result<String, VcsError> {
    if base_ref != EMPTY_TREE_OID {
        let _verified = git_resolve_oid(root, base_ref)?;
    }
    let tmp = TempDir::new().map_err(|source| VcsError::Io {
        path: root.to_path_buf(),
        source,
    })?;
    let tmp_index = tmp.path().join("index");
    if env.index_path.is_file() {
        std::fs::copy(&env.index_path, &tmp_index).map_err(|source| VcsError::Io {
            path: env.index_path.clone(),
            source,
        })?;
    }

    let mut add_args = vec!["-c", "core.quotepath=false", "add", "-A", "--", "."];
    add_args.extend(DIFF_PATHSPEC_EXCLUDES);
    drop(run_git_checked(root, &add_args, Some(&tmp_index))?);

    let mut diff_args = vec![
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        base_ref,
        "--",
        ".",
    ];
    diff_args.extend(DIFF_PATHSPEC_EXCLUDES);
    run_git_checked(root, &diff_args, Some(&tmp_index))
}

#[cfg(test)]
mod tests {
    use super::nogit::is_excluded_vcs_path;
    use super::{deepest_owning_package, normalize_rel};

    #[test]
    fn path_normalization_and_owner_matching_work() {
        assert_eq!(normalize_rel(r".\src\lib.rs"), "src/lib.rs");
        assert!(is_excluded_vcs_path(".archgate/stop_state.json"));
        assert!(is_excluded_vcs_path("crates/a/target/debug/x"));
        assert!(!is_excluded_vcs_path("src/target_mod.rs"));
        let dirs = vec![
            (String::new(), "root_pkg".to_owned()),
            ("crates/sub".to_owned(), "sub_pkg".to_owned()),
        ];
        assert_eq!(
            deepest_owning_package(&dirs, "crates/sub/src/lib.rs").as_deref(),
            Some("sub_pkg")
        );
    }
}
