use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;
use walkdir::WalkDir;

const RECEIPT_TRACKED_CONFIGS: [&str; 7] = [
    "boundaries.toml",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    ".archgate/baseline.json",
];

#[derive(Debug, Error)]
pub enum WorkspaceError {
    #[error("workspace I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("invalid glob pattern '{pattern}': {source}")]
    Glob {
        pattern: String,
        #[source]
        source: globset::Error,
    },
    #[error("path '{0}' escapes workspace root")]
    PathEscape(PathBuf),
    #[error("symlink traversal exceeded max depth at '{0}'")]
    SymlinkLoop(PathBuf),
    #[error("non-UTF-8 path encountered: {0:?}")]
    NonUtf8Path(OsString),
    #[error("forbidden privileged action '{0:?}' in agent mode")]
    AgentForbiddenFlag(PrivilegedAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedAction {
    UnlockConfig,
    SnapshotUpdate,
    WriteBaseline,
    InitForce,
}

pub fn path_to_slash_string(path: &Path) -> Result<String, WorkspaceError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        let s = comp
            .as_os_str()
            .to_str()
            .ok_or_else(|| WorkspaceError::NonUtf8Path(comp.as_os_str().to_os_string()))?;
        parts.push(s);
    }
    Ok(parts.join("/"))
}

pub fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> Result<(), WorkspaceError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|source| WorkspaceError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let mut tmp = NamedTempFile::new_in(parent).map_err(|source| WorkspaceError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    tmp.write_all(bytes).map_err(|source| WorkspaceError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;
    tmp.flush().map_err(|source| WorkspaceError::Io {
        path: tmp.path().to_path_buf(),
        source,
    })?;
    tmp.persist(path).map_err(|err| WorkspaceError::Io {
        path: path.to_path_buf(),
        source: err.error,
    })?;
    Ok(())
}

pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), WorkspaceError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes)
}

#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let (Some(&c_hi), Some(&c_lo)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c_hi));
            out.push(char::from(c_lo));
        }
    }
    out
}

#[must_use]
pub(super) fn hash_str_prefix16(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let hex = encode_hex(&hasher.finalize());
    hex.chars().take(16).collect()
}

pub(super) fn read_head_oid(root: &Path) -> Result<String, WorkspaceError> {
    let dot_git = root.join(".git");
    let Some(git_dir) = resolve_git_dir(root, &dot_git)? else {
        return Ok("nogit".to_owned());
    };
    let head_path = git_dir.join("HEAD");
    let head_raw = std::fs::read_to_string(&head_path).map_err(|source| WorkspaceError::Io {
        path: head_path,
        source,
    })?;
    let head = head_raw.trim();
    let Some(ref_name) = head.strip_prefix("ref:").map(str::trim) else {
        return Ok(head.to_owned());
    };

    let common_dir = resolve_common_dir(&git_dir)?;
    if let Some(oid) = read_loose_ref(&git_dir, common_dir.as_deref(), ref_name)? {
        return Ok(oid);
    }
    if let Some(oid) = read_packed_ref(&git_dir, common_dir.as_deref(), ref_name)? {
        return Ok(oid);
    }
    Ok("unborn".to_owned())
}

pub(super) fn compute_tree_sha256(
    root: &Path,
    extra_globs: &[String],
) -> Result<String, WorkspaceError> {
    let matcher = build_tree_globset(extra_globs)?;
    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();

    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        let name = entry.file_name();
        !(entry.depth() > 0
            && entry.file_type().is_dir()
            && (name == ".git" || name == "target" || name == ".archgate" || name == ".agents"))
    });

    for entry_res in walker {
        let entry = entry_res.map_err(|err| {
            let p = err.path().unwrap_or(root).to_path_buf();
            let source = err
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("walkdir error"));
            WorkspaceError::Io { path: p, source }
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel_path) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_str = path_to_slash_string(rel_path)?;
        if is_receipt_tracked_path(&rel_str, &matcher) {
            files.insert(rel_str, entry.into_path());
        }
    }

    let baseline_abs = root.join(".archgate").join("baseline.json");
    if baseline_abs.is_file() && is_receipt_tracked_path(".archgate/baseline.json", &matcher) {
        files.insert(".archgate/baseline.json".to_owned(), baseline_abs);
    }

    let mut hasher = Sha256::new();
    for (rel_str, abs_path) in files {
        let bytes = std::fs::read(&abs_path).map_err(|source| WorkspaceError::Io {
            path: abs_path,
            source,
        })?;
        hasher.update(rel_str.as_bytes());
        hasher.update([0_u8]);
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
        hasher.update([0_u8]);
    }
    Ok(encode_hex(&hasher.finalize()))
}

fn resolve_git_dir(root: &Path, dot_git: &Path) -> Result<Option<PathBuf>, WorkspaceError> {
    match std::fs::symlink_metadata(dot_git) {
        Ok(meta) if meta.is_dir() => Ok(Some(dot_git.to_path_buf())),
        Ok(meta) if meta.is_file() => {
            let content =
                std::fs::read_to_string(dot_git).map_err(|source| WorkspaceError::Io {
                    path: dot_git.to_path_buf(),
                    source,
                })?;
            let Some(raw_dir) = content.trim().strip_prefix("gitdir:") else {
                return Ok(None);
            };
            let target = Path::new(raw_dir.trim());
            let resolved = if target.is_absolute() {
                target.to_path_buf()
            } else {
                root.join(target)
            };
            Ok(Some(resolved))
        }
        Ok(_) => Ok(None),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(WorkspaceError::Io {
            path: dot_git.to_path_buf(),
            source,
        }),
    }
}

fn resolve_common_dir(git_dir: &Path) -> Result<Option<PathBuf>, WorkspaceError> {
    let commondir_path = git_dir.join("commondir");
    match std::fs::read_to_string(&commondir_path) {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let p = Path::new(trimmed);
            Ok(Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                git_dir.join(p)
            }))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(WorkspaceError::Io {
            path: commondir_path,
            source,
        }),
    }
}

fn read_loose_ref(
    git_dir: &Path,
    common_dir: Option<&Path>,
    ref_name: &str,
) -> Result<Option<String>, WorkspaceError> {
    for base in std::iter::once(git_dir).chain(common_dir) {
        let ref_file = base.join(ref_name);
        match std::fs::read_to_string(&ref_file) {
            Ok(text) => {
                let oid = text.trim();
                if !oid.is_empty() {
                    return Ok(Some(oid.to_owned()));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(WorkspaceError::Io {
                    path: ref_file,
                    source,
                });
            }
        }
    }
    Ok(None)
}

fn read_packed_ref(
    git_dir: &Path,
    common_dir: Option<&Path>,
    ref_name: &str,
) -> Result<Option<String>, WorkspaceError> {
    for base in std::iter::once(git_dir).chain(common_dir) {
        let packed_path = base.join("packed-refs");
        match std::fs::read_to_string(&packed_path) {
            Ok(text) => {
                for line in text.lines() {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                        continue;
                    }
                    if let Some((oid, rname)) = line.split_once(' ')
                        && rname.trim() == ref_name
                    {
                        return Ok(Some(oid.trim().to_owned()));
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(WorkspaceError::Io {
                    path: packed_path,
                    source,
                });
            }
        }
    }
    Ok(None)
}

fn build_tree_globset(extra_globs: &[String]) -> Result<GlobSet, WorkspaceError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in extra_globs {
        let glob = Glob::new(pattern).map_err(|source| WorkspaceError::Glob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| WorkspaceError::Glob {
        pattern: extra_globs.join(", "),
        source,
    })
}

#[must_use]
pub fn is_receipt_tracked_path(rel_path: &str, extra_matcher: &GlobSet) -> bool {
    let norm = crate::policy::normalize_rel_path(rel_path);
    let is_rs = Path::new(&norm)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"));
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    is_rs
        || file_name.eq_ignore_ascii_case("Cargo.toml")
        || norm.eq_ignore_ascii_case("Cargo.lock")
        || RECEIPT_TRACKED_CONFIGS
            .iter()
            .any(|cfg| norm.eq_ignore_ascii_case(cfg))
        || extra_matcher.is_match(&norm)
}

pub fn has_receipt_tracked_change(
    changed: &std::collections::BTreeSet<String>,
    extra_globs: &[String],
) -> Result<bool, WorkspaceError> {
    let matcher = build_tree_globset(extra_globs)?;
    Ok(changed
        .iter()
        .any(|rel| is_receipt_tracked_path(rel, &matcher)))
}
