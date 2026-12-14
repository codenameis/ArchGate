use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use similar::TextDiff;
use walkdir::WalkDir;

use crate::policy;
use crate::workspace::{self, WorkspaceError, WorkspacePaths, encode_hex, path_to_slash_string};

pub(super) fn is_excluded_vcs_path(rel_path: &str) -> bool {
    policy::is_runtime_artifact(rel_path)
        || rel_path == "target"
        || rel_path.starts_with("target/")
        || rel_path.contains("/target/")
}

pub(super) fn save_nogit_snapshot(paths: &WorkspacePaths) -> Result<(), WorkspaceError> {
    if paths.nogit_snapshots_dir.exists() {
        std::fs::remove_dir_all(&paths.nogit_snapshots_dir).map_err(|source| {
            WorkspaceError::Io {
                path: paths.nogit_snapshots_dir.clone(),
                source,
            }
        })?;
    }
    let files = collect_workspace_file_hashes(&paths.root)?;
    let mut state = BTreeMap::new();
    for (rel, (abs, sha)) in files {
        let dest = paths.nogit_snapshots_dir.join(&rel);
        let bytes =
            std::fs::read(&abs).map_err(|source| WorkspaceError::Io { path: abs, source })?;
        workspace::write_bytes_atomic(&dest, &bytes)?;
        state.insert(rel, sha);
    }
    workspace::write_json_atomic(&paths.nogit_state, &state)?;
    Ok(())
}

pub(super) fn nogit_dirty_files(
    paths: &WorkspacePaths,
) -> Result<BTreeSet<String>, WorkspaceError> {
    let baseline: BTreeMap<String, String> = match std::fs::read_to_string(&paths.nogit_state) {
        Ok(raw) => serde_json::from_str(&raw)?,
        Err(err) if err.kind() == ErrorKind::NotFound => BTreeMap::new(),
        Err(source) => {
            return Err(WorkspaceError::Io {
                path: paths.nogit_state.clone(),
                source,
            });
        }
    };
    let current = collect_workspace_file_hashes(&paths.root)?;
    let mut dirty = BTreeSet::new();

    for (rel, (_, cur_sha)) in &current {
        if baseline.get(rel) != Some(cur_sha) {
            dirty.insert(rel.clone());
        }
    }
    for rel in baseline.keys() {
        if !current.contains_key(rel) {
            dirty.insert(rel.clone());
        }
    }
    Ok(dirty)
}

pub(super) fn nogit_unified_diff(paths: &WorkspacePaths) -> Result<String, WorkspaceError> {
    let mut all_paths = BTreeSet::new();
    let current = collect_workspace_file_hashes(&paths.root)?;
    all_paths.extend(current.keys().cloned());

    if paths.nogit_snapshots_dir.is_dir() {
        for entry in WalkDir::new(&paths.nogit_snapshots_dir) {
            let entry = entry.map_err(|err| walk_err_to_ws(err, &paths.nogit_snapshots_dir))?;
            if entry.file_type().is_file()
                && let Ok(rel) = entry.path().strip_prefix(&paths.nogit_snapshots_dir)
            {
                all_paths.insert(path_to_slash_string(rel)?);
            }
        }
    }

    let mut out = String::new();
    for rel in all_paths {
        let before = read_optional_utf8(&paths.nogit_snapshots_dir.join(&rel))?.unwrap_or_default();
        let after = read_optional_utf8(&paths.root.join(&rel))?.unwrap_or_default();
        if before == after {
            continue;
        }
        let diff = TextDiff::from_lines(&before, &after);
        let a_hdr = format!("a/{rel}");
        let b_hdr = format!("b/{rel}");
        let unified = diff.unified_diff().header(&a_hdr, &b_hdr).to_string();
        out.push_str("diff --git ");
        out.push_str(&a_hdr);
        out.push(' ');
        out.push_str(&b_hdr);
        out.push('\n');
        out.push_str(&unified);
    }
    Ok(out)
}

pub(super) fn read_optional_utf8(path: &Path) -> Result<Option<String>, WorkspaceError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(WorkspaceError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn collect_workspace_file_hashes(
    root: &Path,
) -> Result<BTreeMap<String, (PathBuf, String)>, WorkspaceError> {
    let mut map = BTreeMap::new();
    let walker = WalkDir::new(root).into_iter().filter_entry(|entry| {
        let name = entry.file_name();
        !(entry.depth() > 0
            && entry.file_type().is_dir()
            && (name == ".git" || name == "target" || name == ".archgate" || name == ".agents"))
    });
    for entry_res in walker {
        let entry = entry_res.map_err(|err| walk_err_to_ws(err, root))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel_str = path_to_slash_string(rel)?;
        if is_excluded_vcs_path(&rel_str) {
            continue;
        }
        let abs = entry.into_path();
        let bytes = std::fs::read(&abs).map_err(|source| WorkspaceError::Io {
            path: abs.clone(),
            source,
        })?;
        let sha = encode_hex(&Sha256::digest(&bytes));
        map.insert(rel_str, (abs, sha));
    }
    Ok(map)
}

fn walk_err_to_ws(err: walkdir::Error, fallback: &Path) -> WorkspaceError {
    let path = err.path().unwrap_or(fallback).to_path_buf();
    let source = err
        .into_io_error()
        .unwrap_or_else(|| std::io::Error::other("walkdir error"));
    WorkspaceError::Io { path, source }
}
