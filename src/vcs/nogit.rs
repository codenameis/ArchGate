use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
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
    save_nogit_snapshot_with_ops(paths, &workspace::write_bytes_atomic, &rename_path)
}

fn rename_path(from: &Path, to: &Path) -> Result<(), WorkspaceError> {
    std::fs::rename(from, to).map_err(|source| WorkspaceError::Io {
        path: to.to_path_buf(),
        source,
    })
}

fn save_nogit_snapshot_with_ops<W, R>(
    paths: &WorkspacePaths,
    write_file_fn: &W,
    rename_dir_fn: &R,
) -> Result<(), WorkspaceError>
where
    W: Fn(&Path, &[u8]) -> Result<(), WorkspaceError>,
    R: Fn(&Path, &Path) -> Result<(), WorkspaceError>,
{
    let parent = paths.nogit_snapshots_dir.parent().unwrap_or(&paths.root);
    let pid = std::process::id();
    let staging_dir = parent.join(format!("snapshots.staging.{pid}"));
    let backup_dir = parent.join(format!("snapshots.bak.{pid}"));
    cleanup_dir_best_effort(&staging_dir);
    cleanup_dir_best_effort(&backup_dir);

    let files = collect_workspace_file_hashes(&paths.root)?;
    if let Err(err) = std::fs::create_dir_all(&staging_dir) {
        return Err(WorkspaceError::Io {
            path: staging_dir,
            source: err,
        });
    }

    let mut state = BTreeMap::new();
    for (rel, (abs, sha)) in files {
        let dest = staging_dir.join(&rel);
        let bytes = match std::fs::read(&abs) {
            Ok(b) => b,
            Err(source) => {
                cleanup_dir_best_effort(&staging_dir);
                return Err(WorkspaceError::Io { path: abs, source });
            }
        };
        if let Err(err) = write_file_fn(&dest, &bytes) {
            cleanup_dir_best_effort(&staging_dir);
            return Err(err);
        }
        state.insert(rel, sha);
    }

    let had_existing = paths.nogit_snapshots_dir.exists();
    if had_existing && let Err(err) = rename_path(&paths.nogit_snapshots_dir, &backup_dir) {
        cleanup_dir_best_effort(&staging_dir);
        return Err(err);
    }

    if let Err(err) = rename_dir_fn(&staging_dir, &paths.nogit_snapshots_dir) {
        if had_existing {
            drop(std::fs::rename(&backup_dir, &paths.nogit_snapshots_dir));
        }
        cleanup_dir_best_effort(&staging_dir);
        return Err(err);
    }

    if let Err(err) = workspace::write_json_atomic(&paths.nogit_state, &state) {
        cleanup_dir_best_effort(&paths.nogit_snapshots_dir);
        if had_existing {
            drop(std::fs::rename(&backup_dir, &paths.nogit_snapshots_dir));
        }
        return Err(err);
    }

    if had_existing {
        cleanup_dir_best_effort(&backup_dir);
    }
    Ok(())
}

fn cleanup_dir_best_effort(path: &Path) {
    if path.exists() {
        drop(std::fs::remove_dir_all(path));
    }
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

pub(super) fn collect_changed_lines(
    root: &Path,
    target_files: &BTreeSet<String>,
    mut head_contents: impl FnMut(&str) -> Result<Option<String>, crate::vcs::VcsError>,
) -> Result<BTreeMap<String, BTreeSet<usize>>, crate::vcs::VcsError> {
    let mut out = BTreeMap::new();
    for rel in target_files {
        let norm = crate::workspace::normalize_rel_path(rel)
            .trim_end_matches('/')
            .to_owned();
        let Some(after) = read_optional_utf8(&root.join(&norm))? else {
            continue;
        };
        let before = head_contents(&norm)?.unwrap_or_default();
        let before_norm = before.replace("\r\n", "\n");
        let after_norm = after.replace("\r\n", "\n");
        let diff = TextDiff::from_lines(&before_norm, &after_norm);
        let lines = diff
            .iter_all_changes()
            .filter(|c| c.tag() == ChangeTag::Insert)
            .filter_map(|c| c.new_index().map(|idx| idx + 1))
            .collect();
        out.insert(rel.clone(), lines);
    }
    Ok(out)
}

pub(super) fn deepest_owning_package(
    pkg_dirs: &[(String, String)],
    rel_file: &str,
) -> Option<String> {
    let mut best: Option<(usize, &str)> = None;
    for (dir, name) in pkg_dirs {
        let matches = dir.is_empty()
            || rel_file == dir
            || rel_file
                .strip_prefix(dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && best.is_none_or(|(best_len, _)| dir.len() > best_len) {
            best = Some((dir.len(), name.as_str()));
        }
    }
    best.map(|(_, name)| name.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn save_nogit_snapshot_rolls_back_cleanly_on_staging_or_swap_failure() {
        use super::{rename_path, save_nogit_snapshot, save_nogit_snapshot_with_ops};
        use crate::workspace::{self, WorkspaceError, WorkspacePaths};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"snap_rb\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn v1() -> i32 { 1 }\n").unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        save_nogit_snapshot(&paths).unwrap();

        let state_before = std::fs::read_to_string(&paths.nogit_state).unwrap();
        let snap_before =
            std::fs::read_to_string(paths.nogit_snapshots_dir.join("src/lib.rs")).unwrap();
        assert!(snap_before.contains("v1"));

        std::fs::write(tmp.path().join("src/lib.rs"), "pub fn v2() -> i32 { 2 }\n").unwrap();
        let fail_write = |dest: &std::path::Path, bytes: &[u8]| -> Result<(), WorkspaceError> {
            if dest.ends_with("src/lib.rs") || dest.ends_with("lib.rs") {
                return Err(WorkspaceError::Io {
                    path: dest.to_path_buf(),
                    source: std::io::Error::other("injected staging failure"),
                });
            }
            workspace::write_bytes_atomic(dest, bytes)
        };
        assert!(save_nogit_snapshot_with_ops(&paths, &fail_write, &rename_path).is_err());
        assert_eq!(
            std::fs::read_to_string(&paths.nogit_state).unwrap(),
            state_before
        );
        assert_eq!(
            std::fs::read_to_string(paths.nogit_snapshots_dir.join("src/lib.rs")).unwrap(),
            snap_before
        );
        let staging_leftovers: Vec<_> = std::fs::read_dir(tmp.path().join(".archgate"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains("staging"))
            .collect();
        assert_eq!(staging_leftovers.len(), 0);

        let fail_rename = |_from: &std::path::Path, to: &std::path::Path| {
            Err(WorkspaceError::Io {
                path: to.to_path_buf(),
                source: std::io::Error::other("injected swap rename failure"),
            })
        };
        assert!(
            save_nogit_snapshot_with_ops(&paths, &workspace::write_bytes_atomic, &fail_rename)
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&paths.nogit_state).unwrap(),
            state_before
        );
        assert_eq!(
            std::fs::read_to_string(paths.nogit_snapshots_dir.join("src/lib.rs")).unwrap(),
            snap_before
        );
    }
}
