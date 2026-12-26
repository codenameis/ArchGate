use std::collections::BTreeSet;
use std::path::Path;

use tempfile::TempDir;

use super::nogit::is_excluded_vcs_path;
use super::{
    DIFF_PATHSPEC_EXCLUDES, EMPTY_TREE_OID, GitEnv, VcsError, git_dirty_files, normalize_rel,
    run_git, run_git_checked,
};

pub(super) fn git_resolve_oid(root: &Path, rev: &str) -> Result<String, VcsError> {
    let out = run_git_checked(root, &["rev-parse", "--verify", rev], None)?;
    Ok(out.trim().to_owned())
}

pub(super) fn git_dirty_files_since(
    root: &Path,
    base_ref: &str,
) -> Result<BTreeSet<String>, VcsError> {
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

pub(super) fn git_ref_file_contents(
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

pub(super) fn git_unified_diff_since(
    root: &Path,
    env: &GitEnv,
    base_ref: &str,
) -> Result<String, VcsError> {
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
