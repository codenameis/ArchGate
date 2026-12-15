use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use thiserror::Error;

use crate::graph::{self, GraphError};
use crate::policy;
use crate::vcs::{self, GitMode, VcsBackend, VcsError};
use crate::workspace::{WorkspacePaths, normalize_rel_path};

const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Error)]
pub enum GitHistoryError {
    #[error("git command `{cmd}` failed (status {status:?}): {stderr}")]
    GitCommand {
        cmd: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("git output was not valid UTF-8: {0}")]
    NonUtf8(#[from] std::string::FromUtf8Error),
    #[error("git I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Graph(#[from] GraphError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHistoryStatus {
    Available,
    NoGit,
    UnbornHead,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHistoryOptions {
    pub window_days: u32,
    pub max_files_per_commit: usize,
    pub max_line_log_fns: usize,
    pub git_mode: GitMode,
}

impl Default for GitHistoryOptions {
    fn default() -> Self {
        Self {
            window_days: 90,
            max_files_per_commit: 15,
            max_line_log_fns: 10,
            git_mode: GitMode::Auto,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoChangePair {
    pub file_a: String,
    pub file_b: String,
    pub co_change_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHistoryReport {
    pub status: GitHistoryStatus,
    pub file_churn: BTreeMap<String, usize>,
    pub co_changes: Vec<CoChangePair>,
    pub skipped_bulk_commits: usize,
}

impl GitHistoryReport {
    #[must_use]
    pub fn empty(status: GitHistoryStatus) -> Self {
        Self {
            status,
            file_churn: BTreeMap::new(),
            co_changes: Vec::new(),
            skipped_bulk_commits: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnHotspot {
    pub file: String,
    pub function: String,
    pub start_line: usize,
    pub end_line: usize,
    pub commit_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlameAge {
    pub file: String,
    pub line: usize,
    pub author_timestamp: i64,
    pub age_days: u64,
}

pub fn collect_git_history(
    paths: &WorkspacePaths,
    opts: &GitHistoryOptions,
) -> Result<GitHistoryReport, GitHistoryError> {
    let vcs = vcs::probe_vcs(paths, opts.git_mode)?;
    collect_git_history_with_vcs(paths, &vcs, opts)
}

pub(crate) fn collect_git_history_with_vcs(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    opts: &GitHistoryOptions,
) -> Result<GitHistoryReport, GitHistoryError> {
    if let Some(status) = unavailable_status_with_vcs(vcs, opts.git_mode) {
        return Ok(GitHistoryReport::empty(status));
    }

    let since_arg = format!("--since={}.days.ago", opts.window_days);
    let raw = run_git_checked(
        &paths.root,
        &[
            "log",
            "--no-merges",
            "-M",
            "--numstat",
            "--format=COMMIT:%H",
            &since_arg,
        ],
    )?;

    Ok(parse_numstat_history(&raw, opts.max_files_per_commit))
}

#[must_use]
pub fn parse_numstat_history(raw: &str, max_files_per_commit: usize) -> GitHistoryReport {
    let mut commits: Vec<BTreeSet<String>> = Vec::new();
    let mut current: Option<BTreeSet<String>> = None;

    for line in raw.lines() {
        if line.starts_with("COMMIT:") {
            if let Some(prev) = current.take() {
                commits.push(prev);
            }
            current = Some(BTreeSet::new());
            continue;
        }
        let Some(ref mut files) = current else {
            continue;
        };
        if let Some(rel) = parse_numstat_rust_path(line) {
            files.insert(rel);
        }
    }
    if let Some(last) = current {
        commits.push(last);
    }

    let mut file_churn: BTreeMap<String, usize> = BTreeMap::new();
    let mut pair_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut skipped_bulk_commits = 0usize;

    for files in commits {
        if files.is_empty() {
            continue;
        }
        if files.len() > max_files_per_commit {
            skipped_bulk_commits += 1;
            continue;
        }
        let ordered: Vec<String> = files.into_iter().collect();
        for f in &ordered {
            *file_churn.entry(f.clone()).or_insert(0) += 1;
        }
        let mut slice = ordered.as_slice();
        while let Some((first, tail)) = slice.split_first() {
            for second in tail {
                *pair_counts
                    .entry((first.clone(), second.clone()))
                    .or_insert(0) += 1;
            }
            slice = tail;
        }
    }

    let co_changes = pair_counts
        .into_iter()
        .map(|((file_a, file_b), co_change_count)| CoChangePair {
            file_a,
            file_b,
            co_change_count,
        })
        .collect();

    GitHistoryReport {
        status: GitHistoryStatus::Available,
        file_churn,
        co_changes,
        skipped_bulk_commits,
    }
}

pub fn collect_fn_hotspots(
    paths: &WorkspacePaths,
    candidate_files: &[String],
    opts: &GitHistoryOptions,
) -> Result<Vec<FnHotspot>, GitHistoryError> {
    if opts.git_mode == GitMode::Off || opts.max_line_log_fns == 0 {
        return Ok(Vec::new());
    }
    let backend = vcs::probe_vcs(paths, opts.git_mode)?;
    collect_fn_hotspots_with_vcs(paths, &backend, candidate_files, opts)
}

pub(crate) fn collect_fn_hotspots_with_vcs(
    paths: &WorkspacePaths,
    backend: &VcsBackend,
    candidate_files: &[String],
    opts: &GitHistoryOptions,
) -> Result<Vec<FnHotspot>, GitHistoryError> {
    if opts.git_mode == GitMode::Off || opts.max_line_log_fns == 0 {
        return Ok(Vec::new());
    }
    let VcsBackend::Git(env) = backend else {
        return Ok(Vec::new());
    };
    if env.is_unborn {
        return Ok(Vec::new());
    }

    let since_arg = format!("--since={}.days.ago", opts.window_days);
    let mut hotspots = Vec::new();
    let mut invocations = 0usize;

    for rel in candidate_files {
        if invocations >= opts.max_line_log_fns {
            break;
        }
        let norm = normalize_rel_path(rel);
        let Some(head_src) = backend.head_file_contents(paths, &norm)? else {
            continue;
        };
        let Ok(summary) = graph::parse_local_ast_summary(&head_src) else {
            continue;
        };
        for span in summary.fn_spans {
            if span.is_test || invocations >= opts.max_line_log_fns {
                continue;
            }
            invocations += 1;
            let range_arg = format!("{},{}:{}", span.start_line, span.end_line, norm);
            let out = run_git_checked(
                &paths.root,
                &[
                    "log",
                    "--no-merges",
                    "--format=COMMIT:%H",
                    "-L",
                    &range_arg,
                    "--no-patch",
                    &since_arg,
                ],
            )?;
            let commit_count = out.lines().filter(|l| l.starts_with("COMMIT:")).count();
            hotspots.push(FnHotspot {
                file: norm.clone(),
                function: span.name,
                start_line: span.start_line,
                end_line: span.end_line,
                commit_count,
            });
        }
    }

    Ok(hotspots)
}

pub fn blame_line_age_days(
    paths: &WorkspacePaths,
    rel_path: &str,
    line: usize,
    now_unix_secs: i64,
    git_mode: GitMode,
) -> Result<Option<BlameAge>, GitHistoryError> {
    let vcs = vcs::probe_vcs(paths, git_mode)?;
    if unavailable_status_with_vcs(&vcs, git_mode).is_some() {
        return Ok(None);
    }

    let norm = normalize_rel_path(rel_path);
    let line_spec = format!("{line},{line}");
    let out = run_git_checked(
        &paths.root,
        &[
            "blame",
            "--porcelain",
            "-L",
            &line_spec,
            "HEAD",
            "--",
            &norm,
        ],
    )?;
    let Some(author_timestamp) = parse_blame_author_time(&out) else {
        return Ok(None);
    };
    Ok(Some(BlameAge {
        file: norm,
        line,
        author_timestamp,
        age_days: compute_age_days(author_timestamp, now_unix_secs),
    }))
}

pub(crate) fn blame_file_line_ages(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    rel_path: &str,
    now_unix_secs: i64,
    git_mode: GitMode,
) -> Result<Option<BTreeMap<usize, u64>>, GitHistoryError> {
    if unavailable_status_with_vcs(vcs, git_mode).is_some() {
        return Ok(None);
    }
    let norm = normalize_rel_path(rel_path);
    let out = run_git_checked(&paths.root, &["blame", "--porcelain", "HEAD", "--", &norm])?;
    let ages = parse_blame_porcelain_line_times(&out)
        .into_iter()
        .map(|(line, ts)| (line, compute_age_days(ts, now_unix_secs)))
        .collect();
    Ok(Some(ages))
}

#[must_use]
fn parse_blame_porcelain_line_times(porcelain: &str) -> BTreeMap<usize, i64> {
    let (mut commit_times, mut line_times) = (BTreeMap::new(), BTreeMap::new());
    let (mut cur_oid, mut cur_line): (Option<String>, Option<usize>) = (None, None);
    for raw in porcelain.lines() {
        if raw.starts_with('\t') {
            (cur_oid, cur_line) = (None, None);
        } else if let Some(ts) = raw
            .strip_prefix("author-time ")
            .and_then(|s| s.trim().parse::<i64>().ok())
        {
            if let Some(oid) = &cur_oid {
                commit_times.insert(oid.clone(), ts);
            }
            if let Some(ln) = cur_line {
                line_times.insert(ln, ts);
            }
        } else if cur_line.is_none()
            && let Some((oid, ln)) = parse_porcelain_header(raw)
        {
            if let Some(&ts) = commit_times.get(&oid) {
                line_times.insert(ln, ts);
            }
            (cur_oid, cur_line) = (Some(oid), Some(ln));
        }
    }
    line_times
}

fn parse_porcelain_header(line: &str) -> Option<(String, usize)> {
    let mut parts = line.split_whitespace();
    let oid = parts.next()?;
    if oid.len() < 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let _orig_line = parts.next()?.parse::<usize>().ok()?;
    let final_line = parts.next()?.parse::<usize>().ok()?;
    Some((oid.to_owned(), final_line))
}

#[must_use]
pub fn parse_blame_author_time(porcelain: &str) -> Option<i64> {
    porcelain
        .lines()
        .find_map(|l| l.strip_prefix("author-time "))
        .and_then(|ts| ts.trim().parse::<i64>().ok())
}

#[must_use]
pub fn compute_age_days(author_timestamp: i64, now_unix_secs: i64) -> u64 {
    let delta = now_unix_secs.saturating_sub(author_timestamp).max(0);
    u64::try_from(delta / SECONDS_PER_DAY).unwrap_or(0)
}

fn unavailable_status_with_vcs(
    backend: &VcsBackend,
    git_mode: GitMode,
) -> Option<GitHistoryStatus> {
    if git_mode == GitMode::Off {
        return Some(GitHistoryStatus::Disabled);
    }
    match backend {
        VcsBackend::NoGit => Some(GitHistoryStatus::NoGit),
        VcsBackend::Git(env) if env.is_unborn => Some(GitHistoryStatus::UnbornHead),
        VcsBackend::Git(_) => None,
    }
}

fn parse_numstat_rust_path(line: &str) -> Option<String> {
    let mut parts = line.splitn(3, '\t');
    let _added = parts.next()?;
    let _deleted = parts.next()?;
    let raw_path = parts.next()?.trim();
    let resolved = resolve_git_rename_target(raw_path);
    let norm = normalize_rel_path(&resolved);
    if !is_tracked_rust_path(&norm) {
        return None;
    }
    Some(norm)
}

fn resolve_git_rename_target(raw: &str) -> String {
    if let Some((prefix, rest)) = raw.split_once('{')
        && let Some((inner, suffix)) = rest.split_once('}')
        && let Some((_, new_part)) = inner.split_once(" => ")
    {
        return format!("{prefix}{new_part}{suffix}");
    }
    if let Some((_, rhs)) = raw.split_once(" => ") {
        return rhs.to_owned();
    }
    raw.to_owned()
}

fn is_tracked_rust_path(norm: &str) -> bool {
    Path::new(norm)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        && !policy::is_runtime_artifact(norm)
        && norm != "target"
        && !norm.starts_with("target/")
        && !norm.contains("/target/")
}

fn run_git_checked(root: &Path, args: &[&str]) -> Result<String, GitHistoryError> {
    let out = Command::new("git").args(args).current_dir(root).output()?;
    if !out.status.success() {
        return Err(GitHistoryError::GitCommand {
            cmd: format!("git {}", args.join(" ")),
            status: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8(out.stdout)?)
}

#[cfg(test)]
mod tests {
    use super::{
        compute_age_days, parse_blame_author_time, parse_blame_porcelain_line_times,
        resolve_git_rename_target,
    };

    #[test]
    fn rename_and_blame_helpers_parse_cleanly() {
        assert_eq!(
            resolve_git_rename_target("src/{old.rs => new.rs}"),
            "src/new.rs"
        );
        assert_eq!(resolve_git_rename_target("a/x.rs => b/y.rs"), "b/y.rs");
        let porcelain = "abc 1 1 1\nauthor Dev\nauthor-time 1700000000\nsummary init\n";
        let ts = parse_blame_author_time(porcelain).unwrap();
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(compute_age_days(ts, ts + 5 * 86_400 + 123), 5);
    }

    #[test]
    fn porcelain_blame_cache_handles_repeat_commits_without_author_time() {
        let oid_a = "a".repeat(40);
        let oid_b = "b".repeat(40);
        let porcelain = format!(
            "{oid_a} 1 1 1\nauthor Dev\nauthor-time 1700000100\nfilename src/a.rs\n\tline 1\n\
             {oid_b} 2 2 1\nauthor Dev2\nauthor-time 1700000200\nfilename src/a.rs\n\tline 2\n\
             {oid_a} 3 3\nfilename src/a.rs\n\tline 3\n"
        );
        let times = parse_blame_porcelain_line_times(&porcelain);
        assert_eq!(times.get(&1), Some(&1_700_000_100));
        assert_eq!(times.get(&2), Some(&1_700_000_200));
        assert_eq!(times.get(&3), Some(&1_700_000_100));
    }
}
