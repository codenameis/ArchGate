use std::collections::BTreeSet;
use std::path::Path;

use cargo_metadata::{Metadata, TargetKind};
use globset::{Glob, GlobSetBuilder};

use crate::policy::PackageTargetSummary;
use crate::vcs::DirtyPackages;

const ROOT_PROMOTE_FILES: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "clippy.toml",
    ".clippy.toml",
    "boundaries.toml",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Fast,
    Verify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStrictness {
    Lenient,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    Online,
    Offline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceScopeMode {
    DiffDirty,
    FullWorkspace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictVerifyMode {
    Lenient,
    Strict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoScope {
    Workspace,
    Packages(Vec<String>),
}

impl CargoScope {
    #[must_use]
    pub fn to_cargo_args(&self) -> Vec<String> {
        match self {
            Self::Workspace => vec!["--workspace".to_owned()],
            Self::Packages(pkgs) if pkgs.is_empty() => vec!["--workspace".to_owned()],
            Self::Packages(pkgs) => pkgs
                .iter()
                .flat_map(|pkg| ["-p".to_owned(), pkg.clone()])
                .collect(),
        }
    }
}

pub struct ScopeInput<'a> {
    pub kind: ScopeKind,
    pub scope_mode: WorkspaceScopeMode,
    pub dirty_files: &'a BTreeSet<String>,
    pub dirty_packages: &'a DirtyPackages,
    pub receipt_extra_globs: &'a [String],
}

pub fn resolve_cargo_scope(input: &ScopeInput<'_>) -> Result<CargoScope, globset::Error> {
    if input.scope_mode == WorkspaceScopeMode::FullWorkspace {
        return Ok(CargoScope::Workspace);
    }

    let mut glob_builder = GlobSetBuilder::new();
    for pat in input.receipt_extra_globs {
        glob_builder.add(Glob::new(pat)?);
    }
    let extra_globs = glob_builder.build()?;

    for raw in input.dirty_files {
        let norm = normalize_rel(raw);
        if ROOT_PROMOTE_FILES.contains(&norm.as_str()) || extra_globs.is_match(&norm) {
            return Ok(CargoScope::Workspace);
        }
    }

    let mut pkgs: BTreeSet<String> = input.dirty_packages.dirty_pkgs.iter().cloned().collect();
    if input.kind == ScopeKind::Verify {
        pkgs.extend(
            input
                .dirty_packages
                .transitive_workspace_rdeps
                .iter()
                .cloned(),
        );
    }

    if pkgs.is_empty() {
        Ok(CargoScope::Workspace)
    } else {
        Ok(CargoScope::Packages(pkgs.into_iter().collect()))
    }
}

pub fn append_cargo_offline_args(args: &mut Vec<String>, network: NetworkMode) {
    if network == NetworkMode::Offline {
        args.push("--offline".to_owned());
        args.push("--locked".to_owned());
    }
}

pub fn append_mutants_offline_args(args: &mut Vec<String>, network: NetworkMode) {
    if network == NetworkMode::Offline {
        args.push("--cargo-arg=--offline".to_owned());
        args.push("--cargo-arg=--locked".to_owned());
    }
}

pub fn append_deny_offline_args(args: &mut Vec<String>, network: NetworkMode) {
    if network == NetworkMode::Offline {
        args.push("--offline".to_owned());
    }
}

#[must_use]
pub fn compress_fmt_check(raw_output: &str, root: &Path, max_issues: usize) -> String {
    let root_prefix = normalized_root_prefix(root);
    let mut files = BTreeSet::new();
    for line in raw_output.lines() {
        if let Some(rest) = line.strip_prefix("Diff in ")
            && let Some(rel) = extract_fmt_rel_path(rest, &root_prefix)
        {
            files.insert(rel);
        }
    }

    let mut out = Vec::new();
    if files.is_empty() {
        if let Some(first) = raw_output.lines().find(|l| !l.trim().is_empty()) {
            out.push(format!("FMT error: {}", first.trim()));
            out.push("(raw: .archgate/last_fail.log)".to_owned());
        }
        out.push("fix: cargo fmt --all".to_owned());
        return out.join("\n");
    }

    let total = files.len();
    for rel in files.into_iter().take(max_issues) {
        out.push(format!("FMT {rel}"));
    }
    if total > max_issues {
        out.push(format!(
            "... +{} more (raw: .archgate/last_fail.log)",
            total - max_issues
        ));
    }
    out.push("fix: cargo fmt --all".to_owned());
    out.join("\n")
}

pub(super) fn summarize_packages(metadata: &Metadata) -> Vec<PackageTargetSummary> {
    let ws_ids: BTreeSet<_> = metadata.workspace_members.iter().collect();
    metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .map(|pkg| PackageTargetSummary {
            name: pkg.name.as_str().to_owned(),
            has_lib_or_proc_macro: pkg.targets.iter().any(|t| {
                t.kind.contains(&TargetKind::Lib) || t.kind.contains(&TargetKind::ProcMacro)
            }),
        })
        .collect()
}

pub(super) fn scoped_lib_packages(metadata: &Metadata, scope: &CargoScope) -> Vec<String> {
    let ws_ids: BTreeSet<_> = metadata.workspace_members.iter().collect();
    metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .filter(|pkg| match scope {
            CargoScope::Workspace => true,
            CargoScope::Packages(names) => names.iter().any(|n| n == pkg.name.as_str()),
        })
        .filter(|pkg| {
            pkg.targets.iter().any(|t| {
                t.kind.contains(&TargetKind::Lib) || t.kind.contains(&TargetKind::ProcMacro)
            })
        })
        .map(|pkg| pkg.name.as_str().to_owned())
        .collect()
}

fn normalized_root_prefix(root: &Path) -> String {
    let slash = root.to_string_lossy().replace('\\', "/");
    let cleaned = slash.strip_prefix("//?/").unwrap_or(&slash);
    let trimmed = cleaned.trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn extract_fmt_rel_path(rest: &str, root_prefix: &str) -> Option<String> {
    let without_line_phrase = rest
        .split_once(" at line ")
        .map_or(rest, |(head, _)| head)
        .trim();
    let without_trailing_colon = without_line_phrase
        .strip_suffix(':')
        .unwrap_or(without_line_phrase);
    let without_line_num = strip_trailing_line_number(without_trailing_colon);
    let slash = without_line_num.replace('\\', "/");
    let no_verbatim = slash.strip_prefix("//?/").unwrap_or(&slash);
    let rel = if root_prefix.is_empty() {
        no_verbatim
    } else {
        strip_prefix_ascii_ci(no_verbatim, root_prefix).unwrap_or(no_verbatim)
    };
    let clean = rel.trim_start_matches("./").trim();
    (!clean.is_empty()).then(|| clean.to_owned())
}

fn strip_trailing_line_number(path_str: &str) -> &str {
    let Some((prefix, suffix)) = path_str.rsplit_once(':') else {
        return path_str;
    };
    if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) && prefix.len() > 1 {
        prefix
    } else {
        path_str
    }
}

fn strip_prefix_ascii_ci<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() < prefix.len() || !value.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = value.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

fn normalize_rel(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").to_owned()
}

#[must_use]
pub fn compress_ast_grep_json(stdout: &str, max_issues: usize) -> String {
    let Ok(serde_json::Value::Array(items)) =
        serde_json::from_str::<serde_json::Value>(stdout.trim())
    else {
        return "ast-grep scan failed (raw: .archgate/last_fail.log)".to_owned();
    };
    if items.is_empty() {
        return "ast-grep scan failed (raw: .archgate/last_fail.log)".to_owned();
    }
    let cap = max_issues.max(1);
    let mut lines = Vec::new();
    for item in items.iter().take(cap) {
        let rule = item
            .get("ruleId")
            .and_then(|v| v.as_str())
            .unwrap_or("ast-grep");
        let raw_file = item
            .get("file")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>");
        let slash_file = raw_file.replace('\\', "/");
        let norm_file = slash_file.trim_start_matches("./");
        let line = item
            .get("range")
            .and_then(|r| r.get("start"))
            .and_then(|s| s.get("line"))
            .and_then(serde_json::Value::as_u64)
            .map_or(1, |n| n + 1);
        let msg = item
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("rule violation");
        lines.push(format!("AST {rule} {norm_file}:{line}: {msg}"));
    }
    if items.len() > cap {
        lines.push(format!(
            "... +{} more (raw: .archgate/last_fail.log)",
            items.len() - cap
        ));
    }
    lines.join("\n")
}
