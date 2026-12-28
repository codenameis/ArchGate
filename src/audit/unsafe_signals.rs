use std::collections::{BTreeMap, BTreeSet};

use crate::graph::WorkspaceGraph;
use crate::policy::{BoundariesPolicy, FileRole, PolicyMode};
use crate::vcs::{VcsError, WorkspaceContext};
use crate::workspace::WorkspacePaths;

use super::mod_index::WorkspaceModIndex;
use super::signals::SignalFinding;

pub(super) fn collect_unsafe_signals(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    graph: &WorkspaceGraph,
    scope_ctx: (
        &WorkspaceModIndex<'_>,
        &BoundariesPolicy,
        Option<&BTreeSet<String>>,
    ),
    findings: &mut Vec<SignalFinding>,
) -> Result<usize, VcsError> {
    let (mod_idx, policy, scope_files) = scope_ctx;
    let unsafe_count = count_scoped_prod_unsafe(graph, scope_files);
    let target_unsafe_files = collect_scoped_unsafe_files(graph, scope_files);
    let changed_lines = if target_unsafe_files.is_empty() {
        None
    } else {
        Some(ctx.vcs.changed_lines_by_file(paths, &target_unsafe_files)?)
    };
    append_unsafe_surface_signals(
        &UnsafeSignalInput {
            graph,
            mod_idx,
            policy,
            scope_files,
            changed_lines: changed_lines.as_ref(),
        },
        findings,
    );
    Ok(unsafe_count)
}

fn count_scoped_prod_unsafe(
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
) -> usize {
    graph
        .files
        .iter()
        .filter(|(rel, analyzed)| {
            analyzed.role == FileRole::Prod && scope_files.is_none_or(|s| s.contains(*rel))
        })
        .map(|(_, analyzed)| analyzed.summary.unsafe_usages.len())
        .sum()
}

fn collect_scoped_unsafe_files(
    graph: &WorkspaceGraph,
    scope_files: Option<&BTreeSet<String>>,
) -> BTreeSet<String> {
    let Some(scope) = scope_files else {
        return BTreeSet::new();
    };
    scope
        .iter()
        .filter(|rel| {
            graph
                .files
                .get(*rel)
                .is_some_and(|a| a.role == FileRole::Prod && !a.summary.unsafe_usages.is_empty())
        })
        .cloned()
        .collect()
}

pub(super) struct UnsafeSignalInput<'a> {
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) mod_idx: &'a WorkspaceModIndex<'a>,
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
    pub(super) changed_lines: Option<&'a BTreeMap<String, BTreeSet<usize>>>,
}

pub(super) fn append_unsafe_surface_signals(
    input: &UnsafeSignalInput<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    let UnsafeSignalInput {
        graph,
        mod_idx,
        policy,
        scope_files,
        changed_lines,
    } = *input;
    if let Some(scope) = scope_files {
        append_diff_unsafe_signals(graph, scope, changed_lines, findings);
        return;
    }
    if policy.policy_mode != PolicyMode::Explicit {
        return;
    }
    append_explicit_full_repo_signals(graph, mod_idx, policy, findings);
}

fn append_diff_unsafe_signals(
    graph: &WorkspaceGraph,
    scope: &BTreeSet<String>,
    changed_lines: Option<&BTreeMap<String, BTreeSet<usize>>>,
    findings: &mut Vec<SignalFinding>,
) {
    let Some(line_map) = changed_lines else {
        return;
    };
    for rel_path in scope {
        let Some(analyzed) = graph.files.get(rel_path) else {
            continue;
        };
        if analyzed.role != FileRole::Prod || analyzed.summary.unsafe_usages.is_empty() {
            continue;
        }
        let Some(changed) = line_map.get(rel_path) else {
            continue;
        };
        if changed.is_empty() {
            continue;
        }
        let mut seen_lines = BTreeSet::new();
        for usage in &analyzed.summary.unsafe_usages {
            let start = usage.span_start.max(1);
            let end = usage.span_end.max(start);
            if changed.range(start..=end).next().is_some() {
                let line = usage.line.max(1);
                if seen_lines.insert(line) {
                    findings.push(SignalFinding {
                        rule_id: "SIG-UNSAFE-SURFACE-001".to_owned(),
                        severity: crate::policy::Severity::Warning,
                        file: rel_path.clone(),
                        line,
                        detail: format!("{}:{}", usage.kind, usage.symbol),
                        message: format!(
                            "touched unsafe surface `{}` (`{}`)",
                            usage.kind, usage.symbol
                        ),
                    });
                }
            }
        }
    }
}

fn append_explicit_full_repo_signals(
    graph: &WorkspaceGraph,
    mod_idx: &WorkspaceModIndex<'_>,
    policy: &BoundariesPolicy,
    findings: &mut Vec<SignalFinding>,
) {
    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let Some((pkg, _)) = mod_idx.file_mod.get(rel_path) else {
            continue;
        };
        if !policy.crate_allows_unsafe(pkg) {
            continue;
        }
        for surf in &analyzed.summary.unsafe_surfaces {
            findings.push(SignalFinding {
                rule_id: "SIG-UNSAFE-SURFACE-001".to_owned(),
                severity: crate::policy::Severity::Warning,
                file: rel_path.clone(),
                line: surf.line.max(1),
                detail: format!("{}:{}", surf.kind, surf.symbol),
                message: format!(
                    "unsafe boundary `{}` (`{}`) in `allow_unsafe` crate `{pkg}` (safety_doc={})",
                    surf.kind, surf.symbol, surf.has_safety_doc
                ),
            });
        }
        for usage in &analyzed.summary.unsafe_usages {
            if usage.kind == "unsafe_block" {
                findings.push(SignalFinding {
                    rule_id: "SIG-UNSAFE-SURFACE-001".to_owned(),
                    severity: crate::policy::Severity::Warning,
                    file: rel_path.clone(),
                    line: usage.line.max(1),
                    detail: format!("unsafe_block:{}", usage.symbol),
                    message: format!(
                        "`unsafe` block in `{}` inside `allow_unsafe` crate `{pkg}`",
                        usage.symbol
                    ),
                });
            }
        }
    }
}
