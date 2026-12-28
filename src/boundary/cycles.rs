use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use cargo_metadata::{DependencyKind, Metadata, TargetKind};
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex};

use crate::policy::{self, Diagnostic, NetworkMode, Severity, ToolStrictness};
use crate::workspace::{WorkspaceDepIndex, WorkspacePaths, workspace_packages};

use super::layout::ModuleGraphEdge;

struct SccDiagnostic {
    diagnostic: Diagnostic,
    member_files: BTreeSet<String>,
}

pub(super) fn find_scoped_module_sccs_by_pkg(
    edges: &[ModuleGraphEdge],
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<Diagnostic> {
    let mut by_pkg: BTreeMap<usize, Vec<ModuleGraphEdge>> = BTreeMap::new();
    for edge in edges {
        by_pkg.entry(edge.pkg_idx).or_default().push(edge.clone());
    }
    let mut out = Vec::new();
    for pkg_edges in by_pkg.into_values() {
        let mut seen_keys = BTreeSet::new();
        for diag in find_scoped_graph_sccs(&pkg_edges, "module", scope_files) {
            seen_keys.insert(diag.baseline_key.clone());
            out.push(diag);
        }
        let mut parents = BTreeSet::from([String::new()]);
        for e in &pkg_edges {
            collect_parent_namespaces(&e.from_mod, &mut parents);
            collect_parent_namespaces(&e.to_mod, &mut parents);
        }
        for parent in parents {
            let projected = project_sibling_edges(&pkg_edges, &parent);
            if projected.is_empty() {
                continue;
            }
            for diag in find_scoped_graph_sccs(&projected, "module", scope_files) {
                if seen_keys.insert(diag.baseline_key.clone()) {
                    out.push(diag);
                }
            }
        }
    }
    out
}

fn collect_parent_namespaces(mod_path: &str, out: &mut BTreeSet<String>) {
    let mut cur = mod_path;
    while let Some((prefix, _)) = cur.rsplit_once("::") {
        out.insert(prefix.to_owned());
        cur = prefix;
    }
}

fn subtree_child(parent: &str, mod_path: &str) -> Option<String> {
    if parent.is_empty() {
        if mod_path.is_empty() || mod_path == "lib" || mod_path == "main" {
            return None;
        }
        return mod_path.split("::").next().map(str::to_owned);
    }
    let rest = mod_path
        .strip_prefix(parent)
        .and_then(|s| s.strip_prefix("::"))?;
    let child = rest.split("::").next()?;
    Some(format!("{parent}::{child}"))
}

fn project_sibling_edges(edges: &[ModuleGraphEdge], parent: &str) -> Vec<ModuleGraphEdge> {
    let mut out = Vec::new();
    for e in edges {
        let (Some(src), Some(dst)) = (
            subtree_child(parent, &e.from_mod),
            subtree_child(parent, &e.to_mod),
        ) else {
            continue;
        };
        if src == dst {
            continue;
        }
        out.push(ModuleGraphEdge {
            pkg_idx: e.pkg_idx,
            from_mod: src,
            to_mod: dst,
            weight: e.weight,
            from_file: e.from_file.clone(),
            line: e.line,
        });
    }
    out
}

fn find_scoped_graph_sccs(
    edges: &[ModuleGraphEdge],
    kind_label: &str,
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<Diagnostic> {
    find_graph_sccs(edges, kind_label)
        .into_iter()
        .filter(|item| {
            scope_files.is_none_or(|scope| item.member_files.iter().any(|f| scope.contains(f)))
        })
        .map(|item| item.diagnostic)
        .collect()
}

pub(super) fn check_crate_cycles(metadata: &Metadata) -> Vec<Diagnostic> {
    let dep_index = WorkspaceDepIndex::new(metadata);

    let mut edges = Vec::new();
    for &pkg in dep_index.packages() {
        let from = pkg.name.as_str().to_owned();
        for dep in &pkg.dependencies {
            if matches!(dep.kind, DependencyKind::Development) {
                continue;
            }
            if let Some(target_pkg) = dep_index.resolve(dep) {
                edges.push(ModuleGraphEdge {
                    pkg_idx: 0,
                    from_mod: from.clone(),
                    to_mod: target_pkg.name.as_str().to_owned(),
                    weight: 1,
                    from_file: format!("{from}/Cargo.toml"),
                    line: 1,
                });
            }
        }
    }
    find_graph_sccs(&edges, "crate")
        .into_iter()
        .map(|item| item.diagnostic)
        .collect()
}

fn find_graph_sccs(edges: &[ModuleGraphEdge], kind_label: &str) -> Vec<SccDiagnostic> {
    let mut graph = DiGraph::<String, (usize, String, usize)>::new();
    let mut indices: BTreeMap<String, NodeIndex> = BTreeMap::new();

    for edge in edges {
        let from_idx = *indices
            .entry(edge.from_mod.clone())
            .or_insert_with(|| graph.add_node(edge.from_mod.clone()));
        let to_idx = *indices
            .entry(edge.to_mod.clone())
            .or_insert_with(|| graph.add_node(edge.to_mod.clone()));
        graph.add_edge(
            from_idx,
            to_idx,
            (edge.weight, edge.from_file.clone(), edge.line),
        );
    }

    let mut diagnostics = Vec::new();
    for scc in tarjan_scc(&graph) {
        let is_self_loop = scc.len() == 1
            && scc
                .first()
                .is_some_and(|&node| graph.find_edge(node, node).is_some());
        if scc.len() <= 1 && !is_self_loop {
            continue;
        }
        let scc_set: BTreeSet<NodeIndex> = scc.iter().copied().collect();
        let members: Vec<String> = scc
            .iter()
            .filter_map(|&idx| graph.node_weight(idx).cloned())
            .collect();

        let mut member_files = BTreeSet::new();
        let mut min_edge: Option<(usize, String, String, String, usize)> = None;
        for &node in &scc {
            for edge_ref in graph.edges(node) {
                use petgraph::visit::EdgeRef;
                let target = edge_ref.target();
                if scc_set.contains(&target) {
                    let (weight, file, line) = edge_ref.weight();
                    member_files.insert(file.clone());
                    let from_name = graph.node_weight(node).cloned().unwrap_or_default();
                    let to_name = graph.node_weight(target).cloned().unwrap_or_default();
                    let candidate = (*weight, from_name, to_name, file.clone(), *line);
                    if min_edge.as_ref().is_none_or(|best| candidate.0 < best.0) {
                        min_edge = Some(candidate);
                    }
                }
            }
        }

        if let Some((_, from_mod, to_mod, file, line)) = min_edge {
            let cycle_key = policy::boundary_cycle_key(&members);
            let shared_sibling_parent = if kind_label == "module" && members.len() >= 2 {
                let first_parent = members
                    .first()
                    .and_then(|m| m.rsplit_once("::").map(|(p, _)| p));
                first_parent.filter(|p| {
                    members
                        .iter()
                        .all(|m| m.rsplit_once("::").map(|(mp, _)| mp) == Some(*p))
                })
            } else {
                None
            };
            let message = if let Some(parent) = shared_sibling_parent {
                format!(
                    "{kind_label} dependency cycle [{}] — sibling over-slicing cycle; apply Cohesive Merge Rule (merge back into `{parent}`) or cut feedback edge `{from_mod} -> {to_mod}`",
                    members.join(" -> ")
                )
            } else {
                format!(
                    "{kind_label} dependency cycle [{}] — cut feedback edge `{from_mod} -> {to_mod}`",
                    members.join(" -> ")
                )
            };
            diagnostics.push(SccDiagnostic {
                diagnostic: Diagnostic {
                    rule_id: "ARCH-002".to_owned(),
                    severity: Severity::Error,
                    file,
                    line,
                    message,
                    baseline_key: Some(cycle_key),
                },
                member_files,
            });
        }
    }
    diagnostics
}

pub(super) fn run_cargo_modules_acyclic(
    paths: &WorkspacePaths,
    metadata: &Metadata,
    strict_tools: ToolStrictness,
    network: NetworkMode,
    skipped_tools: &mut Vec<String>,
) -> Vec<Diagnostic> {
    let available = Command::new("cargo-modules")
        .arg("--version")
        .current_dir(&paths.root)
        .output()
        .is_ok_and(|out| out.status.success());

    if !available {
        skipped_tools.push("cargo-modules".to_owned());
        if strict_tools == ToolStrictness::Strict {
            return vec![Diagnostic {
                rule_id: "ARCH-002".to_owned(),
                severity: Severity::Error,
                file: "Cargo.toml".to_owned(),
                line: 1,
                message: "--strict-tools enabled but `cargo-modules` is not installed".to_owned(),
                baseline_key: None,
            }];
        }
        return Vec::new();
    }

    let mut diagnostics = Vec::new();
    for pkg in workspace_packages(metadata) {
        if !pkg
            .targets
            .iter()
            .any(|t| t.kind.iter().any(|k| matches!(k, TargetKind::Lib)))
        {
            continue;
        }
        let args = cargo_modules_dep_args(pkg.name.as_str(), network);
        let Ok(out) = Command::new("cargo-modules")
            .args(&args)
            .current_dir(&paths.root)
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let file = format!("{}/src/lib.rs", pkg.name);
            let key = policy::boundary_key("ARCH-002", "cargo_modules_cycle", &file);
            diagnostics.push(Diagnostic {
                rule_id: "ARCH-002".to_owned(),
                severity: Severity::Error,
                file,
                line: 1,
                message: format!(
                    "cargo-modules detected cycle in `{}`: {}",
                    pkg.name,
                    stderr.trim()
                ),
                baseline_key: Some(key),
            });
        }
    }
    diagnostics
}

fn cargo_modules_dep_args(pkg_name: &str, network: NetworkMode) -> Vec<&str> {
    let mut args = vec!["dependencies", "-p", pkg_name, "--lib", "--acyclic"];
    if network == NetworkMode::Offline {
        args.push("--offline");
    }
    args
}

#[cfg(test)]
mod tests {
    use super::cargo_modules_dep_args;
    use crate::policy::NetworkMode;

    #[test]
    fn cargo_modules_args_include_offline_when_requested() {
        assert_eq!(
            cargo_modules_dep_args("demo", NetworkMode::Offline),
            vec![
                "dependencies",
                "-p",
                "demo",
                "--lib",
                "--acyclic",
                "--offline"
            ]
        );
        assert_eq!(
            cargo_modules_dep_args("demo", NetworkMode::Online),
            vec!["dependencies", "-p", "demo", "--lib", "--acyclic"]
        );
    }
}
