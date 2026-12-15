use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use cargo_metadata::{DependencyKind, Metadata, Package, PackageId};
use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex};

use crate::policy::{self, Diagnostic, Severity};
use crate::workspace::WorkspacePaths;

use super::layout::ModuleGraphEdge;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolStrictness {
    Lenient,
    Strict,
}

struct SccDiagnostic {
    diagnostic: Diagnostic,
    member_files: BTreeSet<String>,
}

pub(super) fn find_scoped_graph_sccs(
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
    let ws_ids: BTreeSet<&PackageId> = metadata.workspace_members.iter().collect();
    let ws_pkgs: Vec<&Package> = metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .collect();

    let mut name_set: BTreeSet<String> = BTreeSet::new();
    let mut manifest_to_name: BTreeMap<String, String> = BTreeMap::new();
    for pkg in &ws_pkgs {
        let pkg_name = pkg.name.as_str().to_owned();
        name_set.insert(pkg_name.clone());
        if let Some(dir) = pkg.manifest_path.parent() {
            manifest_to_name.insert(dir.as_str().replace('\\', "/"), pkg_name);
        }
    }

    let mut edges = Vec::new();
    for pkg in &ws_pkgs {
        let from = pkg.name.as_str().to_owned();
        for dep in &pkg.dependencies {
            if matches!(dep.kind, DependencyKind::Development) {
                continue;
            }
            let target = dep
                .path
                .as_ref()
                .and_then(|p| {
                    manifest_to_name
                        .get(&p.as_str().replace('\\', "/"))
                        .cloned()
                })
                .or_else(|| {
                    (dep.source.is_none() && name_set.contains(dep.name.as_str()))
                        .then(|| dep.name.clone())
                });
            if let Some(to) = target {
                edges.push(ModuleGraphEdge {
                    from_mod: from.clone(),
                    to_mod: to,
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
            diagnostics.push(SccDiagnostic {
                diagnostic: Diagnostic {
                    rule_id: "ARCH-002".to_owned(),
                    severity: Severity::Error,
                    file,
                    line,
                    message: format!(
                        "{kind_label} dependency cycle [{}] — cut feedback edge `{from_mod} -> {to_mod}`",
                        members.join(" -> ")
                    ),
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

    let ws_ids: BTreeSet<&PackageId> = metadata.workspace_members.iter().collect();
    let mut diagnostics = Vec::new();
    for pkg in &metadata.packages {
        if !ws_ids.contains(&pkg.id)
            || !pkg.targets.iter().any(|t| {
                t.kind
                    .iter()
                    .any(|k| matches!(k, cargo_metadata::TargetKind::Lib))
            })
        {
            continue;
        }
        let Ok(out) = Command::new("cargo-modules")
            .args([
                "dependencies",
                "-p",
                pkg.name.as_str(),
                "--lib",
                "--acyclic",
            ])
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
