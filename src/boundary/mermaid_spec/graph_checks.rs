use std::collections::{BTreeMap, BTreeSet, VecDeque};

use petgraph::algo::tarjan_scc;
use petgraph::graph::{DiGraph, NodeIndex};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::{MermaidKind, MermaidSpec};

struct MermaidGraph {
    graph: DiGraph<String, ()>,
    idx_map: BTreeMap<String, NodeIndex>,
    roots: Vec<NodeIndex>,
    terms: Vec<NodeIndex>,
}

#[must_use]
pub fn check_mermaid_code_diff(
    spec: &MermaidSpec,
    module_edges: &BTreeSet<(String, String)>,
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
    fn_constructed_variants: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<RattleDiagnostic> {
    let mut diags = Vec::new();
    match spec.kind {
        Some(MermaidKind::Flowchart) => diff_flowchart_edges(spec, module_edges, &mut diags),
        Some(MermaidKind::StateDiagramV2) => {
            diff_state_diagram_transitions(
                spec,
                enum_variants,
                fn_constructed_variants,
                &mut diags,
            );
        }
        None => {}
    }
    diags
}

fn diff_flowchart_edges(
    spec: &MermaidSpec,
    module_edges: &BTreeSet<(String, String)>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    let governed: BTreeSet<&str> = spec.mod_map.values().map(String::as_str).collect();
    let mut spec_edges = BTreeSet::new();
    for (src, dst, line) in &spec.edges {
        if let (Some(sm), Some(dm)) = (spec.mod_map.get(src), spec.mod_map.get(dst)) {
            spec_edges.insert((sm.as_str(), dm.as_str()));
            if sm != dm && !module_edges.contains(&(sm.clone(), dm.clone())) {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!("spec edge '{src} -> {dst}' ({sm} -> {dm}) missing in Rust code"),
                    "implement the declared module dependency completely",
                ));
            }
        }
    }
    for (sm, dm) in module_edges {
        if sm != dm
            && governed.contains(sm.as_str())
            && governed.contains(dm.as_str())
            && !spec_edges.contains(&(sm.as_str(), dm.as_str()))
        {
            diags.push(mmd_diag(
                "RG-MMD-006",
                &spec.rel_path,
                1,
                format!("undeclared shadow dependency '{sm} -> {dm}' absent from Mermaid spec"),
                "remove bypass coupling or update and re-lock spec via human review",
            ));
        }
    }
}

fn diff_state_diagram_transitions(
    spec: &MermaidSpec,
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
    fn_constructed_variants: &BTreeMap<String, BTreeSet<String>>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for (state_id, var_path) in &spec.state_map {
        let (enum_name, variant) = split_enum_variant(var_path);
        let found = enum_variants
            .get(enum_name)
            .is_some_and(|vs| vs.contains(variant));
        if !found {
            diags.push(mmd_diag(
                "RG-MMD-005",
                &spec.rel_path,
                1,
                format!("spec state '{state_id}' ({var_path}) missing in Rust enum"),
                "define the mapped enum variant in Rust source",
            ));
        }
    }
    for (src, dst, line) in &spec.edges {
        if src == "[*]" || dst == "[*]" {
            continue;
        }
        if let Some(fn_path) = spec.fn_map.get(&(src.clone(), dst.clone())) {
            let target_var = spec
                .state_map
                .get(dst)
                .map_or(dst.as_str(), |vp| split_enum_variant(vp).1);
            let short_fn = fn_path.rsplit("::").next().unwrap_or(fn_path.as_str());
            let constructs = fn_constructed_variants
                .get(short_fn)
                .is_some_and(|vs| vs.contains(target_var));
            if !constructs {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!(
                        "transition '{src} -> {dst}' ({fn_path}) does not construct variant '{target_var}'"
                    ),
                    "implement target state construction inside mapped transition function",
                ));
            }
        }
    }
}

pub(super) fn validate_pre_lock(
    spec: &MermaidSpec,
    cfg: &RattleGateConfig,
    baseline: Option<&MermaidSpec>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    check_node_bindings(spec, diags);
    check_reachability_and_dead_ends(spec, diags);
    check_flowchart_layer_dag(spec, cfg, diags);
    if let Some(base) = baseline {
        check_spec_fan_delta(spec, base, cfg, diags);
    }
}

fn split_enum_variant(var_path: &str) -> (&str, &str) {
    let Some((prefix, variant)) = var_path.rsplit_once("::") else {
        return ("", var_path);
    };
    let enum_name = prefix.rsplit("::").next().unwrap_or(prefix);
    (enum_name, variant)
}

fn check_flowchart_layer_dag(
    spec: &MermaidSpec,
    cfg: &RattleGateConfig,
    diags: &mut Vec<RattleDiagnostic>,
) {
    if spec.kind != Some(MermaidKind::Flowchart) || cfg.layers.is_empty() {
        return;
    }
    for (src, dst, line) in &spec.edges {
        let Some(src_sg) = spec.node_subgraphs.get(src) else {
            continue;
        };
        let Some(dst_sg) = spec.node_subgraphs.get(dst) else {
            continue;
        };
        let src_layer_name = spec
            .layer_map
            .get(src_sg)
            .map_or(src_sg.as_str(), String::as_str);
        let dst_layer_name = spec
            .layer_map
            .get(dst_sg)
            .map_or(dst_sg.as_str(), String::as_str);
        let Some(src_layer) = cfg.layers.iter().find(|l| l.name == src_layer_name) else {
            continue;
        };
        let Some(dst_layer) = cfg.layers.iter().find(|l| l.name == dst_layer_name) else {
            continue;
        };
        let allowed = if src_layer.name == dst_layer.name {
            src_layer.allow_intra_layer
        } else {
            src_layer
                .allow_depends_on
                .iter()
                .any(|d| d == &dst_layer.name)
        };
        if !allowed {
            diags.push(mmd_diag(
                "RG-MMD-004",
                &spec.rel_path,
                *line,
                format!(
                    "flowchart edge '{src} -> {dst}' violates layer DAG ('{}' -> '{}')",
                    src_layer.name, dst_layer.name
                ),
                "invert dependency or place edge in an allowed upper layer",
            ));
        }
    }
}

fn check_node_bindings(spec: &MermaidSpec, diags: &mut Vec<RattleDiagnostic>) {
    for node in &spec.nodes {
        let mapped = match spec.kind {
            Some(MermaidKind::Flowchart) => {
                spec.mod_map.contains_key(node) || spec.trait_map.contains_key(node)
            }
            Some(MermaidKind::StateDiagramV2) => spec.state_map.contains_key(node),
            None => false,
        };
        if !mapped {
            diags.push(mmd_diag(
                "RG-MMD-001",
                &spec.rel_path,
                1,
                format!("node '{node}' missing required '%% rust_*:' symbol binding"),
                "add %% rust_mod / %% rust_trait / %% rust_state directive",
            ));
        }
    }
}

fn check_reachability_and_dead_ends(spec: &MermaidSpec, diags: &mut Vec<RattleDiagnostic>) {
    let mg = build_petgraph(spec);
    let reachable = bfs_reachable(&mg.graph, &mg.roots);
    for (name, idx) in &mg.idx_map {
        if name != "[*]" && !reachable.contains(idx) {
            diags.push(mmd_diag(
                "RG-MMD-002",
                &spec.rel_path,
                1,
                format!("unreachable isolated node '{name}' from entry roots"),
                "connect node from valid entry path or delete dead node",
            ));
        }
    }
    if spec.kind != Some(MermaidKind::StateDiagramV2) {
        return;
    }
    let mut rev = mg.graph.clone();
    rev.reverse();
    let can_exit = bfs_reachable(&rev, &mg.terms);
    for (name, idx) in &mg.idx_map {
        if name != "[*]" && !can_exit.contains(idx) {
            diags.push(mmd_diag(
                "RG-MMD-003",
                &spec.rel_path,
                1,
                format!("dead-end state '{name}' cannot reach terminal '[*]'"),
                "add completion or error-exit transition toward terminal state",
            ));
        }
    }
    for scc in tarjan_scc(&mg.graph) {
        if scc.len() >= 2 && scc.iter().all(|n| !can_exit.contains(n)) {
            diags.push(mmd_diag(
                "RG-MMD-003",
                &spec.rel_path,
                1,
                "sink SCC cycle has no exit path to terminal state".to_owned(),
                "add explicit exit/shutdown transition out of cycle",
            ));
        }
    }
}

fn check_spec_fan_delta(
    spec: &MermaidSpec,
    base: &MermaidSpec,
    cfg: &RattleGateConfig,
    diags: &mut Vec<RattleDiagnostic>,
) {
    let base_edges: BTreeSet<(&str, &str)> = base
        .edges
        .iter()
        .map(|(s, d, _)| (s.as_str(), d.as_str()))
        .collect();
    let mut new_edges = 0usize;
    let mut deg_delta: BTreeMap<&str, usize> = BTreeMap::new();
    for (s, d, _) in &spec.edges {
        if !base_edges.contains(&(s.as_str(), d.as_str())) {
            new_edges += 1;
            *deg_delta.entry(s.as_str()).or_insert(0) += 1;
            *deg_delta.entry(d.as_str()).or_insert(0) += 1;
        }
    }
    if new_edges > cfg.mermaid().max_new_cross_edges {
        diags.push(mmd_diag(
            "RG-MMD-004",
            &spec.rel_path,
            1,
            format!(
                "spec adds {new_edges} cross edges (max={})",
                cfg.mermaid().max_new_cross_edges
            ),
            "split feature scope or route through a lower-layer facade",
        ));
    }
    for (node, delta) in deg_delta {
        if delta > cfg.mermaid().max_node_degree_delta {
            diags.push(mmd_diag(
                "RG-MMD-004",
                &spec.rel_path,
                1,
                format!(
                    "node '{node}' degree delta {delta} exceeds max {}",
                    cfg.mermaid().max_node_degree_delta
                ),
                "introduce coordinator node to prevent hub concentration",
            ));
        }
    }
}

fn build_petgraph(spec: &MermaidSpec) -> MermaidGraph {
    let mut graph = DiGraph::new();
    let mut idx_map = BTreeMap::new();
    for node in &spec.nodes {
        let idx = graph.add_node(node.clone());
        idx_map.insert(node.clone(), idx);
    }
    let mut has_incoming = BTreeSet::new();
    let mut roots = Vec::new();
    let mut terms = Vec::new();
    for (src, dst, _) in &spec.edges {
        if src == "[*]" {
            if let Some(&di) = idx_map.get(dst) {
                roots.push(di);
            }
            continue;
        }
        if dst == "[*]" {
            if let Some(&si) = idx_map.get(src) {
                terms.push(si);
            }
            continue;
        }
        if let (Some(&si), Some(&di)) = (idx_map.get(src), idx_map.get(dst)) {
            graph.add_edge(si, di, ());
            has_incoming.insert(di);
        }
    }
    if roots.is_empty() {
        for idx in idx_map.values() {
            if !has_incoming.contains(idx) {
                roots.push(*idx);
            }
        }
    }
    for term_id in &spec.terminals {
        if let Some(&idx) = idx_map.get(term_id) {
            terms.push(idx);
        }
    }
    MermaidGraph {
        graph,
        idx_map,
        roots,
        terms,
    }
}

fn bfs_reachable(graph: &DiGraph<String, ()>, seeds: &[NodeIndex]) -> BTreeSet<NodeIndex> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &seed in seeds {
        if visited.insert(seed) {
            queue.push_back(seed);
        }
    }
    while let Some(cur) = queue.pop_front() {
        for next in graph.neighbors(cur) {
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }
    visited
}

pub(super) fn mmd_diag(
    rule_id: &str,
    file: &str,
    line: usize,
    message: String,
    fix: &str,
) -> RattleDiagnostic {
    RattleDiagnostic {
        rule_id: rule_id.to_owned(),
        exit_code: RattleExitCode::MermaidMismatch.code(),
        file: file.to_owned(),
        line: line.max(1),
        col: 1,
        message,
        fix: fix.to_owned(),
    }
}
