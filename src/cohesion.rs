mod cfg_scatter;
mod islands;
mod visibility;
mod write_partition;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;
use crate::scip::ScipIndex;

pub use cfg_scatter::{Coh004Finding, ScatteredCfgItem};
pub use islands::Coh002Finding;
pub use visibility::{Coh003Finding, VisibilityLeakFinding};
pub use write_partition::{Coh001Finding, WritePartition, WritePartitionPattern};

use write_partition::{MutMethodEffects, StructWriteFacts};

#[must_use]
pub const fn zone_name() -> &'static str {
    "L3a_analysis"
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "rule_id")]
pub enum CohesionFinding {
    #[serde(rename = "COH-001")]
    WritePartition(Coh001Finding),
    #[serde(rename = "COH-002")]
    DisconnectedIslands(Coh002Finding),
    #[serde(rename = "COH-003")]
    RestrictedCoupling(Coh003Finding),
    #[serde(rename = "COH-004")]
    CfgScattering(Coh004Finding),
}

impl CohesionFinding {
    #[must_use]
    pub fn rule_id(&self) -> &'static str {
        match self {
            Self::WritePartition(_) => "COH-001",
            Self::DisconnectedIslands(_) => "COH-002",
            Self::RestrictedCoupling(_) => "COH-003",
            Self::CfgScattering(_) => "COH-004",
        }
    }

    #[must_use]
    pub fn primary_file(&self) -> &str {
        match self {
            Self::WritePartition(f) => &f.file,
            Self::DisconnectedIslands(f) => &f.file,
            Self::RestrictedCoupling(f) => &f.file,
            Self::CfgScattering(f) => &f.file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct CohesionReport {
    pub findings: Vec<CohesionFinding>,
    pub visibility_leaks: Vec<VisibilityLeakFinding>,
    pub scip_used: bool,
}

#[must_use]
pub fn analyze_cohesion(
    root: &Path,
    graph: &WorkspaceGraph,
    scip: Option<&ScipIndex>,
    scope_files: Option<&BTreeSet<String>>,
) -> CohesionReport {
    let parsed_files = parse_prod_asts(root, graph);
    let mut findings = Vec::new();

    for facts in write_partition::collect_write_facts(graph, &parsed_files, scip, scope_files) {
        if let Some(finding) = evaluate_struct_partitions(facts) {
            findings.push(CohesionFinding::WritePartition(finding));
        }
    }
    for f in islands::analyze_disconnected_islands(&parsed_files, scip, scope_files) {
        findings.push(CohesionFinding::DisconnectedIslands(f));
    }
    let vis = visibility::analyze_visibility(graph, &parsed_files, scip, scope_files);
    for f in vis.coh003 {
        findings.push(CohesionFinding::RestrictedCoupling(f));
    }
    for f in cfg_scatter::analyze_cfg_scattering(&parsed_files, scope_files) {
        findings.push(CohesionFinding::CfgScattering(f));
    }

    CohesionReport {
        findings,
        visibility_leaks: vis.visibility_leaks,
        scip_used: scip.is_some(),
    }
}

fn parse_prod_asts(root: &Path, graph: &WorkspaceGraph) -> BTreeMap<String, syn::File> {
    let mut map = BTreeMap::new();
    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if let Ok(src) = std::fs::read_to_string(root.join(rel_path))
            && let Ok(ast) = syn::parse_file(&src)
        {
            map.insert(rel_path.clone(), ast);
        }
    }
    map
}

fn evaluate_struct_partitions(facts: StructWriteFacts) -> Option<Coh001Finding> {
    let components = build_write_components(&facts.methods, &facts.private_fields);
    if components.len() < 2 {
        return None;
    }

    let mut read_partition_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut partitions = Vec::with_capacity(components.len());

    for (fns, written_fields) in components {
        let mut part_reads = BTreeSet::new();
        for fn_name in &fns {
            if let Some(eff) = facts.methods.get(fn_name) {
                part_reads.extend(eff.reads.iter().cloned());
            }
        }
        for field in part_reads {
            if !written_fields.contains(&field) {
                *read_partition_counts.entry(field).or_insert(0) += 1;
            }
        }
        partitions.push(WritePartition {
            fns: fns.into_iter().collect(),
            fields: written_fields.into_iter().collect(),
        });
    }

    let shared_readonly: Vec<String> = read_partition_counts
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .map(|(field, _)| field)
        .collect();
    let pattern = if shared_readonly.is_empty() {
        WritePartitionPattern::SplitIndependentStructs
    } else {
        WritePartitionPattern::ExtractSubstructBorrowFields
    };

    Some(Coh001Finding {
        file: facts.file,
        line: facts.line,
        struct_name: facts.struct_name,
        partitions,
        shared_readonly,
        pattern,
    })
}

fn build_write_components(
    methods: &BTreeMap<String, MutMethodEffects>,
    private_fields: &BTreeSet<String>,
) -> Vec<(BTreeSet<String>, BTreeSet<String>)> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (fn_name, eff) in methods {
        let fn_node = format!("fn:{fn_name}");
        adj.entry(fn_node.clone()).or_default();
        for field in &eff.writes {
            if private_fields.contains(field) {
                let field_node = format!("field:{field}");
                adj.entry(fn_node.clone())
                    .or_default()
                    .insert(field_node.clone());
                adj.entry(field_node).or_default().insert(fn_node.clone());
            }
        }
        for callee in &eff.calls_self_mut {
            if methods.contains_key(callee) {
                let callee_node = format!("fn:{callee}");
                adj.entry(fn_node.clone())
                    .or_default()
                    .insert(callee_node.clone());
                adj.entry(callee_node).or_default().insert(fn_node.clone());
            }
        }
    }

    let mut visited = BTreeSet::new();
    let mut qualifying = Vec::new();
    for node in adj.keys() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let mut queue = VecDeque::from([node.clone()]);
        let mut fns = BTreeSet::new();
        let mut fields = BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            if let Some(f) = cur.strip_prefix("fn:") {
                fns.insert(f.to_owned());
            } else if let Some(fld) = cur.strip_prefix("field:") {
                fields.insert(fld.to_owned());
            }
            if let Some(neighbors) = adj.get(&cur) {
                for nxt in neighbors {
                    if visited.insert(nxt.clone()) {
                        queue.push_back(nxt.clone());
                    }
                }
            }
        }
        if !fns.is_empty() && !fields.is_empty() {
            qualifying.push((fns, fields));
        }
    }
    qualifying
}

#[cfg(test)]
mod tests {
    use super::analyze_cohesion;
    use crate::graph::analyze_workspace;
    use crate::workspace::WorkspacePaths;
    use tempfile::TempDir;

    #[test]
    fn dto_and_setter_structs_do_not_trigger_coh001_or_coh004() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"dto_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub struct Dto { a: i32, b: i32 }\nimpl Dto {\n    pub fn set_a(&mut self, v: i32) { self.a = v; }\n    pub fn set_b(&mut self, v: i32) { self.b = v; }\n}\n",
        )
        .unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let graph = analyze_workspace(&paths).unwrap();
        let rep = analyze_cohesion(tmp.path(), &graph, None, None);
        assert_eq!(rep.findings, Vec::new());
        assert!(!rep.scip_used);
    }
}
