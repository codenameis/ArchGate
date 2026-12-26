use std::collections::{BTreeMap, BTreeSet};

use crate::policy::RattleDiagnostic;

use super::graph_checks::mmd_diag;
use super::state_diff::{
    FnStateTransitions, MermaidCodeFacts, diff_state_diagram_full, short_symbol,
};
use super::{MermaidKind, MermaidSpec};

#[must_use]
pub fn check_mermaid_code_diff(
    spec: &MermaidSpec,
    module_edges: &BTreeSet<(String, String)>,
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
    fn_constructed_variants: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<RattleDiagnostic> {
    let mut fn_transitions = BTreeMap::new();
    for (fn_name, vars) in fn_constructed_variants {
        let mut tr = FnStateTransitions::default();
        for v in vars {
            tr.constructed_variants.insert((String::new(), v.clone()));
        }
        fn_transitions.insert(fn_name.clone(), tr);
    }
    let facts = MermaidCodeFacts {
        module_edges: module_edges.clone(),
        enum_variants: enum_variants.clone(),
        fn_transitions,
        ..MermaidCodeFacts::default()
    };
    check_mermaid_code_diff_full(spec, &facts)
}

#[must_use]
pub fn check_mermaid_code_diff_full(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
) -> Vec<RattleDiagnostic> {
    let mut diags = Vec::new();
    match spec.kind {
        Some(MermaidKind::Flowchart) => diff_flowchart_full(spec, facts, &mut diags),
        Some(MermaidKind::StateDiagramV2) => diff_state_diagram_full(spec, facts, &mut diags),
        None => {}
    }
    diags
}

fn diff_flowchart_full(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for (node, trait_path) in &spec.trait_map {
        let short_trait = short_symbol(trait_path);
        let found =
            facts.defined_traits.contains(trait_path) || facts.defined_traits.contains(short_trait);
        if !found {
            diags.push(mmd_diag(
                "RG-MMD-005",
                &spec.rel_path,
                1,
                format!("spec trait '{node}' ({trait_path}) missing in Rust code"),
                "define the declared trait in Rust source",
            ));
        }
    }
    let governed_mods: BTreeSet<&str> = spec.mod_map.values().map(String::as_str).collect();
    let governed_traits: BTreeSet<&str> = spec.trait_map.values().map(String::as_str).collect();
    let mut spec_mod_edges = BTreeSet::new();
    let mut spec_trait_edges = BTreeSet::new();
    for (src, dst, line) in &spec.edges {
        if let (Some(sm), Some(dm)) = (spec.mod_map.get(src), spec.mod_map.get(dst)) {
            spec_mod_edges.insert((sm.as_str(), dm.as_str()));
            if sm != dm && !facts.module_edges.contains(&(sm.clone(), dm.clone())) {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!("spec edge '{src} -> {dst}' ({sm} -> {dm}) missing in Rust code"),
                    "implement the declared module dependency completely",
                ));
            }
        } else if let (Some(sm), Some(dt)) = (spec.mod_map.get(src), spec.trait_map.get(dst)) {
            spec_trait_edges.insert((sm.as_str(), dt.as_str()));
            if !has_trait_edge(facts, sm, dt) {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!("spec trait edge '{src} -> {dst}' ({sm} -> {dt}) missing in Rust code"),
                    "implement or reference the mapped trait inside module",
                ));
            }
        } else if let (Some(st), Some(dm)) = (spec.trait_map.get(src), spec.mod_map.get(dst)) {
            spec_trait_edges.insert((dm.as_str(), st.as_str()));
            if !has_trait_edge(facts, dm, st) {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!("spec trait edge '{src} -> {dst}' ({st} -> {dm}) missing in Rust code"),
                    "implement or reference the mapped trait in module",
                ));
            }
        }
    }
    let sets = FlowchartEdgeSets {
        governed_mods,
        governed_traits,
        spec_mod_edges,
        spec_trait_edges,
    };
    check_undeclared_flowchart_edges(spec, facts, &sets, diags);
}

struct FlowchartEdgeSets<'a> {
    governed_mods: BTreeSet<&'a str>,
    governed_traits: BTreeSet<&'a str>,
    spec_mod_edges: BTreeSet<(&'a str, &'a str)>,
    spec_trait_edges: BTreeSet<(&'a str, &'a str)>,
}

fn check_undeclared_flowchart_edges(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    sets: &FlowchartEdgeSets<'_>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for (sm, dm) in &facts.module_edges {
        if sm != dm
            && sets.governed_mods.contains(sm.as_str())
            && sets.governed_mods.contains(dm.as_str())
            && !sets.spec_mod_edges.contains(&(sm.as_str(), dm.as_str()))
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
    for (sm, dt) in &facts.trait_impl_edges {
        let short_t = short_symbol(dt);
        let mapped_trait = sets
            .governed_traits
            .iter()
            .copied()
            .find(|gt| *gt == dt.as_str() || short_symbol(gt) == short_t);
        if sets.governed_mods.contains(sm.as_str())
            && let Some(gt) = mapped_trait
            && !sets.spec_trait_edges.contains(&(sm.as_str(), gt))
        {
            diags.push(mmd_diag(
                "RG-MMD-006",
                &spec.rel_path,
                1,
                format!("undeclared trait coupling '{sm} -> {gt}' absent from Mermaid spec"),
                "remove undeclared trait impl/edge or update and re-lock spec",
            ));
        }
    }
}

fn has_trait_edge(facts: &MermaidCodeFacts, mod_path: &str, trait_path: &str) -> bool {
    let short_trait = short_symbol(trait_path);
    facts
        .trait_impl_edges
        .iter()
        .any(|(m, t)| m == mod_path && (t == trait_path || short_symbol(t) == short_trait))
        || facts
            .module_edges
            .contains(&(mod_path.to_owned(), trait_path.to_owned()))
}
