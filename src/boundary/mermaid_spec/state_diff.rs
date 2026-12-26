use std::collections::{BTreeMap, BTreeSet};

use crate::policy::RattleDiagnostic;

use super::MermaidSpec;
use super::graph_checks::mmd_diag;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FnStateTransitions {
    pub matched_source_variants: BTreeSet<(String, String)>,
    pub constructed_variants: BTreeSet<(String, String)>,
    pub takes_state_param: bool,
    pub has_source_guard_facts: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MermaidCodeFacts {
    pub module_edges: BTreeSet<(String, String)>,
    pub defined_traits: BTreeSet<String>,
    pub trait_impl_edges: BTreeSet<(String, String)>,
    pub enum_variants: BTreeMap<String, BTreeSet<String>>,
    pub enum_short_index: BTreeMap<String, Option<String>>,
    pub fn_transitions: BTreeMap<String, FnStateTransitions>,
    pub fn_short_index: BTreeMap<String, Option<String>>,
}

pub(super) fn short_symbol(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

pub(super) fn diff_state_diagram_full(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    diags: &mut Vec<RattleDiagnostic>,
) {
    let mut resolved_enums: BTreeMap<String, String> = BTreeMap::new();
    for enum_path in spec.enum_map.values() {
        if let Some(key) = lookup_enum_key(&facts.enum_variants, &facts.enum_short_index, enum_path)
        {
            resolved_enums.insert(enum_path.clone(), key.to_owned());
        }
    }
    let mut mapped_by_enum: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut state_by_variant: BTreeMap<(String, String), String> = BTreeMap::new();
    for (state_id, var_path) in &spec.state_map {
        let (enum_prefix, variant) = split_enum_variant(var_path);
        let enum_key = resolve_state_enum_key(spec, facts, &resolved_enums, enum_prefix);
        let canonical = enum_key.clone().unwrap_or_else(|| enum_prefix.to_owned());
        mapped_by_enum
            .entry(canonical.clone())
            .or_default()
            .insert(variant.to_owned());
        state_by_variant.insert((canonical.clone(), variant.to_owned()), state_id.clone());
        let found = enum_key
            .as_deref()
            .and_then(|k| facts.enum_variants.get(k))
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

    let spec_edge_set: BTreeSet<(&str, &str)> = spec
        .edges
        .iter()
        .map(|(s, d, _)| (s.as_str(), d.as_str()))
        .collect();
    check_declared_transitions(
        spec,
        facts,
        &resolved_enums,
        &spec_edge_set,
        &state_by_variant,
        diags,
    );
    check_undeclared_enum_variants(spec, facts, &resolved_enums, &mapped_by_enum, diags);
    check_undeclared_transitions(spec, facts, &spec_edge_set, &state_by_variant, diags);
}

fn resolve_state_enum_key(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    resolved_enums: &BTreeMap<String, String>,
    enum_prefix: &str,
) -> Option<String> {
    if enum_prefix.is_empty() {
        return None;
    }
    if !enum_prefix.contains("::") {
        let mut spec_hits = spec
            .enum_map
            .values()
            .filter(|ep| *ep == enum_prefix || short_symbol(ep) == enum_prefix);
        if let Some(first) = spec_hits.next()
            && spec_hits.next().is_none()
        {
            if let Some(resolved) = resolved_enums.get(first) {
                return Some(resolved.clone());
            }
            return lookup_enum_key(&facts.enum_variants, &facts.enum_short_index, first)
                .map(str::to_owned);
        }
    }
    lookup_enum_key(&facts.enum_variants, &facts.enum_short_index, enum_prefix).map(str::to_owned)
}

fn check_declared_transitions(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    resolved_enums: &BTreeMap<String, String>,
    spec_edge_set: &BTreeSet<(&str, &str)>,
    state_by_variant: &BTreeMap<(String, String), String>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for (src, dst, line) in &spec.edges {
        if src == "[*]" || dst == "[*]" {
            continue;
        }
        let Some(fn_path) = spec.fn_map.get(&(src.clone(), dst.clone())) else {
            continue;
        };
        let (dst_prefix, target_var) = spec
            .state_map
            .get(dst)
            .map_or(("", dst.as_str()), |vp| split_enum_variant(vp));
        let (src_prefix, src_var) = spec
            .state_map
            .get(src)
            .map_or(("", src.as_str()), |vp| split_enum_variant(vp));
        let dst_enum = resolve_state_enum_key(spec, facts, resolved_enums, dst_prefix);
        let src_enum = resolve_state_enum_key(spec, facts, resolved_enums, src_prefix);
        let tr = resolve_fn_transition(&facts.fn_transitions, &facts.fn_short_index, fn_path);
        let constructs = tr.is_some_and(|t| {
            t.constructed_variants
                .iter()
                .any(|(en, v)| variant_matches_enum(en, v, dst_enum.as_deref(), target_var))
        });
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
        if let Some(t) = tr
            && let Some(src_key) = src_enum.as_deref()
        {
            let matched_for_enum: Vec<&str> = t
                .matched_source_variants
                .iter()
                .filter(|(en, _)| en.is_empty() || en == src_key)
                .map(|(_, v)| v.as_str())
                .collect();
            let missing_guard = (t.has_source_guard_facts && matched_for_enum.is_empty())
                || (!matched_for_enum.is_empty() && !matched_for_enum.contains(&src_var));
            if missing_guard {
                diags.push(mmd_diag(
                    "RG-MMD-005",
                    &spec.rel_path,
                    *line,
                    format!(
                        "transition '{src} -> {dst}' ({fn_path}) does not match source state '{src_var}'"
                    ),
                    "guard transition on the declared source state variant",
                ));
            }
            for (en, v) in &t.constructed_variants {
                if !variant_matches_enum(en, v, dst_enum.as_deref(), target_var)
                    && let Some(other_state) = state_by_variant.get(&(en.clone(), v.clone()))
                    && !spec_edge_set.contains(&(src.as_str(), other_state.as_str()))
                {
                    diags.push(mmd_diag(
                        "RG-MMD-006",
                        &spec.rel_path,
                        *line,
                        format!(
                            "transition fn '{fn_path}' constructs undeclared edge '{src} -> {other_state}'"
                        ),
                        "remove unauthorized variant construction or update locked spec",
                    ));
                }
            }
        }
    }
}

fn variant_matches_enum(
    en: &str,
    v: &str,
    expected_enum: Option<&str>,
    expected_var: &str,
) -> bool {
    v == expected_var && (en.is_empty() || expected_enum.is_none_or(|ek| en == ek))
}

fn check_undeclared_enum_variants(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    resolved_enums: &BTreeMap<String, String>,
    mapped_by_enum: &BTreeMap<String, BTreeSet<String>>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for enum_path in spec.enum_map.values() {
        let Some(canon_key) = resolved_enums.get(enum_path) else {
            continue;
        };
        let Some(code_vars) = facts.enum_variants.get(canon_key) else {
            continue;
        };
        let short_enum = short_symbol(enum_path);
        let mapped = mapped_by_enum.get(canon_key);
        for variant in code_vars {
            let is_mapped = mapped.is_some_and(|set| set.contains(variant));
            if !is_mapped {
                diags.push(mmd_diag(
                    "RG-MMD-006",
                    &spec.rel_path,
                    1,
                    format!(
                        "undeclared enum variant '{short_enum}::{variant}' absent from Mermaid spec"
                    ),
                    "remove extra variant or declare %% rust_state and re-lock spec",
                ));
            }
        }
    }
}

fn check_undeclared_transitions(
    spec: &MermaidSpec,
    facts: &MermaidCodeFacts,
    spec_edge_set: &BTreeSet<(&str, &str)>,
    state_by_variant: &BTreeMap<(String, String), String>,
    diags: &mut Vec<RattleDiagnostic>,
) {
    for (fn_key, tr) in &facts.fn_transitions {
        if tr.matched_source_variants.is_empty() || tr.constructed_variants.is_empty() {
            continue;
        }
        for (se, sv) in &tr.matched_source_variants {
            let Some(src_state) = state_by_variant.get(&(se.clone(), sv.clone())) else {
                continue;
            };
            for (de, dv) in &tr.constructed_variants {
                if se != de || sv == dv {
                    continue;
                }
                let Some(dst_state) = state_by_variant.get(&(de.clone(), dv.clone())) else {
                    continue;
                };
                if !spec_edge_set.contains(&(src_state.as_str(), dst_state.as_str())) {
                    diags.push(mmd_diag(
                        "RG-MMD-006",
                        &spec.rel_path,
                        1,
                        format!(
                            "undeclared state transition '{src_state} -> {dst_state}' in '{fn_key}'"
                        ),
                        "remove unauthorized transition or update and re-lock spec",
                    ));
                }
            }
        }
    }
}

fn resolve_fn_transition<'a>(
    map: &'a BTreeMap<String, FnStateTransitions>,
    short_index: &'a BTreeMap<String, Option<String>>,
    fn_path: &str,
) -> Option<&'a FnStateTransitions> {
    if let Some(exact) = map.get(fn_path) {
        return Some(exact);
    }
    if let Some((pkg, tail)) = fn_path.split_once("::") {
        for cand in [
            format!("{pkg}::lib::{tail}"),
            format!("{pkg}::main::{tail}"),
        ] {
            if let Some(hit) = map.get(&cand) {
                return Some(hit);
            }
        }
    }
    let suffix_matches: Vec<&FnStateTransitions> = map
        .iter()
        .filter(|(k, _)| {
            k.ends_with(&format!("::{fn_path}")) || fn_path.ends_with(&format!("::{k}"))
        })
        .map(|(_, v)| v)
        .collect();
    if suffix_matches.len() == 1 {
        return suffix_matches.first().copied();
    }
    if suffix_matches.len() > 1 {
        return None;
    }
    let short = short_symbol(fn_path);
    if !short_index.is_empty() {
        return short_index
            .get(short)
            .and_then(Option::as_deref)
            .and_then(|key| map.get(key));
    }
    map.get(short)
}

fn lookup_enum_key<'a>(
    map: &'a BTreeMap<String, BTreeSet<String>>,
    short_index: &'a BTreeMap<String, Option<String>>,
    key: &str,
) -> Option<&'a str> {
    if let Some((k, _)) = map.get_key_value(key) {
        return Some(k.as_str());
    }
    if let Some((pkg, tail)) = key.split_once("::") {
        for cand in [
            format!("{pkg}::lib::{tail}"),
            format!("{pkg}::main::{tail}"),
        ] {
            if let Some((k, _)) = map.get_key_value(&cand) {
                return Some(k.as_str());
            }
        }
    }
    let suffix_matches: Vec<&str> = map
        .keys()
        .filter(|k| k.ends_with(&format!("::{key}")) || key.ends_with(&format!("::{k}")))
        .map(String::as_str)
        .collect();
    if suffix_matches.len() == 1 {
        return suffix_matches.first().copied();
    }
    if suffix_matches.len() > 1 {
        return None;
    }
    let short = short_symbol(key);
    if !short_index.is_empty() {
        return short_index
            .get(short)
            .and_then(Option::as_deref)
            .filter(|full| map.contains_key(*full));
    }
    map.get_key_value(short).map(|(k, _)| k.as_str())
}

fn split_enum_variant(var_path: &str) -> (&str, &str) {
    let Some((prefix, variant)) = var_path.rsplit_once("::") else {
        return ("", var_path);
    };
    (prefix, variant)
}
