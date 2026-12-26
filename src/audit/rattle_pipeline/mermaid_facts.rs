use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::Item;

use crate::boundary::mermaid_spec::MermaidCodeFacts;
use crate::graph::WorkspaceGraph;
use crate::policy::{FileRole, RattleGateConfig};
use crate::scip::ScipSymbolLookup;
use crate::vcs::WorkspaceContext;
use crate::workspace::WorkspacePaths;

use super::mermaid_transitions::{
    EnumIndex, collect_item_transitions, join_mod, record_short_index,
};

pub(super) fn collect_mermaid_code_facts(
    root: &Path,
    pkg_map: &BTreeMap<String, (String, String)>,
    graph: &WorkspaceGraph,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
) -> Result<MermaidCodeFacts, String> {
    let mut facts = MermaidCodeFacts::default();
    let mut parsed_files: Vec<(String, String, syn::File)> = Vec::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let (pkg_name, mod_path) = pkg_map
            .get(rel)
            .map_or(("workspace", ""), |(p, m)| (p.as_str(), m.as_str()));
        let full_src_mod = join_mod(pkg_name, mod_path);
        for edge in &analyzed.summary.use_edges {
            if let Some(first) = edge.segments.first() {
                let target_mod = if first == "crate" {
                    let tail = edge
                        .segments
                        .get(1..edge.segments.len().saturating_sub(1))
                        .unwrap_or(&[])
                        .join("::");
                    join_mod(pkg_name, &tail)
                } else {
                    edge.segments.join("::")
                };
                facts
                    .module_edges
                    .insert((full_src_mod.clone(), target_mod.clone()));
                facts.module_edges.insert((mod_path.to_owned(), target_mod));
            }
        }
        let src = match std::fs::read_to_string(root.join(rel)) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("failed to read {rel} for Mermaid diff: {err}")),
        };
        let ast = syn::parse_file(&src)
            .map_err(|err| format!("failed to parse {rel} for Mermaid diff: {err}"))?;
        collect_items_decls(pkg_name, mod_path, &ast.items, &mut facts);
        parsed_files.push((pkg_name.to_owned(), mod_path.to_owned(), ast));
    }
    let enum_names = facts.enum_variants.clone();
    let enum_shorts = facts.enum_short_index.clone();
    let enum_idx = EnumIndex {
        variants: &enum_names,
        shorts: &enum_shorts,
    };
    for (pkg_name, mod_path, ast) in &parsed_files {
        collect_item_transitions(pkg_name, mod_path, &ast.items, enum_idx, &mut facts);
    }
    if let Some(lookup) = scip_lookup {
        let (ref_edges, impl_edges) = lookup.collect_trait_impl_and_ref_edges();
        facts.module_edges.extend(ref_edges);
        facts.trait_impl_edges.extend(impl_edges);
    }
    Ok(facts)
}

fn collect_items_decls(
    pkg_name: &str,
    mod_path: &str,
    items: &[Item],
    facts: &mut MermaidCodeFacts,
) {
    let full_mod = join_mod(pkg_name, mod_path);
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let sub_mod = join_mod(mod_path, &m.ident.to_string());
                    collect_items_decls(pkg_name, &sub_mod, inner, facts);
                }
            }
            Item::Enum(en) => {
                let short = en.ident.to_string();
                let qual = format!("{full_mod}::{short}");
                let variants: BTreeSet<String> =
                    en.variants.iter().map(|v| v.ident.to_string()).collect();
                record_short_index(&mut facts.enum_short_index, short, qual.clone());
                facts.enum_variants.insert(qual, variants);
            }
            Item::Trait(tr) => {
                let short = tr.ident.to_string();
                let qual = format!("{full_mod}::{short}");
                facts.defined_traits.insert(short);
                facts.defined_traits.insert(qual);
            }
            Item::Impl(imp) => {
                if let Some((_, trait_path, _)) = &imp.trait_ {
                    let full_t = trait_path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::");
                    let short_t = trait_path
                        .segments
                        .last()
                        .map_or(String::new(), |s| s.ident.to_string());
                    facts
                        .trait_impl_edges
                        .insert((full_mod.clone(), full_t.clone()));
                    facts.trait_impl_edges.insert((mod_path.to_owned(), full_t));
                    if !short_t.is_empty() {
                        facts
                            .trait_impl_edges
                            .insert((full_mod.clone(), short_t.clone()));
                        facts
                            .trait_impl_edges
                            .insert((mod_path.to_owned(), short_t));
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) struct LayerEdgeDiffInput<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) ctx: &'a WorkspaceContext,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) pkg_map: &'a BTreeMap<String, (String, String)>,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) base_ref: &'a str,
    pub(super) target_files: &'a BTreeSet<String>,
}

pub(super) fn compute_layer_edges_added(
    input: &LayerEdgeDiffInput<'_>,
) -> Result<Vec<String>, String> {
    let paths = input.paths;
    let ctx = input.ctx;
    let cfg = input.cfg;
    if cfg.layers.is_empty() {
        return Ok(Vec::new());
    }
    let mut added = BTreeSet::new();
    for rel in input.target_files {
        let Some(analyzed) = input.graph.files.get(rel) else {
            continue;
        };
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let (pkg_name, mod_path) = input
            .pkg_map
            .get(rel)
            .map_or(("workspace", ""), |(p, m)| (p.as_str(), m.as_str()));
        let top_stem = mod_path.split("::").next().unwrap_or(mod_path);
        let Some(src_layer) = cfg.layer_for_module(pkg_name, top_stem) else {
            continue;
        };
        let before_edges = match ctx.vcs.ref_file_contents(paths, input.base_ref, rel) {
            Ok(Some(raw)) => extract_use_layer_edges(&raw, pkg_name, cfg, rel)?,
            Ok(None) => BTreeSet::new(),
            Err(err) => {
                return Err(format!(
                    "error reading baseline {}:{rel}: {err}",
                    input.base_ref
                ));
            }
        };
        let cur_edges = match std::fs::read_to_string(paths.root.join(rel)) {
            Ok(raw) => extract_use_layer_edges(&raw, pkg_name, cfg, rel)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
            Err(err) => return Err(format!("error reading {rel}: {err}")),
        };
        for dst_layer in cur_edges.difference(&before_edges) {
            if dst_layer != &src_layer.name {
                added.insert(format!("{} -> {dst_layer}", src_layer.name));
            }
        }
    }
    Ok(added.into_iter().collect())
}

fn extract_use_layer_edges(
    raw: &str,
    pkg_name: &str,
    cfg: &RattleGateConfig,
    rel: &str,
) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    let ast = syn::parse_file(raw)
        .map_err(|err| format!("failed to parse {rel} for layer edge diff: {err}"))?;
    for item in &ast.items {
        if let Item::Use(u) = item {
            let mut heads = Vec::new();
            collect_use_heads(&u.tree, "", &mut heads);
            for (crate_tok, mod_tok) in heads {
                let effective_pkg = if crate_tok == "crate" {
                    pkg_name
                } else {
                    &crate_tok
                };
                if let Some(layer) = cfg.layer_for_module(effective_pkg, &mod_tok) {
                    out.insert(layer.name.clone());
                }
            }
        }
    }
    Ok(out)
}

fn collect_use_heads(tree: &syn::UseTree, prefix: &str, out: &mut Vec<(String, String)>) {
    match tree {
        syn::UseTree::Path(p) => {
            let seg = p.ident.to_string();
            if prefix.is_empty() {
                if matches!(seg.as_str(), "std" | "core" | "alloc" | "self" | "super") {
                    return;
                }
                collect_use_heads(&p.tree, &seg, out);
            } else {
                out.push((prefix.to_owned(), seg));
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_heads(item, prefix, out);
            }
        }
        syn::UseTree::Name(n) if !prefix.is_empty() => {
            out.push((prefix.to_owned(), n.ident.to_string()));
        }
        syn::UseTree::Rename(r) if !prefix.is_empty() => {
            out.push((prefix.to_owned(), r.ident.to_string()));
        }
        _ => {}
    }
}
