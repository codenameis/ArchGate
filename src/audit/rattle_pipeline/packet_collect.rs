use std::collections::{BTreeMap, BTreeSet};

use crate::graph::WorkspaceGraph;
use crate::graph::slice_facts::{
    SlmExtractOptions, SlmSliceCandidate, StaticFacts, extract_fn_static_facts,
    extract_slm_candidates_with_opts,
};
use crate::policy::{FileRole, RattleGateConfig};
use crate::scip::ScipSymbolLookup;
use crate::workspace::WorkspacePaths;

use super::super::frontier_packet::{BusinessLogicUnit, ResolvedSignature};

pub(crate) struct PacketCollectInput<'a> {
    pub(crate) paths: &'a WorkspacePaths,
    pub(crate) cfg: &'a RattleGateConfig,
    pub(crate) graph: &'a WorkspaceGraph,
    pub(crate) pkg_map: &'a BTreeMap<String, (String, String)>,
    pub(crate) target_files: &'a BTreeSet<String>,
    pub(crate) diff_lines_by_file: &'a BTreeMap<String, BTreeSet<usize>>,
    pub(crate) scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
}

pub(crate) struct PacketContextBundle {
    pub(crate) candidates: Vec<SlmSliceCandidate>,
    pub(super) resolved_sigs: Vec<ResolvedSignature>,
    pub(super) biz_units: Vec<BusinessLogicUnit>,
    pub(super) biz_facts: Vec<StaticFacts>,
}

pub(crate) fn collect_slm_candidates_and_context(
    input: &PacketCollectInput<'_>,
) -> PacketContextBundle {
    let pkg_map = input.pkg_map;
    let (sig_by_short, result_returning_fns) =
        index_workspace_sigs(input.paths, input.graph, pkg_map);
    let test_assert_pool = collect_workspace_test_assertions(input.paths, input.graph);
    let mut all_candidates = Vec::new();
    let mut biz_units = Vec::new();
    let mut biz_facts = Vec::new();
    let mut scip_sigs_seen = BTreeSet::new();
    let mut scip_sigs = Vec::new();
    let mut referenced_short_names = BTreeSet::new();
    let mut seq = 0usize;
    let include_sigs = input.cfg.frontier_packet().include_callee_signatures;

    for rel in input.target_files {
        let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel)) else {
            continue;
        };
        let (pkg_name, mod_path) = pkg_map
            .get(rel)
            .map_or(("workspace", ""), |(p, m)| (p.as_str(), m.as_str()));
        let role = input
            .cfg
            .layer_for_module(pkg_name, mod_path.split("::").next().unwrap_or(mod_path))
            .map_or("domain", |l| l.role.as_str());
        let file_scip = input
            .scip_lookup
            .map(|lk| build_scip_result_map(lk, rel, &src));
        let mut cands = extract_slm_candidates_with_opts(
            rel,
            &src,
            &SlmExtractOptions {
                layer_role: role,
                min_slice_lines: input.cfg.slm_sidecar().min_slice_lines,
                max_slice_lines: input.cfg.slm_sidecar().max_slice_lines,
                start_seq: seq,
                scip_result_lines: file_scip.as_ref(),
                diff_lines: input.diff_lines_by_file.get(rel),
                result_returning_fns: Some(&result_returning_fns),
            },
        );
        seq += cands.len();
        if include_sigs {
            enrich_candidate_signatures(&mut cands, &sig_by_short, &mut referenced_short_names);
            collect_scip_sigs_for_cands(
                input.scip_lookup,
                rel,
                &cands,
                &mut scip_sigs_seen,
                &mut scip_sigs,
            );
        }
        all_candidates.extend(cands);
        if let Some(lines) = input.diff_lines_by_file.get(rel)
            && !lines.is_empty()
        {
            let req = BizUnitReq {
                rel,
                src: &src,
                layer_role: role,
                diff_lines: lines,
                test_assert_pool: &test_assert_pool,
            };
            append_diff_biz_unit(&req, &mut biz_units, &mut biz_facts);
        }
    }

    all_candidates.sort_by_key(|c| (!c.in_diff, c.task_kind.priority(), c.target_line));
    let resolved_sigs = finalize_resolved_sigs(
        include_sigs,
        &referenced_short_names,
        &sig_by_short,
        &mut scip_sigs_seen,
        scip_sigs,
    );
    PacketContextBundle {
        candidates: all_candidates,
        resolved_sigs,
        biz_units,
        biz_facts,
    }
}

fn collect_scip_sigs_for_cands(
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
    rel: &str,
    cands: &[SlmSliceCandidate],
    seen: &mut BTreeSet<String>,
    out: &mut Vec<ResolvedSignature>,
) {
    let Some(lk) = scip_lookup else {
        return;
    };
    for cand in cands {
        for (sym_path, def_at, rendered) in
            lk.resolve_signatures_in_span(rel, cand.code_slice.start_line, cand.code_slice.end_line)
        {
            if seen.insert(sym_path.clone()) {
                out.push(ResolvedSignature {
                    symbol_path: sym_path,
                    defined_at: def_at,
                    rendered_signature: rendered,
                });
            }
        }
    }
}

fn finalize_resolved_sigs(
    include_sigs: bool,
    referenced: &BTreeSet<String>,
    sig_by_short: &BTreeMap<String, ResolvedSignature>,
    seen: &mut BTreeSet<String>,
    mut sigs: Vec<ResolvedSignature>,
) -> Vec<ResolvedSignature> {
    if !include_sigs {
        return Vec::new();
    }
    for short in referenced {
        if let Some(sig) = sig_by_short.get(short)
            && seen.insert(sig.symbol_path.clone())
        {
            sigs.push(sig.clone());
        }
    }
    sigs.into_iter().take(40).collect()
}

fn collect_workspace_test_assertions(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
) -> Vec<(String, String)> {
    let mut pool = Vec::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Test {
            continue;
        }
        if let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) {
            for line in src.lines() {
                let t = line.trim();
                if t.starts_with("assert") && t.contains('(') {
                    pool.push((rel.clone(), t.to_owned()));
                }
            }
        }
    }
    pool
}

fn index_workspace_sigs(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    pkg_map: &BTreeMap<String, (String, String)>,
) -> (BTreeMap<String, ResolvedSignature>, BTreeSet<String>) {
    let mut sig_by_short: BTreeMap<String, ResolvedSignature> = BTreeMap::new();
    let mut result_returning_fns: BTreeSet<String> = BTreeSet::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        let mod_path = pkg_map
            .get(rel)
            .map_or_else(|| rel.replace('/', "::"), |(_, m)| m.clone());
        collect_sigs_from_items(
            rel,
            &mod_path,
            &ast.items,
            &mut SigCollectOut {
                sig_by_short: &mut sig_by_short,
                result_returning_fns: &mut result_returning_fns,
            },
        );
    }
    (sig_by_short, result_returning_fns)
}

fn enrich_candidate_signatures(
    cands: &mut [SlmSliceCandidate],
    sig_by_short: &BTreeMap<String, ResolvedSignature>,
    referenced: &mut BTreeSet<String>,
) {
    for cand in cands {
        let mut enriched = Vec::new();
        for callee in &cand.referenced_callees {
            let short = callee.rsplit("::").next().unwrap_or(callee.as_str());
            if let Some(sig) = sig_by_short.get(short) {
                referenced.insert(short.to_owned());
                enriched.push(sig.rendered_signature.clone());
            }
        }
        if !enriched.is_empty() {
            cand.static_facts.callee_signatures = enriched;
        }
    }
}

pub(super) fn build_scip_result_map(
    lookup: &ScipSymbolLookup<'_>,
    rel_path: &str,
    src: &str,
) -> BTreeMap<usize, bool> {
    let mut map = BTreeMap::new();
    for (idx, line) in src.lines().enumerate() {
        if line.contains("unwrap_or") || line.contains(".ok(") {
            let line_1based = idx + 1;
            if let Some(is_res) = lookup.classify_result_or_option_call(rel_path, line_1based) {
                map.insert(line_1based, is_res);
            }
        }
    }
    map
}

struct SigCollectOut<'a> {
    sig_by_short: &'a mut BTreeMap<String, ResolvedSignature>,
    result_returning_fns: &'a mut BTreeSet<String>,
}

fn collect_sigs_from_items(
    rel: &str,
    mod_path: &str,
    items: &[syn::Item],
    out: &mut SigCollectOut<'_>,
) {
    let sig_by_short = &mut *out.sig_by_short;
    let result_returning_fns = &mut *out.result_returning_fns;
    for item in items {
        match item {
            syn::Item::Fn(f) => {
                let name = f.sig.ident.to_string();
                if returns_result(&f.sig.output) {
                    result_returning_fns.insert(name.clone());
                }
                let sig = ResolvedSignature {
                    symbol_path: format!("{mod_path}::{name}"),
                    defined_at: rel.to_owned(),
                    rendered_signature: render_fn_sig_from_ast(&f.sig),
                };
                sig_by_short.entry(name).or_insert(sig);
            }
            syn::Item::Impl(imp) => {
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(f) = ii {
                        let name = f.sig.ident.to_string();
                        if returns_result(&f.sig.output) {
                            result_returning_fns.insert(name.clone());
                        }
                        let sig = ResolvedSignature {
                            symbol_path: format!("{mod_path}::{name}"),
                            defined_at: rel.to_owned(),
                            rendered_signature: render_fn_sig_from_ast(&f.sig),
                        };
                        sig_by_short.entry(name).or_insert(sig);
                    }
                }
            }
            _ => {}
        }
    }
}

struct BizUnitReq<'a> {
    rel: &'a str,
    src: &'a str,
    layer_role: &'a str,
    diff_lines: &'a BTreeSet<usize>,
    test_assert_pool: &'a [(String, String)],
}

fn append_diff_biz_unit(
    req: &BizUnitReq<'_>,
    biz_units: &mut Vec<BusinessLogicUnit>,
    biz_facts: &mut Vec<StaticFacts>,
) {
    let rel = req.rel;
    let src = req.src;
    let layer_role = req.layer_role;
    let diff_lines = req.diff_lines;
    let test_assert_pool = req.test_assert_pool;
    let all_lines: Vec<&str> = src.lines().collect();
    let Some(&first) = diff_lines.iter().next() else {
        return;
    };
    let Some(&last) = diff_lines.iter().next_back() else {
        return;
    };
    let start = first.saturating_sub(3).max(1);
    let end = (last + 3).min(all_lines.len()).min(start + 39);
    let snippet = all_lines
        .get(start.saturating_sub(1)..end)
        .unwrap_or(&[])
        .join("\n");
    if snippet.trim().is_empty() {
        return;
    }
    let (symbol_path, facts) = extract_fn_static_facts(src, layer_role, first, last).map_or_else(
        || (rel.to_owned(), StaticFacts::default()),
        |(enclosing, sf)| (format!("{rel}::{enclosing}"), sf),
    );
    let short_fn = facts
        .enclosing_fn
        .rsplit("::")
        .next()
        .unwrap_or(facts.enclosing_fn.as_str());
    let mut test_asserts: Vec<String> = all_lines
        .iter()
        .filter(|l| {
            let t = l.trim();
            t.starts_with("assert") && t.contains('(')
        })
        .take(8)
        .map(|l| (*l).trim().to_owned())
        .collect();
    if !short_fn.is_empty() && test_asserts.len() < 8 {
        for (_, stmt) in test_assert_pool {
            if stmt.contains(short_fn) && !test_asserts.contains(stmt) {
                test_asserts.push(stmt.clone());
                if test_asserts.len() >= 8 {
                    break;
                }
            }
        }
    }
    biz_units.push(BusinessLogicUnit {
        symbol_path,
        file_range: format!("{rel}:{start}-{end}"),
        unified_diff_or_slice: snippet,
        paired_test_assertions: test_asserts,
    });
    biz_facts.push(facts);
}

fn returns_result(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    matches!(
        ty.as_ref(),
        syn::Type::Path(p)
            if p.path
                .segments
                .last()
                .is_some_and(|s| s.ident == "Result" || s.ident == "IOResult")
    )
}

fn render_fn_sig_from_ast(sig: &syn::Signature) -> String {
    let inputs: Vec<String> = sig
        .inputs
        .iter()
        .map(|arg| match arg {
            syn::FnArg::Receiver(r) => {
                if r.mutability.is_some() {
                    "&mut self".to_owned()
                } else {
                    "&self".to_owned()
                }
            }
            syn::FnArg::Typed(pt) => syn_type_compact(pt.ty.as_ref()),
        })
        .collect();
    let ret = match &sig.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, ty) => format!(" -> {}", syn_type_compact(ty)),
    };
    format!("fn {}({}){ret}", sig.ident, inputs.join(", "))
}

fn syn_type_compact(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(r) => {
            if r.mutability.is_some() {
                format!("&mut {}", syn_type_compact(&r.elem))
            } else {
                format!("&{}", syn_type_compact(&r.elem))
            }
        }
        syn::Type::Path(p) => p
            .path
            .segments
            .iter()
            .map(|s| match &s.arguments {
                syn::PathArguments::AngleBracketed(ab) => {
                    let args = ab
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            syn::GenericArgument::Type(t) => Some(syn_type_compact(t)),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if args.is_empty() {
                        s.ident.to_string()
                    } else {
                        format!("{}<{args}>", s.ident)
                    }
                }
                _ => s.ident.to_string(),
            })
            .collect::<Vec<_>>()
            .join("::"),
        syn::Type::Slice(s) => format!("[{}]", syn_type_compact(&s.elem)),
        _ => "T".to_owned(),
    }
}
