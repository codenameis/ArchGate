use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::graph::WorkspaceGraph;
use crate::graph::slice_facts::{
    SlmExtractOptions, SlmSliceCandidate, SlmTaskKind, StaticFacts,
    extract_slm_candidates_with_opts,
};
use crate::policy::{FileRole, RattleGateConfig};
use crate::scip::ScipSymbolLookup;
use crate::workspace::WorkspacePaths;

use super::super::frontier_packet::{BusinessLogicUnit, ResolvedSignature};
use super::biz_units::{
    CollectedBizUnit, FileBizUnitsReq, TestAssertionEntry, collect_file_biz_units,
    collect_file_biz_units_rich, extract_file_test_entries,
};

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
    pub(crate) diff_scout_candidates: Vec<SlmSliceCandidate>,
    pub(super) resolved_sigs: Vec<ResolvedSignature>,
    pub(super) biz_units: Vec<BusinessLogicUnit>,
    pub(super) biz_meta: Vec<(StaticFacts, Vec<String>)>,
}

pub(crate) fn collect_slm_candidates_and_context(
    input: &PacketCollectInput<'_>,
) -> PacketContextBundle {
    let pkg_map = input.pkg_map;
    let (sig_by_short, result_returning_fns) =
        index_workspace_sigs(input.paths, input.graph, pkg_map);
    let workspace_test_entries = collect_workspace_test_entries(input.paths, input.graph);
    let mut all_candidates = Vec::new();
    let mut rich_units: Vec<(String, CollectedBizUnit)> = Vec::new();
    let mut plain_units: Vec<BusinessLogicUnit> = Vec::new();
    let mut plain_meta: Vec<(StaticFacts, Vec<String>)> = Vec::new();
    let mut scip_sigs_seen = BTreeSet::new();
    let mut scip_sigs = Vec::new();
    let mut referenced_short_names = BTreeSet::new();
    let mut seq = 0usize;
    let include_sigs = input.cfg.frontier_packet().include_callee_signatures;
    let scout_max_lines = input.cfg.slm_sidecar().diff_scout_max_lines;
    let max_scouts = input.cfg.slm_sidecar().max_diff_scout_slices;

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
        collect_prod_diff_units(
            input,
            (rel, &src, role),
            &DiffUnitMode {
                scout_max_lines,
                max_scouts,
                include_sigs,
            },
            &workspace_test_entries,
            &mut ProdDiffCollectOut {
                rich: &mut rich_units,
                plain_units: &mut plain_units,
                plain_meta: &mut plain_meta,
            },
        );
    }

    let mut biz_units = plain_units;
    let mut biz_meta = plain_meta;
    biz_units.reserve(rich_units.len());
    biz_meta.reserve(rich_units.len());
    if include_sigs {
        enrich_biz_unit_signatures(
            &mut rich_units,
            &sig_by_short,
            &mut referenced_short_names,
            input.scip_lookup,
            (&mut scip_sigs_seen, &mut scip_sigs),
        );
    }
    let diff_scout_candidates =
        build_diff_scout_candidates(&rich_units, &all_candidates, max_scouts);
    for (_, item) in rich_units {
        let (unit, meta) = item.into_unit_and_meta();
        biz_units.push(unit);
        biz_meta.push(meta);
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
        diff_scout_candidates,
        resolved_sigs,
        biz_units,
        biz_meta,
    }
}

struct DiffUnitMode {
    scout_max_lines: usize,
    max_scouts: usize,
    include_sigs: bool,
}

struct ProdDiffCollectOut<'a> {
    rich: &'a mut Vec<(String, CollectedBizUnit)>,
    plain_units: &'a mut Vec<BusinessLogicUnit>,
    plain_meta: &'a mut Vec<(StaticFacts, Vec<String>)>,
}

fn collect_prod_diff_units(
    input: &PacketCollectInput<'_>,
    file_ref: (&str, &str, &str),
    mode: &DiffUnitMode,
    workspace_test_entries: &[TestAssertionEntry],
    out: &mut ProdDiffCollectOut<'_>,
) {
    let (rel, src, layer_role) = file_ref;
    if input
        .graph
        .files
        .get(rel)
        .is_some_and(|a| a.role == FileRole::Prod)
        && let Some(diff_lines) = input.diff_lines_by_file.get(rel)
        && !diff_lines.is_empty()
    {
        let req = FileBizUnitsReq {
            rel,
            src,
            layer_role,
            diff_lines,
            workspace_test_entries,
        };
        if mode.max_scouts == 0 && !mode.include_sigs {
            collect_file_biz_units(&req, out.plain_units, out.plain_meta);
            return;
        }
        for item in collect_file_biz_units_rich(&req, mode.scout_max_lines) {
            out.rich.push((rel.to_owned(), item));
        }
    }
}

fn enrich_biz_unit_signatures(
    rich_units: &mut [(String, CollectedBizUnit)],
    sig_by_short: &BTreeMap<String, ResolvedSignature>,
    referenced: &mut BTreeSet<String>,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
    scip_out: (&mut BTreeSet<String>, &mut Vec<ResolvedSignature>),
) {
    let (seen, out) = scip_out;
    for (rel, item) in rich_units.iter_mut() {
        let mut enriched = Vec::new();
        for callee in item.referenced_callees() {
            let short = callee.rsplit("::").next().unwrap_or(callee.as_str());
            if let Some(sig) = sig_by_short.get(short) {
                referenced.insert(short.to_owned());
                if !enriched.contains(&sig.rendered_signature) {
                    enriched.push(sig.rendered_signature.clone());
                }
            }
            if let Some(base) = short.strip_suffix("_cloned")
                && let Some(sig) = sig_by_short.get(base)
            {
                referenced.insert(base.to_owned());
                if !enriched.contains(&sig.rendered_signature) {
                    enriched.push(sig.rendered_signature.clone());
                }
            }
        }
        item.set_callee_signatures(enriched);
        if let Some(lk) = scip_lookup {
            let (start_line, end_line) = item.scout_span();
            for (sym_path, def_at, rendered) in
                lk.resolve_signatures_in_span(rel, start_line, end_line)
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
}

fn build_diff_scout_candidates(
    rich_units: &[(String, CollectedBizUnit)],
    base_candidates: &[SlmSliceCandidate],
    max_scouts: usize,
) -> Vec<SlmSliceCandidate> {
    if max_scouts == 0 {
        return Vec::new();
    }
    let unsafe_fns: BTreeSet<(&str, &str)> = base_candidates
        .iter()
        .filter(|c| c.task_kind == SlmTaskKind::UnsafeSafetyCommentAlignment)
        .map(|c| {
            (
                c.code_slice.file.as_str(),
                c.static_facts.enclosing_fn.as_str(),
            )
        })
        .collect();
    let covered_fns: BTreeSet<(&str, &str)> = base_candidates
        .iter()
        .map(|c| {
            (
                c.code_slice.file.as_str(),
                c.static_facts.enclosing_fn.as_str(),
            )
        })
        .collect();
    let mut ranked: Vec<&(String, CollectedBizUnit)> = rich_units
        .iter()
        .filter(|(rel, u)| {
            let key = (rel.as_str(), u.enclosing_fn());
            !(unsafe_fns.contains(&key) || (u.risk_score() == 0 && covered_fns.contains(&key)))
        })
        .collect();
    ranked.sort_by_key(|(rel, u)| (Reverse(u.risk_score()), rel.as_str(), u.target_line()));
    ranked
        .into_iter()
        .take(max_scouts)
        .enumerate()
        .map(|(idx, (_, u))| u.to_scout_candidate(format!("scout-{:04}", idx + 1)))
        .collect()
}

fn collect_workspace_test_entries(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
) -> Vec<TestAssertionEntry> {
    let mut entries = Vec::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role == FileRole::Test
            && let Ok(src) = std::fs::read_to_string(paths.root.join(rel))
        {
            extract_file_test_entries(&src, &mut entries);
        }
    }
    entries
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

#[cfg(test)]
mod tests {
    #[test]
    fn collects_diff_scout_with_resolved_and_sibling_borrow_signatures() {
        use super::{PacketCollectInput, collect_slm_candidates_and_context};
        use crate::graph::{self, slice_facts::SlmTaskKind};
        use crate::policy::RattleGateConfig;
        use crate::workspace::WorkspacePaths;
        use std::collections::{BTreeMap, BTreeSet};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/lib.rs"),
            "pub mod engine;\npub mod emit;\npub mod host;\npub mod app;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/engine.rs"),
            "pub struct TextEngine;\nimpl TextEngine {\n    pub fn font_face_epoch(&self) -> u64 { 1 }\n    pub fn shape_styled_text_shared(&mut self, text: &str) -> u64 { text.len() as u64 }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/emit.rs"),
            "use crate::engine::TextEngine;\npub fn ensure_layout(engine: &mut TextEngine, text: &str) -> (u64, u64) {\n    let pre = engine.font_face_epoch();\n    let _ = engine.shape_styled_text_shared(text);\n    let post = engine.font_face_epoch();\n    (pre, post)\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/host.rs"),
            "use std::sync::Arc;\npub struct Platform { win: Option<Arc<u32>> }\nimpl Platform {\n    pub fn window(&self) -> Option<&Arc<u32>> { self.win.as_ref() }\n    pub fn window_cloned(&self) -> Option<Arc<u32>> { self.win.clone() }\n}\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/app.rs"),
            "use crate::host::Platform;\npub fn handle(p: &Platform) -> Option<usize> {\n    let w = p.window_cloned()?;\n    Some((*w) as usize)\n}\n",
        )
        .unwrap();

        let paths = WorkspacePaths::new(root, None).unwrap();
        let graph = graph::analyze_workspace(&paths).unwrap();
        let cfg = RattleGateConfig::default();
        let target_files: BTreeSet<String> = ["src/emit.rs".to_owned(), "src/app.rs".to_owned()]
            .into_iter()
            .collect();
        let mut diffs = BTreeMap::new();
        diffs.insert("src/emit.rs".to_owned(), BTreeSet::from([5_usize]));
        diffs.insert("src/app.rs".to_owned(), BTreeSet::from([3_usize]));
        let pkg_map = BTreeMap::new();

        let bundle = collect_slm_candidates_and_context(&PacketCollectInput {
            paths: &paths,
            cfg: &cfg,
            graph: &graph,
            pkg_map: &pkg_map,
            target_files: &target_files,
            diff_lines_by_file: &diffs,
            scip_lookup: None,
        });

        assert_eq!(bundle.diff_scout_candidates.len(), 2);
        let emit_scout = bundle
            .diff_scout_candidates
            .iter()
            .find(|c| c.code_slice.file == "src/emit.rs")
            .unwrap();
        assert_eq!(
            emit_scout.task_kind,
            SlmTaskKind::DiffLogicAndInvariantScout
        );
        assert_eq!(emit_scout.candidate_rule_id, "RG-SLM-005");
        assert!(emit_scout.code_slice.numbered_code.contains("5+ |"));
        assert!(
            bundle
                .resolved_sigs
                .iter()
                .any(|s| s.rendered_signature.contains("font_face_epoch"))
        );
        assert!(
            bundle
                .resolved_sigs
                .iter()
                .any(|s| s.rendered_signature.contains("shape_styled_text_shared"))
        );
        let app_scout = bundle
            .diff_scout_candidates
            .iter()
            .find(|c| c.code_slice.file == "src/app.rs")
            .unwrap();
        assert!(
            app_scout
                .static_facts
                .callee_signatures
                .iter()
                .any(|s| s.contains("fn window(&self)"))
        );
        assert!(
            app_scout
                .static_facts
                .callee_signatures
                .iter()
                .any(|s| s.contains("fn window_cloned(&self)"))
        );
    }
}
