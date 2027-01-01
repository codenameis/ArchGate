use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::graph::slice_facts::{
    LinkedContextSnippet, NumberedCodeSlice, SlmExtractOptions, SlmSliceCandidate, SlmTaskKind,
    StaticFacts, extract_slm_candidates_with_opts,
};
use crate::policy::{FileRole, RattleGateConfig};
use crate::scip::ScipSymbolLookup;
use crate::vcs::VcsBackend;
use crate::workspace::WorkspacePaths;

use super::super::frontier_packet::{BusinessLogicUnit, ResolvedSignature};
use super::biz_units::{
    CollectedBizUnit, FileBizUnitsReq, TestAssertionEntry, collect_file_biz_units,
    collect_file_biz_units_rich, extract_file_test_entries,
};
use super::context_links::{
    LinkAttachCtx, WorkspaceSigIndex, attach_linked_context, imp_owner_name, is_trivial_name,
};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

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
    collect_slm_candidates_and_context_with_vcs(input, None, "HEAD")
}

pub(crate) fn collect_slm_candidates_and_context_with_vcs(
    input: &PacketCollectInput<'_>,
    vcs: Option<&VcsBackend>,
    base_ref: &str,
) -> PacketContextBundle {
    let pkg_map = input.pkg_map;
    let sig_index = WorkspaceSigIndex::build(input.paths, input.graph, pkg_map);
    let workspace_test_entries = collect_workspace_test_entries(input.paths, input.graph);
    let mut all_candidates = Vec::new();
    let mut rich_units: Vec<(String, CollectedBizUnit)> = Vec::new();
    let mut plain_units: Vec<BusinessLogicUnit> = Vec::new();
    let mut plain_meta: Vec<(StaticFacts, Vec<String>)> = Vec::new();
    let mut scip_sigs_seen = BTreeSet::new();
    let mut scip_sigs = Vec::new();
    let mut referenced_sigs: BTreeMap<String, ResolvedSignature> = BTreeMap::new();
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
                result_returning_fns: Some(&sig_index.result_returning_fns),
            },
        );
        seq += cands.len();
        if include_sigs {
            enrich_candidate_signatures(
                &mut cands,
                &sig_index,
                (rel, pkg_name),
                &mut referenced_sigs,
            );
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
            &sig_index,
            pkg_map,
            &mut referenced_sigs,
            input.scip_lookup,
            (&mut scip_sigs_seen, &mut scip_sigs),
        );
    }
    let diff_scout_candidates = finalize_scouts_and_tests(
        input,
        vcs,
        base_ref,
        &sig_index,
        &mut rich_units,
        &all_candidates,
    );
    for (_, item) in rich_units {
        let (unit, meta) = item.into_unit_and_meta();
        biz_units.push(unit);
        biz_meta.push(meta);
    }

    all_candidates.sort_by_key(|c| (!c.in_diff, c.task_kind.priority(), c.target_line));
    let resolved_sigs = finalize_resolved_sigs(
        include_sigs,
        &referenced_sigs,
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

fn finalize_scouts_and_tests(
    input: &PacketCollectInput<'_>,
    vcs: Option<&VcsBackend>,
    base_ref: &str,
    sig_index: &WorkspaceSigIndex,
    rich_units: &mut [(String, CollectedBizUnit)],
    all_candidates: &[SlmSliceCandidate],
) -> Vec<SlmSliceCandidate> {
    if let Some(vcs_backend) = vcs {
        attach_base_removed_lines(
            input.paths,
            vcs_backend,
            base_ref,
            sig_index,
            input.diff_lines_by_file,
            rich_units,
        );
    }
    let mut scouts = build_diff_scout_candidates(
        rich_units,
        all_candidates,
        input.cfg.slm_sidecar().max_diff_scout_slices,
    );
    let link_ctx = LinkAttachCtx {
        sig_index,
        pkg_map: input.pkg_map,
        max_lines: input.cfg.slm_sidecar().max_linked_context_lines,
    };
    for scout in &mut scouts {
        attach_linked_context(&link_ctx, scout);
        if !scout.static_facts.linked_context.is_empty()
            && let Some((_, unit)) = rich_units.iter_mut().find(|(rel, u)| {
                rel == &scout.code_slice.file
                    && u.enclosing_fn() == scout.static_facts.enclosing_fn
                    && u.target_line() == scout.target_line
            })
        {
            unit.set_linked_context(scout.static_facts.linked_context.clone());
        }
    }
    scouts.extend(collect_test_oracle_candidates(
        input,
        sig_index,
        input.cfg.slm_sidecar().max_test_scout_slices,
        input.cfg.slm_sidecar().diff_scout_max_lines,
    ));
    scouts
}

struct DiffTestHit {
    rel: String,
    fn_name: String,
    span: (usize, usize),
    target_line: usize,
    idents: Vec<String>,
}

fn collect_test_oracle_candidates(
    input: &PacketCollectInput<'_>,
    sig_index: &WorkspaceSigIndex,
    max_scouts: usize,
    max_lines: usize,
) -> Vec<SlmSliceCandidate> {
    if max_scouts == 0 {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (rel, analyzed) in &input.graph.files {
        if !matches!(analyzed.role, FileRole::Test | FileRole::Prod) {
            continue;
        }
        let Some(diff_lines) = input.diff_lines_by_file.get(rel).filter(|d| !d.is_empty()) else {
            continue;
        };
        let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        collect_diff_tests_in_items(rel, &ast.items, diff_lines, &mut hits);
    }
    let empty = BTreeSet::new();
    hits.into_iter()
        .take(max_scouts)
        .enumerate()
        .filter_map(|(idx, hit)| {
            let src = std::fs::read_to_string(input.paths.root.join(&hit.rel)).ok()?;
            let lines: Vec<&str> = src.lines().collect();
            let dref = input.diff_lines_by_file.get(&hit.rel).unwrap_or(&empty);
            let cap_end = hit
                .span
                .1
                .min(lines.len())
                .min(hit.span.0 + max_lines.saturating_sub(1));
            let slice = build_unified_marked_slice(&SliceBuildReq {
                rel: &hit.rel,
                lines: &lines,
                span: (hit.span.0, cap_end),
                diff_lines: dref,
                before_src: None,
                owner: None,
                fn_name: &hit.fn_name,
            });
            let paired = slice
                .numbered_code
                .lines()
                .filter(|l| l.contains("assert"))
                .take(8)
                .map(|l| l.trim().to_owned())
                .collect();
            Some(SlmSliceCandidate {
                request_id: format!("test-scout-{:04}", idx + 1),
                task_kind: SlmTaskKind::TestOracleQuality,
                candidate_rule_id: SlmTaskKind::TestOracleQuality
                    .candidate_rule_id()
                    .to_owned(),
                target_line: hit.target_line,
                static_facts: StaticFacts {
                    enclosing_fn: hit.fn_name.clone(),
                    layer_role: "test".to_owned(),
                    fn_signature: format!("fn {}()", hit.fn_name),
                    paired_test_assertions: paired,
                    linked_context: build_prod_api_snippets(sig_index, &hit.idents),
                    ..StaticFacts::default()
                },
                code_slice: slice,
                referenced_callees: hit.idents,
                in_diff: true,
            })
        })
        .collect()
}

fn build_prod_api_snippets(
    sig_index: &WorkspaceSigIndex,
    referenced_idents: &[String],
) -> Vec<LinkedContextSnippet> {
    let mut owners = BTreeSet::new();
    for id in referenced_idents {
        if sig_index.by_owner.contains_key(id) {
            owners.insert(id.clone());
        } else if let Some(defs) = sig_index.by_short.get(id)
            && defs.len() == 1
            && let Some(owner) = defs.first().and_then(|d| d.owner_type.as_ref())
        {
            owners.insert(owner.clone());
        }
    }
    let mut lines = Vec::new();
    for owner in owners {
        let Some(methods) = sig_index.by_owner.get(&owner) else {
            continue;
        };
        for m in methods.iter().filter(|m| m.is_pub) {
            if lines.len() >= 14 {
                break;
            }
            lines.push(format!(
                "{owner}::{}  // {}:{}",
                m.sig.rendered_signature, m.rel, m.start_line
            ));
        }
    }
    if lines.is_empty() {
        Vec::new()
    } else {
        vec![LinkedContextSnippet {
            relation: "prod_api".to_owned(),
            symbol: "available observable production APIs".to_owned(),
            file: "workspace".to_owned(),
            start_line: 1,
            end_line: lines.len(),
            code: lines.join("\n"),
        }]
    }
}

fn collect_diff_tests_in_items(
    rel: &str,
    items: &[syn::Item],
    diff_lines: &BTreeSet<usize>,
    out: &mut Vec<DiffTestHit>,
) {
    struct TestRefVisitor {
        idents: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for TestRefVisitor {
        fn visit_expr_path(&mut self, n: &'ast syn::ExprPath) {
            if let Some(last) = n.path.segments.last()
                && !is_trivial_name(&last.ident.to_string())
            {
                self.idents.insert(last.ident.to_string());
            }
            visit::visit_expr_path(self, n);
        }
        fn visit_expr_method_call(&mut self, n: &'ast syn::ExprMethodCall) {
            let s = n.method.to_string();
            if !is_trivial_name(&s) {
                self.idents.insert(s);
            }
            visit::visit_expr_method_call(self, n);
        }
    }
    for item in items {
        match item {
            syn::Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_diff_tests_in_items(rel, inner, diff_lines, out);
                }
            }
            syn::Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let s = f.sig.span().start().line.max(1);
                let e = f.block.span().end().line.max(s);
                if let Some(&target_line) = diff_lines.range(s..=e).next() {
                    let mut v = TestRefVisitor {
                        idents: BTreeSet::new(),
                    };
                    v.visit_block(&f.block);
                    out.push(DiffTestHit {
                        rel: rel.to_owned(),
                        fn_name: f.sig.ident.to_string(),
                        span: (s, e),
                        target_line,
                        idents: v.idents.into_iter().collect(),
                    });
                }
            }
            _ => {}
        }
    }
}

fn attach_base_removed_lines(
    paths: &WorkspacePaths,
    vcs: &VcsBackend,
    base_ref: &str,
    sig_index: &WorkspaceSigIndex,
    diff_lines_by_file: &BTreeMap<String, BTreeSet<usize>>,
    rich_units: &mut [(String, CollectedBizUnit)],
) {
    let mut before_cache: BTreeMap<String, Option<String>> = BTreeMap::new();
    let empty = BTreeSet::new();
    for (rel, item) in rich_units.iter_mut() {
        let before = before_cache
            .entry(rel.clone())
            .or_insert_with(|| vcs.ref_file_contents(paths, base_ref, rel).ok().flatten());
        let Some(before_src) = before.as_deref() else {
            continue;
        };
        let Some(cur_lines_owned) = sig_index.file_lines(rel) else {
            continue;
        };
        let cur_lines: Vec<&str> = cur_lines_owned.iter().map(String::as_str).collect();
        let diff_lines = diff_lines_by_file.get(rel).unwrap_or(&empty);
        let (owner, fn_name) = item.owner_and_fn();
        let updated = build_unified_marked_slice(&SliceBuildReq {
            rel,
            lines: &cur_lines,
            span: item.scout_span(),
            diff_lines,
            before_src: Some(before_src),
            owner,
            fn_name,
        });
        item.set_scout_slice(updated);
    }
}

struct SliceBuildReq<'a> {
    rel: &'a str,
    lines: &'a [&'a str],
    span: (usize, usize),
    diff_lines: &'a BTreeSet<usize>,
    before_src: Option<&'a str>,
    owner: Option<&'a str>,
    fn_name: &'a str,
}

fn build_unified_marked_slice(req: &SliceBuildReq<'_>) -> NumberedCodeSlice {
    let start_line = req.span.0.max(1);
    let end_line = req.span.1.min(req.lines.len()).max(start_line);
    let cur = req
        .lines
        .get(start_line.saturating_sub(1)..end_line)
        .unwrap_or(&[]);
    let mut out = Vec::with_capacity(cur.len() + 4);
    if let Some(prev) = req.before_src {
        let removed = collect_removed_fn_lines(prev, req.owner, req.fn_name, cur);
        if !removed.is_empty() {
            out.push("   - | // [removed from base ref]".to_owned());
            out.extend(removed.into_iter().map(|old| format!("   - | {old}")));
        }
    }
    for (idx, text) in cur.iter().enumerate() {
        let ln = start_line + idx;
        let mark = if req.diff_lines.contains(&ln) {
            '+'
        } else {
            ' '
        };
        out.push(format!("{ln:>4}{mark} | {text}"));
    }
    let line_count = out.len();
    NumberedCodeSlice {
        file: req.rel.to_owned(),
        start_line,
        end_line,
        line_count,
        numbered_code: out.join("\n"),
    }
}

fn collect_removed_fn_lines(
    before_src: &str,
    owner: Option<&str>,
    short_fn: &str,
    cur_lines: &[&str],
) -> Vec<String> {
    let Ok(ast) = syn::parse_file(before_src) else {
        return Vec::new();
    };
    let old_lines: Vec<&str> = before_src.lines().collect();
    let Some((s, e)) = find_fn_span_in_items(&ast.items, owner, short_fn) else {
        return Vec::new();
    };
    let cur_set: BTreeSet<&str> = cur_lines.iter().map(|l| l.trim()).collect();
    old_lines
        .get(s.saturating_sub(1)..e.min(old_lines.len()))
        .unwrap_or(&[])
        .iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !matches!(t, "{" | "}") && !cur_set.contains(t)
        })
        .take(16)
        .map(|l| (*l).to_owned())
        .collect()
}

fn find_fn_span_in_items(
    items: &[syn::Item],
    owner: Option<&str>,
    short_fn: &str,
) -> Option<(usize, usize)> {
    for item in items {
        match item {
            syn::Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content
                    && let Some(hit) = find_fn_span_in_items(inner, owner, short_fn)
                {
                    return Some(hit);
                }
            }
            syn::Item::Fn(f) if owner.is_none() && f.sig.ident == short_fn => {
                return Some((
                    f.sig.span().start().line.max(1),
                    f.block.span().end().line.max(1),
                ));
            }
            syn::Item::Impl(imp)
                if !attrs_have_cfg_test(&imp.attrs)
                    && imp_owner_name(&imp.self_ty).as_deref() == owner =>
            {
                if let Some(hit) = imp.items.iter().find_map(|ii| match ii {
                    syn::ImplItem::Fn(f) if f.sig.ident == short_fn => Some((
                        f.sig.span().start().line.max(1),
                        f.block.span().end().line.max(1),
                    )),
                    _ => None,
                }) {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }
    None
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
    sig_index: &WorkspaceSigIndex,
    pkg_map: &BTreeMap<String, (String, String)>,
    referenced: &mut BTreeMap<String, ResolvedSignature>,
    scip_lookup: Option<&ScipSymbolLookup<'_>>,
    scip_out: (&mut BTreeSet<String>, &mut Vec<ResolvedSignature>),
) {
    let (seen, out) = scip_out;
    for (rel, item) in rich_units.iter_mut() {
        let pkg = pkg_map.get(rel).map_or("workspace", |(p, _)| p.as_str());
        let mut enriched = Vec::new();
        for callee in item.referenced_callees() {
            let short = callee.rsplit("::").next().unwrap_or(callee.as_str());
            if let Some(def) = sig_index.resolve_for_caller(rel, pkg, short) {
                referenced
                    .entry(def.sig.symbol_path.clone())
                    .or_insert_with(|| def.sig.clone());
                if !enriched.contains(&def.sig.rendered_signature) {
                    enriched.push(def.sig.rendered_signature.clone());
                }
            }
            if let Some(base) = short.strip_suffix("_cloned")
                && let Some(def) = sig_index.resolve_for_caller(rel, pkg, base)
            {
                referenced
                    .entry(def.sig.symbol_path.clone())
                    .or_insert_with(|| def.sig.clone());
                if !enriched.contains(&def.sig.rendered_signature) {
                    enriched.push(def.sig.rendered_signature.clone());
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
    referenced: &BTreeMap<String, ResolvedSignature>,
    seen: &mut BTreeSet<String>,
    mut sigs: Vec<ResolvedSignature>,
) -> Vec<ResolvedSignature> {
    if !include_sigs {
        return Vec::new();
    }
    for (sym, sig) in referenced {
        if seen.insert(sym.clone()) {
            sigs.push(sig.clone());
        }
    }
    sigs.into_iter().take(40).collect()
}

fn enrich_candidate_signatures(
    cands: &mut [SlmSliceCandidate],
    sig_index: &WorkspaceSigIndex,
    caller: (&str, &str),
    referenced: &mut BTreeMap<String, ResolvedSignature>,
) {
    for cand in cands {
        let mut enriched = Vec::new();
        for callee in &cand.referenced_callees {
            let short = callee.rsplit("::").next().unwrap_or(callee.as_str());
            if let Some(def) = sig_index.resolve_for_caller(caller.0, caller.1, short) {
                referenced
                    .entry(def.sig.symbol_path.clone())
                    .or_insert_with(|| def.sig.clone());
                enriched.push(def.sig.rendered_signature.clone());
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

    #[test]
    fn collects_diff_touched_test_oracle_scout_with_prod_apis() {
        use super::{PacketCollectInput, collect_slm_candidates_and_context};
        use crate::graph::{self, slice_facts::SlmTaskKind};
        use crate::policy::RattleGateConfig;
        use crate::workspace::WorkspacePaths;
        use std::collections::{BTreeMap, BTreeSet};
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub struct Session;\nimpl Session {\n pub fn reload(&mut self) -> usize { 1 }\n pub fn build_paint_scene(&self) -> usize { 42 }\n}\n").unwrap();
        std::fs::write(root.join("tests/e2e.rs"), "use demo::Session;\n#[test]\nfn checks_counter_only() {\n let mut s = Session;\n assert_eq!(s.reload(), 1);\n}\n").unwrap();
        let paths = WorkspacePaths::new(root, None).unwrap();
        let graph = graph::analyze_workspace(&paths).unwrap();
        let pkg_map = BTreeMap::from([(
            "src/lib.rs".to_owned(),
            ("demo".to_owned(), "demo".to_owned()),
        )]);
        let diffs = BTreeMap::from([("tests/e2e.rs".to_owned(), BTreeSet::from([5_usize]))]);
        let bundle = collect_slm_candidates_and_context(&PacketCollectInput {
            paths: &paths,
            cfg: &RattleGateConfig::default(),
            graph: &graph,
            pkg_map: &pkg_map,
            target_files: &BTreeSet::new(),
            diff_lines_by_file: &diffs,
            scip_lookup: None,
        });
        assert_eq!(bundle.diff_scout_candidates.len(), 1);
        assert_eq!(
            bundle.diff_scout_candidates[0].task_kind,
            SlmTaskKind::TestOracleQuality
        );
        assert_eq!(
            bundle.diff_scout_candidates[0].request_id,
            "test-scout-0001"
        );
        assert!(
            bundle.diff_scout_candidates[0]
                .static_facts
                .linked_context
                .iter()
                .any(|s| s.relation == "prod_api" && s.code.contains("build_paint_scene"))
        );
    }
}
