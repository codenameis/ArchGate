use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Fields, File, FnArg, ImplItem, Item, Type, UseTree, Visibility};

use crate::graph::{WorkspaceGraph, rules::attrs_have_cfg_test};
use crate::policy::FileRole;
use crate::scip::{ScipIndex, ScipSymbolKey};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh003Finding {
    pub file: String,
    pub line: usize,
    pub symbol: String,
    pub scope: String,
    pub sole_consumer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VisibilityLeakFinding {
    pub file: String,
    pub line: usize,
    pub symbol: String,
    pub scope: String,
    pub test_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct VisibilityAnalysis {
    pub(super) coh003: Vec<Coh003Finding>,
    pub(super) visibility_leaks: Vec<VisibilityLeakFinding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateKind {
    Coh003Eligible,
    LeakOnly,
}

struct RestrictedCandidate {
    name: String,
    line: usize,
    scope: String,
    kind: CandidateKind,
}

pub(super) fn analyze_visibility(
    graph: &WorkspaceGraph,
    parsed_files: &BTreeMap<String, File>,
    scip: Option<&ScipIndex>,
    scope_files: Option<&BTreeSet<String>>,
) -> VisibilityAnalysis {
    let Some(scip_idx) = scip else {
        return VisibilityAnalysis::default();
    };

    let cfg_guarded_idents = collect_cfg_guarded_idents(graph, parsed_files);
    let test_spans = collect_inline_test_spans(parsed_files);
    let (prod_consumers, test_consumers, def_index) =
        index_scip_occurrences(scip_idx, graph, &test_spans);

    let mut out = VisibilityAnalysis::default();
    for (rel_path, ast) in parsed_files {
        if let Some(scope) = scope_files
            && !scope.contains(rel_path)
        {
            continue;
        }
        let mut facade_names = BTreeSet::new();
        for item in &ast.items {
            if let Item::Use(u) = item
                && matches!(u.vis, Visibility::Public(_))
            {
                collect_use_idents(&u.tree, &mut facade_names);
            }
        }
        let mut candidates = Vec::new();
        collect_from_items(&ast.items, &facade_names, &mut candidates);
        let Some(doc_defs) = def_index.get(rel_path) else {
            continue;
        };

        for cand in candidates {
            if cfg_guarded_idents.contains(&cand.name) {
                continue;
            }
            let Some(sym_key) = resolve_candidate_key(doc_defs, &cand) else {
                continue;
            };
            let ext_prod: BTreeSet<String> = prod_consumers
                .get(&sym_key)
                .map(|files| files.iter().filter(|f| *f != rel_path).cloned().collect())
                .unwrap_or_default();
            let has_test = test_consumers
                .get(&sym_key)
                .is_some_and(|files| !files.is_empty());

            if is_parent_module_of(&cand.scope, rel_path, &ext_prod) {
                continue;
            }

            if ext_prod.len() == 1 && cand.kind == CandidateKind::Coh003Eligible {
                if let Some(sole) = ext_prod.into_iter().next() {
                    out.coh003.push(Coh003Finding {
                        file: rel_path.clone(),
                        line: cand.line,
                        symbol: cand.name,
                        scope: cand.scope,
                        sole_consumer: sole,
                    });
                }
            } else if ext_prod.is_empty() {
                out.visibility_leaks.push(VisibilityLeakFinding {
                    file: rel_path.clone(),
                    line: cand.line,
                    symbol: cand.name,
                    scope: cand.scope,
                    test_only: has_test,
                });
            }
        }
    }
    out
}

fn is_parent_module_of(scope: &str, def_file: &str, consumers: &BTreeSet<String>) -> bool {
    if scope != "pub(super)" || consumers.is_empty() {
        return false;
    }
    let Some(def_dir) = Path::new(def_file)
        .parent()
        .and_then(|p| p.to_str())
        .map(|s| s.replace('\\', "/"))
    else {
        return false;
    };
    if def_dir.is_empty() || def_dir == "src" {
        return false;
    }
    let parent_rs = format!("{def_dir}.rs");
    let sibling_prefix = format!("{def_dir}/");
    consumers
        .iter()
        .all(|c| c == &parent_rs || c.starts_with(&sibling_prefix))
}

fn collect_cfg_guarded_idents(
    graph: &WorkspaceGraph,
    parsed_files: &BTreeMap<String, File>,
) -> BTreeSet<String> {
    let mut guarded: BTreeSet<String> = graph
        .files
        .values()
        .flat_map(|a| a.summary.inactive_cfg_idents.iter().cloned())
        .collect();
    let mut cfg_collector = CfgIdentCollector {
        in_cfg: false,
        idents: &mut guarded,
    };
    for ast in parsed_files.values() {
        cfg_collector.visit_file(ast);
    }
    guarded
}

struct CfgIdentCollector<'a> {
    in_cfg: bool,
    idents: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for CfgIdentCollector<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let attrs = match node {
            Item::Fn(i) => i.attrs.as_slice(),
            Item::Mod(i) => i.attrs.as_slice(),
            Item::Struct(i) => i.attrs.as_slice(),
            Item::Impl(i) => i.attrs.as_slice(),
            Item::Use(i) => i.attrs.as_slice(),
            _ => &[],
        };
        if attrs_have_cfg_test(attrs) {
            return;
        }
        let prev = self.in_cfg;
        self.in_cfg |= attrs.iter().any(|a| a.path().is_ident("cfg"));
        visit::visit_item(self, node);
        self.in_cfg = prev;
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.in_cfg {
            match node {
                Expr::Path(p) => {
                    if let Some(last) = p.path.segments.last() {
                        self.idents.insert(last.ident.to_string());
                    }
                }
                Expr::MethodCall(mc) => {
                    self.idents.insert(mc.method.to_string());
                }
                Expr::Field(ef) => {
                    if let syn::Member::Named(id) = &ef.member {
                        self.idents.insert(id.to_string());
                    }
                }
                _ => {}
            }
        }
        visit::visit_expr(self, node);
    }
}

fn collect_inline_test_spans(
    parsed: &BTreeMap<String, File>,
) -> BTreeMap<String, Vec<(usize, usize)>> {
    parsed
        .iter()
        .filter_map(|(rel_path, ast)| {
            let spans: Vec<(usize, usize)> = ast
                .items
                .iter()
                .filter_map(|item| match item {
                    Item::Mod(m) if attrs_have_cfg_test(&m.attrs) => {
                        let sp = m.span();
                        Some((sp.start().line, sp.end().line))
                    }
                    _ => None,
                })
                .collect();
            (!spans.is_empty()).then(|| (rel_path.clone(), spans))
        })
        .collect()
}

type ConsumerMap = BTreeMap<ScipSymbolKey, BTreeSet<String>>;
type DocDefIndex = BTreeMap<String, Vec<(usize, String, ScipSymbolKey)>>;

fn resolve_parent_symbol(
    enclosing_by_sym: &BTreeMap<ScipSymbolKey, ScipSymbolKey>,
    sym: &ScipSymbolKey,
) -> Option<ScipSymbolKey> {
    if let ScipSymbolKey::Global(raw) = sym {
        if let Some((prefix, rest)) = raw.split_once("/impl#[")
            && let Some((ty_name, _)) = rest.split_once(']')
        {
            let base_ty = ty_name.split('<').next().unwrap_or(ty_name);
            return Some(ScipSymbolKey::Global(format!("{prefix}/{base_ty}#")));
        }
        if let Some((prefix, member)) = raw.rsplit_once('#')
            && !member.is_empty()
        {
            return Some(ScipSymbolKey::Global(format!("{prefix}#")));
        }
    }
    enclosing_by_sym.get(sym).cloned()
}

fn index_scip_occurrences(
    scip: &ScipIndex,
    graph: &WorkspaceGraph,
    test_spans: &BTreeMap<String, Vec<(usize, usize)>>,
) -> (ConsumerMap, ConsumerMap, DocDefIndex) {
    let mut prod_consumers: ConsumerMap = BTreeMap::new();
    let mut test_consumers: ConsumerMap = BTreeMap::new();
    let mut defs: DocDefIndex = BTreeMap::new();
    let enclosing_by_sym: BTreeMap<ScipSymbolKey, ScipSymbolKey> = scip
        .documents
        .iter()
        .flat_map(|d| &d.symbols)
        .filter_map(|s| s.enclosing_symbol.clone().map(|e| (s.key.clone(), e)))
        .collect();

    for doc in &scip.documents {
        let rel = &doc.relative_path;
        let role = graph.files.get(rel).map_or(FileRole::Test, |f| f.role);
        let names: BTreeMap<_, _> = doc
            .symbols
            .iter()
            .map(|s| (&s.key, s.display_name.as_str()))
            .collect();
        for occ in &doc.occurrences {
            let line = occ.range.map_or(0, |r| r.start_line);
            if occ.is_definition() {
                let name = names
                    .get(&occ.symbol)
                    .copied()
                    .unwrap_or_default()
                    .to_owned();
                defs.entry(rel.clone())
                    .or_default()
                    .push((line, name, occ.symbol.clone()));
                continue;
            }
            let in_test = test_spans
                .get(rel)
                .is_some_and(|sp| sp.iter().any(|&(s, e)| line >= s && line <= e));
            let target = if role == FileRole::Prod && !in_test {
                &mut prod_consumers
            } else {
                &mut test_consumers
            };
            target
                .entry(occ.symbol.clone())
                .or_default()
                .insert(rel.clone());
            if let Some(parent_sym) = resolve_parent_symbol(&enclosing_by_sym, &occ.symbol) {
                target.entry(parent_sym).or_default().insert(rel.clone());
            }
        }
    }
    (prod_consumers, test_consumers, defs)
}

fn resolve_candidate_key(
    doc_defs: &[(usize, String, ScipSymbolKey)],
    cand: &RestrictedCandidate,
) -> Option<ScipSymbolKey> {
    doc_defs
        .iter()
        .find(|(ln, _, _)| *ln == cand.line)
        .or_else(|| doc_defs.iter().find(|(_, name, _)| name == &cand.name))
        .map(|(_, _, key)| key.clone())
}

fn collect_use_idents(tree: &UseTree, names: &mut BTreeSet<String>) {
    match tree {
        UseTree::Path(p) => collect_use_idents(&p.tree, names),
        UseTree::Name(n) => {
            names.insert(n.ident.to_string());
        }
        UseTree::Rename(r) => {
            names.insert(r.ident.to_string());
        }
        UseTree::Group(g) => g.items.iter().for_each(|it| collect_use_idents(it, names)),
        UseTree::Glob(_) => {}
    }
}

fn collect_from_items(
    items: &[Item],
    facade_names: &BTreeSet<String>,
    out: &mut Vec<RestrictedCandidate>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_from_items(inner, facade_names, out);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                push_cand(
                    &s.vis,
                    &s.ident,
                    CandidateKind::LeakOnly,
                    Some(facade_names),
                    out,
                );
                if let Fields::Named(named) = &s.fields {
                    for f in &named.named {
                        if let Some(id) = &f.ident {
                            push_cand(&f.vis, id, CandidateKind::Coh003Eligible, None, out);
                        }
                    }
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) => {
                let kind = fn_candidate_kind(&f.sig);
                push_cand(&f.vis, &f.sig.ident, kind, Some(facade_names), out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii {
                        let kind = fn_candidate_kind(&f.sig);
                        push_cand(&f.vis, &f.sig.ident, kind, Some(facade_names), out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn fn_candidate_kind(sig: &syn::Signature) -> CandidateKind {
    if sig_has_mut_param(sig) {
        CandidateKind::Coh003Eligible
    } else {
        CandidateKind::LeakOnly
    }
}

fn push_cand(
    vis: &Visibility,
    ident: &syn::Ident,
    kind: CandidateKind,
    facade_names: Option<&BTreeSet<String>>,
    out: &mut Vec<RestrictedCandidate>,
) {
    let Some(scope) = restricted_scope(vis) else {
        return;
    };
    let name = ident.to_string();
    if facade_names.is_some_and(|fac| fac.contains(&name)) {
        return;
    }
    out.push(RestrictedCandidate {
        name,
        line: ident.span().start().line,
        scope,
        kind,
    });
}

fn restricted_scope(vis: &Visibility) -> Option<String> {
    let Visibility::Restricted(res) = vis else {
        return None;
    };
    let path_str = res
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    Some(format!("pub({path_str})"))
}

fn sig_has_mut_param(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| match arg {
        FnArg::Receiver(r) => r.mutability.is_some(),
        FnArg::Typed(pt) => type_contains_mut_ref(&pt.ty),
    })
}

fn type_contains_mut_ref(ty: &Type) -> bool {
    match ty {
        Type::Reference(tr) => tr.mutability.is_some() || type_contains_mut_ref(&tr.elem),
        Type::Paren(tp) => type_contains_mut_ref(&tp.elem),
        Type::Group(tg) => type_contains_mut_ref(&tg.elem),
        _ => false,
    }
}
