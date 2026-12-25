use std::collections::{BTreeMap, BTreeSet};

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

struct RestrictedCandidate {
    name: String,
    line: usize,
    scope: String,
    coh003_eligible: bool,
}

pub(super) struct VisibilityStream<'a> {
    scip: Option<&'a ScipIndex>,
    graph: &'a WorkspaceGraph,
    cfg_guarded_idents: BTreeSet<String>,
    test_spans: BTreeMap<String, Vec<(usize, usize)>>,
    candidates_by_file: BTreeMap<String, Vec<RestrictedCandidate>>,
}

impl<'a> VisibilityStream<'a> {
    pub(super) fn new(graph: &'a WorkspaceGraph, scip: Option<&'a ScipIndex>) -> Self {
        let cfg_guarded_idents = graph
            .files
            .values()
            .flat_map(|a| a.summary.inactive_cfg_idents.iter().cloned())
            .collect();
        Self {
            scip,
            graph,
            cfg_guarded_idents,
            test_spans: BTreeMap::new(),
            candidates_by_file: BTreeMap::new(),
        }
    }

    pub(super) fn visit_file(&mut self, rel_path: &str, ast: &File, in_scope: bool) {
        if self.scip.is_none() {
            return;
        }
        CfgIdentCollector {
            in_cfg: false,
            idents: &mut self.cfg_guarded_idents,
        }
        .visit_file(ast);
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
        if !spans.is_empty() {
            self.test_spans.insert(rel_path.to_owned(), spans);
        }
        if !in_scope {
            return;
        }
        let candidates = extract_file_candidates(ast);
        if !candidates.is_empty() {
            self.candidates_by_file
                .insert(rel_path.to_owned(), candidates);
        }
    }

    pub(super) fn finish(self) -> VisibilityAnalysis {
        let Some(scip_idx) = self.scip else {
            return VisibilityAnalysis::default();
        };
        let indexed = index_scip_occurrences(scip_idx, self.graph, &self.test_spans);
        let mut out = VisibilityAnalysis::default();
        for (rel_path, candidates) in self.candidates_by_file {
            if let Some(doc_defs) = indexed.defs.get(&rel_path) {
                score_file_candidates(
                    ScoreFileInput {
                        rel_path: &rel_path,
                        candidates,
                        cfg_guarded_idents: &self.cfg_guarded_idents,
                        doc_defs,
                        consumers: &indexed,
                    },
                    &mut out,
                );
            }
        }
        out
    }
}

struct ScipConsumerIndex {
    prod: ConsumerMap,
    test: ConsumerMap,
    defs: DocDefIndex,
}

fn extract_file_candidates(ast: &File) -> Vec<RestrictedCandidate> {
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
    candidates
}

struct ScoreFileInput<'a> {
    rel_path: &'a str,
    candidates: Vec<RestrictedCandidate>,
    cfg_guarded_idents: &'a BTreeSet<String>,
    doc_defs: &'a [(usize, String, ScipSymbolKey)],
    consumers: &'a ScipConsumerIndex,
}

fn score_file_candidates(input: ScoreFileInput<'_>, out: &mut VisibilityAnalysis) {
    let ScoreFileInput {
        rel_path,
        candidates,
        cfg_guarded_idents,
        doc_defs,
        consumers,
    } = input;
    for cand in candidates {
        if cfg_guarded_idents.contains(&cand.name) {
            continue;
        }
        let Some(sym_key) = doc_defs
            .iter()
            .find(|(ln, _, _)| *ln == cand.line)
            .or_else(|| doc_defs.iter().find(|(_, name, _)| name == &cand.name))
            .map(|(_, _, key)| key.clone())
        else {
            continue;
        };
        let ext_prod: BTreeSet<String> = consumers
            .prod
            .get(&sym_key)
            .map_or_default(|files| files.iter().filter(|f| *f != rel_path).cloned().collect());
        if cand.scope == "pub(super)"
            && !ext_prod.is_empty()
            && ext_prod
                .iter()
                .all(|c| crate::workspace::is_child_super_target(rel_path, c))
        {
            continue;
        }
        if ext_prod.len() == 1 && cand.coh003_eligible {
            if let Some(sole) = ext_prod.into_iter().next() {
                out.coh003.push(Coh003Finding {
                    file: rel_path.to_owned(),
                    line: cand.line,
                    symbol: cand.name,
                    scope: cand.scope,
                    sole_consumer: sole,
                });
            }
        } else if ext_prod.is_empty() {
            let test_only = consumers
                .test
                .get(&sym_key)
                .is_some_and(|files| !files.is_empty());
            out.visibility_leaks.push(VisibilityLeakFinding {
                file: rel_path.to_owned(),
                line: cand.line,
                symbol: cand.name,
                scope: cand.scope,
                test_only,
            });
        }
    }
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
) -> ScipConsumerIndex {
    let mut prod: ConsumerMap = BTreeMap::new();
    let mut test: ConsumerMap = BTreeMap::new();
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
                &mut prod
            } else {
                &mut test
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
    ScipConsumerIndex { prod, test, defs }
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
                push_cand(&s.vis, &s.ident, false, Some(facade_names), out);
                if let Fields::Named(named) = &s.fields {
                    for id in named
                        .named
                        .iter()
                        .filter_map(|f| f.ident.as_ref().map(|id| (&f.vis, id)))
                    {
                        push_cand(id.0, id.1, true, None, out);
                    }
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) => {
                push_cand(
                    &f.vis,
                    &f.sig.ident,
                    sig_has_mut_param(&f.sig),
                    Some(facade_names),
                    out,
                );
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) && imp.trait_.is_none() => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii {
                        push_cand(
                            &f.vis,
                            &f.sig.ident,
                            sig_has_mut_param(&f.sig),
                            Some(facade_names),
                            out,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn sig_has_mut_param(sig: &syn::Signature) -> bool {
    sig.inputs.iter().any(|arg| match arg {
        FnArg::Receiver(r) => r.mutability.is_some(),
        FnArg::Typed(pt) => type_contains_mut_ref(&pt.ty),
    })
}

fn push_cand(
    vis: &Visibility,
    ident: &syn::Ident,
    coh003_eligible: bool,
    facade_names: Option<&BTreeSet<String>>,
    out: &mut Vec<RestrictedCandidate>,
) {
    let Visibility::Restricted(res) = vis else {
        return;
    };
    let path_str = res
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let name = ident.to_string();
    if facade_names.is_some_and(|fac| fac.contains(&name)) {
        return;
    }
    out.push(RestrictedCandidate {
        name,
        line: ident.span().start().line,
        scope: format!("pub({path_str})"),
        coh003_eligible,
    });
}

fn type_contains_mut_ref(ty: &Type) -> bool {
    match ty {
        Type::Reference(tr) => tr.mutability.is_some() || type_contains_mut_ref(&tr.elem),
        Type::Paren(tp) => type_contains_mut_ref(&tp.elem),
        Type::Group(tg) => type_contains_mut_ref(&tg.elem),
        _ => false,
    }
}
