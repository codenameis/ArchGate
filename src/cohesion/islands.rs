use std::collections::{BTreeMap, BTreeSet, VecDeque};

use syn::spanned::Spanned;
use syn::{Expr, Fields, File, ImplItem, Item, Type, Visibility};

use crate::graph::rules::attrs_have_cfg_test;
use crate::scip::{ScipDocument, ScipIndex, ScipSymbolKey};

const MIN_PARTITION_SYMBOLS: usize = 3;

const ORPHAN_TRAITS: [&str; 18] = [
    "Display",
    "Debug",
    "Default",
    "Clone",
    "Copy",
    "PartialEq",
    "Eq",
    "PartialOrd",
    "Ord",
    "Hash",
    "From",
    "TryFrom",
    "Into",
    "AsRef",
    "Deref",
    "Error",
    "Serialize",
    "Deserialize",
];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh002Finding {
    pub file: String,
    pub partitions: Vec<Vec<String>>,
}

struct ModuleAstFacts {
    excluded_spans: Vec<(usize, usize)>,
    const_spans: Vec<(usize, usize)>,
    item_spans: Vec<(usize, usize)>,
    private_state_lines: BTreeSet<usize>,
    private_state_names: BTreeSet<String>,
    fn_bodies_touch_state: bool,
}

pub(super) fn analyze_disconnected_islands(
    parsed_files: &BTreeMap<String, File>,
    scip: Option<&ScipIndex>,
    scope_files: Option<&BTreeSet<String>>,
) -> Vec<Coh002Finding> {
    let Some(scip_idx) = scip else {
        return Vec::new();
    };
    let doc_map: BTreeMap<&str, &ScipDocument> = scip_idx
        .documents
        .iter()
        .map(|d| (d.relative_path.as_str(), d))
        .collect();

    let mut findings = Vec::new();
    for (rel_path, ast) in parsed_files {
        if is_excluded_module_path(rel_path) {
            continue;
        }
        if let Some(scope) = scope_files
            && !scope.contains(rel_path)
        {
            continue;
        }
        if let Some(&doc) = doc_map.get(rel_path.as_str())
            && let Some(finding) = analyze_single_module(rel_path, ast, doc)
        {
            findings.push(finding);
        }
    }
    findings
}

fn is_excluded_module_path(rel_path: &str) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    matches!(file_name, "lib.rs" | "main.rs" | "error.rs")
}

fn analyze_single_module(rel_path: &str, ast: &File, doc: &ScipDocument) -> Option<Coh002Finding> {
    let facts = collect_module_ast_facts(ast);
    if facts.private_state_lines.is_empty() || !facts.fn_bodies_touch_state {
        return None;
    }

    let mut def_line_by_key: BTreeMap<ScipSymbolKey, usize> = BTreeMap::new();
    for occ in &doc.occurrences {
        if !occ.is_definition() || matches!(occ.symbol, ScipSymbolKey::Local { .. }) {
            continue;
        }
        if let Some(range) = occ.range {
            if is_in_spans(range.start_line, &facts.excluded_spans)
                || is_in_spans(range.start_line, &facts.const_spans)
            {
                continue;
            }
            def_line_by_key
                .entry(occ.symbol.clone())
                .or_insert(range.start_line);
        }
    }

    let mut module_nodes: BTreeMap<ScipSymbolKey, String> = BTreeMap::new();
    let mut node_line: BTreeMap<ScipSymbolKey, usize> = BTreeMap::new();
    let mut private_nodes: BTreeSet<ScipSymbolKey> = BTreeSet::new();

    for sym in &doc.symbols {
        let Some(&line) = def_line_by_key.get(&sym.key) else {
            continue;
        };
        let label = if sym.display_name.is_empty() {
            format!("sym@L{line}")
        } else {
            sym.display_name.clone()
        };
        if facts.private_state_lines.contains(&line) {
            private_nodes.insert(sym.key.clone());
        }
        node_line.insert(sym.key.clone(), line);
        module_nodes.insert(sym.key.clone(), label);
    }

    if private_nodes.len() < 2 || module_nodes.len() < MIN_PARTITION_SYMBOLS * 2 {
        return None;
    }

    let adj = build_undirected_symbol_graph(doc, &module_nodes, &node_line, &facts);
    let qualifying = collect_qualifying_components(&module_nodes, &private_nodes, &adj);
    (qualifying.len() >= 2).then(|| Coh002Finding {
        file: rel_path.to_owned(),
        partitions: qualifying,
    })
}

fn build_undirected_symbol_graph(
    doc: &ScipDocument,
    module_nodes: &BTreeMap<ScipSymbolKey, String>,
    node_line: &BTreeMap<ScipSymbolKey, usize>,
    facts: &ModuleAstFacts,
) -> BTreeMap<ScipSymbolKey, BTreeSet<ScipSymbolKey>> {
    let mut adj: BTreeMap<ScipSymbolKey, BTreeSet<ScipSymbolKey>> = BTreeMap::new();
    for key in module_nodes.keys() {
        adj.entry(key.clone()).or_default();
    }

    for sym in &doc.symbols {
        if !module_nodes.contains_key(&sym.key) {
            continue;
        }
        if let Some(enc) = &sym.enclosing_symbol
            && module_nodes.contains_key(enc)
        {
            link_edge(&mut adj, &sym.key, enc);
        }
    }

    let mut span_owners: Vec<((usize, usize), Vec<ScipSymbolKey>)> = facts
        .item_spans
        .iter()
        .copied()
        .map(|span| {
            let owners = node_line
                .iter()
                .filter(|(_, ln)| **ln >= span.0 && **ln <= span.1)
                .map(|(k, _)| k.clone())
                .collect();
            (span, owners)
        })
        .collect();

    for occ in &doc.occurrences {
        if !module_nodes.contains_key(&occ.symbol) {
            continue;
        }
        let Some(range) = occ.range else {
            continue;
        };
        if is_in_spans(range.start_line, &facts.excluded_spans) {
            continue;
        }
        if let Some(enc) = occ.enclosing_range
            && let Some(parent) = find_node_near_line(node_line, enc.start_line, enc.end_line)
        {
            link_edge(&mut adj, &occ.symbol, &parent);
        }
        for ((s_start, s_end), owners) in &mut span_owners {
            if range.start_line >= *s_start && range.start_line <= *s_end {
                for owner in owners.iter() {
                    link_edge(&mut adj, &occ.symbol, owner);
                }
            }
        }
    }
    adj
}

fn collect_qualifying_components(
    module_nodes: &BTreeMap<ScipSymbolKey, String>,
    private_nodes: &BTreeSet<ScipSymbolKey>,
    adj: &BTreeMap<ScipSymbolKey, BTreeSet<ScipSymbolKey>>,
) -> Vec<Vec<String>> {
    let mut visited = BTreeSet::new();
    let mut qualifying = Vec::new();

    for start in module_nodes.keys() {
        if !visited.insert(start.clone()) {
            continue;
        }
        let mut queue = VecDeque::from([start.clone()]);
        let mut members = BTreeSet::new();
        let mut has_private = false;

        while let Some(cur) = queue.pop_front() {
            if private_nodes.contains(&cur) {
                has_private = true;
            }
            if let Some(label) = module_nodes.get(&cur) {
                members.insert(label.clone());
            }
            if let Some(neighbors) = adj.get(&cur) {
                for nxt in neighbors {
                    if visited.insert(nxt.clone()) {
                        queue.push_back(nxt.clone());
                    }
                }
            }
        }

        if has_private && members.len() >= MIN_PARTITION_SYMBOLS {
            qualifying.push(members.into_iter().collect());
        }
    }

    qualifying.sort();
    qualifying
}

fn collect_module_ast_facts(ast: &File) -> ModuleAstFacts {
    let mut facts = ModuleAstFacts {
        excluded_spans: Vec::new(),
        const_spans: Vec::new(),
        item_spans: Vec::new(),
        private_state_lines: BTreeSet::new(),
        private_state_names: BTreeSet::new(),
        fn_bodies_touch_state: false,
    };

    for item in &ast.items {
        collect_item_facts(item, &mut facts);
    }

    if !facts.private_state_names.is_empty() {
        facts.fn_bodies_touch_state =
            check_any_fn_touches_state(&ast.items, &facts.private_state_names);
    }
    facts
}

fn collect_item_facts(item: &Item, facts: &mut ModuleAstFacts) {
    match item {
        Item::Mod(m) => {
            if attrs_have_cfg_test(&m.attrs) {
                facts.excluded_spans.push(span_lines(m));
            } else if let Some((_, inner)) = &m.content {
                for child in inner {
                    collect_item_facts(child, facts);
                }
            }
        }
        Item::Const(c) => facts.const_spans.push(span_lines(c)),
        Item::Static(s) if !attrs_have_cfg_test(&s.attrs) => {
            if matches!(s.vis, Visibility::Inherited) {
                let line = s.ident.span().start().line;
                facts.private_state_lines.insert(line);
                facts.private_state_names.insert(s.ident.to_string());
            }
        }
        Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
            if let Fields::Named(named) = &s.fields {
                let mut has_priv = false;
                for f in &named.named {
                    if matches!(f.vis, Visibility::Inherited)
                        && let Some(ident) = &f.ident
                    {
                        has_priv = true;
                        facts.private_state_lines.insert(ident.span().start().line);
                        facts.private_state_names.insert(ident.to_string());
                    }
                }
                if has_priv {
                    facts
                        .private_state_lines
                        .insert(s.ident.span().start().line);
                    facts.private_state_names.insert(s.ident.to_string());
                    facts.item_spans.push(span_lines(s));
                }
            }
        }
        Item::Enum(e) if !attrs_have_cfg_test(&e.attrs) => {
            facts.item_spans.push(span_lines(e));
        }
        Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) => {
            facts.item_spans.push(span_lines(f));
        }
        Item::Impl(imp) => {
            if attrs_have_cfg_test(&imp.attrs) || is_orphan_trait_impl(imp) {
                facts.excluded_spans.push(span_lines(imp));
            } else {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii {
                        facts.item_spans.push(span_lines(f));
                    }
                }
            }
        }
        _ => {}
    }
}

fn check_any_fn_touches_state(items: &[Item], state_names: &BTreeSet<String>) -> bool {
    let mut visitor = TokenMentionCheck {
        targets: state_names,
        matched: false,
    };
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content
                    && check_any_fn_touches_state(inner, state_names)
                {
                    return true;
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) => {
                syn::visit::visit_block(&mut visitor, &f.block);
                if visitor.matched {
                    return true;
                }
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) && !is_orphan_trait_impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii {
                        syn::visit::visit_block(&mut visitor, &f.block);
                        if visitor.matched {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

struct TokenMentionCheck<'a> {
    targets: &'a BTreeSet<String>,
    matched: bool,
}

impl<'ast> syn::visit::Visit<'ast> for TokenMentionCheck<'_> {
    fn visit_expr(&mut self, node: &'ast Expr) {
        if self.matched {
            return;
        }
        match node {
            Expr::Field(ef) => {
                if let syn::Member::Named(ident) = &ef.member
                    && self.targets.contains(&ident.to_string())
                {
                    self.matched = true;
                    return;
                }
            }
            Expr::Path(ep) => {
                if let Some(last) = ep.path.segments.last()
                    && self.targets.contains(&last.ident.to_string())
                {
                    self.matched = true;
                    return;
                }
            }
            _ => {}
        }
        syn::visit::visit_expr(self, node);
    }

    fn visit_type(&mut self, node: &'ast Type) {
        if self.matched {
            return;
        }
        if let Type::Path(tp) = node
            && let Some(last) = tp.path.segments.last()
            && self.targets.contains(&last.ident.to_string())
        {
            self.matched = true;
            return;
        }
        syn::visit::visit_type(self, node);
    }
}

fn is_orphan_trait_impl(imp: &syn::ItemImpl) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments
            .last()
            .is_some_and(|s| ORPHAN_TRAITS.contains(&s.ident.to_string().as_str()))
    })
}

fn span_lines<T: Spanned>(node: &T) -> (usize, usize) {
    let sp = node.span();
    (sp.start().line, sp.end().line)
}

fn is_in_spans(line: usize, spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(s, e)| line >= s && line <= e)
}

fn find_node_near_line(
    node_line: &BTreeMap<ScipSymbolKey, usize>,
    start: usize,
    end: usize,
) -> Option<ScipSymbolKey> {
    node_line
        .iter()
        .find(|(_, ln)| **ln >= start && **ln <= end)
        .map(|(k, _)| k.clone())
}

fn link_edge(
    adj: &mut BTreeMap<ScipSymbolKey, BTreeSet<ScipSymbolKey>>,
    a: &ScipSymbolKey,
    b: &ScipSymbolKey,
) {
    if a == b {
        return;
    }
    adj.entry(a.clone()).or_default().insert(b.clone());
    adj.entry(b.clone()).or_default().insert(a.clone());
}
