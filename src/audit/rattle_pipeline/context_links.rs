//! Deterministic 1-hop side-effect context linker with locality-priority symbol resolution.
//! Packs owner state, sibling methods, parity paths, callee bodies, and caller sites under a line cap.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ExprField, ExprMethodCall, ImplItem, Item, ItemStruct, Visibility};

use crate::audit::frontier_packet::ResolvedSignature;
use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::graph::slice_facts::{LinkedContextSnippet, SlmSliceCandidate};
use crate::policy::FileRole;
use crate::workspace::WorkspacePaths;

use super::cross_file_diff::push_file_header;

const OWNER_MAX: usize = 25;
const SUB_MAX: usize = 18;
const SIB_MAX: usize = 45;
const PARITY_MAX: usize = 55;
const CALLEE_MAX: usize = 40;
const CALLER_HALF: usize = 14;
const HELPER_MAX: usize = 25;
const TRIVIAL_NAMES: &str = concat!(
    "new default clone to_owned to_string from into len is_empty push pop insert remove ",
    "get get_mut iter iter_mut into_iter collect map filter unwrap_or unwrap_or_else ",
    "unwrap_or_default as_str as_ref"
);

#[derive(Debug, Clone)]
pub(super) struct IndexedFnDef {
    pkg: String,
    pub(super) rel: String,
    pub(super) owner_type: Option<String>,
    short_name: String,
    pub(super) start_line: usize,
    end_line: usize,
    pub(super) is_pub: bool,
    pub(super) sig: ResolvedSignature,
    callees: BTreeMap<String, usize>,
    self_fields: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct IndexedStructDef {
    pkg: String,
    rel: String,
    span: (usize, usize),
    fields: Vec<(String, String)>,
}

#[derive(Default)]
pub(super) struct WorkspaceSigIndex {
    pub(super) by_short: BTreeMap<String, Vec<IndexedFnDef>>,
    pub(super) by_owner: BTreeMap<String, Vec<IndexedFnDef>>,
    structs_by_name: BTreeMap<String, Vec<IndexedStructDef>>,
    pub(super) result_returning_fns: BTreeSet<String>,
    file_cache: BTreeMap<String, Vec<String>>,
}

pub(super) struct LinkAttachCtx<'a> {
    pub(super) sig_index: &'a WorkspaceSigIndex,
    pub(super) pkg_map: &'a BTreeMap<String, (String, String)>,
    pub(super) max_lines: usize,
}

impl WorkspaceSigIndex {
    pub(super) fn build(
        paths: &WorkspacePaths,
        graph: &WorkspaceGraph,
        pkg_map: &BTreeMap<String, (String, String)>,
    ) -> Self {
        let mut idx = Self::default();
        for (rel, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) else {
                continue;
            };
            idx.file_cache
                .insert(rel.clone(), src.lines().map(str::to_owned).collect());
            let Ok(ast) = syn::parse_file(&src) else {
                continue;
            };
            let (pkg, mod_path) = pkg_map.get(rel).map_or_else(
                || ("workspace", rel.replace('/', "::")),
                |(p, m)| (p.as_str(), m.clone()),
            );
            idx.collect_items(&(pkg, rel, mod_path.as_str()), &ast.items);
        }
        idx
    }

    pub(super) fn resolve_for_caller(
        &self,
        caller_rel: &str,
        caller_pkg: &str,
        short_name: &str,
    ) -> Option<&IndexedFnDef> {
        pick_best_fn(self.by_short.get(short_name)?, caller_rel, caller_pkg, None)
    }

    pub(super) fn file_lines(&self, rel: &str) -> Option<&[String]> {
        self.file_cache.get(rel).map(Vec::as_slice)
    }

    fn collect_items(&mut self, ctx: &(&str, &str, &str), items: &[Item]) {
        for item in items {
            match item {
                Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                    if let Some((_, inner)) = &m.content {
                        self.collect_items(ctx, inner);
                    }
                }
                Item::Struct(st) if !attrs_have_cfg_test(&st.attrs) => {
                    self.record_struct(ctx.0, ctx.1, st);
                }
                Item::Fn(f)
                    if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
                {
                    self.record_fn(
                        ctx,
                        None,
                        &f.sig,
                        &f.block,
                        !matches!(f.vis, Visibility::Inherited),
                    );
                }
                Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                    let owner = imp_owner_name(&imp.self_ty);
                    let is_trait = imp.trait_.is_some();
                    for ii in &imp.items {
                        if let ImplItem::Fn(f) = ii
                            && !attrs_have_cfg_test(&f.attrs)
                            && !f.attrs.iter().any(is_test_fn_attr)
                        {
                            let is_pub = is_trait || !matches!(f.vis, Visibility::Inherited);
                            self.record_fn(ctx, owner.as_deref(), &f.sig, &f.block, is_pub);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn record_struct(&mut self, pkg: &str, rel: &str, st: &ItemStruct) {
        let fields = match &st.fields {
            syn::Fields::Named(named) => named
                .named
                .iter()
                .filter_map(|f| Some((f.ident.as_ref()?.to_string(), syn_type_compact(&f.ty))))
                .collect(),
            _ => Vec::new(),
        };
        self.structs_by_name
            .entry(st.ident.to_string())
            .or_default()
            .push(IndexedStructDef {
                pkg: pkg.to_owned(),
                rel: rel.to_owned(),
                span: (st.span().start().line.max(1), st.span().end().line.max(1)),
                fields,
            });
    }

    fn record_fn(
        &mut self,
        ctx: &(&str, &str, &str),
        owner: Option<&str>,
        sig: &syn::Signature,
        block: &syn::Block,
        is_pub: bool,
    ) {
        let short_name = sig.ident.to_string();
        if matches!(&sig.output, syn::ReturnType::Type(_, ty) if matches!(ty.as_ref(), syn::Type::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "Result" || s.ident == "IOResult")))
        {
            self.result_returning_fns.insert(short_name.clone());
        }
        let mut rv = FnBodyLinksVisitor::default();
        rv.visit_block(block);
        let symbol_path = owner.map_or_else(
            || format!("{}::{short_name}", ctx.2),
            |ty| format!("{}::{ty}::{short_name}", ctx.2),
        );
        let start_line = sig.span().start().line.max(1);
        let def = IndexedFnDef {
            pkg: ctx.0.to_owned(),
            rel: ctx.1.to_owned(),
            owner_type: owner.map(str::to_owned),
            short_name: short_name.clone(),
            start_line,
            end_line: block.span().end().line.max(start_line),
            is_pub,
            sig: ResolvedSignature {
                symbol_path,
                defined_at: ctx.1.to_owned(),
                rendered_signature: render_fn_sig(sig),
            },
            callees: rv.callees,
            self_fields: rv.self_fields,
        };
        if let Some(ty) = owner {
            self.by_owner
                .entry(ty.to_owned())
                .or_default()
                .push(def.clone());
        }
        self.by_short.entry(short_name).or_default().push(def);
    }
}

#[derive(Default)]
struct FnBodyLinksVisitor {
    callees: BTreeMap<String, usize>,
    self_fields: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for FnBodyLinksVisitor {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_field(&mut self, node: &'ast ExprField) {
        if is_self_base(&node.base)
            && let syn::Member::Named(id) = &node.member
        {
            self.self_fields.insert(id.to_string());
        }
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if !is_trivial_name(&m) {
            let line = node.method.span().start().line.max(1);
            self.callees.entry(m).or_insert(line);
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(ep) = node.func.as_ref()
            && let Some(last) = ep.path.segments.last()
            && !is_trivial_name(&last.ident.to_string())
        {
            let line = last.ident.span().start().line.max(1);
            self.callees.entry(last.ident.to_string()).or_insert(line);
        }
        visit::visit_expr_call(self, node);
    }
}

pub(super) fn attach_linked_context(ctx: &LinkAttachCtx<'_>, cand: &mut SlmSliceCandidate) {
    if ctx.max_lines == 0 {
        return;
    }
    let rel = cand.code_slice.file.clone();
    let pkg = ctx
        .pkg_map
        .get(&rel)
        .map_or("workspace", |(p, _)| p.as_str());
    let (owner_opt, short_fn) = match cand.static_facts.enclosing_fn.rsplit_once("::") {
        Some((owner, func)) => (Some(owner.rsplit("::").next().unwrap_or(owner)), func),
        None => (None, cand.static_facts.enclosing_fn.as_str()),
    };
    let mut budget = LinkBudget {
        used: 0,
        max: ctx.max_lines,
        seen: BTreeSet::new(),
        primary_file: rel.clone(),
        primary_span: (cand.code_slice.start_line, cand.code_slice.end_line),
        out: Vec::new(),
    };
    let mut fields: BTreeSet<String> = cand
        .static_facts
        .mutated_places
        .iter()
        .filter_map(|p| {
            p.strip_prefix("self.")?
                .split('.')
                .next()
                .map(str::to_owned)
        })
        .collect();
    if let Some(owner) = owner_opt
        && let Some(defs) = ctx.sig_index.by_short.get(short_fn)
        && let Some(cur_def) = pick_best_fn(defs, &rel, pkg, Some(owner))
    {
        fields.extend(cur_def.self_fields.iter().cloned());
    }
    push_file_header(
        &mut budget.out,
        &mut budget.used,
        ctx.sig_index.file_lines(&rel),
        &rel,
        cand.code_slice.start_line,
        ctx.max_lines,
    );
    if let Some(owner) = owner_opt {
        append_owner_state(ctx.sig_index, owner, (&rel, pkg), &fields, &mut budget);
        append_sibling_methods(
            ctx.sig_index,
            owner,
            short_fn,
            (&rel, pkg),
            &fields,
            &mut budget,
        );
    }
    append_sibling_parity(
        ctx.sig_index,
        (&rel, pkg, short_fn),
        &cand.referenced_callees,
        &mut budget,
    );
    append_callee_bodies(ctx.sig_index, (&rel, pkg), cand, &mut budget);
    let target = CallerTarget {
        owner: owner_opt,
        fn_name: short_fn,
        rel: &rel,
        pkg,
    };
    append_caller_sites(ctx, &target, &fields, &mut budget);
    cand.static_facts.linked_context = budget.out;
}

struct CallerTarget<'a> {
    owner: Option<&'a str>,
    fn_name: &'a str,
    rel: &'a str,
    pkg: &'a str,
}

struct LinkBudget {
    used: usize,
    max: usize,
    seen: BTreeSet<(String, usize, usize)>,
    primary_file: String,
    primary_span: (usize, usize),
    out: Vec<LinkedContextSnippet>,
}

impl LinkBudget {
    fn try_push(
        &mut self,
        sig_index: &WorkspaceSigIndex,
        tag: (&str, String),
        file: &str,
        span: (usize, usize),
        cap: usize,
    ) -> bool {
        let Some(lines) = sig_index.file_lines(file) else {
            return false;
        };
        let remaining = self.max.saturating_sub(self.used);
        if remaining < 3 || lines.is_empty() {
            return false;
        }
        let s = span.0.max(1);
        let e = span
            .1
            .min(lines.len())
            .max(s)
            .min(s + cap.min(remaining).saturating_sub(1));
        if (file == self.primary_file && s <= self.primary_span.1 && e >= self.primary_span.0)
            || !self.seen.insert((file.to_owned(), s, e))
        {
            return false;
        }
        let numbered: Vec<String> = lines
            .get(s.saturating_sub(1)..e)
            .unwrap_or(&[])
            .iter()
            .enumerate()
            .map(|(i, text)| format!("{:>4}  | {text}", s + i))
            .collect();
        if numbered.is_empty() {
            return false;
        }
        self.used = self.used.saturating_add(numbered.len());
        self.out.push(LinkedContextSnippet {
            relation: tag.0.to_owned(),
            symbol: tag.1,
            file: file.to_owned(),
            start_line: s,
            end_line: e,
            code: numbered.join("\n"),
        });
        true
    }
}

fn append_owner_state(
    sig_index: &WorkspaceSigIndex,
    owner: &str,
    caller: (&str, &str),
    touched: &BTreeSet<String>,
    budget: &mut LinkBudget,
) {
    let Some(st) = pick_best_struct(sig_index.structs_by_name.get(owner), caller.0, caller.1)
    else {
        return;
    };
    let s = sig_index;
    let tag = ("owner_state", format!("struct {owner}"));
    let _ = budget.try_push(s, tag, &st.rel, st.span, OWNER_MAX);
    let mut sub_added = 0usize;
    for (fname, fty) in &st.fields {
        if sub_added >= 2 || !touched.contains(fname) {
            continue;
        }
        let bt = fty.rsplit("::").next().unwrap_or(fty);
        let bt = bt.split('<').next().unwrap_or("").trim();
        let stag = ("owner_state", format!("struct {bt}"));
        if let Some(sub) = pick_best_struct(s.structs_by_name.get(bt), &st.rel, &st.pkg)
            && budget.try_push(s, stag, &sub.rel, sub.span, SUB_MAX)
        {
            sub_added += 1;
        }
    }
}

fn append_sibling_methods(
    s: &WorkspaceSigIndex,
    owner: &str,
    self_fn: &str,
    c: (&str, &str),
    touched: &BTreeSet<String>,
    b: &mut LinkBudget,
) {
    let Some(methods) = s.by_owner.get(owner) else {
        return;
    };
    let mut ranked: Vec<(usize, &IndexedFnDef)> = methods
        .iter()
        .filter(|m| m.pkg == c.1 && m.short_name != self_fn)
        .filter_map(|m| {
            let sc = usize::from(m.callees.contains_key(self_fn)) * 4
                + m.self_fields.intersection(touched).count() * 2;
            (sc > 0).then_some((sc, m))
        })
        .collect();
    ranked.sort_by_key(|(sc, m)| (Reverse(*sc), m.rel != c.0, m.start_line));
    for (_, m) in ranked.into_iter().take(2) {
        let tag = ("sibling_method", format!("{owner}::{}", m.short_name));
        let _ = b.try_push(s, tag, &m.rel, (m.start_line, m.end_line), SIB_MAX);
    }
}

fn append_sibling_parity(
    s: &WorkspaceSigIndex,
    cur: (&str, &str, &str),
    callees: &[String],
    b: &mut LinkBudget,
) {
    let (rel, pkg, func) = cur;
    let set: BTreeSet<&str> = callees
        .iter()
        .map(|c| c.rsplit("::").next().unwrap_or(c))
        .filter(|n| !is_trivial_name(n))
        .collect();
    if set.is_empty() {
        return;
    }
    let mut best: Option<(usize, &IndexedFnDef)> = None;
    for d in s.by_short.values().flatten() {
        if d.pkg != pkg
            || (d.rel == rel && d.short_name == func)
            || !same_module_family(&d.rel, rel)
        {
            continue;
        }
        let sc = d
            .callees
            .keys()
            .filter(|c| set.contains(c.as_str()))
            .count();
        if sc >= 2 && best.is_none_or(|(bs, bd)| (sc, bd.rel != rel) > (bs, d.rel != rel)) {
            best = Some((sc, d));
        }
    }
    if let Some((_, d)) = best {
        let tag = ("sibling_parity", d.sig.symbol_path.clone());
        let _ = b.try_push(s, tag, &d.rel, (d.start_line, d.end_line), PARITY_MAX);
    }
}

fn append_callee_bodies(
    s: &WorkspaceSigIndex,
    caller: (&str, &str),
    cand: &SlmSliceCandidate,
    b: &mut LinkBudget,
) {
    let plus: String = cand
        .code_slice
        .numbered_code
        .lines()
        .filter(|l| {
            l.split_once('|')
                .is_some_and(|(h, _)| h.trim_end().ends_with('+'))
        })
        .collect();
    let mut ranked: Vec<(bool, &str)> = cand
        .referenced_callees
        .iter()
        .map(|c| c.rsplit("::").next().unwrap_or(c))
        .filter(|n| !is_trivial_name(n))
        .map(|n| (!plus.contains(n), n))
        .collect();
    ranked.sort_unstable();
    ranked.dedup();
    let mut added = 0usize;
    for (_, name) in ranked {
        if added >= 3 {
            break;
        }
        let Some(def) = s.resolve_for_caller(caller.0, caller.1, name) else {
            continue;
        };
        let tag = ("callee_body", def.sig.rendered_signature.clone());
        if b.try_push(s, tag, &def.rel, (def.start_line, def.end_line), CALLEE_MAX) {
            added += 1;
        }
    }
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct CallerSite {
    indirect: bool,
    no_helper: bool,
    rel: String,
    call_line: usize,
    label: String,
    helper: String,
}

fn append_caller_sites(
    ctx: &LinkAttachCtx<'_>,
    target: &CallerTarget<'_>,
    touched: &BTreeSet<String>,
    b: &mut LinkBudget,
) {
    let mut names = BTreeSet::from([target.fn_name.to_owned()]);
    if let Some(methods) = target.owner.and_then(|o| ctx.sig_index.by_owner.get(o)) {
        for m in methods.iter().filter(|m| m.pkg == target.pkg && m.is_pub) {
            let wraps = m.callees.contains_key(target.fn_name);
            let exposes = m.short_name != target.fn_name
                && m.sig.rendered_signature.contains("(&self")
                && !m.self_fields.is_disjoint(touched)
                && m.end_line.saturating_sub(m.start_line) <= 5;
            if wraps || exposes {
                names.insert(m.short_name.clone());
            }
        }
    }
    let mut by_caller: BTreeMap<(String, String), CallerSite> = BTreeMap::new();
    for def in ctx.sig_index.by_short.values().flatten() {
        if def.rel == target.rel {
            continue;
        }
        for name in &names {
            if let Some(&call_line) = def.callees.get(name) {
                let helper = call_line_helper_name(
                    ctx.sig_index,
                    &def.rel,
                    call_line,
                    name,
                    &def.short_name,
                );
                let cand = CallerSite {
                    indirect: name != target.fn_name,
                    no_helper: helper.is_empty(),
                    rel: def.rel.clone(),
                    call_line,
                    label: def.sig.symbol_path.clone(),
                    helper,
                };
                let key = (def.rel.clone(), def.short_name.clone());
                match by_caller.get_mut(&key) {
                    Some(prev) if cand < *prev => *prev = cand,
                    None => {
                        by_caller.insert(key, cand);
                    }
                    Some(_) => {}
                }
            }
        }
    }
    let mut sites: Vec<CallerSite> = by_caller.into_values().collect();
    sites.sort();
    let mut added = 0usize;
    for site in sites {
        if added >= 2 {
            break;
        }
        let s = site.call_line.saturating_sub(CALLER_HALF).max(1);
        let span = (s, site.call_line.saturating_add(CALLER_HALF));
        let tag = (
            "caller_site",
            format!("{} (calls at line {})", site.label, site.call_line),
        );
        if b.try_push(ctx.sig_index, tag, &site.rel, span, CALLER_HALF * 2 + 1) {
            added += 1;
            let cpkg = ctx
                .pkg_map
                .get(&site.rel)
                .map_or("workspace", |(p, _)| p.as_str());
            if !site.helper.is_empty()
                && let Some(hd) = ctx
                    .sig_index
                    .resolve_for_caller(&site.rel, cpkg, &site.helper)
                && hd.rel == site.rel
            {
                let htag = ("caller_site", format!("helper {}", site.helper));
                let span = (hd.start_line, hd.end_line);
                let _ = b.try_push(ctx.sig_index, htag, &hd.rel, span, HELPER_MAX);
            }
        }
    }
}

fn call_line_helper_name(
    sig_index: &WorkspaceSigIndex,
    rel: &str,
    call_line: usize,
    target: &str,
    caller_fn: &str,
) -> String {
    let Some(lines) = sig_index.file_lines(rel) else {
        return String::new();
    };
    let win = lines.get(call_line.saturating_sub(4)..call_line.saturating_add(3).min(lines.len()));
    for line in win.unwrap_or(&[]) {
        let mut rest = line.as_str();
        while let Some(pos) = rest.find('(') {
            let pre = rest.get(..pos).unwrap_or("");
            let start = pre
                .char_indices()
                .rev()
                .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
                .map_or(0, |(i, c)| i + c.len_utf8());
            let ident = pre.get(start..).unwrap_or("");
            let is_local = sig_index
                .by_short
                .get(ident)
                .is_some_and(|defs| defs.iter().any(|d| d.rel == rel));
            if ident.contains('_')
                && ident != target
                && ident != caller_fn
                && !is_trivial_name(ident)
                && is_local
            {
                return ident.to_owned();
            }
            rest = rest.get(pos + 1..).unwrap_or("");
        }
    }
    String::new()
}

fn pick_best_fn<'a>(
    defs: &'a [IndexedFnDef],
    rel: &str,
    pkg: &str,
    owner: Option<&str>,
) -> Option<&'a IndexedFnDef> {
    let pool: Vec<&IndexedFnDef> = owner
        .map(|o| {
            defs.iter()
                .filter(|d| d.owner_type.as_deref() == Some(o))
                .collect()
        })
        .filter(|v: &Vec<_>| !v.is_empty())
        .unwrap_or_else(|| defs.iter().collect());
    if let Some(d) = pool.iter().copied().find(|d| d.rel == rel) {
        return Some(d);
    }
    if let Some(d) = pool
        .iter()
        .copied()
        .find(|d| d.pkg == pkg && same_module_family(&d.rel, rel))
    {
        return Some(d);
    }
    let sp: Vec<_> = pool.iter().copied().filter(|d| d.pkg == pkg).collect();
    if sp.len() == 1 {
        sp.first().copied()
    } else {
        (sp.is_empty() && pool.len() == 1)
            .then(|| pool.first().copied())
            .flatten()
    }
}

fn pick_best_struct<'a>(
    defs: Option<&'a Vec<IndexedStructDef>>,
    rel: &str,
    pkg: &str,
) -> Option<&'a IndexedStructDef> {
    let list = defs?;
    if let Some(s) = list.iter().find(|s| s.rel == rel) {
        return Some(s);
    }
    let sp: Vec<_> = list.iter().filter(|s| s.pkg == pkg).collect();
    if sp.len() == 1 {
        sp.first().copied()
    } else {
        (sp.is_empty() && list.len() == 1)
            .then(|| list.first())
            .flatten()
    }
}

fn same_module_family(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let ast = a.strip_suffix(".rs").unwrap_or(a);
    let bst = b.strip_suffix(".rs").unwrap_or(b);
    let ap = a.rsplit_once('/').map_or("", |x| x.0);
    let bp = b.rsplit_once('/').map_or("", |x| x.0);
    ap == bst || bp == ast || (!ap.is_empty() && ap == bp)
}

fn imp_owner_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

fn is_self_base(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Path(p) if p.path.is_ident("self"))
        || matches!(expr, syn::Expr::Field(f) if is_self_base(&f.base))
}

pub(super) fn is_trivial_name(name: &str) -> bool {
    name.len() <= 2 || TRIVIAL_NAMES.split(' ').any(|t| t == name)
}

fn render_fn_sig(sig: &syn::Signature) -> String {
    let args: Vec<String> = sig
        .inputs
        .iter()
        .map(|a| match a {
            syn::FnArg::Receiver(r) => if r.mutability.is_some() {
                "&mut self"
            } else {
                "&self"
            }
            .to_owned(),
            syn::FnArg::Typed(pt) => syn_type_compact(pt.ty.as_ref()),
        })
        .collect();
    let ret = match &sig.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, t) => format!(" -> {}", syn_type_compact(t)),
    };
    format!("fn {}({}){ret}", sig.ident, args.join(", "))
}

fn syn_type_compact(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(r) => {
            let pfx = if r.mutability.is_some() { "&mut " } else { "&" };
            format!("{pfx}{}", syn_type_compact(&r.elem))
        }
        syn::Type::Slice(s) => format!("[{}]", syn_type_compact(&s.elem)),
        syn::Type::Path(p) => p
            .path
            .segments
            .iter()
            .map(|s| {
                let syn::PathArguments::AngleBracketed(ab) = &s.arguments else {
                    return s.ident.to_string();
                };
                let a = ab
                    .args
                    .iter()
                    .filter_map(|g| match g {
                        syn::GenericArgument::Type(t) => Some(syn_type_compact(t)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                if a.is_empty() {
                    s.ident.to_string()
                } else {
                    format!("{}<{a}>", s.ident)
                }
            })
            .collect::<Vec<_>>()
            .join("::"),
        _ => "T".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn disambiguates_same_crate_signature_over_other_crate_collision() {
        use super::WorkspaceSigIndex;
        use crate::{graph, workspace::WorkspacePaths};
        let tmp = tempfile::TempDir::new().unwrap();
        for (rel, content) in [
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
            ),
            (
                "crates/alpha/Cargo.toml",
                "[package]\nname=\"alpha\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
            ),
            (
                "crates/beta/Cargo.toml",
                "[package]\nname=\"beta\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
            ),
            (
                "crates/alpha/src/lib.rs",
                "pub fn normalize_key(x: i32) -> i32 { x }\n",
            ),
            (
                "crates/beta/src/lib.rs",
                "pub fn normalize_key(s: &str) -> String { s.to_ascii_lowercase() }\n",
            ),
        ] {
            let full = tmp.path().join(rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, content).unwrap();
        }
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let graph = graph::analyze_workspace(&paths).unwrap();
        let pkg_map = [
            ("crates/alpha/src/lib.rs", "alpha"),
            ("crates/beta/src/lib.rs", "beta"),
        ]
        .into_iter()
        .map(|(p, k)| (p.to_owned(), (k.to_owned(), k.to_owned())))
        .collect();
        let idx = WorkspaceSigIndex::build(&paths, &graph, &pkg_map);
        let beta = idx
            .resolve_for_caller("crates/beta/src/caller.rs", "beta", "normalize_key")
            .unwrap();
        assert_eq!(beta.pkg, "beta");
        assert!(beta.sig.rendered_signature.contains("String"));
    }

    #[test]
    fn links_owner_state_sibling_parity_callee_and_pub_wrapped_caller() {
        use super::{LinkAttachCtx, WorkspaceSigIndex, attach_linked_context};
        use crate::graph::{
            self,
            slice_facts::{NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts},
        };
        use crate::workspace::WorkspacePaths;
        use std::collections::BTreeSet;
        let tmp = tempfile::TempDir::new().unwrap();
        let pv = "[package]\nname=\"preview\"\nversion=\"0.1.0\"\nedition=\"2024\"\n";
        let cl = "[package]\nname=\"cli\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\npreview={path=\"../preview\"}\n";
        let sess = "pub struct Session { pub target: String, pub tracked: Vec<String> }\nimpl Session {\n pub fn switch_target(&mut self, n: &str) -> bool { self.target = n.to_owned(); self.reload_inner() }\n pub fn reload(&mut self) -> bool { self.reload_inner() }\n pub fn tracked_files(&self) -> &[String] { &self.tracked }\n fn reload_inner(&mut self) -> bool { let k = crate::idx::normalize_path_key(&self.target); self.tracked.push(k); true }\n}\n";
        let cli = "use preview::sess::Session;\nfn snapshot_disk_meta(items: &[String]) -> usize { items.len() }\npub fn tick(s: &mut Session) { let _n = snapshot_disk_meta(s.tracked_files()); let _ = s.reload(); }\n";
        let files = [
            (
                "Cargo.toml",
                "[workspace]\nresolver=\"3\"\nmembers=[\"crates/preview\",\"crates/cli\"]\n",
            ),
            ("crates/preview/Cargo.toml", pv),
            ("crates/cli/Cargo.toml", cl),
            ("crates/preview/src/lib.rs", "pub mod idx;\npub mod sess;\n"),
            (
                "crates/preview/src/idx.rs",
                "pub fn normalize_path_key(p: &str) -> String { p.to_ascii_lowercase() }\n",
            ),
            ("crates/preview/src/sess.rs", sess),
            ("crates/cli/src/lib.rs", cli),
        ];
        for (rel, content) in files {
            let full = tmp.path().join(rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, content).unwrap();
        }
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let graph = graph::analyze_workspace(&paths).unwrap();
        let pkg_map = [
            ("crates/preview/src/lib.rs", "preview", "preview"),
            ("crates/preview/src/idx.rs", "preview", "preview::idx"),
            ("crates/preview/src/sess.rs", "preview", "preview::sess"),
            ("crates/cli/src/lib.rs", "cli", "cli"),
        ]
        .into_iter()
        .map(|(f, p, m)| (f.to_owned(), (p.to_owned(), m.to_owned())))
        .collect();
        let sig_index = WorkspaceSigIndex::build(&paths, &graph, &pkg_map);
        let sf = StaticFacts {
            enclosing_fn: "Session::reload_inner".to_owned(),
            mutated_places: vec!["self.tracked".to_owned()],
            ..StaticFacts::default()
        };
        let cs = NumberedCodeSlice {
            file: "crates/preview/src/sess.rs".to_owned(),
            start_line: 6,
            end_line: 6,
            line_count: 1,
            numbered_code: "   6+ | let k = crate::idx::normalize_path_key(&self.target);"
                .to_owned(),
        };
        let mut cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 6,
            static_facts: sf,
            code_slice: cs,
            referenced_callees: vec!["normalize_path_key".to_owned()],
            in_diff: true,
        };
        attach_linked_context(
            &LinkAttachCtx {
                sig_index: &sig_index,
                pkg_map: &pkg_map,
                max_lines: 180,
            },
            &mut cand,
        );
        let rels: BTreeSet<&str> = cand
            .static_facts
            .linked_context
            .iter()
            .map(|s| s.relation.as_str())
            .collect();
        assert!(
            [
                "owner_state",
                "sibling_method",
                "callee_body",
                "caller_site"
            ]
            .iter()
            .all(|w| rels.contains(w)),
            "{rels:?}"
        );
        assert!(
            cand.static_facts
                .linked_context
                .iter()
                .any(|s| s.code.contains("snapshot_disk_meta"))
        );
    }

    #[test]
    fn links_cross_crate_callee_body_and_file_header() {
        use super::{LinkAttachCtx, WorkspaceSigIndex, attach_linked_context};
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::{graph, workspace::WorkspacePaths};
        let tmp = tempfile::TempDir::new().unwrap();
        for (rel, content) in [
            (
                "Cargo.toml",
                "[workspace]\nresolver = \"3\"\nmembers = [\"crates/alpha\", \"crates/beta\"]\n",
            ),
            (
                "crates/alpha/Cargo.toml",
                "[package]\nname=\"alpha\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
            ),
            (
                "crates/alpha/src/lib.rs",
                "pub fn normalize_key(raw: &str) -> String {\n    raw.to_ascii_lowercase()\n}\n",
            ),
            (
                "crates/beta/Cargo.toml",
                "[package]\nname=\"beta\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\nalpha = { path = \"../alpha\" }\n",
            ),
            (
                "crates/beta/src/lib.rs",
                "use alpha::normalize_key;\nconst TAG: &str = \"beta\";\n\npub fn resolve(s: &str) -> String {\n    let _ = TAG;\n    normalize_key(s)\n}\n",
            ),
        ] {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }
        let wp = WorkspacePaths::new(tmp.path(), None).unwrap();
        let g = graph::analyze_workspace(&wp).unwrap();
        let pkg_map = [
            (
                "crates/alpha/src/lib.rs".to_owned(),
                ("alpha".to_owned(), "lib".to_owned()),
            ),
            (
                "crates/beta/src/lib.rs".to_owned(),
                ("beta".to_owned(), "lib".to_owned()),
            ),
        ]
        .into_iter()
        .collect();
        let sig_index = WorkspaceSigIndex::build(&wp, &g, &pkg_map);
        let mut cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 6,
            static_facts: StaticFacts {
                enclosing_fn: "resolve".to_owned(),
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "crates/beta/src/lib.rs".to_owned(),
                start_line: 4,
                end_line: 7,
                line_count: 4,
                numbered_code: "   6+ |     normalize_key(s)".to_owned(),
            },
            referenced_callees: vec!["normalize_key".to_owned()],
            in_diff: true,
        };
        attach_linked_context(
            &LinkAttachCtx {
                sig_index: &sig_index,
                pkg_map: &pkg_map,
                max_lines: 180,
            },
            &mut cand,
        );
        let links = &cand.static_facts.linked_context;
        assert!(
            links.iter().any(
                |s| s.relation == "file_header" && s.code.contains("use alpha::normalize_key;")
            ),
            "missing file_header link: {links:?}"
        );
        assert!(
            links
                .iter()
                .any(|s| s.relation == "callee_body" && s.file == "crates/alpha/src/lib.rs"),
            "missing cross-crate callee_body link: {links:?}"
        );
    }
}
