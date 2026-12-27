use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItem, Item, Pat, Stmt};

use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::policy::FileRole;

use super::mod_index::{ModKey, ResolvedTarget, WorkspaceModIndex};
use super::signals::SignalFinding;

const CRITICAL_FALLIBLE_METHODS: [&str; 7] = [
    "set_cursor_grab",
    "write_all",
    "send_raw_packet",
    "try_send",
    "send_event",
    "poll",
    "present_scene",
];
const CRITICAL_FALLIBLE_PREFIXES: [&str; 2] = ["present_scene", "tessellate_"];

pub(super) struct WorkspaceResultTable<'a> {
    mod_idx: &'a WorkspaceModIndex<'a>,
    returns_result: BTreeMap<(ModKey, Option<String>, String), bool>,
}

impl<'a> WorkspaceResultTable<'a> {
    pub(super) fn new(graph: &WorkspaceGraph, mod_idx: &'a WorkspaceModIndex<'a>) -> Self {
        let mut returns_result = BTreeMap::new();
        for (rel_path, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Some(mod_key) = mod_idx.file_mod.get(rel_path).cloned() else {
                continue;
            };
            for f in &analyzed.summary.prod_fns {
                returns_result.insert(
                    (mod_key.clone(), f.owner_type.clone(), f.name.clone()),
                    f.effects.returns_result,
                );
            }
        }
        Self {
            mod_idx,
            returns_result,
        }
    }

    fn call_returns_result(&self, from_file: &str, segs: &[String]) -> bool {
        let Some(target) = self.mod_idx.resolve_path(from_file, segs, true) else {
            return false;
        };
        match target {
            ResolvedTarget::Item { mod_key, item } => self
                .returns_result
                .get(&(mod_key, None, item))
                .copied()
                .unwrap_or(false),
            ResolvedTarget::Assoc {
                mod_key,
                owner,
                item,
            } => self
                .returns_result
                .get(&(mod_key, Some(owner), item))
                .copied()
                .unwrap_or(false),
            ResolvedTarget::Module => false,
        }
    }
}

pub(super) fn inspect_file_match_and_err_signals(
    rel_path: &str,
    ast: &syn::File,
    result_table: &WorkspaceResultTable<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    inspect_wildcard_chains(rel_path, &ast.items, findings);
    inspect_partial_destructures(rel_path, &ast.items, findings);
    inspect_err_swallows(rel_path, &ast.items, result_table, findings);
}

struct MatchFnInfo {
    name: String,
    line: usize,
    delegates: Vec<String>,
    noop_wildcard: bool,
}

fn inspect_wildcard_chains(rel_path: &str, items: &[Item], findings: &mut Vec<SignalFinding>) {
    let mut infos: Vec<MatchFnInfo> = Vec::new();
    collect_match_fn_infos(items, &mut infos);
    let by_name: BTreeMap<String, &MatchFnInfo> =
        infos.iter().map(|i| (i.name.clone(), i)).collect();

    for info in &infos {
        if info.delegates.is_empty() {
            continue;
        }
        if reaches_noop_wildcard(&info.delegates, &by_name, 0, &mut BTreeSet::new()) {
            push_sig(
                findings,
                "SIG-WILDCARD-CHAIN-001",
                rel_path,
                info.line,
                format!("{} -> {}", info.name, info.delegates.join(",")),
                format!(
                    "chained partial `match` in `{}` delegates via catch-all to a `_ => {{}}` terminator, defeating enum exhaustiveness",
                    info.name
                ),
            );
        }
    }
}

fn reaches_noop_wildcard(
    targets: &[String],
    by_name: &BTreeMap<String, &MatchFnInfo>,
    depth: usize,
    visited: &mut BTreeSet<String>,
) -> bool {
    if depth > 4 {
        return false;
    }
    for name in targets {
        if !visited.insert(name.clone()) {
            continue;
        }
        let Some(target) = by_name.get(name) else {
            continue;
        };
        if target.noop_wildcard
            || reaches_noop_wildcard(&target.delegates, by_name, depth + 1, visited)
        {
            return true;
        }
    }
    false
}

fn collect_match_fn_infos(items: &[Item], out: &mut Vec<MatchFnInfo>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_match_fn_infos(inner, out);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                if let Some(info) = analyze_match_fn(&f.sig.ident.to_string(), &f.block) {
                    out.push(info);
                }
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && let Some(info) = analyze_match_fn(&f.sig.ident.to_string(), &f.block)
                    {
                        out.push(info);
                    }
                }
            }
            _ => {}
        }
    }
}

fn analyze_match_fn(name: &str, block: &Block) -> Option<MatchFnInfo> {
    let last = block.stmts.last()?;
    let Expr::Match(m) = (match last {
        Stmt::Expr(e, _) => e,
        _ => return None,
    }) else {
        return None;
    };
    let variant_arms = m
        .arms
        .iter()
        .filter(|arm| pat_is_enum_variant(&arm.pat))
        .count();
    if variant_arms < 2 {
        return None;
    }
    let catch_all = m.arms.iter().find(|arm| pat_is_catch_all(&arm.pat))?;
    let mut delegates = Vec::new();
    let noop_wildcard = expr_is_noop_or_default(&catch_all.body);
    if !noop_wildcard {
        collect_direct_callee_names(&catch_all.body, &mut delegates);
    }
    Some(MatchFnInfo {
        name: name.to_owned(),
        line: m.match_token.span.start().line,
        delegates,
        noop_wildcard,
    })
}

fn pat_is_enum_variant(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(ts) => ts.path.segments.len() >= 2,
        Pat::Struct(st) => st.path.segments.len() >= 2,
        Pat::Path(p) => p.path.segments.len() >= 2,
        Pat::Or(o) => o.cases.iter().any(pat_is_enum_variant),
        _ => false,
    }
}

fn pat_is_catch_all(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Ident(pi) => {
            pi.subpat.is_none()
                && !pi
                    .ident
                    .to_string()
                    .chars()
                    .next()
                    .is_some_and(char::is_uppercase)
        }
        _ => false,
    }
}

fn expr_is_noop_or_default(expr: &Expr) -> bool {
    match expr {
        Expr::Block(b) => {
            b.block.stmts.is_empty()
                || (b.block.stmts.len() == 1
                    && b.block.stmts.first().is_some_and(
                        |s| matches!(s, Stmt::Expr(e, _) if expr_is_noop_or_default(e)),
                    ))
        }
        Expr::Tuple(t) => t.elems.is_empty(),
        Expr::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "None"),
        Expr::Lit(l) => matches!(l.lit, syn::Lit::Bool(ref b) if !b.value),
        _ => false,
    }
}

fn collect_direct_callee_names(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Call(call) => {
            if let Expr::Path(ep) = &*call.func
                && let Some(last) = ep.path.segments.last()
            {
                out.push(last.ident.to_string());
            }
        }
        Expr::MethodCall(mc) => out.push(mc.method.to_string()),
        Expr::Block(b) => {
            if let Some(Stmt::Expr(e, _)) = b.block.stmts.last() {
                collect_direct_callee_names(e, out);
            }
        }
        _ => {}
    }
}

fn inspect_err_swallows(
    rel_path: &str,
    items: &[Item],
    result_table: &WorkspaceResultTable<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    struct SwallowVis<'a> {
        rel_path: &'a str,
        result_table: &'a WorkspaceResultTable<'a>,
        findings: &'a mut Vec<SignalFinding>,
    }
    impl<'ast> Visit<'ast> for SwallowVis<'_> {
        fn visit_item(&mut self, node: &'ast Item) {
            let attrs = match node {
                Item::Mod(m) => m.attrs.as_slice(),
                Item::Fn(f) => f.attrs.as_slice(),
                Item::Impl(i) => i.attrs.as_slice(),
                _ => &[],
            };
            if attrs_have_cfg_test(attrs) {
                return;
            }
            if matches!(node, Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr)) {
                return;
            }
            visit::visit_item(self, node);
        }

        fn visit_local(&mut self, node: &'ast syn::Local) {
            if matches!(node.pat, Pat::Wild(_))
                && let Some(init) = &node.init
            {
                let swallowed = match &*init.expr {
                    Expr::Call(call) => {
                        if let Expr::Path(ep) = &*call.func {
                            let segs: Vec<String> = ep
                                .path
                                .segments
                                .iter()
                                .map(|s| s.ident.to_string())
                                .collect();
                            self.result_table
                                .call_returns_result(self.rel_path, &segs)
                                .then(|| segs.join("::"))
                        } else {
                            None
                        }
                    }
                    Expr::MethodCall(mc) => {
                        let m = mc.method.to_string();
                        (CRITICAL_FALLIBLE_METHODS.contains(&m.as_str())
                            || CRITICAL_FALLIBLE_PREFIXES.iter().any(|p| m.starts_with(p)))
                        .then_some(format!(".{m}()"))
                    }
                    _ => None,
                };
                if let Some(target) = swallowed {
                    push_sig(
                        self.findings,
                        "SIG-ERR-SWALLOW-001",
                        self.rel_path,
                        init.expr.span().start().line,
                        target.clone(),
                        format!(
                            "fallible call `{target}` result silently discarded via `let _ = ...`"
                        ),
                    );
                }
            }
            visit::visit_local(self, node);
        }
    }
    let mut v = SwallowVis {
        rel_path,
        result_table,
        findings,
    };
    for item in items {
        v.visit_item(item);
    }
}

pub(super) fn push_sig(
    findings: &mut Vec<SignalFinding>,
    rule_id: &str,
    file: &str,
    line: usize,
    detail: String,
    message: String,
) {
    findings.push(SignalFinding {
        rule_id: rule_id.to_owned(),
        file: file.to_owned(),
        line,
        detail,
        message,
    });
}

fn inspect_partial_destructures(rel_path: &str, items: &[Item], findings: &mut Vec<SignalFinding>) {
    struct PartialVis<'a> {
        rel_path: &'a str,
        findings: &'a mut Vec<SignalFinding>,
    }
    impl<'ast> Visit<'ast> for PartialVis<'_> {
        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            self.visit_expr(&node.expr);
            for arm in &node.arms {
                if !arm_is_thin_wildcard_dispatch(&node.expr, arm) {
                    self.visit_pat(&arm.pat);
                }
                if let Some((_, guard)) = &arm.guard {
                    self.visit_expr(guard);
                }
                self.visit_expr(&arm.body);
            }
        }
        fn visit_pat_struct(&mut self, node: &'ast syn::PatStruct) {
            if node.rest.is_some() {
                let path = node
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                push_sig(
                    self.findings,
                    "SIG-PARTIAL-DESTRUCTURE-001",
                    self.rel_path,
                    node.span().start().line,
                    format!("{path} {{ .. }}"),
                    format!(
                        "partial destructure `{path} {{ .. }}` inside hash/eq/damage logic silently skips fields"
                    ),
                );
            }
            visit::visit_pat_struct(self, node);
        }
    }

    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    inspect_partial_destructures(rel_path, inner, findings);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs)
                    && !f.attrs.iter().any(is_test_fn_attr)
                    && is_exhaustive_hash_or_eq_fn(&f.sig.ident.to_string()) =>
            {
                PartialVis { rel_path, findings }.visit_block(&f.block);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let is_hash_or_eq_impl = imp.trait_.as_ref().is_some_and(|(_, p, _)| {
                    p.segments.last().is_some_and(|s| {
                        matches!(s.ident.to_string().as_str(), "Hash" | "PartialEq")
                    })
                });
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && (is_hash_or_eq_impl
                            || is_exhaustive_hash_or_eq_fn(&f.sig.ident.to_string()))
                    {
                        PartialVis { rel_path, findings }.visit_block(&f.block);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_exhaustive_hash_or_eq_fn(name: &str) -> bool {
    name.contains("hash")
        || name.contains("fingerprint")
        || name.contains("damage")
        || name == "eq"
        || name.starts_with("eq_")
        || name.ends_with("_eq")
        || name.contains("_eq_")
}

fn peel_expr_root_ident(mut expr: &Expr) -> Option<String> {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => expr = &u.expr,
            Expr::Path(ep) => return ep.path.get_ident().map(ToString::to_string),
            _ => return None,
        }
    }
}

fn pat_is_wildcard_dispatch_case(pat: &syn::Pat) -> (bool, bool) {
    match pat {
        syn::Pat::Struct(ps) => {
            let ok = ps.fields.is_empty() && ps.rest.is_some();
            (ok, ok)
        }
        syn::Pat::Or(po) => {
            let (mut all_ok, mut saw_struct) = (true, false);
            for case in &po.cases {
                let (ok, is_st) = pat_is_wildcard_dispatch_case(case);
                all_ok &= ok;
                saw_struct |= is_st;
            }
            (all_ok && !po.cases.is_empty(), saw_struct)
        }
        syn::Pat::Path(_) => (true, false),
        syn::Pat::TupleStruct(ts) => {
            let ok = ts
                .elems
                .iter()
                .all(|e| matches!(e, syn::Pat::Wild(_) | syn::Pat::Rest(_)));
            (ok, false)
        }
        _ => (false, false),
    }
}

const DECOY_CALL_LEAVES: &str =
    "drop forget Some Ok Err discriminant size_of_val align_of_val needs_drop type_id";
const DECOY_QUALIFIED_CALLS: &str = "Box::new Arc::new Rc::new Cell::new RefCell::new";
const DECOY_DISPATCH_METHODS: &str = "clone len is_empty to_owned to_string as_str as_ref as_bytes iter chars bytes abs min max clamp trim trim_start trim_end to_lowercase to_uppercase to_ascii_lowercase to_ascii_uppercase first last into";

fn is_decoy_dispatch_call(ep: &syn::ExprPath) -> bool {
    let name = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let leaf = name.rsplit("::").next().unwrap_or(name.as_str());
    DECOY_CALL_LEAVES.split(' ').any(|c| c == leaf)
        || DECOY_QUALIFIED_CALLS
            .split(' ')
            .any(|c| name == c || name.strip_suffix(c).is_some_and(|p| p.ends_with("::")))
}

pub(in crate::audit) fn arm_is_thin_wildcard_dispatch(scrutinee: &Expr, arm: &syn::Arm) -> bool {
    let Some(target) = peel_expr_root_ident(scrutinee) else {
        return false;
    };
    let (ok, saw_struct) = pat_is_wildcard_dispatch_case(&arm.pat);
    if !ok || !saw_struct {
        return false;
    }
    let mut body = &*arm.body;
    if let Expr::Block(b) = body
        && b.block.stmts.len() == 1
        && let Some(syn::Stmt::Expr(inner, _)) = b.block.stmts.first()
    {
        body = inner;
    }
    match body {
        Expr::Call(call) => {
            let Expr::Path(ep) = &*call.func else {
                return false;
            };
            if is_decoy_dispatch_call(ep) {
                return false;
            }
            call.args
                .iter()
                .any(|arg| peel_expr_root_ident(arg).as_deref() == Some(target.as_str()))
        }
        Expr::MethodCall(mc) => {
            let method = mc.method.to_string();
            if DECOY_DISPATCH_METHODS.split(' ').any(|m| m == method) {
                return false;
            }
            peel_expr_root_ident(&mc.receiver).as_deref() == Some(target.as_str())
                || mc
                    .args
                    .iter()
                    .any(|arg| peel_expr_root_ident(arg).as_deref() == Some(target.as_str()))
        }
        _ => false,
    }
}
