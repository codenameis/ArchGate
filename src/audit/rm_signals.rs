use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, FnArg, ImplItem, Item, Lit, Pat, Stmt, Token, Type};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::hygiene_rules::{collect_string_fields, is_string_type};
use super::match_cqs_signals::push_sig;
use super::signals::SignalFinding;

const GUARD_METHODS: [&str; 7] = [
    "borrow",
    "borrow_mut",
    "try_borrow",
    "try_borrow_mut",
    "lock",
    "read",
    "write",
];
const REENTRY_METHODS: [&str; 3] = ["dispose", "wake", "wake_by_ref"];
const SHORTCIRCUIT_MUTS: [&str; 6] = ["take", "clear", "remove", "swap_remove", "pop", "replace"];
const LISTENER_FUNCS: [&str; 4] = ["new", "wrap", "set_event_handler", "add_event_listener"];

pub(super) fn inspect_rm_signals(
    rel_path: &str,
    ast: &syn::File,
    findings: &mut Vec<SignalFinding>,
) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let str_fields = collect_string_fields(&ast.items);
    walk_items(rel_path, &ast.items, &str_fields, findings);
}

fn walk_items(
    rel_path: &str,
    items: &[Item],
    str_fields: &BTreeMap<(String, String), bool>,
    findings: &mut Vec<SignalFinding>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_items(rel_path, inner, str_fields, findings);
                }
            }
            Item::Static(s) if !attrs_have_cfg_test(&s.attrs) => {
                if AstScan::type_has(&s.ty, &["Mutex", "RwLock"]) {
                    let msg = format!(
                        "global static `{}` holds Mutex/RwLock; prefer injected owned state or arena",
                        s.ident
                    );
                    push_sig(
                        findings,
                        "SIG-GLOBAL-MUT-001",
                        rel_path,
                        s.ident.span().start().line,
                        s.ident.to_string(),
                        msg,
                    );
                }
                FnRmVisitor {
                    rel_path,
                    owner: None,
                    str_fields,
                    has_utf8_guard: false,
                    sets: RmSets::default(),
                    findings,
                }
                .visit_expr(&s.expr);
            }
            Item::Fn(f) if is_prod_fn(&f.attrs) => {
                inspect_fn(rel_path, None, &f.sig, &f.block, str_fields, findings);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match &*imp.self_ty {
                    Type::Reference(r) => match &*r.elem {
                        Type::Path(tp) => tp
                            .path
                            .segments
                            .last()
                            .map_or_else(String::new, |s| s.ident.to_string()),
                        _ => String::new(),
                    },
                    Type::Path(tp) => tp
                        .path
                        .segments
                        .last()
                        .map_or_else(String::new, |s| s.ident.to_string()),
                    _ => String::new(),
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && is_prod_fn(&f.attrs)
                    {
                        inspect_fn(
                            rel_path,
                            Some(&owner),
                            &f.sig,
                            &f.block,
                            str_fields,
                            findings,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_prod_fn(attrs: &[syn::Attribute]) -> bool {
    !attrs_have_cfg_test(attrs) && !attrs.iter().any(is_test_fn_attr)
}

fn inspect_fn(
    rel_path: &str,
    owner: Option<&str>,
    sig: &syn::Signature,
    block: &Block,
    str_fields: &BTreeMap<(String, String), bool>,
    findings: &mut Vec<SignalFinding>,
) {
    let mut sets = RmSets::default();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg
            && let Pat::Ident(pi) = &*pt.pat
        {
            let name = pi.ident.to_string();
            if is_string_type(&pt.ty) {
                sets.string_vars.insert(name.clone());
            }
            if AstScan::type_has(&pt.ty, &["Fn", "FnMut", "FnOnce", "Callback"]) {
                sets.closure_params.insert(name);
            }
        }
    }
    let has_utf8_guard =
        AstScan::has_method(Some(block), None, &["is_char_boundary", "char_indices"]);
    FnRmVisitor {
        rel_path,
        owner,
        str_fields,
        has_utf8_guard,
        sets,
        findings,
    }
    .visit_block(block);
}

#[derive(Default, Clone)]
struct RmSets {
    string_vars: BTreeSet<String>,
    closure_params: BTreeSet<String>,
    active_guards: BTreeSet<String>,
    strong_clones: BTreeSet<String>,
}

struct FnRmVisitor<'a> {
    rel_path: &'a str,
    owner: Option<&'a str>,
    str_fields: &'a BTreeMap<(String, String), bool>,
    has_utf8_guard: bool,
    sets: RmSets,
    findings: &'a mut Vec<SignalFinding>,
}

impl FnRmVisitor<'_> {
    fn emit(&mut self, rule: &str, line: usize, detail: impl Into<String>, msg: impl Into<String>) {
        push_sig(
            self.findings,
            rule,
            self.rel_path,
            line,
            detail.into(),
            msg.into(),
        );
    }

    fn check_utf8_index(&mut self, node: &syn::ExprIndex) {
        if self.has_utf8_guard || !matches!(&*node.index, Expr::Range(_)) {
            return;
        }
        let target = match unwrap_expr(&node.expr) {
            Expr::Path(ep) => ep
                .path
                .get_ident()
                .map(ToString::to_string)
                .filter(|n| self.sets.string_vars.contains(n)),
            Expr::Field(ef) => match (&ef.member, self.owner) {
                (syn::Member::Named(m), Some(o))
                    if self
                        .str_fields
                        .get(&(o.to_owned(), m.to_string()))
                        .copied()
                        .unwrap_or(false) =>
                {
                    Some(format!("self.{m}"))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(name) = target {
            self.emit("SIG-UTF8-SLICE-001", node.span().start().line, format!("{name}[..]"), format!("range slice on string `{name}` without `is_char_boundary`/`char_indices` guard risks UTF-8 panic"));
        }
    }

    fn check_rc_closure_args(&mut self, args: &Punctuated<Expr, Token![,]>, label: &str) {
        if self.sets.strong_clones.is_empty() {
            return;
        }
        for arg in args {
            if let Expr::Closure(cl) = unwrap_expr(arg)
                && cl.capture.is_some()
                && let Some(captured) = AstScan::find_ident(&cl.body, &self.sets.strong_clones)
            {
                self.emit("SIG-RC-CYCLE-001", cl.span().start().line, captured.clone(), format!("strong clone `{captured}` captured in `{label}` `move` closure; use `Rc::downgrade`/`Weak` to avoid cycle leaks"));
            }
        }
    }

    fn track_local(&mut self, local: &syn::Local) {
        let Some(init) = &local.init else { return };
        let (ident, is_typed_str) = match &local.pat {
            Pat::Ident(pi) => (Some(pi.ident.to_string()), false),
            Pat::Type(pt) => (
                match &*pt.pat {
                    Pat::Ident(pi) => Some(pi.ident.to_string()),
                    _ => None,
                },
                is_string_type(&pt.ty),
            ),
            _ => (None, false),
        };
        let Some(name) = ident else { return };
        let e = unwrap_expr(&init.expr);
        if is_typed_str
            || matches!(e, Expr::Lit(l) if matches!(l.lit, Lit::Str(_)))
            || matches!(e, Expr::MethodCall(mc) if matches!(mc.method.to_string().as_str(), "as_str" | "trim" | "trim_start" | "trim_end" | "to_string"))
            || matches!(e, Expr::Call(c) if matches!(&*c.func, Expr::Path(ep) if ep.path.segments.first().is_some_and(|s| s.ident == "String")))
        {
            self.sets.string_vars.insert(name.clone());
        }
        let guard_call = |x: &Expr| matches!(unwrap_expr(x), Expr::MethodCall(mc) if GUARD_METHODS.contains(&mc.method.to_string().as_str()) && mc.args.is_empty());
        if guard_call(e) || matches!(e, Expr::Try(t) if guard_call(&t.expr)) {
            self.sets.active_guards.insert(name.clone());
        }
        if matches!(e, Expr::MethodCall(mc) if mc.method == "clone" && mc.args.is_empty() && matches!(unwrap_expr(&mc.receiver), Expr::Path(p) if p.path.is_ident("self")))
            || matches!(e, Expr::Call(c) if matches!(&*c.func, Expr::Path(ep) if path_is(&ep.path, &[&["Rc", "clone"], &["Arc", "clone"], &["std", "rc", "Rc", "clone"], &["std", "sync", "Arc", "clone"]])))
        {
            self.sets.strong_clones.insert(name);
        }
    }
}

impl<'ast> Visit<'ast> for FnRmVisitor<'_> {
    fn visit_block(&mut self, block: &'ast Block) {
        let saved = self.sets.clone();
        block.stmts.iter().for_each(|s| self.visit_stmt(s));
        self.sets = saved;
    }
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Local(l) = stmt {
            if let Some(init) = &l.init {
                self.visit_expr(&init.expr);
                if let Some((_, div)) = &init.diverge {
                    self.visit_expr(div);
                }
            }
            self.track_local(l);
        } else {
            visit::visit_stmt(self, stmt);
        }
    }
    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        self.check_utf8_index(node);
        visit::visit_expr_index(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Or(_) | BinOp::And(_))
            && AstScan::has_method(None, Some(&node.left), &SHORTCIRCUIT_MUTS)
            && AstScan::has_method(None, Some(&node.right), &SHORTCIRCUIT_MUTS)
        {
            let op = if matches!(node.op, BinOp::Or(_)) {
                "||"
            } else {
                "&&"
            };
            self.emit("SIG-SHORTCIRCUIT-EFFECT-001", node.span().start().line, op, format!("short-circuit `{op}` skips RHS state mutation when LHS triggers; evaluate both into locals first"));
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let line = node.span().start().line;
        if let Expr::Path(ep) = &*node.func {
            let leaks: &[&[&str]] = &[&["Box", "leak"], &["std", "boxed", "Box", "leak"]];
            let drops: &[&[&str]] = &[&["drop"], &["std", "mem", "drop"], &["core", "mem", "drop"]];
            if path_is(&ep.path, leaks) {
                self.emit(
                    "SIG-GLOBAL-MUT-001",
                    line,
                    "Box::leak",
                    "production `Box::leak` leaks",
                );
            }
            if path_is(&ep.path, drops)
                && let Some(Expr::Path(ap)) = node.args.first().map(unwrap_expr)
                && let Some(id) = ap.path.get_ident()
            {
                self.sets.active_guards.remove(&id.to_string());
            } else if !self.sets.active_guards.is_empty()
                && let Some(id) = ep.path.get_ident()
                && self.sets.closure_params.contains(&id.to_string())
            {
                let msg = format!("closure `{id}` called while borrow/lock guard is held");
                self.emit("SIG-BORROW-REENTRY-001", line, id.to_string(), msg);
            }
            if let Some(last) = ep.path.segments.last().map(|s| s.ident.to_string())
                && (last.starts_with("register_")
                    || last.ends_with("_handler")
                    || (LISTENER_FUNCS.contains(&last.as_str())
                        && ep.path.segments.iter().any(|s| {
                            matches!(
                                s.ident.to_string().as_str(),
                                "Effect" | "Closure" | "TrayIconEvent" | "MenuEvent"
                            )
                        })))
            {
                self.check_rc_closure_args(&node.args, &last);
            }
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if !self.sets.active_guards.is_empty()
            && REENTRY_METHODS.contains(&m.as_str())
            && node.args.is_empty()
        {
            self.emit(
                "SIG-BORROW-REENTRY-001",
                node.method.span().start().line,
                m.clone(),
                format!("`.{m}()` called while borrow/lock guard is still held; drop guard first"),
            );
        }
        if m.starts_with("add_event_listener") || m.starts_with("register_") {
            self.check_rc_closure_args(&node.args, &m);
        }
        visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        let saved = std::mem::take(&mut self.sets.active_guards);
        visit::visit_expr_closure(self, node);
        self.sets.active_guards = saved;
    }
}

struct AstScan<'a> {
    names: &'a [&'a str],
    targets: Option<&'a BTreeSet<String>>,
    hit: Option<String>,
}

impl AstScan<'_> {
    fn type_has(ty: &Type, names: &[&str]) -> bool {
        let mut s = AstScan {
            names,
            targets: None,
            hit: None,
        };
        s.visit_type(ty);
        s.hit.is_some()
    }
    fn find_ident(expr: &Expr, targets: &BTreeSet<String>) -> Option<String> {
        let mut s = AstScan {
            names: &[],
            targets: Some(targets),
            hit: None,
        };
        s.visit_expr(expr);
        s.hit
    }
    fn has_method(block: Option<&Block>, expr: Option<&Expr>, names: &[&str]) -> bool {
        let mut s = AstScan {
            names,
            targets: None,
            hit: None,
        };
        if let Some(b) = block {
            s.visit_block(b);
        }
        if let Some(e) = expr {
            s.visit_expr(e);
        }
        s.hit.is_some()
    }
}

impl<'ast> Visit<'ast> for AstScan<'_> {
    fn visit_path_segment(&mut self, node: &'ast syn::PathSegment) {
        let name = node.ident.to_string();
        if self.targets.is_none() && self.hit.is_none() && self.names.contains(&name.as_str()) {
            self.hit = Some(name);
        }
        visit::visit_path_segment(self, node);
    }
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if let Some(t) = self.targets
            && self.hit.is_none()
            && let Some(id) = node.path.get_ident()
        {
            let name = id.to_string();
            if t.contains(&name) {
                self.hit = Some(name);
            }
        }
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if self.targets.is_none() && self.hit.is_none() && self.names.contains(&name.as_str()) {
            self.hit = Some(name);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn path_is(path: &syn::Path, patterns: &[&[&str]]) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    patterns.contains(&refs.as_slice())
}

fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}
