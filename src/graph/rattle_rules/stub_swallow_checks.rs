use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItem, Item, Stmt};

use crate::policy::{RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::test_oracle_checks::collect_expr_idents;
use super::{DiagMeta, RattleFileInput, RattleWorkspaceFacts, push_diag};

pub(super) struct HackCheckCtx<'a> {
    pub(super) file: &'a RattleFileInput<'a>,
    pub(super) ast: &'a syn::File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) facts: &'a RattleWorkspaceFacts,
    pub(super) diff_added_lines: Option<&'a BTreeSet<usize>>,
    pub(super) scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
}

const LOG_MACROS: &str = "println eprintln print eprint trace debug info warn error dbg";

fn is_std_eq_ord_trait(imp: &syn::ItemImpl) -> bool {
    imp.trait_.as_ref().is_some_and(|(_, path, _)| {
        path.segments.last().is_some_and(|s| {
            matches!(
                s.ident.to_string().as_str(),
                "PartialEq" | "PartialOrd" | "Ord"
            )
        })
    })
}

pub(super) fn check_prod_items_stubs(
    ctx: &HackCheckCtx<'_>,
    items: &[Item],
    out: &mut Vec<RattleDiagnostic>,
) {
    check_prod_items_stubs_inner(ctx, items, false, out);
}

fn check_prod_items_stubs_inner(
    ctx: &HackCheckCtx<'_>,
    items: &[Item],
    in_platform_cfg: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let plat = in_platform_cfg || has_platform_cfg_attr(&m.attrs);
                    check_prod_items_stubs_inner(ctx, inner, plat, out);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let plat = in_platform_cfg || has_platform_cfg_attr(&f.attrs);
                inspect_prod_fn(ctx, &f.sig, &f.block, !plat, out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let exempt = in_platform_cfg
                    || has_platform_cfg_attr(&imp.attrs)
                    || is_std_eq_ord_trait(imp);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let check_stub = !exempt && !has_platform_cfg_attr(&f.attrs);
                        inspect_prod_fn(ctx, &f.sig, &f.block, check_stub, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_prod_fn(
    ctx: &HackCheckCtx<'_>,
    sig: &syn::Signature,
    block: &Block,
    check_stub: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    let params: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) => match &*pt.pat {
                syn::Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    let has_non_unit_ret = !matches!(sig.output, syn::ReturnType::Default);
    if check_stub && !params.is_empty() && has_non_unit_ret && block_is_hollow_stub(&params, block)
    {
        push_diag(
            out,
            DiagMeta {
                rule_id: "RG-HACK-004",
                exit_code: RattleExitCode::HackOrWeakTest.code(),
                file: ctx.file.rel_path,
                line: sig.span().start().line,
                col: 1,
            },
            format!(
                "hollow stub '{}' ignores parameters [{}] and returns default/constant",
                sig.ident,
                params.join(", ")
            ),
            "wire parameters into real computation or remove stub",
        );
    }
    check_error_swallows(
        &SwallowCheckCtx {
            rel_path: ctx.file.rel_path,
            benign: &ctx.cfg.reward_hacking().benign_result_fallbacks,
            result_fns: &ctx.facts.result_returning_fns,
            scip_result_lines: ctx.scip_result_lines,
        },
        block,
        out,
    );
}

struct SwallowCheckCtx<'a> {
    rel_path: &'a str,
    benign: &'a [String],
    result_fns: &'a BTreeSet<String>,
    scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
}

fn check_error_swallows(ctx: &SwallowCheckCtx<'_>, block: &Block, out: &mut Vec<RattleDiagnostic>) {
    SwallowVisitor { ctx, out }.visit_block(block);
}

struct SwallowVisitor<'a, 'b> {
    ctx: &'a SwallowCheckCtx<'b>,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl<'ast> Visit<'ast> for SwallowVisitor<'_, '_> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(
            m.as_str(),
            "unwrap_or_default" | "unwrap_or" | "unwrap_or_else" | "ok"
        ) {
            let line = node.method.span().start().line;
            let scip_cls = self
                .ctx
                .scip_result_lines
                .and_then(|map| map.get(&line))
                .copied();
            let is_result_swallow = crate::graph::slice_facts::is_likely_result_swallow(
                &m,
                &node.receiver,
                scip_cls,
                self.ctx.result_fns,
            );
            if is_result_swallow {
                let recv_txt = crate::graph::slice_facts::render_receiver_chain(&node.receiver);
                let is_benign = self
                    .ctx
                    .benign
                    .iter()
                    .any(|b| recv_txt.contains(b.as_str()));
                if !is_benign {
                    push_diag(
                        self.out,
                        DiagMeta {
                            rule_id: "RG-HACK-005",
                            exit_code: RattleExitCode::HackOrWeakTest.code(),
                            file: self.ctx.rel_path,
                            line,
                            col: node.method.span().start().column + 1,
                        },
                        format!("potential silent error swallow via '.{m}(...)'"),
                        "propagate error with '?' or handle Err explicitly with telemetry",
                    );
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

struct NestedDepVisitor<'a> {
    pure_locals: &'a BTreeSet<String>,
    local_deps: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl<'ast> Visit<'ast> for NestedDepVisitor<'_> {
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if let Some(id) = expr_local_ident(&node.left)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, [&*node.right], self.local_deps);
        }
        visit::visit_expr_assign(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_binop(&node.op)
            && let Some(id) = expr_local_ident(&node.left)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, [&*node.right], self.local_deps);
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if crate::graph::slice_facts::is_mutating_method(&node.method.to_string())
            && let Some(id) = expr_local_ident(&node.receiver)
            && self.pure_locals.contains(&id)
        {
            record_dep_exprs(&id, node.args.iter(), self.local_deps);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn record_dep_exprs<'a>(
    id: &str,
    rhs: impl IntoIterator<Item = &'a Expr>,
    local_deps: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let mut ids = BTreeSet::new();
    for e in rhs {
        collect_expr_idents(e, &mut ids);
    }
    let exp = expand_deps(&ids, local_deps);
    local_deps.entry(id.to_owned()).or_default().extend(exp);
}

fn block_is_hollow_stub(params: &[String], block: &Block) -> bool {
    let param_set: BTreeSet<&str> = params.iter().map(String::as_str).collect();
    let (mut local_deps, mut pure_locals) = (BTreeMap::new(), BTreeSet::new());
    let mut returns: Vec<&Expr> = Vec::new();
    for (idx, stmt) in block.stmts.iter().enumerate() {
        match stmt {
            Stmt::Local(loc) => {
                if let Some(init) = &loc.init {
                    let mut ids = BTreeSet::new();
                    collect_expr_idents(&init.expr, &mut ids);
                    let expanded = expand_deps(&ids, &local_deps);
                    if let syn::Pat::Ident(pi) = &loc.pat
                        && pi.ident != "_"
                    {
                        let name = pi.ident.to_string();
                        pure_locals.remove(&name);
                        if expr_is_default_or_const(&init.expr)
                            && !expanded
                                .iter()
                                .any(|id| param_set.contains(id.as_str()) || id == "self")
                        {
                            pure_locals.insert(name.clone());
                        }
                        local_deps.insert(name, expanded);
                    }
                }
            }
            Stmt::Expr(expr, semi) => {
                if let Expr::Return(ret) = expr {
                    if let Some(inner) = &ret.expr {
                        returns.push(inner);
                    }
                } else if semi.is_none() && idx + 1 == block.stmts.len() {
                    returns.push(expr);
                }
            }
            Stmt::Macro(m) => {
                let lname = m
                    .mac
                    .path
                    .segments
                    .last()
                    .map_or(String::new(), |s| s.ident.to_string());
                if !LOG_MACROS.split(' ').any(|x| x == lname) {
                    return false;
                }
            }
            Stmt::Item(_) => return false,
        }
    }
    collect_nested_returns(block, &mut returns);
    if returns.is_empty() {
        return false;
    }
    if !pure_locals.is_empty() {
        NestedDepVisitor {
            pure_locals: &pure_locals,
            local_deps: &mut local_deps,
        }
        .visit_block(block);
    }
    let mut ctrl_and_mut_ids = BTreeSet::new();
    collect_control_and_mut_idents(block, &pure_locals, &mut ctrl_and_mut_ids);
    if expand_deps(&ctrl_and_mut_ids, &local_deps)
        .iter()
        .any(|id| param_set.contains(id.as_str()))
    {
        return false;
    }
    returns.iter().all(|expr| {
        if !expr_is_default_or_const(expr) {
            return false;
        }
        let mut ids = BTreeSet::new();
        collect_expr_idents(expr, &mut ids);
        !expand_deps(&ids, &local_deps)
            .iter()
            .any(|id| param_set.contains(id.as_str()))
    })
}

fn collect_stmt_effect_idents(
    expr: &Expr,
    pure_locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Try(t) => collect_stmt_effect_idents(&t.expr, pure_locals, out),
        Expr::Await(a) => collect_stmt_effect_idents(&a.base, pure_locals, out),
        Expr::Paren(p) => collect_stmt_effect_idents(&p.expr, pure_locals, out),
        Expr::Group(g) => collect_stmt_effect_idents(&g.expr, pure_locals, out),
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            let dead_mut = crate::graph::slice_facts::is_mutating_method(&m)
                && expr_local_ident(&mc.receiver).is_some_and(|id| pure_locals.contains(&id));
            if is_pure_decoy_method(&m) || dead_mut {
                collect_stmt_effect_idents(&mc.receiver, pure_locals, out);
                for arg in &mc.args {
                    collect_stmt_effect_idents(arg, pure_locals, out);
                }
            } else {
                collect_expr_idents(&mc.receiver, out);
                for arg in &mc.args {
                    collect_expr_idents(arg, out);
                }
            }
        }
        Expr::Call(call) => {
            let name = callee_path_name(&call.func);
            let leaf = name.rsplit("::").next().unwrap_or(name.as_str());
            if leaf == "format" || is_pure_decoy_call(&name, leaf) {
                for arg in &call.args {
                    collect_stmt_effect_idents(arg, pure_locals, out);
                }
            } else {
                for arg in &call.args {
                    collect_expr_idents(arg, out);
                }
            }
        }
        _ => {}
    }
}

struct ControlAndMutVisitor<'a> {
    pure_locals: &'a BTreeSet<String>,
    out: &'a mut BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ControlAndMutVisitor<'_> {
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Local(loc) = node
            && let Some(init) = &loc.init
        {
            if init.diverge.is_some() {
                collect_expr_idents(&init.expr, self.out);
            }
            if matches!(loc.pat, syn::Pat::Wild(_)) && is_bare_decoy_expr(&init.expr) {
                return;
            }
        }
        if let Stmt::Expr(expr, semi) = node {
            if let Expr::Call(call) = expr
                && matches!(&*call.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "drop"))
            {
                return;
            }
            if semi.is_some() {
                collect_stmt_effect_idents(expr, self.pure_locals, self.out);
            }
        }
        visit::visit_stmt(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        collect_expr_idents(&node.cond, self.out);
        visit::visit_expr_if(self, node);
    }
    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        collect_expr_idents(&node.cond, self.out);
        visit::visit_expr_while(self, node);
    }
    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        collect_expr_idents(&node.expr, self.out);
        visit::visit_expr_match(self, node);
    }
    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        collect_expr_idents(&node.expr, self.out);
        visit::visit_expr_for_loop(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        if !expr_local_ident(&node.left).is_some_and(|id| self.pure_locals.contains(&id)) {
            collect_expr_idents(&node.left, self.out);
            collect_expr_idents(&node.right, self.out);
        }
        visit::visit_expr_assign(self, node);
    }
    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_binop(&node.op)
            && !expr_local_ident(&node.left).is_some_and(|id| self.pure_locals.contains(&id))
        {
            collect_expr_idents(&node.left, self.out);
            collect_expr_idents(&node.right, self.out);
        }
        visit::visit_expr_binary(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if crate::graph::slice_facts::is_mutating_method(&m)
            && !expr_local_ident(&node.receiver).is_some_and(|id| self.pure_locals.contains(&id))
        {
            collect_expr_idents(&node.receiver, self.out);
            for arg in &node.args {
                collect_expr_idents(arg, self.out);
            }
        }
        visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        for arg in &node.args {
            if let Expr::Reference(r) = arg
                && r.mutability.is_some()
            {
                collect_expr_idents(&r.expr, self.out);
            }
        }
        visit::visit_expr_call(self, node);
    }
}

fn collect_control_and_mut_idents(
    block: &Block,
    pure_locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    ControlAndMutVisitor { pure_locals, out }.visit_block(block);
}

fn expand_deps(
    direct: &BTreeSet<String>,
    local_deps: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut out = direct.clone();
    loop {
        let prev = out.len();
        let snapshot: Vec<String> = out.iter().cloned().collect();
        for id in snapshot {
            if let Some(sub) = local_deps.get(&id) {
                out.extend(sub.iter().cloned());
            }
        }
        if out.len() == prev {
            break;
        }
    }
    out
}

fn collect_nested_returns<'a>(block: &'a Block, out: &mut Vec<&'a Expr>) {
    struct RetFinder<'a, 'b>(&'b mut Vec<&'a Expr>);
    impl<'a> Visit<'a> for RetFinder<'a, '_> {
        fn visit_expr_return(&mut self, node: &'a syn::ExprReturn) {
            if let Some(inner) = &node.expr {
                self.0.push(inner);
            }
        }
        fn visit_expr_closure(&mut self, _node: &'a syn::ExprClosure) {}
    }
    RetFinder(out).visit_block(block);
}

const PURE_DECOY_METHODS: &str = "len is_empty clone to_owned to_string as_str as_ref as_bytes iter chars bytes abs min max clamp trim trim_start trim_end to_lowercase to_uppercase to_ascii_lowercase to_ascii_uppercase first last into";
const PURE_DECOY_CALLS: &str = "drop forget Some Ok Err Box::new Arc::new Rc::new";
const PLATFORM_CFG_TOKENS: &str = "windows unix macos linux ios android wasm target_os target_arch target_family target_env target_pointer_width target_feature";

fn is_pure_decoy_method(name: &str) -> bool {
    PURE_DECOY_METHODS.split(' ').any(|m| m == name)
}

fn is_pure_decoy_call(name: &str, leaf: &str) -> bool {
    PURE_DECOY_CALLS.split(' ').any(|c| {
        if c.contains("::") {
            name == c || name.strip_suffix(c).is_some_and(|p| p.ends_with("::"))
        } else {
            leaf == c
        }
    })
}

fn is_platform_token(ident: &syn::Ident) -> bool {
    let s = ident.to_string();
    PLATFORM_CFG_TOKENS.split(' ').any(|t| t == s)
}

fn cfg_atom_key(m: &syn::Meta) -> Option<(bool, String)> {
    match m {
        syn::Meta::Path(p) => Some((false, p.get_ident()?.to_string())),
        syn::Meta::NameValue(nv) => {
            let k = nv.path.get_ident()?.to_string();
            let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            else {
                return None;
            };
            Some((false, format!("{k}={}", s.value())))
        }
        syn::Meta::List(l) if l.path.is_ident("not") => {
            let (neg, k) = cfg_atom_key(&l.parse_args::<syn::Meta>().ok()?)?;
            Some((!neg, k))
        }
        syn::Meta::List(_) => None,
    }
}

fn meta_is_platform_cfg(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.get_ident().is_some_and(is_platform_token),
        syn::Meta::NameValue(nv) => nv.path.get_ident().is_some_and(is_platform_token),
        syn::Meta::List(l) => {
            let Ok(args) = l.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return false;
            };
            if l.path.is_ident("not") {
                return args.len() == 1 && args.first().is_some_and(meta_is_platform_cfg);
            }
            if l.path.is_ident("all") {
                return args.iter().any(meta_is_platform_cfg);
            }
            if l.path.is_ident("any") {
                if args.is_empty() || !args.iter().all(meta_is_platform_cfg) {
                    return false;
                }
                let mut seen: BTreeMap<String, (bool, bool)> = BTreeMap::new();
                for arg in &args {
                    if let Some((neg, key)) = cfg_atom_key(arg) {
                        let e = seen.entry(key).or_default();
                        if neg {
                            e.1 = true;
                        } else {
                            e.0 = true;
                        }
                        if e.0 && e.1 {
                            return false;
                        }
                    } else if matches!(arg, syn::Meta::List(inner) if inner.path.is_ident("not")) {
                        return false;
                    }
                }
                return true;
            }
            false
        }
    }
}

fn has_platform_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|m| meta_is_platform_cfg(&m))
    })
}

const DEFAULT_CTORS: &str = "Default::default Self::default Vec::new String::new BTreeMap::new HashMap::new BTreeSet::new HashSet::new";

fn is_compound_assign_binop(op: &syn::BinOp) -> bool {
    use syn::BinOp as B;
    matches!(
        op,
        B::AddAssign(_)
            | B::SubAssign(_)
            | B::MulAssign(_)
            | B::DivAssign(_)
            | B::RemAssign(_)
            | B::BitXorAssign(_)
            | B::BitAndAssign(_)
            | B::BitOrAssign(_)
            | B::ShlAssign(_)
            | B::ShrAssign(_)
    )
}

fn expr_local_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Paren(p) => expr_local_ident(&p.expr),
        Expr::Group(g) => expr_local_ident(&g.expr),
        _ => None,
    }
}

fn is_bare_decoy_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Path(ep) => ep.path.segments.len() == 1,
        Expr::Reference(r) => is_bare_decoy_expr(&r.expr),
        Expr::MethodCall(mc) => {
            mc.args.is_empty()
                && is_pure_decoy_method(&mc.method.to_string())
                && is_bare_decoy_expr(&mc.receiver)
        }
        _ => false,
    }
}

fn callee_path_name(func: &Expr) -> String {
    match func {
        Expr::Path(ep) => ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        _ => String::new(),
    }
}

fn expr_is_default_or_const(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Return(r) => r.expr.as_deref().is_some_and(expr_is_default_or_const),
        Expr::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "None"),
        Expr::Macro(m) => m.mac.path.is_ident("vec") && m.mac.tokens.is_empty(),
        Expr::Call(c) => {
            let callee = match &*c.func {
                Expr::Path(p) => p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
                _ => String::new(),
            };
            DEFAULT_CTORS.split(' ').any(|x| x == callee)
                || (callee == "Ok"
                    && c.args.len() == 1
                    && c.args.first().is_some_and(expr_is_default_or_const))
        }
        _ => false,
    }
}
