use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, FnArg, GenericArgument, ImplItem, Item, Lit, Pat, PathArguments,
    ReturnType, Signature, Type, Visibility,
};

use super::fn_mutation::{
    attrs_have_non_test_cfg, extract_fn_mut_profile, filter_cfg_sibling_unused_params, unwrap_expr,
    unwrap_type_refs,
};
use super::module_facts::{collect_block_idents, item_is_test_boundary, walk_use_tree};
use super::normalize::{attrs_have_cfg_test, is_test_fn_attr};
use super::summary::{
    CharBoundaryFnFact, DIRECT_FS_WRITE_FNS, DirectCallFact, FnEffectsFact, FsWriteCallFact,
    LocalAstSummary, ProdFnFact, ReturnTypeKind, SelfReceiverKind, UnusedParamFact,
};

#[derive(Default)]
struct FsImportAliases {
    fs_mod_aliases: BTreeSet<String>,
    direct_fs_fns: BTreeMap<String, String>,
    file_imported: bool,
    open_options_imported: bool,
}

pub(super) fn extract_fn_facts(ast: &syn::File, summary: &mut LocalAstSummary) {
    if attrs_have_cfg_test(&ast.attrs) {
        return;
    }
    let mut aliases = FsImportAliases::default();
    collect_fs_imports(&ast.items, &mut aliases);
    collect_prod_fn_items(
        &ast.items,
        false,
        &[],
        &aliases,
        &mut summary.prod_fns,
        &mut summary.char_boundary_fns,
    );
    filter_cfg_sibling_unused_params(&mut summary.prod_fns);
}

fn collect_fs_imports(items: &[Item], aliases: &mut FsImportAliases) {
    for item in items {
        if let Item::Mod(m) = item
            && !attrs_have_cfg_test(&m.attrs)
            && let Some((_, inner)) = &m.content
        {
            collect_fs_imports(inner, aliases);
        } else if let Item::Use(u) = item
            && !attrs_have_cfg_test(&u.attrs)
        {
            let mut leaves = Vec::new();
            walk_use_tree(&u.tree, &[], u.use_token.span.start().line, &mut leaves);
            for leaf in leaves
                .into_iter()
                .filter(|l| !l.is_glob && l.alias.as_deref() != Some("_"))
            {
                let refs: Vec<&str> = leaf.segments.iter().map(String::as_str).collect();
                let alias = leaf.alias.as_deref();
                match refs.as_slice() {
                    ["std", "fs"] | ["std", "fs", "self"] => {
                        aliases
                            .fs_mod_aliases
                            .insert(alias.unwrap_or("fs").to_owned());
                    }
                    ["std", "fs", name] if DIRECT_FS_WRITE_FNS.contains(name) => {
                        aliases
                            .direct_fs_fns
                            .insert(alias.unwrap_or(name).to_owned(), (*name).to_owned());
                    }
                    ["std", "fs", "File"] if alias.is_none() => aliases.file_imported = true,
                    ["std", "fs", "OpenOptions"] if alias.is_none() => {
                        aliases.open_options_imported = true;
                    }
                    _ => {}
                }
            }
        }
    }
}

fn collect_prod_fn_items(
    items: &[Item],
    in_cfg: bool,
    inline_mod: &[String],
    aliases: &FsImportAliases,
    out: &mut Vec<ProdFnFact>,
    char_boundary_fns: &mut Vec<CharBoundaryFnFact>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let mod_cfg = in_cfg || attrs_have_non_test_cfg(&m.attrs);
                    let mut child_mod = inline_mod.to_vec();
                    child_mod.push(m.ident.to_string());
                    collect_prod_fn_items(
                        inner,
                        mod_cfg,
                        &child_mod,
                        aliases,
                        out,
                        char_boundary_fns,
                    );
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let fn_cfg = in_cfg || attrs_have_non_test_cfg(&f.attrs);
                out.push(analyze_prod_fn(
                    ProdFnNode {
                        impl_ctx: None,
                        inline_mod,
                        vis: &f.vis,
                        sig: &f.sig,
                        block: &f.block,
                        has_cfg_attr: fn_cfg,
                    },
                    aliases,
                    char_boundary_fns,
                ));
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = impl_owner_name(&imp.self_ty);
                let is_trait_impl = imp.trait_.is_some();
                let imp_cfg = in_cfg || attrs_have_non_test_cfg(&imp.attrs);
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let fn_cfg = imp_cfg || attrs_have_non_test_cfg(&f.attrs);
                        out.push(analyze_prod_fn(
                            ProdFnNode {
                                impl_ctx: Some((owner.clone(), is_trait_impl)),
                                inline_mod,
                                vis: &f.vis,
                                sig: &f.sig,
                                block: &f.block,
                                has_cfg_attr: fn_cfg,
                            },
                            aliases,
                            char_boundary_fns,
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}

struct ProdFnNode<'a> {
    impl_ctx: Option<(String, bool)>,
    inline_mod: &'a [String],
    vis: &'a Visibility,
    sig: &'a Signature,
    block: &'a Block,
    has_cfg_attr: bool,
}

fn analyze_prod_fn(
    node: ProdFnNode<'_>,
    aliases: &FsImportAliases,
    char_boundary_fns: &mut Vec<CharBoundaryFnFact>,
) -> ProdFnFact {
    let ProdFnNode {
        impl_ctx,
        inline_mod,
        vis,
        sig,
        block,
        has_cfg_attr,
    } = node;
    let (owner_type, is_trait_impl) = impl_ctx.map_or((None, false), |(o, t)| (Some(o), t));
    let is_pub = matches!(vis, Visibility::Public(_));
    let mut params = Vec::new();
    let mut underscore_cands = Vec::new();
    for arg in &sig.inputs {
        let FnArg::Typed(pt) = arg else { continue };
        match &*pt.pat {
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                if !is_pub && !is_trait_impl && name.starts_with('_') && name.len() > 1 {
                    underscore_cands.push((name.clone(), pi.ident.span().start().line));
                }
                params.push(name);
            }
            _ => params.push(String::new()),
        }
    }
    let unused_underscore_params = if underscore_cands.is_empty() {
        Vec::new()
    } else {
        let used = collect_block_idents(block);
        underscore_cands
            .into_iter()
            .filter(|(n, _)| !used.contains(n))
            .map(|(name, line)| UnusedParamFact { name, line })
            .collect()
    };

    let mut visitor = FnBodyVisitor {
        owner_scope: if owner_type.is_some() {
            FnOwnerScope::Method
        } else {
            FnOwnerScope::Free
        },
        aliases,
        cond_depth: 0,
        open_options_vars: BTreeSet::new(),
        direct_calls: Vec::new(),
        direct_fs_writes: Vec::new(),
        calls_borrow_mut: false,
    };
    visitor.visit_block(block);
    if let Some(str_param_idx) =
        super::char_boundary_flow::extract_char_boundary_param_idx(sig, block)
    {
        char_boundary_fns.push(CharBoundaryFnFact {
            inline_mod: inline_mod.to_vec(),
            owner_type: owner_type.clone(),
            name: sig.ident.to_string(),
            str_param_idx,
        });
    }

    let (return_kind, returns_result) = match &sig.output {
        ReturnType::Type(_, ty) => (classify_inner_type(ty, 0), is_result_return_type(ty)),
        ReturnType::Default => (ReturnTypeKind::Other, false),
    };
    let self_receiver = match sig.receiver() {
        Some(r) if r.reference.is_some() && r.mutability.is_none() => SelfReceiverKind::Ref,
        Some(_) => SelfReceiverKind::Other,
        None => SelfReceiverKind::None,
    };

    let mut_profile = extract_fn_mut_profile(sig, block, has_cfg_attr);
    let effects = FnEffectsFact {
        returns_result,
        calls_borrow_mut: visitor.calls_borrow_mut,
        self_receiver,
    };
    ProdFnFact {
        name: sig.ident.to_string(),
        owner_type,
        line: sig.ident.span().start().line,
        is_pub,
        is_trait_impl,
        params,
        direct_calls: visitor.direct_calls,
        direct_fs_writes: visitor.direct_fs_writes,
        return_kind,
        unused_underscore_params,
        mut_profile,
        effects,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnOwnerScope {
    Free,
    Method,
}

struct FnBodyVisitor<'a> {
    owner_scope: FnOwnerScope,
    aliases: &'a FsImportAliases,
    cond_depth: usize,
    open_options_vars: BTreeSet<String>,
    direct_calls: Vec<DirectCallFact>,
    direct_fs_writes: Vec<FsWriteCallFact>,
    calls_borrow_mut: bool,
}

fn with_cond<F: FnOnce(&mut FnBodyVisitor<'_>)>(vis: &mut FnBodyVisitor<'_>, f: F) {
    vis.cond_depth += 1;
    f(vis);
    vis.cond_depth -= 1;
}

fn record_call(vis: &mut FnBodyVisitor<'_>, node: &syn::ExprCall) {
    if let Expr::Path(ep) = &*node.func {
        let segments = path_segments(&ep.path);
        let line = ep.path.span().start().line;
        if let Some(target) = detect_fs_path_call(&segments, vis.aliases) {
            vis.direct_fs_writes.push(FsWriteCallFact { target, line });
        }
        if !segments.is_empty() {
            let args = node.args.iter().map(normalize_call_arg).collect();
            vis.direct_calls.push(DirectCallFact {
                segments,
                is_self_method: false,
                unconditional: vis.cond_depth == 0,
                line,
                args,
            });
        }
    }
}

fn record_method_call(vis: &mut FnBodyVisitor<'_>, node: &syn::ExprMethodCall) {
    let method = node.method.to_string();
    let line = node.method.span().start().line;
    if matches!(method.as_str(), "borrow_mut" | "try_borrow_mut") {
        vis.calls_borrow_mut = true;
    }
    if vis.owner_scope == FnOwnerScope::Method
        && matches!(unwrap_expr(&node.receiver), Expr::Path(p) if p.path.is_ident("self"))
    {
        let args = node.args.iter().map(normalize_call_arg).collect();
        vis.direct_calls.push(DirectCallFact {
            segments: vec![method.clone()],
            is_self_method: true,
            unconditional: vis.cond_depth == 0,
            line,
            args,
        });
    }
    let is_open_opt = matches!(
        method.as_str(),
        "write" | "create" | "create_new" | "append" | "truncate"
    ) && (expr_has_open_options_new(&node.receiver, vis.aliases)
        || receiver_ident(&node.receiver).is_some_and(|v| vis.open_options_vars.contains(&v)));
    if is_open_opt {
        vis.direct_fs_writes.push(FsWriteCallFact {
            target: format!("OpenOptions::{method}"),
            line,
        });
    }
}

impl<'ast> Visit<'ast> for FnBodyVisitor<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        if !item_is_test_boundary(node) {
            visit::visit_item(self, node);
        }
    }

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init
            && let Pat::Ident(pi) = &node.pat
            && expr_has_open_options_new(&init.expr, self.aliases)
        {
            self.open_options_vars.insert(pi.ident.to_string());
        }
        visit::visit_local(self, node);
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Call(call) => {
                record_call(self, call);
                visit::visit_expr_call(self, call);
            }
            Expr::MethodCall(mc) => {
                record_method_call(self, mc);
                visit::visit_expr_method_call(self, mc);
            }
            Expr::If(e) => {
                self.visit_expr(&e.cond);
                with_cond(self, |s| {
                    s.visit_block(&e.then_branch);
                    if let Some((_, el)) = &e.else_branch {
                        s.visit_expr(el);
                    }
                });
            }
            Expr::Match(m) => {
                self.visit_expr(&m.expr);
                with_cond(self, |s| m.arms.iter().for_each(|a| s.visit_arm(a)));
            }
            Expr::ForLoop(fl) => {
                self.visit_pat(&fl.pat);
                self.visit_expr(&fl.expr);
                with_cond(self, |s| s.visit_block(&fl.body));
            }
            Expr::While(w) => {
                self.visit_expr(&w.cond);
                with_cond(self, |s| s.visit_block(&w.body));
            }
            Expr::Binary(b) if matches!(b.op, BinOp::And(_) | BinOp::Or(_)) => {
                self.visit_expr(&b.left);
                with_cond(self, |s| s.visit_expr(&b.right));
            }
            Expr::Loop(_) | Expr::Closure(_) | Expr::Async(_) | Expr::TryBlock(_) => {
                with_cond(self, |s| visit::visit_expr(s, node));
            }
            _ => visit::visit_expr(self, node),
        }
    }
}

fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

fn strip_fs_prefix<'a>(refs: &'a [&'a str], aliases: &FsImportAliases) -> Option<&'a [&'a str]> {
    match refs {
        ["std", "fs", rest @ ..] => Some(rest),
        [alias, rest @ ..] if aliases.fs_mod_aliases.contains(*alias) => Some(rest),
        _ => None,
    }
}

fn detect_fs_path_call(segs: &[String], aliases: &FsImportAliases) -> Option<String> {
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if let Some(tail) = strip_fs_prefix(&refs, aliases) {
        return match tail {
            [f] if DIRECT_FS_WRITE_FNS.contains(f) => Some(format!("std::fs::{f}")),
            ["File", m @ ("create" | "create_new")] => Some(format!("File::{m}")),
            ["OpenOptions", "write"] => Some("OpenOptions::write".to_owned()),
            _ => None,
        };
    }
    match refs.as_slice() {
        [f] => aliases
            .direct_fs_fns
            .get(*f)
            .map(|c| format!("std::fs::{c}")),
        ["File", m @ ("create" | "create_new")] if aliases.file_imported => {
            Some(format!("File::{m}"))
        }
        ["OpenOptions", "write"] if aliases.open_options_imported => {
            Some("OpenOptions::write".to_owned())
        }
        _ => None,
    }
}

fn expr_has_open_options_new(expr: &Expr, aliases: &FsImportAliases) -> bool {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => expr_has_open_options_new(&mc.receiver, aliases),
        Expr::Call(call) => matches!(&*call.func, Expr::Path(ep) if {
            let segs = path_segments(&ep.path);
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            strip_fs_prefix(&refs, aliases) == Some(&["OpenOptions", "new"])
                || (refs.as_slice() == ["OpenOptions", "new"] && aliases.open_options_imported)
        }),
        _ => false,
    }
}

fn receiver_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

fn normalize_call_arg(expr: &Expr) -> String {
    match unwrap_expr(expr) {
        Expr::Path(ep) => path_segments(&ep.path).join("::"),
        Expr::Field(ef) => match (receiver_ident(&ef.base), &ef.member) {
            (Some(b), syn::Member::Named(m)) => format!("{b}.{m}"),
            _ => "<complex>".to_owned(),
        },
        Expr::Lit(lit) => match &lit.lit {
            Lit::Str(s) => format!("#str:{}", s.value()),
            Lit::Int(i) => format!("#int:{i}"),
            Lit::Bool(b) => format!("#bool:{}", b.value),
            _ => "#lit".to_owned(),
        },
        _ => "<complex>".to_owned(),
    }
}

fn impl_owner_name(ty: &Type) -> String {
    match unwrap_type_refs(ty) {
        Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map_or_else(|| "Unknown".to_owned(), |s| s.ident.to_string()),
        _ => "Anonymous".to_owned(),
    }
}

fn classify_inner_type(ty: &Type, depth: usize) -> ReturnTypeKind {
    if depth > 8 {
        return ReturnTypeKind::Other;
    }
    let Type::Path(tp) = unwrap_type_refs(ty) else {
        return ReturnTypeKind::Other;
    };
    let Some(last) = tp.path.segments.last() else {
        return ReturnTypeKind::Other;
    };
    match last.ident.to_string().as_str() {
        "Vec" => ReturnTypeKind::Vec,
        "String" => ReturnTypeKind::String,
        "Result" | "Option" | "Box" | "Arc" | "Rc" => match &last.arguments {
            PathArguments::AngleBracketed(ab) => {
                ab.args.first().map_or(ReturnTypeKind::Other, |a| match a {
                    GenericArgument::Type(inner) => classify_inner_type(inner, depth + 1),
                    _ => ReturnTypeKind::Other,
                })
            }
            _ => ReturnTypeKind::Other,
        },
        _ => ReturnTypeKind::Other,
    }
}

fn is_result_return_type(ty: &Type) -> bool {
    matches!(unwrap_type_refs(ty), Type::Path(tp) if tp.path.segments.last().is_some_and(|s| matches!(s.ident.to_string().as_str(), "Result" | "IoResult")))
}
