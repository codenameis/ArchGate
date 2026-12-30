use std::collections::{BTreeMap, BTreeSet};

use syn::{Attribute, Block, Expr, FnArg, ImplItemFn, Pat, ReturnType, Stmt, Type, Visibility};

use super::super::ast_scope::{CfgModIndex, TypeKey, has_any_cfg_attr};
use crate::audit::match_cqs_signals::push_sig;
use crate::audit::mod_index::ModKey;
use crate::audit::signals::SignalFinding;

enum HollowKind {
    Const,
    ParamWrap,
}

pub(super) struct HollowMethodHit {
    file: String,
    line: usize,
    in_scope: bool,
    mod_key: ModKey,
    pub(super) owner_key: Option<TypeKey>,
    fallback_owner: String,
    method: String,
    kind: HollowKind,
    is_mut_self: bool,
}

#[derive(Clone, Copy)]
pub(super) struct HollowScanSite<'a> {
    pub(super) mod_key: &'a ModKey,
    pub(super) rel_path: &'a str,
    pub(super) in_scope: bool,
}

pub(super) struct HollowResolveCtx<'a> {
    pub(super) cfg_mods: &'a CfgModIndex,
    pub(super) type_counts: &'a BTreeMap<(TypeKey, String), usize>,
}

pub(super) fn detect_hollow_method(
    owner: &str,
    owner_key: Option<TypeKey>,
    f: &ImplItemFn,
    site: HollowScanSite<'_>,
) -> Option<HollowMethodHit> {
    if owner.is_empty()
        || matches!(f.vis, Visibility::Public(_))
        || f.sig.constness.is_some()
        || f.sig.asyncness.is_some()
        || has_any_cfg_attr(&f.attrs)
    {
        return None;
    }
    let rec = f.sig.receiver()?;
    rec.reference.as_ref()?;
    let ReturnType::Type(_, ret_ty) = &f.sig.output else {
        return None;
    };
    if matches!(ret_ty.as_ref(), Type::Tuple(t) if t.elems.is_empty()) {
        return None;
    }
    let expr = single_body_expr(&f.block)?;
    if expr_mentions_self(expr) {
        return None;
    }
    let params: BTreeSet<String> = f
        .sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt) => match pt.pat.as_ref() {
                Pat::Ident(pi) => {
                    let name = pi.ident.to_string();
                    (!name.starts_with('_')).then_some(name)
                }
                _ => None,
            },
            FnArg::Receiver(_) => None,
        })
        .collect();
    let is_const = classify_hollow_expr(expr, None, false);
    if !is_const && (params.is_empty() || !classify_hollow_expr(expr, Some(&params), false)) {
        return None;
    }
    Some(HollowMethodHit {
        file: site.rel_path.to_owned(),
        line: f.sig.ident.span().start().line,
        in_scope: site.in_scope,
        mod_key: site.mod_key.clone(),
        owner_key,
        fallback_owner: owner.to_owned(),
        method: f.sig.ident.to_string(),
        kind: if is_const {
            HollowKind::Const
        } else {
            HollowKind::ParamWrap
        },
        is_mut_self: rec.mutability.is_some(),
    })
}

pub(super) fn emit_hollow_methods(
    hits: &[HollowMethodHit],
    ctx: &HollowResolveCtx<'_>,
    findings: &mut Vec<SignalFinding>,
) {
    for hit in hits {
        if !hit.in_scope || ctx.cfg_mods.is_mod_cfg_gated(&hit.mod_key) {
            continue;
        }
        if let Some(owner_key) = &hit.owner_key
            && ctx.cfg_mods.is_mod_cfg_gated(&owner_key.0)
        {
            continue;
        }
        if let Some(owner_key) = &hit.owner_key
            && ctx
                .type_counts
                .get(&(owner_key.clone(), hit.method.clone()))
                .copied()
                .unwrap_or(0)
                > 1
        {
            continue;
        }
        let owner_label = hit
            .owner_key
            .as_ref()
            .map_or(hit.fallback_owner.as_str(), |(_, name)| name.as_str());
        let recv = if hit.is_mut_self {
            "&mut self"
        } else {
            "&self"
        };
        let reason = match hit.kind {
            HollowKind::Const => format!("returns a hardcoded constant while ignoring `{recv}`"),
            HollowKind::ParamWrap => {
                format!("trivially wraps input arguments while ignoring `{recv}`")
            }
        };
        push_sig(
            findings,
            "SIG-HOLLOW-METHOD-001",
            &hit.file,
            hit.line,
            format!("{owner_label}::{}", hit.method),
            format!(
                "hollow internal method `{owner_label}::{}` {reason}; inline or remove the leftover shell",
                hit.method
            ),
        );
    }
}

pub(super) fn has_cfg(attrs: &[Attribute]) -> bool {
    has_any_cfg_attr(attrs)
}

fn single_body_expr(block: &Block) -> Option<&Expr> {
    match block.stmts.as_slice() {
        [Stmt::Expr(expr, None)] => Some(expr),
        [Stmt::Expr(Expr::Return(ret), _)] => ret.expr.as_deref(),
        _ => None,
    }
}

fn expr_mentions_self(expr: &Expr) -> bool {
    struct SelfScan(bool);
    impl<'ast> syn::visit::Visit<'ast> for SelfScan {
        fn visit_ident(&mut self, id: &'ast proc_macro2::Ident) {
            if id == "self" {
                self.0 = true;
            }
        }
    }
    let mut scan = SelfScan(false);
    syn::visit::visit_expr(&mut scan, expr);
    scan.0
}

fn is_none_path(path: &syn::Path) -> bool {
    path.is_ident("None")
        || (path.segments.len() == 2
            && path.segments.first().is_some_and(|s| s.ident == "Option")
            && path.segments.last().is_some_and(|s| s.ident == "None"))
}

fn classify_hollow_expr(expr: &Expr, params: Option<&BTreeSet<String>>, allow_unit: bool) -> bool {
    fn walk(
        expr: &Expr,
        params: Option<&BTreeSet<String>>,
        allow_unit: bool,
        saw_param: &mut bool,
    ) -> bool {
        match expr {
            Expr::Lit(_) => true,
            Expr::Unary(u) => {
                matches!(u.op, syn::UnOp::Neg(_)) && matches!(u.expr.as_ref(), Expr::Lit(_))
            }
            Expr::Path(p) => {
                if is_none_path(&p.path) {
                    return true;
                }
                if let Some(ps) = params
                    && let Some(id) = p.path.get_ident()
                    && ps.contains(&id.to_string())
                {
                    *saw_param = true;
                    return true;
                }
                false
            }
            Expr::Tuple(t) => {
                if t.elems.is_empty() {
                    return allow_unit;
                }
                t.elems.iter().all(|e| walk(e, params, false, saw_param))
            }
            Expr::Array(a) => {
                !a.elems.is_empty() && a.elems.iter().all(|e| walk(e, params, false, saw_param))
            }
            Expr::Repeat(r) => {
                walk(&r.expr, params, false, saw_param) && walk(&r.len, params, false, saw_param)
            }
            Expr::Call(c) => {
                matches!(c.func.as_ref(), Expr::Path(p) if p.path.is_ident("Some") || p.path.is_ident("Ok"))
                    && c.args.len() == 1
                    && c.args.iter().all(|e| walk(e, params, true, saw_param))
            }
            Expr::Paren(p) => walk(&p.expr, params, allow_unit, saw_param),
            Expr::Group(g) => walk(&g.expr, params, allow_unit, saw_param),
            _ => false,
        }
    }
    let mut saw_param = false;
    walk(expr, params, allow_unit, &mut saw_param) && (params.is_none() || saw_param)
}
