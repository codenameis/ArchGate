use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Block, Expr, FnArg, Item, Signature, Type, UnOp};

use super::module_facts::item_is_test_boundary;
use super::normalize::attrs_have_cfg_test;
use super::summary::{FnMutProfile, MutationEventFact, ProdFnFact};

const MUT_COLLECTION_METHODS: &[&str] = &[
    "push",
    "pop",
    "insert",
    "remove",
    "swap_remove",
    "extend",
    "extend_from_slice",
    "append",
    "clear",
    "retain",
    "retain_mut",
    "drain",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "dedup",
    "reverse",
    "resize",
    "truncate",
    "push_str",
    "swap",
    "take",
    "set",
];

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

pub(super) fn attrs_have_non_test_cfg(attrs: &[Attribute]) -> bool {
    !attrs_have_cfg_test(attrs) && attrs.iter().any(|attr| attr.path().is_ident("cfg"))
}

pub(super) fn extract_fn_mut_profile(
    sig: &Signature,
    block: &Block,
    has_cfg_attr: bool,
) -> FnMutProfile {
    let has_mut_self = sig.receiver().is_some_and(|r| {
        if r.colon_token.is_some() {
            type_is_mut_ref(&r.ty)
        } else {
            r.reference.is_some() && r.mutability.is_some()
        }
    });
    let mut_param_indices = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt) => Some(&*pt.ty),
            FnArg::Receiver(_) => None,
        })
        .enumerate()
        .filter_map(|(idx, ty)| type_is_mut_ref(ty).then_some(idx))
        .collect();

    let mut visitor = MutEventVisitor { events: Vec::new() };
    visitor.visit_block(block);

    FnMutProfile {
        has_cfg_attr,
        has_mut_self,
        mut_param_indices,
        mut_events: visitor.events,
    }
}

pub(super) fn filter_cfg_sibling_unused_params(fns: &mut [ProdFnFact]) {
    let mut groups: BTreeMap<(Option<String>, String), Vec<usize>> = BTreeMap::new();
    for (idx, f) in fns.iter().enumerate() {
        groups
            .entry((f.owner_type.clone(), f.name.clone()))
            .or_default()
            .push(idx);
    }

    let snapshot: Vec<(Vec<String>, BTreeSet<String>)> = fns
        .iter()
        .map(|f| {
            let unused_set: BTreeSet<String> = f
                .unused_underscore_params
                .iter()
                .map(|u| u.name.clone())
                .collect();
            (f.params.clone(), unused_set)
        })
        .collect();

    for member_indices in groups.into_values() {
        if member_indices.len() < 2 {
            continue;
        }
        for &idx in &member_indices {
            let Some(fact) = fns.get_mut(idx) else {
                continue;
            };
            if !fact.mut_profile.has_cfg_attr || fact.unused_underscore_params.is_empty() {
                continue;
            }
            let own_params = snapshot.get(idx).map_or(&[][..], |(p, _)| p.as_slice());
            fact.unused_underscore_params.retain(|unused| {
                let norm = unused.name.trim_start_matches('_');
                let param_pos = own_params.iter().position(|p| p == &unused.name);
                !member_indices.iter().any(|&sib_idx| {
                    sib_idx != idx
                        && sibling_uses_param(
                            snapshot.get(sib_idx),
                            norm,
                            param_pos,
                            own_params.len(),
                        )
                })
            });
        }
    }
}

fn sibling_uses_param(
    sib: Option<&(Vec<String>, BTreeSet<String>)>,
    norm_name: &str,
    param_pos: Option<usize>,
    own_arity: usize,
) -> bool {
    let Some((sib_params, sib_unused)) = sib else {
        return false;
    };
    let used_by_name = sib_params.iter().any(|sp| {
        !sp.is_empty() && !sib_unused.contains(sp) && sp.trim_start_matches('_') == norm_name
    });
    if used_by_name {
        return true;
    }
    sib_params.len() == own_arity
        && param_pos
            .and_then(|pos| sib_params.get(pos))
            .is_some_and(|sp| !sp.is_empty() && !sib_unused.contains(sp))
}

struct MutEventVisitor {
    events: Vec<MutationEventFact>,
}

impl MutEventVisitor {
    fn record_place(&mut self, expr: &Expr, line: usize) {
        if let Some(target) = extract_mut_target(expr) {
            self.events.push(MutationEventFact { line, target });
        }
    }
}

impl<'ast> Visit<'ast> for MutEventVisitor {
    fn visit_item(&mut self, node: &'ast Item) {
        if !item_is_test_boundary(node) {
            visit::visit_item(self, node);
        }
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.record_place(&node.left, node.eq_token.span.start().line);
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if is_compound_assign_op(&node.op) {
            self.record_place(&node.left, node.left.span().start().line);
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
        if node.mutability.is_some() {
            self.record_place(&node.expr, node.and_token.span.start().line);
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if MUT_COLLECTION_METHODS.contains(&node.method.to_string().as_str()) {
            self.record_place(&node.receiver, node.method.span().start().line);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn extract_mut_target(raw: &Expr) -> Option<String> {
    let mut expr = unwrap_expr(raw);
    loop {
        match expr {
            Expr::Index(ei) => expr = unwrap_expr(&ei.expr),
            Expr::Field(ef) => {
                if let syn::Member::Named(field) = &ef.member
                    && let Expr::Path(base) = unwrap_expr(&ef.base)
                    && let Some(id) = base.path.get_ident()
                {
                    return Some(format!("{id}.{field}"));
                }
                expr = unwrap_expr(&ef.base);
            }
            Expr::Path(ep) => return ep.path.get_ident().map(ToString::to_string),
            _ => return None,
        }
    }
}

pub(super) fn unwrap_type_refs(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Reference(r) => ty = &r.elem,
            _ => return ty,
        }
    }
}

pub(super) fn is_compound_assign_op(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

fn type_is_mut_ref(mut ty: &Type) -> bool {
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Reference(r) => return r.mutability.is_some(),
            _ => return false,
        }
    }
}
