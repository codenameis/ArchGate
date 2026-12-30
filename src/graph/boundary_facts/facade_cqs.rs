use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, FnArg, ImplItem, Item, Signature, Stmt, Visibility};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::super::summary::{AccessorFacadeFact, MutQueryFact};
use super::short_type_name;

const FACADE_MIN_ACCESSORS: usize = 12;

const TRIVIAL_FIELD_METHODS: [&str; 12] = [
    "clone",
    "as_ref",
    "as_mut",
    "as_deref",
    "as_deref_mut",
    "take",
    "is_some",
    "is_none",
    "is_empty",
    "len",
    "copied",
    "cloned",
];

const MUTATING_METHOD_PREFIXES: [&str; 32] = [
    "set_",
    "clear_",
    "reset_",
    "push",
    "pop",
    "insert",
    "remove",
    "take",
    "swap",
    "replace",
    "drain",
    "retain",
    "extend",
    "append",
    "sort",
    "dedup",
    "truncate",
    "split_off",
    "borrow_mut",
    "lock",
    "write",
    "send",
    "try_send",
    "notify",
    "flush",
    "mark_",
    "record_",
    "update_",
    "apply_",
    "close_",
    "dispose",
    "cancel",
];

const MUTATING_EXTRA_PREFIXES: [&str; 6] =
    ["abort", "drop", "ensure_", "init_", "recompute_", "sync_"];

#[derive(Default)]
struct FacadeTally {
    trivial_accessors: usize,
    total_methods: usize,
    first_line: usize,
}

pub(super) fn collect_facade_and_mut_queries(
    items: &[Item],
    facades: &mut Vec<AccessorFacadeFact>,
    mut_queries: &mut Vec<MutQueryFact>,
) {
    let mut tallies: BTreeMap<String, FacadeTally> = BTreeMap::new();
    walk_items(items, &mut tallies, mut_queries);
    for (struct_name, tally) in tallies {
        if tally.trivial_accessors >= FACADE_MIN_ACCESSORS
            && tally.trivial_accessors.saturating_mul(2) >= tally.total_methods
        {
            facades.push(AccessorFacadeFact {
                struct_name,
                trivial_accessor_count: tally.trivial_accessors,
                total_inherent_methods: tally.total_methods,
                line: tally.first_line.max(1),
            });
        }
    }
}

fn walk_items(
    items: &[Item],
    tallies: &mut BTreeMap<String, FacadeTally>,
    mut_queries: &mut Vec<MutQueryFact>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_items(inner, tallies, mut_queries);
                }
            }
            Item::Impl(imp) if imp.trait_.is_none() && !attrs_have_cfg_test(&imp.attrs) => {
                let owner = short_type_name(&imp.self_ty);
                let impl_line = imp.span().start().line.max(1);
                for ii in &imp.items {
                    let ImplItem::Fn(m) = ii else {
                        continue;
                    };
                    if attrs_have_cfg_test(&m.attrs) || m.attrs.iter().any(is_test_fn_attr) {
                        continue;
                    }
                    if is_non_private(&m.vis) {
                        let tally = tallies.entry(owner.clone()).or_insert(FacadeTally {
                            trivial_accessors: 0,
                            total_methods: 0,
                            first_line: impl_line,
                        });
                        tally.total_methods += 1;
                        if is_trivial_field_accessor(&m.sig, &m.block) {
                            tally.trivial_accessors += 1;
                        }
                    }
                    if is_mut_self_query_candidate(&m.sig) && !block_has_mutation(&m.block) {
                        mut_queries.push(MutQueryFact {
                            owner_type: owner.clone(),
                            fn_name: m.sig.ident.to_string(),
                            line: m.sig.span().start().line.max(1),
                        });
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_non_private(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_) | Visibility::Restricted(_))
}

fn is_trivial_field_accessor(sig: &Signature, block: &Block) -> bool {
    if sig.inputs.len() > 2 || block.stmts.len() != 1 {
        return false;
    }
    let Some(FnArg::Receiver(_)) = sig.inputs.first() else {
        return false;
    };
    let Some(Stmt::Expr(expr, _)) = block.stmts.first() else {
        return false;
    };
    is_trivial_accessor_expr(unwrap_expr(expr))
}

fn is_trivial_accessor_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Return(ret) => ret
            .expr
            .as_deref()
            .is_some_and(|e| is_trivial_accessor_expr(unwrap_expr(e))),
        Expr::Assign(assign) => is_direct_self_field(unwrap_expr(&assign.left)),
        Expr::Reference(r) => is_direct_self_field(unwrap_expr(&r.expr)),
        Expr::Field(_) => is_direct_self_field(expr),
        Expr::MethodCall(mc) => {
            let name = mc.method.to_string();
            TRIVIAL_FIELD_METHODS.contains(&name.as_str())
                && is_direct_self_field(unwrap_expr(&mc.receiver))
        }
        Expr::Call(call) => is_arc_clone_of_self_field(call),
        _ => false,
    }
}

fn is_arc_clone_of_self_field(call: &syn::ExprCall) -> bool {
    if call.args.len() != 1 {
        return false;
    }
    let Expr::Path(ep) = unwrap_expr(&call.func) else {
        return false;
    };
    let segs: Vec<String> = ep
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let is_clone_call = matches!(
        segs.as_slice(),
        [a, b] if (a == "Arc" || a == "Rc") && b == "clone"
    ) || matches!(
        segs.as_slice(),
        [s, t, a, b] if (s == "std" || s == "alloc") && (t == "sync" || t == "rc") && (a == "Arc" || a == "Rc") && b == "clone"
    );
    if !is_clone_call {
        return false;
    }
    matches!(
        call.args.first().map(unwrap_expr),
        Some(Expr::Reference(r)) if is_direct_self_field(unwrap_expr(&r.expr))
    )
}

fn is_direct_self_field(expr: &Expr) -> bool {
    let Expr::Field(ef) = expr else {
        return false;
    };
    matches!(
        unwrap_expr(&ef.base),
        Expr::Path(ep) if ep.path.is_ident("self")
    )
}

fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(g) => expr = &g.expr,
            Expr::Paren(p) => expr = &p.expr,
            _ => return expr,
        }
    }
}

fn is_mut_self_query_candidate(sig: &Signature) -> bool {
    let Some(FnArg::Receiver(r)) = sig.inputs.first() else {
        return false;
    };
    if r.reference.is_none() || r.mutability.is_none() {
        return false;
    }
    let name = sig.ident.to_string();
    name.starts_with("is_")
        || name.starts_with("has_")
        || name.contains("_is_")
        || name.contains("_has_")
}

fn block_has_mutation(block: &Block) -> bool {
    let mut visitor = MutCheckVisitor { mutated: false };
    visitor.visit_block(block);
    visitor.mutated
}

struct MutCheckVisitor {
    mutated: bool,
}

impl MutCheckVisitor {
    fn is_mutating_method(name: &str) -> bool {
        name.ends_with("_mut")
            || MUTATING_METHOD_PREFIXES.iter().any(|p| name.starts_with(p))
            || MUTATING_EXTRA_PREFIXES.iter().any(|p| name.starts_with(p))
    }
}

impl<'ast> Visit<'ast> for MutCheckVisitor {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_assign(&mut self, _: &'ast syn::ExprAssign) {
        self.mutated = true;
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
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
        ) {
            self.mutated = true;
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
        if node.mutability.is_some() {
            self.mutated = true;
            return;
        }
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if Self::is_mutating_method(&name) {
            self.mutated = true;
            return;
        }
        visit::visit_expr_method_call(self, node);
    }
}
