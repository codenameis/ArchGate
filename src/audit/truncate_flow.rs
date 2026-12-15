use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{Expr, Stmt};

const COLLECTION_MUT_METHODS: &[&str] = &[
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
    "dedup_by",
    "dedup_by_key",
    "reverse",
    "resize",
    "resize_with",
    "reserve",
    "shrink_to_fit",
    "truncate",
    "splice",
    "split_off",
    "as_mut_slice",
    "iter_mut",
    "get_mut",
    "first_mut",
    "last_mut",
];

pub(super) fn collect_non_mut_read_vars(expr: &Expr, out: &mut BTreeSet<String>) {
    struct ReadVarVisitor<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for ReadVarVisitor<'_> {
        fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
            if node.mutability.is_none() {
                visit::visit_expr_reference(self, node);
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if COLLECTION_MUT_METHODS.contains(&node.method.to_string().as_str()) {
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                return;
            }
            visit::visit_expr_method_call(self, node);
        }
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(id) = node.path.get_ident() {
                self.0.insert(id.to_string());
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let Some(key) = field_key(node) {
                self.0.insert(key);
            }
            visit::visit_expr_field(self, node);
        }
    }
    ReadVarVisitor(out).visit_expr(expr);
}

pub(super) fn var_in_later_branch_cond(var: &str, after_blocks: &[&[Stmt]]) -> bool {
    struct CondVarVisitor<'a> {
        target: &'a str,
        in_cond: bool,
        found: bool,
    }
    impl CondVarVisitor<'_> {
        fn visit_cond(&mut self, expr: &Expr) {
            let prev = self.in_cond;
            self.in_cond = true;
            self.visit_expr(expr);
            self.in_cond = prev;
        }
    }
    impl<'ast> Visit<'ast> for CondVarVisitor<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if self.in_cond && node.path.is_ident(self.target) {
                self.found = true;
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if self.in_cond && field_key(node).as_deref() == Some(self.target) {
                self.found = true;
            }
            visit::visit_expr_field(self, node);
        }
        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            self.visit_cond(&node.cond);
            visit::visit_expr_if(self, node);
        }
        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            self.visit_cond(&node.cond);
            visit::visit_expr_while(self, node);
        }
        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            self.visit_cond(&node.expr);
            visit::visit_expr_match(self, node);
        }
    }
    let mut visitor = CondVarVisitor {
        target: var,
        in_cond: false,
        found: false,
    };
    after_blocks.iter().flat_map(|b| b.iter()).any(|stmt| {
        visitor.visit_stmt(stmt);
        visitor.found
    })
}

fn field_key(ef: &syn::ExprField) -> Option<String> {
    let syn::Member::Named(id) = &ef.member else {
        return None;
    };
    let Expr::Path(p) = unwrap_expr(&ef.base) else {
        return None;
    };
    p.path.get_ident().map(|base| format!("{base}.{id}"))
}

pub(super) fn receiver_key(raw: &Expr) -> Option<String> {
    match unwrap_expr(raw) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Field(ef) => field_key(ef),
        _ => None,
    }
}

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}
