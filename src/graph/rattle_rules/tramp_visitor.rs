use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Type};

pub(super) struct ForwardedArg {
    pub(super) param: String,
    pub(super) callee: String,
    pub(super) arg_idx: usize,
    pub(super) is_method_call: bool,
    pub(super) is_self_receiver: bool,
    pub(super) line: usize,
}

pub(super) fn is_exempt_tramp_param_type(ty: &Type) -> bool {
    if let Type::Reference(r) = ty {
        if r.mutability.is_some() && is_output_sink_type(&r.elem) {
            return true;
        }
        return is_exempt_tramp_param_type(&r.elem);
    }
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
    {
        let name = seg.ident.to_string();
        return is_opaque_di_type_name(&name);
    }
    false
}

fn is_output_sink_type(ty: &Type) -> bool {
    if let Type::Path(p) = ty
        && let Some(seg) = p.path.segments.last()
    {
        let name = seg.ident.to_string();
        return matches!(
            name.as_str(),
            "Vec" | "BTreeSet" | "BTreeMap" | "HashSet" | "HashMap" | "String"
        );
    }
    false
}

fn is_opaque_di_type_name(name: &str) -> bool {
    const CONTAINS_TOKENS: [&str; 13] = [
        "Context", "Ctx", "Config", "Cfg", "Paths", "Policy", "Options", "Opts", "Metadata",
        "Graph", "Facts", "Cancel", "Span",
    ];
    CONTAINS_TOKENS.iter().any(|tok| name.contains(tok))
        || name.ends_with("Path")
        || name.ends_with("Input")
        || name.ends_with("Lookup")
}

pub(super) struct BodyUsageVisitor {
    pub(super) params: BTreeSet<String>,
    pub(super) consumed_params: BTreeSet<String>,
    pub(super) forwarded: Vec<ForwardedArg>,
    pub(super) seen_calls: Vec<String>,
}

impl BodyUsageVisitor {
    fn mark_consumed_expr(&mut self, expr: &Expr) {
        if let Expr::Reference(r) = expr {
            self.mark_consumed_expr(&r.expr);
            return;
        }
        if let Expr::Path(ep) = expr
            && ep.path.segments.len() == 1
            && let Some(seg) = ep.path.segments.first()
        {
            let name = seg.ident.to_string();
            if self.params.contains(&name) {
                self.consumed_params.insert(name);
            }
        }
    }

    fn direct_param_ident(&self, expr: &Expr) -> Option<String> {
        let inner = match expr {
            Expr::Reference(r) => &*r.expr,
            other => other,
        };
        if let Expr::Path(ep) = inner
            && ep.path.segments.len() == 1
            && let Some(seg) = ep.path.segments.first()
        {
            let name = seg.ident.to_string();
            if self.params.contains(&name) {
                return Some(name);
            }
        }
        None
    }
}

fn is_self_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Reference(r) => is_self_expr(&r.expr),
        Expr::Paren(p) => is_self_expr(&p.expr),
        Expr::Group(g) => is_self_expr(&g.expr),
        Expr::Path(ep) => ep.path.is_ident("self"),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for BodyUsageVisitor {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let callee_name = match &*node.func {
            Expr::Path(ep) => ep.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        };
        if let Some(callee) = callee_name {
            self.seen_calls.push(callee.clone());
            let line = node.func.span().start().line;
            for (idx, arg) in node.args.iter().enumerate() {
                if let Some(param) = self.direct_param_ident(arg) {
                    self.forwarded.push(ForwardedArg {
                        param,
                        callee: callee.clone(),
                        arg_idx: idx,
                        is_method_call: false,
                        is_self_receiver: false,
                        line,
                    });
                } else {
                    self.visit_expr(arg);
                }
            }
            return;
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
        self.mark_consumed_expr(&node.base);
        visit::visit_expr_field(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        self.seen_calls.push(method.clone());
        self.mark_consumed_expr(&node.receiver);
        let is_self_receiver = is_self_expr(&node.receiver);
        let line = node.method.span().start().line;
        for (idx, arg) in node.args.iter().enumerate() {
            if let Some(param) = self.direct_param_ident(arg) {
                self.forwarded.push(ForwardedArg {
                    param,
                    callee: method.clone(),
                    arg_idx: idx,
                    is_method_call: true,
                    is_self_receiver,
                    line,
                });
            } else {
                self.visit_expr(arg);
            }
        }
        self.visit_expr(&node.receiver);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        for field in &node.fields {
            self.mark_consumed_expr(&field.expr);
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.mark_consumed_expr(&node.left);
        self.mark_consumed_expr(&node.right);
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast syn::ExprIndex) {
        self.mark_consumed_expr(&node.expr);
        self.mark_consumed_expr(&node.index);
        visit::visit_expr_index(self, node);
    }

    fn visit_expr_closure(&mut self, node: &'ast syn::ExprClosure) {
        struct CaptureScan<'a> {
            params: &'a BTreeSet<String>,
            consumed: &'a mut BTreeSet<String>,
        }
        impl<'a> Visit<'a> for CaptureScan<'_> {
            fn visit_expr_path(&mut self, node: &'a syn::ExprPath) {
                if node.path.segments.len() == 1
                    && let Some(seg) = node.path.segments.first()
                {
                    let name = seg.ident.to_string();
                    if self.params.contains(&name) {
                        self.consumed.insert(name);
                    }
                }
            }
        }
        CaptureScan {
            params: &self.params,
            consumed: &mut self.consumed_params,
        }
        .visit_expr(&node.body);
        visit::visit_expr_closure(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        self.mark_consumed_expr(&node.left);
        self.mark_consumed_expr(&node.right);
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.mark_consumed_expr(&node.cond);
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        self.mark_consumed_expr(&node.expr);
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if let Some(expr) = &node.expr {
            self.mark_consumed_expr(expr);
        }
        visit::visit_expr_return(self, node);
    }
}
