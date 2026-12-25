use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, Lit, Macro, Stmt};

use super::super::fn_mutation::unwrap_expr;
use super::super::summary::{LocalAstSummary, RuleViolation, TestAstLockFact};

const TEST_ASSERT_MACROS: [&str; 8] = [
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "panic",
    "unreachable",
];
const HELPER_PREFIXES: [&str; 4] = ["assert_", "check_", "verify_", "expect_"];
const CFG_TEST_SLICE_METHODS: [&str; 5] =
    ["split_inclusive", "lines", "find", "split", "starts_with"];

pub(super) fn check_vacuous_asserts(name: &str, block: &Block, summary: &mut LocalAstSummary) {
    let mut visitor = VacuousVisitor {
        in_unfailing_if: false,
        unconditional: 0,
        conditional: 0,
        first_if_line: None,
    };
    visitor.visit_block(block);
    if visitor.conditional > 0 && visitor.unconditional == 0 {
        summary.rule_violations.push(RuleViolation {
            rule_id: "FAKE-TEST-009".to_owned(),
            line: visitor
                .first_if_line
                .unwrap_or_else(|| block.span().start().line),
            message: format!(
                "TEST-VACUOUS-ASSERT-002: test `{name}` asserts only inside an `if`/`if let` branch with no failing `else`"
            ),
            subkind: "vacuous_assert".to_owned(),
        });
    }
}

struct VacuousVisitor {
    in_unfailing_if: bool,
    unconditional: usize,
    conditional: usize,
    first_if_line: Option<usize>,
}

impl VacuousVisitor {
    fn record_assert(&mut self) {
        if self.in_unfailing_if {
            self.conditional += 1;
        } else {
            self.unconditional += 1;
        }
    }
}

impl<'ast> Visit<'ast> for VacuousVisitor {
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        self.visit_expr(&node.cond);
        let else_fails = node
            .else_branch
            .as_ref()
            .is_some_and(|(_, el)| expr_always_fails(el));
        let prev = self.in_unfailing_if;
        if else_fails {
            self.visit_block(&node.then_branch);
        } else {
            let line = node.if_token.span.start().line;
            let before = self.conditional;
            self.in_unfailing_if = true;
            self.visit_block(&node.then_branch);
            if self.conditional > before && self.first_if_line.is_none() {
                self.first_if_line = Some(line);
            }
            self.in_unfailing_if = prev;
        }
        if let Some((_, el)) = &node.else_branch {
            self.visit_expr(el);
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        if let Some(last) = node.path.segments.last()
            && TEST_ASSERT_MACROS.contains(&last.ident.to_string().as_str())
        {
            self.record_assert();
        }
        visit::visit_macro(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = unwrap_expr(&node.func)
            && let Some(last) = ep.path.segments.last()
            && HELPER_PREFIXES
                .iter()
                .any(|p| last.ident.to_string().starts_with(p))
        {
            self.record_assert();
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(m.as_str(), "unwrap" | "expect") {
            self.record_assert();
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn expr_always_fails(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Macro(m) => m
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "panic" | "unreachable")),
        Expr::Return(r) => r.expr.as_ref().is_some_and(|inner| {
            matches!(unwrap_expr(inner), Expr::Call(c) if matches!(unwrap_expr(&c.func), Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "Err")))
        }),
        Expr::Block(b) => {
            let mut stmts = b.block.stmts.iter();
            match (stmts.next(), stmts.next()) {
                (Some(Stmt::Expr(e, _)), None) => expr_always_fails(e),
                (Some(Stmt::Macro(m)), None) => m
                    .mac
                    .path
                    .segments
                    .last()
                    .is_some_and(|s| matches!(s.ident.to_string().as_str(), "panic" | "unreachable")),
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn check_cfg_test_string_slice(block: &Block, summary: &mut LocalAstSummary) {
    struct CfgSliceFinder {
        has_file_read: bool,
        direct_cfg_slice: Option<usize>,
        matches_cfg_lit: Option<usize>,
        slice_methods: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for CfgSliceFinder {
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let Expr::Path(ep) = unwrap_expr(&node.func)
                && ep.path.segments.last().is_some_and(|s| {
                    matches!(s.ident.to_string().as_str(), "read_to_string" | "read")
                })
            {
                self.has_file_read = true;
            }
            visit::visit_expr_call(self, node);
        }
        fn visit_macro(&mut self, node: &'ast Macro) {
            if node
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "include_str")
            {
                self.has_file_read = true;
            }
            visit::visit_macro(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let m = node.method.to_string();
            if CFG_TEST_SLICE_METHODS.contains(&m.as_str()) {
                self.slice_methods.insert(m.clone());
            }
            if matches!(m.as_str(), "starts_with" | "contains" | "find" | "split")
                && node.args.iter().any(is_cfg_test_lit)
            {
                let line = node.method.span().start().line;
                self.matches_cfg_lit.get_or_insert(line);
                if matches!(m.as_str(), "find" | "split") {
                    self.direct_cfg_slice.get_or_insert(line);
                }
            }
            if m == "find"
                && node
                    .args
                    .iter()
                    .any(|a| matches!(a, Expr::Closure(cl) if closure_has_cfg_eq(&cl.body)))
                && matches!(unwrap_expr(&node.receiver), Expr::MethodCall(rm) if matches!(rm.method.to_string().as_str(), "split_inclusive" | "lines" | "split"))
            {
                self.direct_cfg_slice
                    .get_or_insert_with(|| node.method.span().start().line);
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut finder = CfgSliceFinder {
        has_file_read: false,
        direct_cfg_slice: None,
        matches_cfg_lit: None,
        slice_methods: BTreeSet::new(),
    };
    finder.visit_block(block);
    let line = finder.direct_cfg_slice.or_else(|| {
        (finder.has_file_read
            && finder
                .slice_methods
                .iter()
                .any(|m| matches!(m.as_str(), "split_inclusive" | "lines" | "find" | "split")))
        .then_some(finder.matches_cfg_lit)
        .flatten()
    });
    if let Some(line) = line {
        summary.test_ast_locks.push(TestAstLockFact {
            target: "#[cfg(test)]-string-slice".to_owned(),
            line,
        });
    }
}

fn closure_has_cfg_eq(expr: &Expr) -> bool {
    struct EqScan(bool);
    impl<'ast> Visit<'ast> for EqScan {
        fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
            if matches!(node.op, syn::BinOp::Eq(_))
                && (is_cfg_test_lit(&node.left) || is_cfg_test_lit(&node.right))
            {
                self.0 = true;
            }
            visit::visit_expr_binary(self, node);
        }
    }
    let mut s = EqScan(false);
    s.visit_expr(expr);
    s.0
}

fn is_cfg_test_lit(expr: &Expr) -> bool {
    matches!(unwrap_expr(expr), Expr::Lit(l) if matches!(&l.lit, Lit::Str(s) if s.value() == "#[cfg(test)]"))
}
