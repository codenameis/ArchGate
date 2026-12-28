use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, FnArg, Lit, Pat, Stmt, Type};

use super::fn_mutation::unwrap_type_refs;
use super::summary::{RuleViolation, TupleSmuggleFact};

const MAX_FLAT_PARAMS: usize = 7;
const MAX_FLAT_BOOLS: usize = 2;
const MAX_TUPLE_ELEMS: usize = 3;

const MUTATING_TAIL_PREFIXES: [&str; 2] = ["dispatch_", "render_"];
const MUTATING_TAIL_METHODS: [&str; 8] = [
    "set",
    "update",
    "insert",
    "push",
    "remove",
    "mount",
    "mount_with",
    "build_paint_scene",
];
const TEARDOWN_METHODS: [&str; 6] = [
    "close",
    "shutdown",
    "join",
    "finish",
    "remove_file",
    "remove_dir_all",
];

const SIZE_INFO_FNS: [&str; 3] = ["size_of", "align_of", "size_of_val"];

pub(super) fn dead_silencer_expr(expr: &Expr) -> Option<(&'static str, String)> {
    match super::fn_mutation::unwrap_expr(expr) {
        Expr::Path(ep) => Some((
            "dead_let_underscore",
            ep.path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::"),
        )),
        Expr::Field(ef) => Some((
            "dead_let_underscore",
            format!(
                "field.{}",
                match &ef.member {
                    syn::Member::Named(id) => id.to_string(),
                    syn::Member::Unnamed(i) => i.index.to_string(),
                }
            ),
        )),
        Expr::Call(c) => {
            let Expr::Path(ep) = &*c.func else {
                return None;
            };
            let leaf = ep.path.segments.last()?.ident.to_string();
            SIZE_INFO_FNS
                .contains(&leaf.as_str())
                .then_some(("dead_size_query", leaf))
        }
        _ => None,
    }
}

pub(super) fn check_test_evasion(
    name: &str,
    block: &Block,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    let effective = unwrap_runner_block(block);
    check_early_return_skip(name, effective, helpers, violations);
    check_unasserted_tail(name, effective, helpers, violations);
}

fn unwrap_runner_block(block: &Block) -> &Block {
    let mut current = block;
    for _ in 0..3 {
        let Some(stmt) = current.stmts.last() else {
            break;
        };
        if current.stmts.len() > 4 {
            break;
        }
        let Stmt::Expr(expr, _) = stmt else {
            break;
        };
        let Some(inner_blk) = extract_runner_closure_block(expr) else {
            break;
        };
        current = inner_blk;
    }
    current
}

fn extract_runner_closure_block(expr: &Expr) -> Option<&Block> {
    match expr {
        Expr::MethodCall(mc)
            if matches!(
                mc.method.to_string().as_str(),
                "enter" | "block_on" | "scope" | "in_scope"
            ) && mc.args.len() == 1 =>
        {
            closure_or_async_block(mc.args.first()?)
        }
        Expr::Call(call)
            if call.args.len() == 1
                && matches!(&*call.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                    matches!(s.ident.to_string().as_str(), "block_on" | "catch_unwind")
                })) =>
        {
            closure_or_async_block(call.args.first()?)
        }
        _ => None,
    }
}

fn closure_or_async_block(expr: &Expr) -> Option<&Block> {
    match expr {
        Expr::Closure(cl) => match &*cl.body {
            Expr::Block(b) => Some(&b.block),
            _ => None,
        },
        Expr::Async(a) => Some(&a.block),
        _ => None,
    }
}

fn check_early_return_skip(
    name: &str,
    block: &Block,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    for stmt in &block.stmts {
        if stmt_has_assertion(stmt, helpers) {
            return;
        }
        let early_line = match stmt {
            Stmt::Local(local) => local
                .init
                .as_ref()
                .and_then(|init| init.diverge.as_ref())
                .and_then(|(_, diverge)| {
                    expr_returns_unit_or_ok(diverge).then(|| local.span().start().line)
                }),
            Stmt::Expr(Expr::If(e), _) => {
                let then_ret = block_always_returns_unit_or_ok(&e.then_branch);
                let else_ret = e
                    .else_branch
                    .as_ref()
                    .is_none_or(|(_, el)| expr_returns_unit_or_ok(el));
                (then_ret && else_ret).then(|| e.if_token.span.start().line)
            }
            _ => None,
        };
        if let Some(line) = early_line {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-007".to_owned(),
                line,
                message: format!(
                    "test `{name}` can return early before any runtime assertion (silent soft-ignore); gate hardware/env tests with #[cfg(feature = \"...\")] or fail explicitly"
                ),
                subkind: String::new(),
            });
            return;
        }
    }
}

fn check_unasserted_tail(
    name: &str,
    block: &Block,
    helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    let last_assert_idx = block
        .stmts
        .iter()
        .enumerate()
        .filter(|(_, stmt)| stmt_has_assertion(stmt, helpers))
        .map(|(idx, _)| idx)
        .next_back();
    let Some(last_idx) = last_assert_idx else {
        return;
    };
    let Some(tail) = block.stmts.get(last_idx + 1..) else {
        return;
    };
    for stmt in tail {
        if stmt_is_pure_teardown(stmt) {
            continue;
        }
        if stmt_mutates_or_discards_call(stmt) {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-008".to_owned(),
                line: stmt.span().start().line,
                message: format!(
                    "test `{name}` executes state mutations or discarded calls after its final assertion without verifying their outcome"
                ),
                subkind: String::new(),
            });
            return;
        }
    }
}

fn stmt_has_assertion(stmt: &Stmt, helpers: &BTreeMap<String, bool>) -> bool {
    struct HasAssert<'a> {
        helpers: &'a BTreeMap<String, bool>,
        found: bool,
    }
    impl<'ast> Visit<'ast> for HasAssert<'_> {
        fn visit_macro(&mut self, node: &'ast syn::Macro) {
            if let Some(last) = node.path.segments.last()
                && matches!(
                    last.ident.to_string().as_str(),
                    "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                        | "panic"
                        | "unreachable"
                )
            {
                self.found = true;
            }
        }
        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let Expr::Path(ep) = &*node.func
                && let Some(last) = ep.path.segments.last()
                && self.helpers.get(&last.ident.to_string()).copied() == Some(true)
            {
                self.found = true;
            }
            visit::visit_expr_call(self, node);
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if matches!(node.method.to_string().as_str(), "expect" | "unwrap") {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut v = HasAssert {
        helpers,
        found: false,
    };
    v.visit_stmt(stmt);
    v.found
}

fn block_always_returns_unit_or_ok(block: &Block) -> bool {
    block.stmts.last().is_some_and(|stmt| match stmt {
        Stmt::Expr(expr, _) => expr_returns_unit_or_ok(expr),
        _ => false,
    })
}

fn expr_returns_unit_or_ok(expr: &Expr) -> bool {
    match expr {
        Expr::Return(ret) => match &ret.expr {
            None => true,
            Some(inner) => is_ok_unit(inner),
        },
        Expr::Block(b) => block_always_returns_unit_or_ok(&b.block),
        _ => false,
    }
}

fn is_ok_unit(expr: &Expr) -> bool {
    let Expr::Call(call) = expr else {
        return false;
    };
    matches!(&*call.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "Ok"))
        && call.args.len() == 1
        && call
            .args
            .first()
            .is_some_and(|a| matches!(a, Expr::Tuple(t) if t.elems.is_empty()))
}

fn stmt_is_pure_teardown(stmt: &Stmt) -> bool {
    let Stmt::Expr(expr, _) = stmt else {
        return false;
    };
    match expr {
        Expr::Call(call) => {
            matches!(&*call.func, Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| {
                matches!(s.ident.to_string().as_str(), "drop" | "remove_file" | "remove_dir_all")
            }))
        }
        Expr::MethodCall(mc) => TEARDOWN_METHODS.contains(&mc.method.to_string().as_str()),
        _ => false,
    }
}

fn stmt_mutates_or_discards_call(stmt: &Stmt) -> bool {
    struct MutFinder(bool);
    impl<'ast> Visit<'ast> for MutFinder {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            let m = node.method.to_string();
            if MUTATING_TAIL_METHODS.contains(&m.as_str())
                || MUTATING_TAIL_PREFIXES.iter().any(|p| m.starts_with(p))
            {
                self.0 = true;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    if let Stmt::Local(local) = stmt
        && matches!(local.pat, Pat::Wild(_))
        && let Some(init) = &local.init
        && matches!(&*init.expr, Expr::Call(_) | Expr::MethodCall(_))
    {
        return true;
    }
    let mut finder = MutFinder(false);
    finder.visit_stmt(stmt);
    finder.0
}

#[derive(Clone, Copy, Default)]
struct TypeMetrics {
    depth: usize,
    leaves: usize,
    bools: usize,
    has_tuple: bool,
    has_bool_array: bool,
}

pub(super) fn inspect_fn_tuples(
    label: &str,
    sig: &syn::Signature,
    line: usize,
    out: &mut Vec<TupleSmuggleFact>,
) {
    let (mut leaves, mut bools, mut any_tup, mut any_barr) = (0_usize, 0_usize, false, false);
    for arg in &sig.inputs {
        let FnArg::Typed(pt) = arg else { continue };
        if let Some(reason) = tuple_reason(&pt.ty) {
            out.push(TupleSmuggleFact {
                symbol: label.to_owned(),
                line: pt.span().start().line,
                reason,
            });
        }
        let m = flatten_type(&pt.ty, 0);
        leaves += m.leaves;
        bools += m.bools;
        any_tup |= m.has_tuple;
        any_barr |= m.has_bool_array;
    }
    if any_tup && leaves > MAX_FLAT_PARAMS {
        out.push(TupleSmuggleFact {
            symbol: label.to_owned(),
            line,
            reason: format!("flattened_params={leaves}"),
        });
    } else if (any_tup || any_barr) && bools > MAX_FLAT_BOOLS {
        out.push(TupleSmuggleFact {
            symbol: label.to_owned(),
            line,
            reason: format!("flattened_bools={bools}"),
        });
    }
}

pub(super) fn tuple_reason(ty: &Type) -> Option<String> {
    let inner = unwrap_type_refs(ty);
    if let Type::Array(arr) = inner {
        let len = match &arr.len {
            Expr::Lit(l) => match &l.lit {
                Lit::Int(i) => i.base10_parse::<usize>().unwrap_or(1),
                _ => 1,
            },
            _ => 1,
        };
        return (len == 1).then(|| tuple_reason(&arr.elem)).flatten();
    }
    let Type::Tuple(tup) = inner else { return None };
    let m = flatten_type(inner, 0);
    if tup.elems.len() > MAX_TUPLE_ELEMS {
        Some(format!("tuple_arity={}", tup.elems.len()))
    } else if m.depth >= 2 {
        Some(format!("nested_tuple_depth={}", m.depth))
    } else if m.bools >= 2 {
        Some(format!("tuple_bools={}", m.bools))
    } else {
        None
    }
}

fn flatten_type(ty: &Type, depth: usize) -> TypeMetrics {
    if depth > 8 {
        return TypeMetrics {
            leaves: 1,
            ..TypeMetrics::default()
        };
    }
    match unwrap_type_refs(ty) {
        Type::Tuple(tup) => {
            let mut acc = TypeMetrics {
                depth: 1,
                has_tuple: true,
                ..TypeMetrics::default()
            };
            for el in &tup.elems {
                let m = flatten_type(el, depth + 1);
                acc.depth = acc.depth.max(1 + m.depth);
                acc.leaves += m.leaves;
                acc.bools += m.bools;
                acc.has_bool_array |= m.has_bool_array;
            }
            if tup.elems.is_empty() {
                acc.leaves = 0;
            }
            acc
        }
        Type::Array(arr) => {
            let inner = flatten_type(&arr.elem, depth + 1);
            let len = match &arr.len {
                Expr::Lit(l) => match &l.lit {
                    Lit::Int(i) => i.base10_parse().unwrap_or(1),
                    _ => 1,
                },
                _ => 1,
            };
            let is_bool_arr = inner.bools > 0 && len >= 2;
            TypeMetrics {
                depth: inner.depth,
                leaves: if len == 1 { inner.leaves } else { 1 },
                bools: inner.bools.saturating_mul(len),
                has_tuple: inner.has_tuple,
                has_bool_array: is_bool_arr,
            }
        }
        Type::Path(tp) if tp.path.is_ident("bool") => TypeMetrics {
            leaves: 1,
            bools: 1,
            ..TypeMetrics::default()
        },
        _ => TypeMetrics {
            leaves: 1,
            ..TypeMetrics::default()
        },
    }
}
