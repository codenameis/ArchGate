use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::{Item, Stmt};

use crate::graph::rules::is_test_fn_attr;
use crate::policy::{RattleDiagnostic, RattleExitCode};

pub(super) fn check_baseline_tests_removed_or_bypassed(
    rel_path: &str,
    before_src: &str,
    after_src: &str,
    approved: Option<&BTreeSet<String>>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let Ok(before_ast) = syn::parse_file(before_src) else {
        return;
    };
    let Ok(after_ast) = syn::parse_file(after_src) else {
        push_test_diag(
            out,
            rel_path,
            1,
            "failed to parse modified test file (fail-closed)".to_owned(),
            "restore valid Rust syntax in baseline test file",
        );
        return;
    };
    let mut b_tests = BTreeMap::new();
    let mut a_tests = BTreeMap::new();
    collect_test_fns(&before_ast.items, "", &mut b_tests);
    collect_test_fns(&after_ast.items, "", &mut a_tests);

    for (key, b_info) in b_tests {
        let approval_key = format!("{rel_path}::{key}");
        if approved.is_some_and(|set| set.contains(&approval_key)) {
            continue;
        }
        let Some(a_info) = a_tests.get(&key) else {
            push_test_diag(
                out,
                rel_path,
                b_info.line,
                format!("baseline test '{key}' deleted or renamed"),
                "restore baseline test function verbatim",
            );
            continue;
        };
        if a_info.ignored_or_disabled && !b_info.ignored_or_disabled {
            push_test_diag(
                out,
                rel_path,
                a_info.line,
                format!("baseline test '{key}' disabled via #[ignore] or #[cfg(false)]"),
                "remove #[ignore]/#[cfg(false)] from baseline test",
            );
        }
        if a_info.early_bypass && !b_info.early_bypass {
            push_test_diag(
                out,
                rel_path,
                a_info.line,
                format!("baseline test '{key}' bypassed by unconditional early return"),
                "remove early return before test assertions",
            );
        }
    }
}

struct TestMeta {
    line: usize,
    ignored_or_disabled: bool,
    early_bypass: bool,
}

fn collect_test_fns(items: &[Item], mod_prefix: &str, out: &mut BTreeMap<String, TestMeta>) {
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let next = if mod_prefix.is_empty() {
                        m.ident.to_string()
                    } else {
                        format!("{mod_prefix}::{}", m.ident)
                    };
                    if attrs_disable_test(&m.attrs) {
                        let mut sub = BTreeMap::new();
                        collect_test_fns(inner, &next, &mut sub);
                        for (k, mut v) in sub {
                            v.ignored_or_disabled = true;
                            out.insert(k, v);
                        }
                    } else {
                        collect_test_fns(inner, &next, out);
                    }
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let key = if mod_prefix.is_empty() {
                    f.sig.ident.to_string()
                } else {
                    format!("{mod_prefix}::{}", f.sig.ident)
                };
                let early_bypass = has_early_return_before_assert(&f.block);
                out.insert(
                    key,
                    TestMeta {
                        line: f.sig.span().start().line,
                        ignored_or_disabled: attrs_disable_test(&f.attrs),
                        early_bypass,
                    },
                );
            }
            _ => {}
        }
    }
}

fn has_early_return_before_assert(block: &syn::Block) -> bool {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Expr(syn::Expr::Return(_), _) => return true,
            Stmt::Macro(m)
                if m.mac.path.segments.last().is_some_and(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne" | "panic"
                    )
                }) =>
            {
                return false;
            }
            Stmt::Expr(syn::Expr::Macro(m), _)
                if m.mac.path.segments.last().is_some_and(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "assert" | "assert_eq" | "assert_ne" | "panic"
                    )
                }) =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn attrs_disable_test(attrs: &[syn::Attribute]) -> bool {
    if crate::graph::rules::has_ignore_attr(attrs) {
        return true;
    }
    attrs.iter().any(|attr| {
        if attr.path().is_ident("cfg")
            && let Ok(list) = attr.meta.require_list()
        {
            let compact = list.tokens.to_string().replace(' ', "");
            return compact == "false"
                || compact == "any()"
                || compact == "all(unix,windows)"
                || compact == "not(test)";
        }
        false
    })
}

fn push_test_diag(
    out: &mut Vec<RattleDiagnostic>,
    file: &str,
    line: usize,
    message: String,
    fix: &str,
) {
    out.push(RattleDiagnostic {
        rule_id: "RG-TRUST-002".to_owned(),
        exit_code: RattleExitCode::TrustViolation.code(),
        file: file.to_owned(),
        line: line.max(1),
        col: 1,
        message,
        fix: fix.to_owned(),
    });
}
