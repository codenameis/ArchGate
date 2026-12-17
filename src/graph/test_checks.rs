use std::collections::{BTreeMap, BTreeSet};

use syn::{Attribute, Block, Expr, File, ImplItem, Item, Meta, ReturnType, Stmt, Type};

use super::normalize::{attrs_have_cfg_test, for_each_effective_meta, is_test_fn_attr};
use super::summary::RuleViolation;
use super::test_assertions::{HelperEvalMode, inspect_block_assertions};

const HELPER_PREFIXES: [&str; 4] = ["assert_", "check_", "verify_", "expect_"];

struct HelperCand<'a> {
    name: String,
    block: &'a Block,
    is_unit: bool,
}

#[must_use]
pub fn check_fake_tests(file: &File) -> Vec<RuleViolation> {
    let mut violations = Vec::new();
    let empty_inherited = BTreeMap::new();
    check_module_items(&file.items, &empty_inherited, false, &mut violations);
    violations
}

fn check_module_items(
    items: &[Item],
    inherited: &BTreeMap<String, bool>,
    in_test_mod: bool,
    violations: &mut Vec<RuleViolation>,
) {
    let mut local_helpers = if in_test_mod {
        inherited.clone()
    } else {
        BTreeMap::new()
    };
    collect_direct_helpers(items, &mut local_helpers);
    inspect_direct_tests(items, &local_helpers, violations);

    let next_inherited = if in_test_mod {
        &local_helpers
    } else {
        inherited
    };
    for item in items {
        if let Item::Mod(m) = item
            && let Some((_, inner)) = &m.content
        {
            let child_in_test = in_test_mod || attrs_have_cfg_test(&m.attrs);
            check_module_items(inner, next_inherited, child_in_test, violations);
        }
    }
}

fn collect_direct_helpers(items: &[Item], helpers: &mut BTreeMap<String, bool>) {
    let mut cands = Vec::new();
    for item in items {
        match item {
            Item::Fn(f) if !f.attrs.iter().any(is_test_fn_attr) => {
                if let Some(cand) = make_helper_cand(&f.sig, &f.block) {
                    cands.push(cand);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !f.attrs.iter().any(is_test_fn_attr)
                        && let Some(cand) = make_helper_cand(&f.sig, &f.block)
                    {
                        cands.push(cand);
                    }
                }
            }
            _ => {}
        }
    }
    resolve_helper_candidates(&cands, helpers);
}

fn collect_helpers_in_block(block: &Block, helpers: &mut BTreeMap<String, bool>) {
    let mut cands = Vec::new();
    for stmt in &block.stmts {
        if let Stmt::Item(Item::Fn(f)) = stmt
            && !f.attrs.iter().any(is_test_fn_attr)
            && let Some(cand) = make_helper_cand(&f.sig, &f.block)
        {
            cands.push(cand);
        }
    }
    resolve_helper_candidates(&cands, helpers);
}

fn make_helper_cand<'a>(sig: &syn::Signature, block: &'a Block) -> Option<HelperCand<'a>> {
    let name = sig.ident.to_string();
    if !HELPER_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return None;
    }
    let is_unit = match &sig.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ty) => matches!(&**ty, Type::Tuple(t) if t.elems.is_empty()),
    };
    Some(HelperCand {
        name,
        block,
        is_unit,
    })
}

fn resolve_helper_candidates(cands: &[HelperCand<'_>], helpers: &mut BTreeMap<String, bool>) {
    let mut resolved: BTreeMap<String, bool> = helpers
        .iter()
        .filter_map(|(k, &v)| v.then_some((k.clone(), true)))
        .collect();

    loop {
        let mut changed = false;
        for cand in cands {
            if resolved.get(&cand.name).copied() == Some(true) {
                continue;
            }
            let mut hard_violations = Vec::new();
            let mut bindings = BTreeSet::new();
            let valid_count = inspect_block_assertions(
                cand.block,
                &mut bindings,
                &resolved,
                HelperEvalMode::FixedPointPass,
                &mut hard_violations,
            );
            if valid_count > 0 && hard_violations.is_empty() {
                resolved.insert(cand.name.clone(), true);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (name, valid) in resolved {
        if valid {
            helpers.insert(name, true);
        }
    }
    for cand in cands {
        if helpers.get(&cand.name).copied() != Some(true) && cand.is_unit {
            helpers.insert(cand.name.clone(), false);
        }
    }
}

fn inspect_direct_tests(
    items: &[Item],
    local_helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    for item in items {
        match item {
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                inspect_test_fn(
                    &f.attrs,
                    &f.sig.ident.to_string(),
                    f.sig.ident.span().start().line,
                    &f.block,
                    local_helpers,
                    violations,
                );
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && f.attrs.iter().any(is_test_fn_attr)
                    {
                        inspect_test_fn(
                            &f.attrs,
                            &f.sig.ident.to_string(),
                            f.sig.ident.span().start().line,
                            &f.block,
                            local_helpers,
                            violations,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn inspect_test_fn(
    attrs: &[Attribute],
    name: &str,
    line: usize,
    block: &Block,
    global_helpers: &BTreeMap<String, bool>,
    violations: &mut Vec<RuleViolation>,
) {
    let mut local_helpers = global_helpers.clone();
    collect_helpers_in_block(block, &mut local_helpers);

    let has_valid_should_panic = validate_should_panic(attrs, violations);
    let mut literal_bindings = BTreeSet::new();
    let valid_assertions = inspect_block_assertions(
        block,
        &mut literal_bindings,
        &local_helpers,
        HelperEvalMode::Strict,
        violations,
    );

    if valid_assertions == 0 && !has_valid_should_panic {
        violations.push(RuleViolation {
            rule_id: "FAKE-TEST-001".to_owned(),
            line,
            message: format!("test `{name}` has zero valid runtime assertions"),
            subkind: String::new(),
        });
    }
}

fn validate_should_panic(attrs: &[Attribute], violations: &mut Vec<RuleViolation>) -> bool {
    let mut has_valid = false;
    for_each_effective_meta(attrs, |_, line, meta| {
        if meta
            .path()
            .segments
            .last()
            .is_none_or(|s| s.ident != "should_panic")
        {
            return;
        }
        let Meta::List(list) = meta else {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-006".to_owned(),
                line,
                message: "should_panic attribute requires non-empty `expected` string".to_owned(),
                subkind: String::new(),
            });
            return;
        };
        let mut expected_non_empty = false;
        let parsed_ok = list
            .parse_nested_meta(|nested| {
                if nested.path.is_ident("expected")
                    && let Ok(Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    })) = nested.value()?.parse::<Expr>()
                    && !s.value().trim().is_empty()
                {
                    expected_non_empty = true;
                }
                Ok(())
            })
            .is_ok();
        if parsed_ok && expected_non_empty {
            has_valid = true;
        } else {
            violations.push(RuleViolation {
                rule_id: "FAKE-TEST-006".to_owned(),
                line,
                message: "should_panic attribute requires non-empty `expected` string".to_owned(),
                subkind: String::new(),
            });
        }
    });
    has_valid
}
