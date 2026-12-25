mod antipattern_checks;
mod body_antipattern_visitor;
mod cohesion_checks;
mod encapsulation_checks;
mod hack_test_checks;
mod lint_attr_checks;
mod literal_oracle;
mod nesting_checks;
mod tcb_lint_checks;
mod test_oracle_checks;
mod tramp_data_checks;

use std::collections::{BTreeMap, BTreeSet};

use crate::policy::{RattleDiagnostic, RattleGateConfig};

pub use test_oracle_checks::check_baseline_test_monotonicity;

#[derive(Debug, Clone)]
pub struct RattleFileInput<'a> {
    pub rel_path: &'a str,
    pub crate_name: &'a str,
    pub source: &'a str,
    pub is_dedicated_test: bool,
    pub is_workspace_lib_or_mod: bool,
}

#[derive(Default)]
pub struct RattleWorkspaceFacts {
    pub pub_enums: BTreeMap<String, BTreeSet<(String, String)>>,
    pub thiserror_enums: BTreeSet<String>,
    pub open_enums: BTreeSet<String>,
    pub struct_field_counts: BTreeMap<String, usize>,
    pub param_clump_counts: BTreeMap<Vec<String>, usize>,
    param_clump_sites: BTreeMap<Vec<String>, (String, usize, String)>,
    pub prod_fn_names: BTreeSet<String>,
    pub result_returning_fns: BTreeSet<String>,
    pub test_literals: BTreeMap<String, (String, usize)>,
    prod_const_literals: BTreeSet<String>,
    pub(self) tramp: tramp_data_checks::TrampFacts,
}

#[must_use]
pub fn collect_workspace_facts(
    files: &[RattleFileInput<'_>],
    cfg: &RattleGateConfig,
) -> RattleWorkspaceFacts {
    let mut facts = RattleWorkspaceFacts::default();
    for name in &cfg.cohesion().open_enums {
        facts.open_enums.insert(name.clone());
    }
    for file in files {
        let Ok(ast) = syn::parse_file(file.source) else {
            continue;
        };
        if !file.is_dedicated_test {
            cohesion_checks::collect_file_facts(file.crate_name, file.rel_path, &ast, &mut facts);
            antipattern_checks::collect_struct_facts(&ast, &mut facts);
            tramp_data_checks::collect_tramp_and_call_facts(file.rel_path, &ast, &mut facts);
            literal_oracle::collect_prod_const_literals(&ast, &mut facts.prod_const_literals);
        }
        literal_oracle::collect_test_fixture_literals(
            file.rel_path,
            &ast,
            cfg.reward_hacking().min_cross_match_str_len,
            &mut facts.test_literals,
        );
    }
    facts
}

#[must_use]
pub fn check_file_rattle_rules(
    file: &RattleFileInput<'_>,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    diff_added_lines: Option<&BTreeSet<usize>>,
) -> Vec<RattleDiagnostic> {
    check_file_rattle_rules_with_context(file, cfg, facts, diff_added_lines, None)
}

#[must_use]
pub fn check_file_rattle_rules_with_context(
    file: &RattleFileInput<'_>,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    diff_added_lines: Option<&BTreeSet<usize>>,
    scip_result_lines: Option<&BTreeMap<usize, bool>>,
) -> Vec<RattleDiagnostic> {
    let mut out = Vec::new();
    cohesion_checks::check_banned_module_name(file.rel_path, cfg, &mut out);
    let Ok(ast) = syn::parse_file(file.source) else {
        return out;
    };
    let in_tcb = cfg.is_tcb_path(file.rel_path, file.crate_name);
    let in_init_tcb = cfg.is_init_tcb_path(file.rel_path);
    let role = file_layer_role(file, cfg);

    cohesion_checks::check_file_cohesion(
        &cohesion_checks::CohesionCheckCtx {
            file,
            ast: &ast,
            cfg,
            facts,
            in_tcb,
            role,
        },
        &mut out,
    );
    if !file.is_dedicated_test {
        let anti_in = antipattern_checks::AntipatternInput {
            file,
            ast: &ast,
            cfg,
            facts,
            in_tcb,
            in_init_tcb,
            role,
        };
        antipattern_checks::check_file_antipatterns(&anti_in, &mut out);
    }
    hack_test_checks::check_file_hacks_and_tests(
        &hack_test_checks::HackCheckCtx {
            file,
            ast: &ast,
            cfg,
            facts,
            diff_added_lines,
            scip_result_lines,
        },
        &mut out,
    );
    out
}

#[must_use]
pub fn check_workspace_data_clumps(
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
) -> Vec<RattleDiagnostic> {
    let mut out = cohesion_checks::emit_data_clump_diagnostics(cfg, facts);
    tramp_data_checks::emit_tramp_data_diagnostics(cfg, facts, &mut out);
    out
}

#[derive(Clone, Copy)]
pub(super) struct DiagMeta<'a> {
    pub(super) rule_id: &'a str,
    pub(super) exit_code: u8,
    pub(super) file: &'a str,
    pub(super) line: usize,
    pub(super) col: usize,
}

pub(super) fn push_diag(
    out: &mut Vec<RattleDiagnostic>,
    meta: DiagMeta<'_>,
    message: impl Into<String>,
    fix: impl Into<String>,
) {
    out.push(RattleDiagnostic {
        rule_id: meta.rule_id.to_owned(),
        exit_code: meta.exit_code,
        file: meta.file.to_owned(),
        line: meta.line.max(1),
        col: meta.col.max(1),
        message: message.into(),
        fix: fix.into(),
    });
}

fn file_layer_role(file: &RattleFileInput<'_>, cfg: &RattleGateConfig) -> crate::policy::LayerRole {
    let norm = crate::policy::normalize_rel_path(file.rel_path);
    let tail = norm
        .split_once("/src/")
        .map_or_else(|| norm.strip_prefix("src/").unwrap_or(&norm), |(_, t)| t);
    let first = tail.split('/').next().unwrap_or(tail);
    let stem = first.strip_suffix(".rs").unwrap_or(first);
    cfg.layer_for_module(file.crate_name, stem)
        .map_or(crate::policy::LayerRole::Domain, |l| l.role)
}

pub(super) fn file_mod_stem(rel_path: &str) -> String {
    let norm = crate::policy::normalize_rel_path(rel_path);
    let tail = norm
        .split_once("/src/")
        .map_or_else(|| norm.strip_prefix("src/").unwrap_or(&norm), |(_, t)| t);
    tail.strip_suffix(".rs").unwrap_or(tail).replace('/', "::")
}

pub(super) fn is_vertical_ancestor(caller_mod: &str, def_mod: &str) -> bool {
    caller_mod == def_mod
        || caller_mod.starts_with(&format!("{def_mod}::"))
        || def_mod.starts_with(&format!("{caller_mod}::"))
}

pub(super) fn attrs_have_derive_named(attrs: &[syn::Attribute], targets: &[&str]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("derive") {
            return false;
        }
        let tokens = attr.meta.require_list().ok().map(|l| l.tokens.to_string());
        tokens.is_some_and(|txt| targets.iter().any(|t| txt.contains(t)))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn detects_trust004_tcb001_coh001_to_005_and_rust_antipatterns() {
        use super::{RattleFileInput, check_file_rattle_rules, collect_workspace_facts};
        use crate::policy::RattleGateConfig;
        let mut cfg = RattleGateConfig::default();
        cfg.allow_tcb_module("simd");
        let enum_file = RattleFileInput {
            rel_path: "src/order_state.rs",
            crate_name: "demo",
            source: "pub enum OrderState { Draft, Paid }\npub struct Order { pub total: i64 }\n",
            is_dedicated_test: false,
            is_workspace_lib_or_mod: true,
        };
        let bad_file = RattleFileInput {
            rel_path: "src/utils.rs",
            crate_name: "demo",
            source: concat!(
                "#![deny(warnings)]\n",
                "#[allow(dead_code)]\n",
                "pub fn f(x: OrderState) -> i64 {\n",
                "    let _ = unsafe { std::ptr::null::<i32>().read() };\n",
                "    match x { OrderState::Draft => 42, OrderState::Paid => 99 }\n",
                "}\n",
                "const ONE: usize = 1;\n",
            ),
            is_dedicated_test: false,
            is_workspace_lib_or_mod: true,
        };
        let facts = collect_workspace_facts(&[enum_file.clone(), bad_file.clone()], &cfg);
        let diags_enum = check_file_rattle_rules(&enum_file, &cfg, &facts, None);
        let diags_bad = check_file_rattle_rules(&bad_file, &cfg, &facts, None);

        assert!(diags_enum.iter().any(|d| d.rule_id == "RG-COH-003"));
        for expected in [
            "RG-COH-001",
            "RG-TRUST-004",
            "RG-TCB-001",
            "RG-COH-004",
            "RG-RUST-001",
            "RG-RUST-002",
        ] {
            assert!(
                diags_bad.iter().any(|d| d.rule_id == expected),
                "missing {expected} in {:?}",
                diags_bad.iter().map(|d| &d.rule_id).collect::<Vec<_>>()
            );
        }
    }
}
