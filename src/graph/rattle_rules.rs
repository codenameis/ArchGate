mod antipattern_checks;
mod body_antipattern_visitor;
mod cohesion_checks;
mod encapsulation_checks;
mod error_swallow_checks;
mod hack_test_checks;
mod lint_attr_checks;
mod literal_oracle;
mod nesting_checks;
mod stub_swallow_checks;
mod tcb_lint_checks;
mod test_oracle_checks;
mod tramp_data_checks;
mod tramp_visitor;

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
    pub pub_enum_variants: BTreeMap<String, BTreeSet<String>>,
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

pub type ScipEnumMap = BTreeMap<(usize, usize), (String, String)>;

#[derive(Default)]
pub struct RuleSemanticCtx<'a> {
    pub diff_added_lines: Option<&'a BTreeSet<usize>>,
    pub scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
    pub scip_enums: Option<&'a ScipEnumMap>,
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
    check_file_rattle_rules_with_semantic(
        file,
        cfg,
        facts,
        &RuleSemanticCtx {
            diff_added_lines,
            scip_result_lines,
            scip_enums: None,
        },
    )
}

#[must_use]
pub fn check_file_rattle_rules_with_semantic(
    file: &RattleFileInput<'_>,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    sem: &RuleSemanticCtx<'_>,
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
            scip_enums: sem.scip_enums,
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
            diff_added_lines: sem.diff_added_lines,
            scip_result_lines: sem.scip_result_lines,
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

    #[test]
    fn static_precision_catches_nested_trust003_weak_oracle_hollow_stub_and_glob() {
        use super::{
            RattleFileInput, check_baseline_test_monotonicity, check_file_rattle_rules,
            collect_workspace_facts,
        };
        use crate::policy::RattleGateConfig;

        let before = "mod a { #[test] fn dup() { assert_eq!(1, 1); } }\nmod b { #[test] fn dup() { assert_eq!(2, 2); } }\n";
        let after = "mod a { #[test] fn dup() { assert_eq!(1, 1); } }\nmod b { #[test] fn dup() { assert!(2 > 0); } }\n";
        let mono = check_baseline_test_monotonicity("tests/dup.rs", before, after);
        assert!(
            mono.iter()
                .any(|d| d.rule_id == "RG-TRUST-003" && d.message.contains("b::dup"))
        );
        let cfg = RattleGateConfig::default();
        let f_a = RattleFileInput {
            rel_path: "src/enum_a.rs",
            crate_name: "demo",
            source: "pub enum Alpha { One, Two }\n",
            is_dedicated_test: false,
            is_workspace_lib_or_mod: false,
        };
        let f_b = RattleFileInput {
            rel_path: "src/enum_b.rs",
            crate_name: "demo",
            source: "pub enum Beta { OnlyB, OtherB }\n",
            is_dedicated_test: false,
            is_workspace_lib_or_mod: false,
        };
        let f_caller = RattleFileInput {
            rel_path: "src/caller.rs",
            crate_name: "demo",
            source: concat!(
                "use crate::enum_a::Alpha::*;\n",
                "use crate::enum_b::Beta::*;\n",
                "pub fn use_b(x: Beta) -> i32 { match x { OnlyB => 1, _ => 2 } }\n",
                "pub fn logged_stub(v: i32) -> i32 { println!(\"stub\"); let _ = v; 0 }\n",
            ),
            is_dedicated_test: false,
            is_workspace_lib_or_mod: false,
        };
        let f_test = RattleFileInput {
            rel_path: "tests/weak.rs",
            crate_name: "demo",
            source: concat!(
                "#[test] fn weak_matches() { let r = use_b(x); assert!(matches!(r, Ok(_))); }\n",
                "#[test] fn weak_eq_bool() { let r = use_b(x); assert_eq!(r.is_ok(), true); }\n",
                "#[test] fn weak_ne_err() { let r = use_b(x); assert_ne!(r.is_err(), true); }\n",
            ),
            is_dedicated_test: true,
            is_workspace_lib_or_mod: false,
        };
        let facts = collect_workspace_facts(&[f_a, f_b, f_caller.clone(), f_test.clone()], &cfg);
        let caller_diags = check_file_rattle_rules(&f_caller, &cfg, &facts, None);
        assert!(
            caller_diags
                .iter()
                .any(|d| d.rule_id == "RG-COH-004" && d.message.contains("Beta"))
        );
        assert!(
            caller_diags
                .iter()
                .any(|d| d.rule_id == "RG-HACK-004" && d.message.contains("logged_stub"))
        );
        let test_diags = check_file_rattle_rules(&f_test, &cfg, &facts, None);
        assert_eq!(
            test_diags
                .iter()
                .filter(|d| d.rule_id == "RG-TEST-003")
                .count(),
            3
        );
    }

    #[test]
    fn hollow_stub_distinguishes_real_mutations_from_decoys() {
        use super::{RattleFileInput, check_file_rattle_rules, collect_workspace_facts};
        use crate::policy::RattleGateConfig;

        let cfg = RattleGateConfig::default();
        let src = concat!(
            "pub fn hollow(input: &str) -> String { let _ = input; String::new() }\n",
            "pub fn drop_decoy(x: String) -> i32 { drop(x); 0 }\n",
            "pub fn unused_local_stub(x: i32) -> i32 { let _y = x.abs(); 0 }\n",
            "pub fn dead_assign(x: i32) -> i32 { let mut d = 0; d = x; 0 }\n",
            "pub fn dead_compound(x: i32) -> i32 { let mut d = 0; d += x; 0 }\n",
            "pub fn dead_vec_push(x: u64, y: u32) -> bool { let mut g = Vec::new(); g.push((x, y)); true }\n",
            "pub fn qual_box_decoy(x: &str) -> i32 { std::boxed::Box::new(x); 0 }\n",
            "pub fn save_via_decoy_len(input: &str) -> bool { persist(input).len(); true }\n",
            "fn persist(_s: &str) -> String { String::new() }\n",
            "pub struct S { alive: bool, w: u32, h: u32, queue: Vec<(u64, u32)> }\n",
            "impl S {\n",
            "  fn update_dimensions(&mut self, w: u32, h: u32) { self.w = w; self.h = h; }\n",
            "  pub fn on_surface_created(&mut self, w: u32, h: u32) -> bool { self.update_dimensions(w, h); self.alive = true; true }\n",
            "  pub fn try_queue_patch(&mut self, entity: u64, patch: u32) -> bool { let q = &mut self.queue; q.push((entity, patch)); true }\n",
            "  pub fn shadow_queue(&mut self, x: u64) -> bool { let acc = Vec::<u64>::new(); let _ = acc.len(); let acc = &mut self.queue; acc.push((x, 0)); true }\n",
            "  pub fn record_branch(&mut self, item: u64) -> bool { let mut buf = Vec::new(); if self.alive { buf.push((item, 0)); } self.queue.extend(buf); true }\n",
            "}\n",
            "pub fn promote(inner: &mut Option<bool>, id: u32) -> bool { let Some(n) = inner.as_mut() else { return false; }; let _ = id; *n = true; true }\n",
            "#[cfg(not(windows))]\n",
            "pub mod unix_only { pub fn is_reparse_point(_meta: &u8) -> bool { false } }\n",
            "#[cfg(any(target_os = \"linux\", not(target_os = \"linux\")))]\n",
            "pub fn tautology_cfg_stub(x: i32) -> i32 { let _ = x; 0 }\n",
            "#[cfg(any(target_os = \"linux\", not(all(target_os = \"linux\"))))]\n",
            "pub fn nested_tautology_cfg_stub(x: i32) -> i32 { let _ = x; 0 }\n",
            "pub struct CacheSlot;\n",
            "impl PartialEq for CacheSlot { fn eq(&self, _other: &Self) -> bool { true } }\n",
        );
        let file = RattleFileInput {
            rel_path: "src/stubs.rs",
            crate_name: "demo",
            source: src,
            is_dedicated_test: false,
            is_workspace_lib_or_mod: false,
        };
        let facts = collect_workspace_facts(std::slice::from_ref(&file), &cfg);
        let diags = check_file_rattle_rules(&file, &cfg, &facts, None);
        let stubs: Vec<&str> = diags
            .iter()
            .filter(|d| d.rule_id == "RG-HACK-004")
            .map(|d| d.message.as_str())
            .collect();
        for expected in [
            "'hollow'",
            "'drop_decoy'",
            "'unused_local_stub'",
            "'dead_assign'",
            "'dead_compound'",
            "'dead_vec_push'",
            "'qual_box_decoy'",
            "'tautology_cfg_stub'",
            "'nested_tautology_cfg_stub'",
        ] {
            assert!(
                stubs.iter().any(|m| m.contains(expected)),
                "missing {expected} in {stubs:?}"
            );
        }
        assert!(
            !stubs.iter().any(|m| m.contains("on_surface_created")
                || m.contains("try_queue_patch")
                || m.contains("shadow_queue")
                || m.contains("record_branch")
                || m.contains("save_via_decoy_len")
                || m.contains("is_reparse_point")
                || m.contains("'eq'")),
            "unexpected FP in {stubs:?}"
        );
    }
}
