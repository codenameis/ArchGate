use std::path::Path;

use serde::Deserialize;

use crate::graph::rules;
use crate::policy::{self, ProtectedPathKind, ScopeContract, normalize_contract_entry};
use crate::workspace::{LockPolicyFlags, WorkspacePaths};

use super::stop;

#[derive(Debug, Deserialize)]
struct EscalationPayload {
    failed_rule: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PreEditBlock {
    pub(super) rule: &'static str,
    pub(super) target: String,
    pub(super) cause: String,
    pub(super) detail: String,
    pub(super) fix: String,
}

fn block(rule: &'static str, target: &str, cause: &str, detail: &str, fix: &str) -> PreEditBlock {
    PreEditBlock {
        rule,
        target: target.to_owned(),
        cause: cause.to_owned(),
        detail: detail.to_owned(),
        fix: fix.to_owned(),
    }
}

pub(super) fn check_conditional_agent_files(
    paths: &WorkspacePaths,
    rel_key: &str,
    before_opt: Option<&str>,
    after: &str,
    current_head: &str,
) -> Option<Result<(), PreEditBlock>> {
    if rel_key.eq_ignore_ascii_case(".agents/.state/scope_contract.json") {
        return Some(validate_scope_contract_edit(
            before_opt,
            after,
            current_head,
        ));
    }
    if rel_key.eq_ignore_ascii_case(".agents/.state/ESCALATION.json") {
        return Some(validate_escalation_edit(paths, after, current_head));
    }
    None
}

fn validate_scope_contract_edit(
    before_opt: Option<&str>,
    after: &str,
    current_head: &str,
) -> Result<(), PreEditBlock> {
    let new_contract: ScopeContract = serde_json::from_str(after).map_err(|err| {
        block(
            "SCOPE-003",
            ".agents/.state/scope_contract.json",
            "invalid scope_contract.json schema",
            &err.to_string(),
            "provide valid JSON with head_oid and allowed_files",
        )
    })?;
    if new_contract.head_oid.trim().is_empty() || new_contract.head_oid != current_head {
        return Err(block(
            "SCOPE-003",
            ".agents/.state/scope_contract.json",
            "scope_contract head_oid must match current repository HEAD",
            &format!("given={}, current={current_head}", new_contract.head_oid),
            "set head_oid to the exact current HEAD OID",
        ));
    }
    if new_contract.allowed_files.iter().any(|p| p.contains('*')) {
        return Err(block(
            "SCOPE-003",
            ".agents/.state/scope_contract.json",
            "wildcard globs are forbidden in scope_contract allowed_files",
            "contains '*' wildcard",
            "list explicit concrete file paths without wildcards",
        ));
    }
    if let Some(existing_raw) = before_opt {
        let Ok(existing) = serde_json::from_str::<ScopeContract>(existing_raw) else {
            return Err(block(
                "SCOPE-003",
                ".agents/.state/scope_contract.json",
                "existing scope_contract.json is corrupt (fail-closed)",
                "parse error on existing contract",
                "reset or fix existing contract outside agent mode",
            ));
        };
        let is_real_commit = current_head != "nogit" && current_head != "unborn";
        let can_rotate = is_real_commit
            && existing.head_oid != current_head
            && new_contract.head_oid == current_head;
        if !can_rotate {
            return Err(block(
                "SCOPE-003",
                ".agents/.state/scope_contract.json",
                "scope_contract.json is write-once within the same commit",
                &format!(
                    "existing.head_oid={}, current={current_head}",
                    existing.head_oid
                ),
                "keep the existing scope_contract.json for this HEAD",
            ));
        }
    }
    Ok(())
}

fn validate_escalation_edit(
    paths: &WorkspacePaths,
    after: &str,
    current_head: &str,
) -> Result<(), PreEditBlock> {
    let stop_state =
        stop::read_stop_state_for_head(&paths.stop_state, current_head).map_err(|err| {
            block(
                "SCOPE-003",
                ".agents/.state/ESCALATION.json",
                "failed to inspect stop_state.json",
                &err.to_string(),
                "run stop check first",
            )
        })?;
    if stop_state.consecutive_failures < 3 {
        return Err(block(
            "SCOPE-003",
            ".agents/.state/ESCALATION.json",
            "ESCALATION.json cannot be written before 3/3 stop circuit breaker failures",
            &format!("consecutive_failures={}/3", stop_state.consecutive_failures),
            "fix the underlying verification failure instead of escalating early",
        ));
    }
    match serde_json::from_str::<EscalationPayload>(after) {
        Ok(esc) if !esc.failed_rule.trim().is_empty() => Ok(()),
        _ => Err(block(
            "SCOPE-003",
            ".agents/.state/ESCALATION.json",
            "ESCALATION.json requires non-empty `failed_rule`",
            "missing or empty failed_rule",
            "specify exact failed_rule matching stop_state.last_failed_rule",
        )),
    }
}

pub(super) struct EditPolicyInput<'a> {
    pub(super) rel_key: &'a str,
    pub(super) before_opt: Option<&'a str>,
    pub(super) after: &'a str,
    pub(super) current_head: &'a str,
    pub(super) locks: LockPolicyFlags,
}

pub(super) fn validate_edit_policies(
    paths: &WorkspacePaths,
    input: &EditPolicyInput<'_>,
) -> Result<(), PreEditBlock> {
    let EditPolicyInput {
        rel_key,
        before_opt,
        after,
        current_head,
        locks,
    } = *input;
    if policy::classify_protected_path(rel_key) == ProtectedPathKind::Protected {
        return Err(block(
            "SCOPE-003",
            rel_key,
            "editing protected harness/config/runtime file is forbidden",
            rel_key,
            "revert changes to protected paths and fix source code instead",
        ));
    }
    if policy::is_banned_filename(rel_key)
        && !is_allowed_mod_rs(paths, rel_key)
        && !is_grandfathered_banned_file(paths, rel_key, before_opt.is_some())
    {
        return Err(block(
            "ARCH-001",
            rel_key,
            "banned horizontal taxonomy or legacy mod.rs filename is forbidden",
            rel_key,
            "use Edition 2024 vertical feature module names (`src/<feature>.rs`)",
        ));
    }
    let file_name = rel_key.rsplit('/').next().unwrap_or(rel_key);
    if locks.lock_config
        && file_name.eq_ignore_ascii_case("Cargo.toml")
        && let Err(err) = policy::check_cargo_toml_lock(before_opt, after)
    {
        return Err(block(
            "SCOPE-003",
            rel_key,
            "Cargo.toml structural lock violation",
            &err.to_string(),
            "only non-structural package metadata edits are allowed",
        ));
    }
    check_scope_limit(paths, rel_key, current_head)?;
    if locks.lock_tests
        && Path::new(rel_key)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
    {
        check_rust_test_lock(rel_key, before_opt, after)?;
    }
    Ok(())
}

fn is_allowed_mod_rs(paths: &WorkspacePaths, rel_key: &str) -> bool {
    let norm = policy::normalize_rel_path(rel_key);
    let Some(file_name) = norm.rsplit('/').next() else {
        return false;
    };
    if !file_name.eq_ignore_ascii_case("mod.rs") {
        return false;
    }
    let target = paths
        .explicit_config
        .as_deref()
        .unwrap_or(&paths.boundaries_toml);
    let Ok(raw) = std::fs::read_to_string(target) else {
        return false;
    };
    policy::parse_boundaries_toml(&raw).is_ok_and(|pol| pol.allow_mod_rs)
}

fn is_grandfathered_banned_file(
    paths: &WorkspacePaths,
    rel_key: &str,
    exists_before: bool,
) -> bool {
    if !exists_before || !paths.root.join(rel_key).is_file() {
        return false;
    }
    match crate::workspace::read_baseline_doc(&paths.baseline) {
        Ok(Some(doc)) => doc.has_grandfathered_banned_file(rel_key),
        Ok(None) | Err(_) => false,
    }
}

fn check_scope_limit(
    paths: &WorkspacePaths,
    rel_key: &str,
    current_head: &str,
) -> Result<(), PreEditBlock> {
    if paths.scope_contract.is_file() {
        let raw = std::fs::read_to_string(&paths.scope_contract).map_err(|err| {
            block(
                "SCOPE-001",
                rel_key,
                "failed to read scope_contract.json (fail-closed)",
                &err.to_string(),
                "ensure .agents/.state/scope_contract.json is readable",
            )
        })?;
        let contract: ScopeContract = serde_json::from_str(&raw).map_err(|err| {
            block(
                "SCOPE-001",
                rel_key,
                "scope_contract.json is corrupt (fail-closed)",
                &err.to_string(),
                "provide valid JSON in scope_contract.json",
            )
        })?;
        if contract.head_oid.trim().is_empty() || contract.head_oid != current_head {
            return Err(block(
                "SCOPE-001",
                rel_key,
                "scope_contract.json head_oid does not match current repository HEAD",
                &format!("contract={}, current={current_head}", contract.head_oid),
                "rotate .agents/.state/scope_contract.json for the current HEAD",
            ));
        }
        if contract.allowed_files.iter().any(|p| p.contains('*')) {
            return Err(block(
                "SCOPE-001",
                rel_key,
                "wildcard globs are forbidden in scope_contract allowed_files",
                "contains '*' wildcard",
                "list explicit concrete file paths without wildcards",
            ));
        }
        let allowed = contract
            .allowed_files
            .iter()
            .any(|p| normalize_contract_entry(p) == rel_key);
        if !allowed {
            return Err(block(
                "SCOPE-001",
                rel_key,
                "file is outside scope_contract.json allowed_files",
                &format!("allowed={:?}", contract.allowed_files),
                "restrict edits to files declared in scope_contract.json",
            ));
        }
        return Ok(());
    }

    let mut touched =
        stop::read_audit_paths_for_head(&paths.audit_log, current_head).map_err(|err| {
            block(
                "SCOPE-001",
                rel_key,
                "failed to inspect audit_log.jsonl",
                &err.to_string(),
                "ensure .agents/.state/audit_log.jsonl is readable",
            )
        })?;
    touched.insert(rel_key.to_owned());
    if touched.len() > 5 {
        return Err(block(
            "SCOPE-001",
            rel_key,
            "uncontracted edit exceeds 5-file anti-shotgun limit",
            &format!("unique_files={} > 5", touched.len()),
            "write .agents/.state/scope_contract.json or consolidate edits <= 5 files",
        ));
    }
    Ok(())
}

fn check_rust_test_lock(
    rel_key: &str,
    before_opt: Option<&str>,
    after: &str,
) -> Result<(), PreEditBlock> {
    let is_dedicated = crate::workspace::is_dedicated_test_file(rel_key);
    let before_src = before_opt.unwrap_or("");

    match rules::check_append_only_tests(before_src, after, is_dedicated) {
        Ok(violations) if !violations.is_empty() => {
            let detail = violations
                .first()
                .map_or_else(String::new, |v| format!("line {}: {}", v.line, v.message));
            return Err(block(
                "SCOPE-002",
                rel_key,
                "append-only test lock violation",
                &detail,
                "preserve existing tests/helpers/fixtures and only append new test functions",
            ));
        }
        Err(err) => {
            return Err(block(
                "SCOPE-002",
                rel_key,
                "Rust AST parse failed under test lock (fail-closed)",
                &err.to_string(),
                "fix Rust syntax errors in the edited file",
            ));
        }
        Ok(_) => {}
    }

    let after_ast = syn::parse_file(after).map_err(|err| {
        block(
            "SCOPE-002",
            rel_key,
            "Rust AST parse failed for fake-test inspection",
            &err.to_string(),
            "fix Rust syntax errors",
        )
    })?;
    let fake_violations = rules::check_fake_tests(&after_ast);
    if let Some(first) = fake_violations.first() {
        return Err(block(
            "SCOPE-002",
            rel_key,
            "fake or assertion-free test detected",
            &format!("line {}: {}", first.line, first.message),
            "write real runtime assertions over non-constant values",
        ));
    }
    Ok(())
}
