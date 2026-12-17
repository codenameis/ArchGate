use std::collections::{BTreeMap, BTreeSet};

use crate::graph::{DirectCallFact, ProdFnFact, WorkspaceGraph};
use crate::policy::{BoundariesPolicy, FileRole};
use crate::workspace;

use super::mod_index::{ModKey, ResolvedTarget, WorkspaceModIndex};
use super::signals::SignalFinding;
use super::triangle_filter::{TriangleCheckCtx, is_mutated_state_transition};

type FnLookupKey = (ModKey, Option<String>, String);

pub(super) fn append_graph_signals(
    graph: &WorkspaceGraph,
    mod_idx: &WorkspaceModIndex<'_>,
    policy: &BoundariesPolicy,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let fn_idx = WorkspaceFnIndex::new(graph, mod_idx);
    append_call_triangles(&fn_idx, scope_files, findings);
    append_cqs_effects(&fn_idx, scope_files, findings);
    append_lexer_matrix_signals(graph, mod_idx, scope_files, findings);
    append_unsafe_surface_signals(graph, mod_idx, policy, scope_files, findings);
}

struct FnEntry<'a> {
    mod_key: ModKey,
    file: String,
    label: String,
    fact: &'a ProdFnFact,
}

struct WorkspaceFnIndex<'a> {
    entries: Vec<FnEntry<'a>>,
    by_key: BTreeMap<FnLookupKey, usize>,
    mod_idx: &'a WorkspaceModIndex<'a>,
}

impl<'a> WorkspaceFnIndex<'a> {
    fn new(graph: &'a WorkspaceGraph, mod_idx: &'a WorkspaceModIndex<'a>) -> Self {
        let mut entries = Vec::new();
        let mut by_key = BTreeMap::new();
        for (rel_path, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Some(mod_key) = mod_idx.file_mod.get(rel_path).cloned() else {
                continue;
            };
            for f in &analyzed.summary.prod_fns {
                let label = f
                    .owner_type
                    .as_ref()
                    .map_or_else(|| f.name.clone(), |o| format!("{o}::{}", f.name));
                let idx = entries.len();
                entries.push(FnEntry {
                    mod_key: mod_key.clone(),
                    file: rel_path.clone(),
                    label,
                    fact: f,
                });
                by_key.insert((mod_key.clone(), f.owner_type.clone(), f.name.clone()), idx);
            }
        }
        Self {
            entries,
            by_key,
            mod_idx,
        }
    }

    fn resolve_direct_call(&self, caller_id: usize, call: &DirectCallFact) -> Option<usize> {
        let caller = self.entries.get(caller_id)?;
        if call.is_self_method {
            let fn_name = call.segments.first()?;
            return self
                .by_key
                .get(&(
                    caller.mod_key.clone(),
                    caller.fact.owner_type.clone(),
                    fn_name.clone(),
                ))
                .copied();
        }
        if call.segments.first().map(String::as_str) == Some("Self") && call.segments.len() == 2 {
            let fn_name = call.segments.get(1)?;
            return self
                .by_key
                .get(&(
                    caller.mod_key.clone(),
                    caller.fact.owner_type.clone(),
                    fn_name.clone(),
                ))
                .copied();
        }
        match self
            .mod_idx
            .resolve_path(&caller.file, &call.segments, true)?
        {
            ResolvedTarget::Item { mod_key, item } => {
                self.by_key.get(&(mod_key, None, item)).copied()
            }
            ResolvedTarget::Assoc {
                mod_key,
                owner,
                item,
            } => self.by_key.get(&(mod_key, Some(owner), item)).copied(),
            ResolvedTarget::Module => None,
        }
    }
}

fn append_call_triangles(
    idx: &WorkspaceFnIndex<'_>,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let mut resolved_calls: Vec<Vec<(usize, &DirectCallFact)>> =
        vec![Vec::new(); idx.entries.len()];
    for (caller_id, entry) in idx.entries.iter().enumerate() {
        let Some(slot) = resolved_calls.get_mut(caller_id) else {
            continue;
        };
        for call in &entry.fact.direct_calls {
            if let Some(callee_id) = idx.resolve_direct_call(caller_id, call)
                && callee_id != caller_id
                && idx
                    .entries
                    .get(callee_id)
                    .is_some_and(|c| c.mod_key.0 == entry.mod_key.0)
            {
                slot.push((callee_id, call));
            }
        }
    }

    let mut seen_triples = BTreeSet::new();
    for (a_id, a_calls) in resolved_calls.iter().enumerate() {
        let Some(a_entry) = idx.entries.get(a_id) else {
            continue;
        };
        for &(b_id, c_ab) in a_calls {
            let Some(b_entry) = idx.entries.get(b_id) else {
                continue;
            };
            let in_scope =
                scope_files.is_none_or(|s| s.contains(&a_entry.file) || s.contains(&b_entry.file));
            if !c_ab.unconditional || !in_scope || b_id == a_id {
                continue;
            }
            let Some(b_calls) = resolved_calls.get(b_id) else {
                continue;
            };
            for &(h_id_a, c_ah) in a_calls {
                if !c_ah.unconditional || h_id_a == a_id || h_id_a == b_id {
                    continue;
                }
                let Some(h_entry) = idx.entries.get(h_id_a) else {
                    continue;
                };
                for &(h_id_b, c_bh) in b_calls {
                    if h_id_b == h_id_a
                        && c_bh.unconditional
                        && args_match_via_b(b_entry.fact, c_ab, c_ah, c_bh)
                        && !is_mutated_state_transition(
                            &TriangleCheckCtx {
                                a_fact: a_entry.fact,
                                b_fact: b_entry.fact,
                                h_fact: h_entry.fact,
                                a_calls,
                                b_calls,
                                c_ab,
                                c_ah,
                                c_bh,
                            },
                            |id| idx.entries.get(id).map(|e| e.fact),
                        )
                        && seen_triples.insert((a_id, b_id, h_id_a))
                    {
                        findings.push(SignalFinding {
                            rule_id: "SIG-CALL-TRIANGLE-001".to_owned(),
                            file: a_entry.file.clone(),
                            line: c_ah.line,
                            detail: format!(
                                "{} -> {} -> {}",
                                a_entry.label, b_entry.label, h_entry.label
                            ),
                            message: format!(
                                "redundant call triangle: `{}` invokes both `{}` and `{}` with equivalent arguments",
                                a_entry.label, b_entry.label, h_entry.label
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn args_match_via_b(
    b_fact: &ProdFnFact,
    caller_to_delegate: &DirectCallFact,
    caller_to_shared: &DirectCallFact,
    delegate_to_shared: &DirectCallFact,
) -> bool {
    if caller_to_shared.args.len() != delegate_to_shared.args.len() {
        return false;
    }
    let ab_args: &[String] = if b_fact.owner_type.is_some()
        && !caller_to_delegate.is_self_method
        && caller_to_delegate.args.len() == b_fact.params.len() + 1
    {
        caller_to_delegate.args.get(1..).unwrap_or(&[])
    } else {
        &caller_to_delegate.args
    };
    let param_map: BTreeMap<&str, &str> = b_fact
        .params
        .iter()
        .zip(ab_args.iter())
        .filter(|(p, _)| !p.is_empty())
        .map(|(p, a)| (p.as_str(), a.as_str()))
        .collect();

    for (ah, bh) in caller_to_shared
        .args
        .iter()
        .zip(delegate_to_shared.args.iter())
    {
        if ah == "<complex>" || bh == "<complex>" {
            return false;
        }
        let substituted = if let Some(&mapped) = param_map.get(bh.as_str()) {
            mapped.to_owned()
        } else if let Some((base, field)) = bh.split_once('.')
            && let Some(&mapped) = param_map.get(base)
        {
            format!("{mapped}.{field}")
        } else if !bh.starts_with('#') && !bh.contains("::") && !bh.contains('.') {
            return false;
        } else {
            bh.clone()
        };
        if substituted == "<complex>" || &substituted != ah {
            return false;
        }
    }
    true
}

fn append_cqs_effects(
    idx: &WorkspaceFnIndex<'_>,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let direct_writers: BTreeSet<usize> = idx
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| !e.fact.direct_fs_writes.is_empty())
        .map(|(i, _)| i)
        .collect();

    let mut effectful = direct_writers.clone();
    for (id, entry) in idx.entries.iter().enumerate() {
        if is_write_named_fn(&entry.fact.name) {
            effectful.insert(id);
            continue;
        }
        if entry
            .fact
            .direct_calls
            .iter()
            .filter_map(|c| idx.resolve_direct_call(id, c))
            .any(|callee| direct_writers.contains(&callee))
        {
            effectful.insert(id);
        }
    }

    for (caller_id, entry) in idx.entries.iter().enumerate() {
        if scope_files.is_some_and(|s| !s.contains(&entry.file))
            || !is_cqs_query_name(&entry.fact.name)
        {
            continue;
        }
        for fw in &entry.fact.direct_fs_writes {
            findings.push(SignalFinding {
                rule_id: "SIG-CQS-EFFECT-001".to_owned(),
                file: entry.file.clone(),
                line: fw.line,
                detail: format!("{} -> {}", entry.label, fw.target),
                message: format!(
                    "query-prefixed function `{}` performs disk write `{}`",
                    entry.label, fw.target
                ),
            });
        }
        let mut seen_callees = BTreeSet::new();
        for call in &entry.fact.direct_calls {
            if let Some(callee_id) = idx.resolve_direct_call(caller_id, call)
                && callee_id != caller_id
                && effectful.contains(&callee_id)
                && seen_callees.insert(callee_id)
                && let Some(callee) = idx.entries.get(callee_id)
            {
                findings.push(SignalFinding {
                    rule_id: "SIG-CQS-EFFECT-001".to_owned(),
                    file: entry.file.clone(),
                    line: call.line,
                    detail: format!("{} -> {}", entry.label, callee.label),
                    message: format!(
                        "query-prefixed function `{}` calls write-effectful `{}`",
                        entry.label, callee.label
                    ),
                });
            }
        }
    }
}

fn append_lexer_matrix_signals(
    graph: &WorkspaceGraph,
    mod_idx: &WorkspaceModIndex<'_>,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    let prod_matrix_files: Vec<&String> = graph
        .files
        .iter()
        .filter(|(_, a)| a.role == FileRole::Prod && a.summary.has_metamorphic_matrix_test)
        .map(|(rel, _)| rel)
        .collect();
    let covered_test_modules: BTreeSet<(String, String)> = graph
        .files
        .values()
        .filter(|a| a.role == FileRole::Test && a.summary.has_metamorphic_matrix_test)
        .flat_map(|a| a.summary.test_imported_modules.iter().cloned())
        .collect();

    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod || scope_files.is_some_and(|s| !s.contains(rel_path)) {
            continue;
        }
        let Some(line) = analyzed.summary.security_lexer_line else {
            continue;
        };
        if analyzed.summary.has_metamorphic_matrix_test
            || prod_matrix_files
                .iter()
                .any(|other| workspace::is_same_component_pair(rel_path, other))
        {
            continue;
        }
        let linked_test_covers =
            mod_idx
                .file_mod
                .get(rel_path)
                .is_some_and(|(pkg, mod_path)| {
                    let top = mod_path.split("::").next().unwrap_or(mod_path);
                    let leaf = mod_path.rsplit("::").next().unwrap_or(mod_path);
                    covered_test_modules.contains(&(pkg.clone(), top.to_owned()))
                        || covered_test_modules.contains(&(pkg.clone(), leaf.to_owned()))
                        || ((mod_path == "lib" || mod_path == "main")
                            && analyzed.summary.prod_item_kinds.iter().any(|k| {
                                covered_test_modules.contains(&(pkg.clone(), k.name.clone()))
                            }))
                });
        if !linked_test_covers {
            findings.push(SignalFinding {
                rule_id: "SIG-SECURITY-LEXER-MATRIX-001".to_owned(),
                file: rel_path.clone(),
                line,
                detail: "missing_metamorphic_matrix_test".to_owned(),
                message: "backslash/path normalizer loop lacks multi-separator/quote metamorphic matrix test".to_owned(),
            });
        }
    }
}

fn is_cqs_query_name(name: &str) -> bool {
    name.starts_with("check_")
        || name.starts_with("validate_")
        || name.starts_with("is_")
        || name.starts_with("has_")
        || name.starts_with("compute_")
}

fn append_unsafe_surface_signals(
    graph: &WorkspaceGraph,
    mod_idx: &WorkspaceModIndex<'_>,
    policy: &BoundariesPolicy,
    scope_files: Option<&BTreeSet<String>>,
    findings: &mut Vec<SignalFinding>,
) {
    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod || scope_files.is_some_and(|s| !s.contains(rel_path)) {
            continue;
        }
        let Some((pkg, _)) = mod_idx.file_mod.get(rel_path) else {
            continue;
        };
        if !policy.crate_allows_unsafe(pkg) {
            continue;
        }
        for surf in &analyzed.summary.unsafe_surfaces {
            findings.push(SignalFinding {
                rule_id: "SIG-UNSAFE-SURFACE-001".to_owned(),
                file: rel_path.clone(),
                line: surf.line.max(1),
                detail: format!("{}:{}", surf.kind, surf.symbol),
                message: format!(
                    "unsafe boundary `{}` (`{}`) in `allow_unsafe` crate `{pkg}` (safety_doc={})",
                    surf.kind, surf.symbol, surf.has_safety_doc
                ),
            });
        }
        for usage in &analyzed.summary.unsafe_usages {
            if usage.kind == "unsafe_block" {
                findings.push(SignalFinding {
                    rule_id: "SIG-UNSAFE-SURFACE-001".to_owned(),
                    file: rel_path.clone(),
                    line: usage.line.max(1),
                    detail: format!("unsafe_block:{}", usage.symbol),
                    message: format!(
                        "`unsafe` block in `{}` inside `allow_unsafe` crate `{pkg}`",
                        usage.symbol
                    ),
                });
            }
        }
    }
}

fn is_write_named_fn(name: &str) -> bool {
    name.starts_with("save_") || name.starts_with("write_") || name.starts_with("delete_")
}

#[cfg(test)]
mod tests {
    #[test]
    fn v62_multicrate_allow_unsafe_audit_surface_and_baseline_ratchet() {
        use crate::audit::{AuditBaselineMode, AuditOptions, AuditScopeMode, run_audit};
        use crate::scip::ScipMode;
        use crate::vcs::GitMode;
        use crate::workspace::{AgentEnv, WorkspacePaths};

        let pol = "[[zones]]\nname=\"core\"\nprofile=\"application\"\ncrates=[\"foo-core\"]\n[[zones]]\nname=\"simd\"\nprofile=\"application\"\ncrates=[\"foo-simd\"]\nallow_depends_on=[\"core\"]\nallow_unsafe=true\n";
        let s_toml = "[package]\nname=\"foo-simd\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\nfoo-core={path=\"../foo-core\"}\n";
        let s_rs = "unsafe extern \"C\" { fn c_add(x: i32) -> i32; }\npub unsafe trait Ext {}\n/// # Safety\npub unsafe fn run(x: i32) -> i32 { unsafe { c_add(x) } }\n";
        let c_toml = "[package]\nname=\"foo-core\"\nversion=\"0.1.0\"\nedition=\"2024\"\n";
        let ws = "[workspace]\nmembers=[\"crates/foo-core\",\"crates/foo-simd\"]\nresolver=\"2\"\n";
        let repo = tempfile::TempDir::new().unwrap();
        for (rel, body) in [
            ("Cargo.toml", ws),
            ("boundaries.toml", pol),
            ("crates/foo-core/Cargo.toml", c_toml),
            (
                "crates/foo-core/src/lib.rs",
                "pub fn safe_core(x: i32) -> i32 { x + 1 }\n",
            ),
            ("crates/foo-simd/Cargo.toml", s_toml),
            ("crates/foo-simd/src/lib.rs", s_rs),
        ] {
            let p = repo.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let paths = WorkspacePaths::new(repo.path(), None).unwrap();
        let run_sigs = |baseline_mode: AuditBaselineMode, agent: bool| -> Vec<String> {
            let res = run_audit(
                &paths,
                &AuditOptions {
                    scope_mode: AuditScopeMode::FullRepo,
                    scip_mode: ScipMode::Off,
                    git_mode: GitMode::Off,
                    baseline_mode,
                    unlock_config: !agent,
                    agent_env: AgentEnv::new(agent),
                    ..AuditOptions::default()
                },
            )
            .unwrap();
            assert_eq!(res.exit_code, 0);
            res.report
                .signals
                .unwrap()
                .into_iter()
                .filter(|s| s.rule_id == "SIG-UNSAFE-SURFACE-001")
                .map(|s| format!("{}:{}", s.file, s.detail))
                .collect()
        };
        let sigs = run_sigs(AuditBaselineMode::None, true);
        assert!(
            sigs.iter()
                .all(|s| s.starts_with("crates/foo-simd/src/lib.rs:"))
        );
        let joined = sigs.join(",");
        assert!(
            joined.contains("extern_block:")
                && joined.contains("pub_unsafe_trait:")
                && joined.contains("pub_unsafe_fn:")
                && joined.contains("unsafe_block:")
        );
        assert_eq!(run_sigs(AuditBaselineMode::Write, false), sigs);
        assert_eq!(
            run_sigs(AuditBaselineMode::Diff, true),
            Vec::<String>::new()
        );
    }
}
