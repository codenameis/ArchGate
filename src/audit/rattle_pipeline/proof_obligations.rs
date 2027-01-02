//! Formal Proof-Obligation compiler mapping 5-axis `WorkspaceAlgebraIr` facts to typed
//! falsification obligations (`PO-*`) for Tier 3 SLM (`RG-SLM-005` / `RG-SLM-006` / `RG-SLM-007`).

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Expr, ExprIndex, ExprMethodCall, Lit, Local, Pat};

use crate::graph::slice_facts::{
    LinkedContextSnippet, ProofObligation, SlmSliceCandidate, SlmTaskKind,
};

use super::algebra_ir::{FnRetKind, MethodAlgebraFact, WorkspaceAlgebraIr};

const MAX_OBLIGATIONS_PER_SCOUT: usize = 4;
const MAX_CROSS_FILE_OBLIGATIONS: usize = 8;
const WITNESS_SNIPPET_MAX_LINES: usize = 24;

pub(super) fn fn_obligation_score(ir: &WorkspaceAlgebraIr, rel: &str, enclosing_fn: &str) -> u8 {
    let (owner, fn_name) = split_owner_fn(rel, enclosing_fn);
    let Some(m) = ir.method_fact(rel, owner, fn_name) else {
        return 0;
    };
    let mut dummy = Vec::new();
    let mut witnesses = Vec::new();
    collect_method_obligations(ir, m, &mut dummy, &mut witnesses);
    if dummy.is_empty() { 0 } else { 4 }
}

pub(super) fn collect_candidate_obligations(
    ir: &WorkspaceAlgebraIr,
    scout: &SlmSliceCandidate,
    max_linked_lines: usize,
) -> (Vec<ProofObligation>, Vec<LinkedContextSnippet>) {
    match scout.task_kind {
        SlmTaskKind::DiffLogicAndInvariantScout => {
            let (owner, fn_name) =
                split_owner_fn(&scout.code_slice.file, &scout.static_facts.enclosing_fn);
            let Some(m) = ir.method_fact(&scout.code_slice.file, owner, fn_name) else {
                return (Vec::new(), Vec::new());
            };
            let mut obs = Vec::new();
            let mut peer_sites = Vec::new();
            collect_method_obligations(ir, m, &mut obs, &mut peer_sites);
            if obs.is_empty() {
                return (Vec::new(), Vec::new());
            }
            let witnesses = build_witness_snippets(ir, scout, &peer_sites, max_linked_lines);
            (obs, witnesses)
        }
        SlmTaskKind::TestOracleQuality => {
            let prod_code: String = scout
                .static_facts
                .linked_context
                .iter()
                .filter(|s| s.relation == "prod_api")
                .map(|s| s.code.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let obs = build_test_oracle_obligation(scout, &prod_code)
                .into_iter()
                .collect();
            (obs, Vec::new())
        }
        _ => (Vec::new(), Vec::new()),
    }
}

pub(super) fn collect_cross_file_obligations(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
) -> Vec<ProofObligation> {
    let mut out = Vec::new();
    collect_split_impl_cycles(ir, diff_files, &mut out);
    collect_cross_file_equiv_predicates(ir, diff_files, &mut out);
    collect_cross_file_derived_drift(ir, diff_files, &mut out);
    collect_cross_file_state_asymmetry(ir, diff_files, &mut out);
    collect_cross_file_fallback_collapse(ir, diff_files, &mut out);
    out.into_iter().take(MAX_CROSS_FILE_OBLIGATIONS).collect()
}

struct PeerWitness {
    symbol: String,
    file: String,
    start_line: usize,
    end_line: usize,
}

fn collect_method_obligations(
    ir: &WorkspaceAlgebraIr,
    m: &MethodAlgebraFact,
    out: &mut Vec<ProofObligation>,
    witnesses: &mut Vec<PeerWitness>,
) {
    collect_conserve_obligations(ir, m, out);
    collect_bound_monotone_complexity(ir, m, out);
    collect_domain_obligations(m, out);
    collect_cross_method_peer_obligations(ir, m, out, witnesses);
    if out.len() > MAX_OBLIGATIONS_PER_SCOUT {
        out.drain(MAX_OBLIGATIONS_PER_SCOUT..);
    }
}

fn collect_conserve_obligations(
    ir: &WorkspaceAlgebraIr,
    m: &MethodAlgebraFact,
    out: &mut Vec<ProofObligation>,
) {
    for &(line, ref recv_owner, ref callee) in &m.discarded_calls {
        let lookup_owner = recv_owner.clone().or_else(|| m.owner.clone());
        let ret = ir
            .fn_returns
            .get(&(lookup_owner, callee.clone()))
            .or_else(|| ir.fn_returns.get(&(None, callee.clone())));
        if let Some(FnRetKind::DomainEnum(en)) = ret {
            out.push(ProofObligation {
                id: "PO-CONSERVE-001".to_owned(),
                axis: "CONSERVE".to_owned(),
                claim: format!("discarded return value of `{callee}()` must not lose domain enum `{en}` failure/unchanged variant"),
                witness_sites: vec![format!("{}:{line}", m.file)],
                falsify_prompt: format!("trace what state diverges when `{callee}()` returns a non-success variant of `{en}` and callers ignore it"),
            });
            break;
        }
    }
    if let Some((line, param, en, guard)) = m.early_enum_drops.first() {
        out.push(ProofObligation {
            id: "PO-CONSERVE-002".to_owned(),
            axis: "CONSERVE".to_owned(),
            claim: format!("early-return path guarded by `{guard}` must preserve all variants of `{param}: {en}`"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("pass each variant of `{en}` not matched by `{guard}` into `{}` and check if its effect is dropped", m.name),
        });
    }
    let owner_hashes = collect_owner_hash_writes(ir, m);
    if let Some((line, field)) = m.zero_checks.iter().find(|(_, f)| owner_hashes.contains(f)) {
        out.push(ProofObligation {
            id: "PO-CONSERVE-003".to_owned(),
            axis: "CONSERVE".to_owned(),
            claim: format!("hash field `{field}` must not use integer `0` as an uninitialized sentinel"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("check whether a legitimate hash value `0` collides with the uninitialized check on `{field}` (use `Option<u64>`)"),
        });
    }
}

fn collect_bound_monotone_complexity(
    ir: &WorkspaceAlgebraIr,
    m: &MethodAlgebraFact,
    out: &mut Vec<ProofObligation>,
) {
    if let Some((line, base, sub_c, floor_k)) = m.interval_floors.first() {
        out.push(ProofObligation {
            id: "PO-BOUND-001".to_owned(),
            axis: "BOUND".to_owned(),
            claim: format!("clamped value `({base} - {sub_c}).max({floor_k})` must stay <= `{base}`"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("test `{base} = {mid}` (< {floor_k}): verify whether `.max({floor_k})` overflows the upper bound `{base}`", mid = (floor_k * 0.6).round()),
        });
    }
    for (line, cached, src) in &m.cardinality_deltas {
        if src.contains("total") || src.contains("_seq") || src.ends_with("_id") {
            continue;
        }
        let non_monotone = ir
            .collection_muts
            .get(src)
            .is_some_and(|&(add, rem)| add && rem)
            || (ir.method_reads_len.contains_key(src)
                && ir
                    .method_reads_len
                    .get(src)
                    .and_then(|b| ir.collection_muts.get(b))
                    .is_some_and(|&(add, rem)| add && rem));
        if non_monotone {
            out.push(ProofObligation {
                id: "PO-MONOTONE-001".to_owned(),
                axis: "MONOTONE".to_owned(),
                claim: format!("cardinality delta `{src}` vs `{cached}` must detect simultaneous add+remove replacements"),
                witness_sites: vec![format!("{}:{line}", m.file)],
                falsify_prompt: format!("trace 1 add + 1 remove in the same tick so `{src}` stays equal to `{cached}`; check if a state-sync event is missed"),
            });
            break;
        }
    }
    if let Some((line, step_var, callee)) = m.linear_search_loops.first() {
        out.push(ProofObligation {
            id: "PO-COMPLEXITY-001".to_owned(),
            axis: "COMPLEXITY".to_owned(),
            claim: format!("loop stepping `{step_var}` linearly calls `{callee}` up to O(N) times"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("check whether `{callee}` is monotone over prefix length `{step_var}` and can use O(log N) binary search instead of unit-step iteration"),
        });
    }
}

fn collect_domain_obligations(m: &MethodAlgebraFact, out: &mut Vec<ProofObligation>) {
    if let Some((line, guard, skipped)) = m.sync_early_skips.first() {
        out.push(ProofObligation {
            id: "PO-SYNC-SKIP-001".to_owned(),
            axis: "DOMAIN".to_owned(),
            claim: format!("early return on `{guard}` skipping `{skipped}` must not leave stale state or visual occlusion"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("trace when `{guard}` is true and `{skipped}` is skipped: check if an active mode/backdrop/state stays out of sync with sibling rendering"),
        });
    }
    if let Some((line, flag, field, callee)) = m.hetero_loop_broadcasts.first() {
        out.push(ProofObligation {
            id: "PO-LOOP-POLARITY-001".to_owned(),
            axis: "DOMAIN".to_owned(),
            claim: format!("loop varying `{flag}` passes loop-invariant `self.{field}` unchanged to `{callee}`"),
            witness_sites: vec![format!("{}:{line}", m.file)],
            falsify_prompt: format!("test two loop iterations with opposite values of `{flag}`: verify whether applying identical `self.{field}` inverts contrast or violates per-item invariants"),
        });
    }
}

fn collect_cross_method_peer_obligations(
    ir: &WorkspaceAlgebraIr,
    m: &MethodAlgebraFact,
    out: &mut Vec<ProofObligation>,
    witnesses: &mut Vec<PeerWitness>,
) {
    let Some(owner) = m.owner.as_deref() else {
        return;
    };
    let Some(peers) = ir.struct_methods.get(owner) else {
        return;
    };
    if let Some((ob, pw)) = find_peer_derived_drift(owner, m, peers) {
        witnesses.push(pw);
        out.push(ob);
    }
    for (line, fa, fb) in &m.compared_field_pairs {
        if let Some((wr, updated, stale)) = peers.iter().find_map(|p| {
            if p.name == m.name || p.written_fields.len() < 2 {
                return None;
            }
            let has_a = p.written_fields.contains(fa);
            let has_b = p.written_fields.contains(fb);
            if has_b && !has_a {
                Some((p, fb, fa))
            } else if has_a && !has_b {
                Some((p, fa, fb))
            } else {
                None
            }
        }) {
            witnesses.push(PeerWitness {
                symbol: format!("{owner}::{}", wr.name),
                file: wr.file.clone(),
                start_line: wr.start_line,
                end_line: wr.end_line,
            });
            out.push(ProofObligation {
                id: "PO-STATE-001".to_owned(),
                axis: "STATE".to_owned(),
                claim: format!("coupled fields `{fa}` and `{fb}` compared here diverge when `{}` updates only `{updated}` (leaving `{stale}`)", wr.name),
                witness_sites: vec![format!("{}:{line}", m.file), format!("{}:{}", wr.file, wr.start_line)],
                falsify_prompt: format!("call `{}` then `{}` and trace whether `{fa} == {fb}` unexpectedly flips false or drops state", wr.name, m.name),
            });
            break;
        }
    }
    for (line, emp, pop) in &m.empty_fallback_fields {
        if let Some(consumer) = peers.iter().find(|p| {
            p.iterated_collection_fields
                .iter()
                .any(|(_, col)| col == emp || col.ends_with(emp))
        }) {
            witnesses.push(PeerWitness {
                symbol: format!("{owner}::{}", consumer.name),
                file: consumer.file.clone(),
                start_line: consumer.start_line,
                end_line: consumer.end_line,
            });
            out.push(ProofObligation {
                id: "PO-FALLBACK-001".to_owned(),
                axis: "FALLBACK".to_owned(),
                claim: format!("fallback initializes `{emp}` empty while `{pop}` is populated; `{}` iterates `{emp}`", consumer.name),
                witness_sites: vec![format!("{}:{line}", m.file), format!("{}:{}", consumer.file, consumer.start_line)],
                falsify_prompt: format!("trigger the error/fallback path and check whether `{}` skips watching or syncing `{pop}` because `{emp}` is empty", consumer.name),
            });
            break;
        }
    }
    for (line, hash, snip) in &m.decision_predicates {
        if let Some(dup) = peers
            .iter()
            .find(|p| p.name != m.name && p.decision_predicates.iter().any(|(_, ph, _)| ph == hash))
        {
            out.push(ProofObligation {
                id: "PO-EQUIV-001".to_owned(),
                axis: "EQUIV".to_owned(),
                claim: format!("duplicate compound decision predicate `{snip}` appears in both `{}` and `{}`", m.name, dup.name),
                witness_sites: vec![format!("{}:{line}", m.file), format!("{}:{}", dup.file, dup.start_line)],
                falsify_prompt: "check whether duplicating this predicate risks divergence across edits; verify both sites agree on edge conditions".to_owned(),
            });
            break;
        }
    }
}

fn find_peer_derived_drift(
    owner: &str,
    m: &MethodAlgebraFact,
    peers: &[MethodAlgebraFact],
) -> Option<(ProofObligation, PeerWitness)> {
    for (field, guard) in &m.guarded_reads {
        for p in peers {
            if p.name == m.name || p.guarded_reads.iter().any(|(pf, _)| pf == field) {
                continue;
            }
            if let Some((ln, _, _)) = p.unguarded_out_reads.iter().find(|(_, uf, _)| uf == field) {
                let pw = PeerWitness {
                    symbol: format!("{owner}::{}", p.name),
                    file: p.file.clone(),
                    start_line: p.start_line,
                    end_line: p.end_line,
                };
                let ob = ProofObligation {
                    id: "PO-DERIVED-001".to_owned(),
                    axis: "EQUIV".to_owned(),
                    claim: format!(
                        "derived field `{field}` guarded by `{guard}` in `{}` is read unguarded in peer `{}`",
                        m.name, p.name
                    ),
                    witness_sites: vec![
                        format!("{}:{}", m.file, m.start_line),
                        format!("{}:{ln}", p.file),
                    ],
                    falsify_prompt: format!(
                        "evaluate both methods when `{guard}` is active: verify whether the exported/returned value diverges from the effective runtime value of `{field}`"
                    ),
                };
                return Some((ob, pw));
            }
        }
    }
    for (ln, field, out_field) in &m.unguarded_out_reads {
        if m.guarded_reads.iter().any(|(mf, _)| mf == field) {
            continue;
        }
        for p in peers {
            if p.name == m.name {
                continue;
            }
            if let Some((_, guard)) = p.guarded_reads.iter().find(|(pf, _)| pf == field) {
                let pw = PeerWitness {
                    symbol: format!("{owner}::{}", p.name),
                    file: p.file.clone(),
                    start_line: p.start_line,
                    end_line: p.end_line,
                };
                let ob = ProofObligation {
                    id: "PO-DERIVED-001".to_owned(),
                    axis: "EQUIV".to_owned(),
                    claim: format!(
                        "derived field `{field}` exposed unguarded via `{out_field}` in `{}` is guarded by `{guard}` in peer `{}`",
                        m.name, p.name
                    ),
                    witness_sites: vec![
                        format!("{}:{ln}", m.file),
                        format!("{}:{}", p.file, p.start_line),
                    ],
                    falsify_prompt: format!(
                        "evaluate both methods when `{guard}` is active: verify whether `{out_field}` contradicts the effective runtime value of `{field}`"
                    ),
                };
                return Some((ob, pw));
            }
        }
    }
    None
}

fn collect_split_impl_cycles(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
    out: &mut Vec<ProofObligation>,
) {
    for (owner, methods) in &ir.struct_methods {
        let mut method_file: BTreeMap<&str, &str> = BTreeMap::new();
        for m in methods {
            method_file.insert(m.name.as_str(), m.file.as_str());
        }
        let mut file_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
        for m in methods {
            for (_, callee) in &m.self_callees {
                if let Some(&dst_file) = method_file.get(callee.as_str())
                    && dst_file != m.file.as_str()
                {
                    file_edges.insert((m.file.as_str(), dst_file));
                }
            }
        }
        let mut seen = BTreeSet::new();
        for &(a, b) in &file_edges {
            if file_edges.contains(&(b, a))
                && (diff_files.contains(a) || diff_files.contains(b))
                && seen.insert((a.min(b), a.max(b)))
            {
                out.push(ProofObligation {
                    id: "PO-COUPLE-001".to_owned(),
                    axis: "COUPLE".to_owned(),
                    claim: format!("split `impl {owner}` has mutual `self.method()` call cycle between `{a}` and `{b}`"),
                    witness_sites: vec![a.to_owned(), b.to_owned()],
                    falsify_prompt: format!("confirm bidirectional calls inside `impl {owner}` across `{a}` <-> `{b}` and recommend cutting the feedback edge or keeping cohesive"),
                });
            }
        }
    }
}

fn collect_cross_file_equiv_predicates(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
    out: &mut Vec<ProofObligation>,
) {
    for (owner, methods) in &ir.struct_methods {
        let mut by_hash: BTreeMap<u64, Vec<(&MethodAlgebraFact, usize, &str)>> = BTreeMap::new();
        for m in methods {
            for (ln, h, txt) in &m.decision_predicates {
                by_hash.entry(*h).or_default().push((m, *ln, txt.as_str()));
            }
        }
        for group in by_hash.into_values() {
            if group.len() < 2 {
                continue;
            }
            let touches = group.iter().any(|(m, _, _)| diff_files.contains(&m.file));
            let distinct_files: BTreeSet<&str> =
                group.iter().map(|(m, _, _)| m.file.as_str()).collect();
            if touches
                && distinct_files.len() >= 2
                && let (Some((a, al, txt)), Some((b, bl, _))) = (group.first(), group.get(1))
            {
                out.push(ProofObligation {
                    id: "PO-EQUIV-001".to_owned(),
                    axis: "EQUIV".to_owned(),
                    claim: format!("duplicate decision predicate `{txt}` across split `impl {owner}`"),
                    witness_sites: vec![format!("{}:{al}", a.file), format!("{}:{bl}", b.file)],
                    falsify_prompt: "check if the duplicated predicate can diverge across files or should be centralized into a single helper".to_owned(),
                });
            }
        }
    }
}

fn collect_cross_file_derived_drift(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
    out: &mut Vec<ProofObligation>,
) {
    for (owner, methods) in &ir.struct_methods {
        for m in methods {
            for (field, guard) in &m.guarded_reads {
                for peer in methods {
                    if peer.name == m.name || peer.guarded_reads.iter().any(|(f, _)| f == field) {
                        continue;
                    }
                    if let Some((ln, _, out_field)) =
                        peer.unguarded_out_reads.iter().find(|(_, f, _)| f == field)
                        && (diff_files.contains(&m.file) || diff_files.contains(&peer.file))
                    {
                        out.push(ProofObligation {
                            id: "PO-DERIVED-001".to_owned(),
                            axis: "EQUIV".to_owned(),
                            claim: format!("`{owner}` overrides `{field}` under `{guard}` in `{}` but exposes it unguarded via `{out_field}` in `{}`", m.name, peer.name),
                            witness_sites: vec![format!("{}:{}", m.file, m.start_line), format!("{}:{ln}", peer.file)],
                            falsify_prompt: format!("evaluate both methods when `{guard}` holds; flag if `{out_field}` contradicts the effective runtime `{field}`"),
                        });
                        break;
                    }
                }
            }
        }
    }
}

fn collect_cross_file_state_asymmetry(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
    out: &mut Vec<ProofObligation>,
) {
    for (owner, methods) in &ir.struct_methods {
        for m in methods {
            for (ln, fa, fb) in &m.compared_field_pairs {
                if let Some((wr, updated, stale)) = methods.iter().find_map(|p| {
                    if p.name == m.name
                        || p.written_fields.len() < 2
                        || (!diff_files.contains(&m.file) && !diff_files.contains(&p.file))
                    {
                        return None;
                    }
                    let has_a = p.written_fields.contains(fa);
                    let has_b = p.written_fields.contains(fb);
                    if has_b && !has_a {
                        Some((p, fb, fa))
                    } else if has_a && !has_b {
                        Some((p, fa, fb))
                    } else {
                        None
                    }
                }) {
                    out.push(ProofObligation {
                        id: "PO-STATE-001".to_owned(),
                        axis: "STATE".to_owned(),
                        claim: format!("`{owner}` compares `{fa}` vs `{fb}` in `{}` but `{}` updates only `{updated}` (leaving `{stale}`)", m.name, wr.name),
                        witness_sites: vec![format!("{}:{ln}", m.file), format!("{}:{}", wr.file, wr.start_line)],
                        falsify_prompt: format!("trace `{}` followed by `{}` for stale comparison or lost state", wr.name, m.name),
                    });
                    break;
                }
            }
        }
    }
}

fn collect_cross_file_fallback_collapse(
    ir: &WorkspaceAlgebraIr,
    diff_files: &BTreeSet<String>,
    out: &mut Vec<ProofObligation>,
) {
    for (owner, methods) in &ir.struct_methods {
        for m in methods {
            for (ln, emp, pop) in &m.empty_fallback_fields {
                if let Some(cons) = methods.iter().find(|p| {
                    p.iterated_collection_fields
                        .iter()
                        .any(|(_, c)| c == emp || c.ends_with(emp))
                        && (diff_files.contains(&m.file) || diff_files.contains(&p.file))
                }) {
                    out.push(ProofObligation {
                        id: "PO-FALLBACK-001".to_owned(),
                        axis: "FALLBACK".to_owned(),
                        claim: format!("`{owner}` fallback in `{}` leaves `{emp}` empty while `{pop}` is set, starving `{}`", m.name, cons.name),
                        witness_sites: vec![format!("{}:{ln}", m.file), format!("{}:{}", cons.file, cons.start_line)],
                        falsify_prompt: format!("trace the fallback path into `{}` and confirm whether `{pop}` is dropped from watching/syncing", cons.name),
                    });
                }
            }
        }
    }
}

fn build_test_oracle_obligation(
    scout: &SlmSliceCandidate,
    prod_code: &str,
) -> Option<ProofObligation> {
    #[derive(Default)]
    struct TestOracleScan {
        str_literals: Vec<String>,
        discarded_binding: bool,
        index_zero_only: bool,
    }

    impl<'ast> Visit<'ast> for TestOracleScan {
        fn visit_local(&mut self, n: &'ast Local) {
            if matches!(&n.pat, Pat::Wild(_)) {
                self.discarded_binding = true;
            }
            visit::visit_local(self, n);
        }

        fn visit_lit(&mut self, l: &'ast Lit) {
            if let Lit::Str(ls) = l {
                let s = ls.value();
                if (s.contains('-') || s.contains('_')) && self.str_literals.len() < 4 {
                    self.str_literals.push(s);
                }
            }
        }

        fn visit_expr_index(&mut self, n: &'ast ExprIndex) {
            if matches!(&*n.index, Expr::Lit(l) if matches!(&l.lit, Lit::Int(li) if li.base10_digits() == "0"))
            {
                self.index_zero_only = true;
            }
            visit::visit_expr_index(self, n);
        }

        fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
            if n.method == "first"
                || (n.method == "get"
                    && n.args
                        .first()
                        .is_some_and(|a| matches!(a, Expr::Lit(l) if matches!(&l.lit, Lit::Int(li) if li.base10_digits() == "0"))))
            {
                self.index_zero_only = true;
            }
            visit::visit_expr_method_call(self, n);
        }

        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            let compact: String = m
                .tokens
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact.contains("[0]")
                || compact.contains(".first()")
                || compact.contains(".get(0)")
            {
                self.index_zero_only = true;
            }
            visit::visit_macro(self, m);
        }
    }

    let stripped: String = scout
        .code_slice
        .numbered_code
        .lines()
        .filter(|l| !l.trim_start().starts_with('-'))
        .map(|l| l.split_once('|').map_or(l, |(_, body)| body))
        .collect::<Vec<_>>()
        .join("\n");
    let wrapped = format!("fn __t() {{\n{stripped}\n}}");
    let ast = syn::parse_file(&wrapped)
        .or_else(|_| syn::parse_file(&stripped))
        .ok()?;
    let mut scan = TestOracleScan::default();
    scan.visit_file(&ast);

    let prod_has_prefix_guard = prod_code.contains("starts_with(")
        || prod_code.contains("strip_prefix(")
        || prod_code.contains("matches!(");
    let prod_has_multi_push = prod_code.contains(".push(") || prod_code.contains("extend(");
    let mut gaps = Vec::new();
    if prod_has_prefix_guard && !scan.str_literals.is_empty() {
        gaps.push(format!(
            "string literals {:?} may trigger a prefix/variant fast-path bypass in prod_api",
            scan.str_literals
        ));
    }
    if scan.discarded_binding {
        gaps.push(
            "test discards a return/root value (`let _ = ...`) without asserting it".to_owned(),
        );
    }
    if scan.index_zero_only && prod_has_multi_push {
        gaps.push("test asserts index `[0]` / `.first()` while prod_api emits multiple items; elements `[1..]` could occlude or corrupt output".to_owned());
    }
    if gaps.is_empty() {
        return None;
    }
    Some(ProofObligation {
        id: "PO-ORACLE-001".to_owned(),
        axis: "ORACLE".to_owned(),
        claim: "test assertions must fail when targeted branch or full multi-item output breaks"
            .to_owned(),
        witness_sites: vec![format!("{}:{}", scout.code_slice.file, scout.target_line)],
        falsify_prompt: format!("check oracle gaps: {}", gaps.join("; ")),
    })
}

fn collect_owner_hash_writes(ir: &WorkspaceAlgebraIr, m: &MethodAlgebraFact) -> BTreeSet<String> {
    let mut set = m.hash_writes.clone();
    if let Some(owner) = m.owner.as_deref()
        && let Some(peers) = ir.struct_methods.get(owner)
    {
        for p in peers {
            set.extend(p.hash_writes.iter().cloned());
        }
    }
    set
}

fn build_witness_snippets(
    ir: &WorkspaceAlgebraIr,
    scout: &SlmSliceCandidate,
    peers: &[PeerWitness],
    max_linked_lines: usize,
) -> Vec<LinkedContextSnippet> {
    let mut out = Vec::new();
    let mut used: usize = scout
        .static_facts
        .linked_context
        .iter()
        .map(|s| s.code.lines().count())
        .sum();
    for pw in peers {
        if used >= max_linked_lines {
            break;
        }
        let dup = scout
            .static_facts
            .linked_context
            .iter()
            .chain(out.iter())
            .any(|s| s.file == pw.file && s.start_line == pw.start_line);
        if dup {
            continue;
        }
        let avail = max_linked_lines
            .saturating_sub(used)
            .min(WITNESS_SNIPPET_MAX_LINES);
        if avail < 3 {
            break;
        }
        if let Some(code) = ir.snippet_lines(&pw.file, pw.start_line, pw.end_line, avail) {
            used = used.saturating_add(code.lines().count());
            out.push(LinkedContextSnippet {
                relation: "obligation_witness".to_owned(),
                symbol: pw.symbol.clone(),
                file: pw.file.clone(),
                start_line: pw.start_line,
                end_line: pw.end_line,
                code,
            });
        }
    }
    out
}

fn split_owner_fn<'a>(rel: &str, enclosing: &'a str) -> (Option<&'a str>, &'a str) {
    let trimmed = enclosing
        .strip_prefix(rel)
        .and_then(|s| s.strip_prefix("::"))
        .unwrap_or(enclosing);
    match trimmed.rsplit_once("::") {
        Some((owner, func)) => (Some(owner.rsplit("::").next().unwrap_or(owner)), func),
        None => (None, trimmed),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn emits_conserve_obligations_and_skips_fixed_controls() {
        use super::{super::algebra_ir::WorkspaceAlgebraIr, collect_method_obligations};
        use crate::{graph, workspace::WorkspacePaths};
        let tmp = tempfile::TempDir::new().unwrap();
        let src = concat!(
            "pub enum Outcome { Ok, Unchanged, Failed }\n",
            "pub enum Mode { Fresh, SameTarget, Switch }\n",
            "pub struct S { hash: u64, opt_hash: Option<u64>, count: u64 }\n",
            "impl S {\n",
            "  fn reload_inner(&mut self) -> Outcome { Outcome::Ok }\n",
            "  fn bad_discard(&mut self) { drop(self.reload_inner()); }\n",
            "  fn ok_match(&mut self) { match self.reload_inner() { Outcome::Failed => {}, _ => {} } }\n",
            "  fn bad_pop(&mut self, v: &mut Vec<i32>) { drop(v.pop()); }\n",
            "  fn bad_early(&mut self, mode: Mode) -> Outcome {\n",
            "    let is_sw = matches!(mode, Mode::Switch);\n",
            "    if !is_sw { return self.reload_inner(); }\n",
            "    Outcome::Ok\n",
            "  }\n",
            "  fn ok_early(&mut self, mode: Mode) -> Outcome {\n",
            "    let is_sw = matches!(mode, Mode::Switch);\n",
            "    if !is_sw { let _ = matches!(mode, Mode::Fresh); return self.reload_inner(); }\n",
            "    Outcome::Ok\n",
            "  }\n",
            "  fn bad_hash(&mut self, h: u64) {\n",
            "    let mut hasher = std::collections::hash_map::DefaultHasher::new();\n",
            "    let _ = h;\n",
            "    let v = std::hash::Hasher::finish(&hasher);\n",
            "    if self.hash == 0 { self.hash = v; }\n",
            "    if self.count == 0 { self.count += 1; }\n",
            "    if self.opt_hash.is_none() { self.opt_hash = Some(v); }\n",
            "  }\n",
            "}\n",
        );
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
        let wp = WorkspacePaths::new(tmp.path(), None).unwrap();
        let g = graph::analyze_workspace(&wp).unwrap();
        let ir = WorkspaceAlgebraIr::build(&wp, &g);
        let ids_for = |name: &str| {
            let m = ir.method_fact("src/lib.rs", Some("S"), name).unwrap();
            let (mut obs, mut ws) = (Vec::new(), Vec::new());
            collect_method_obligations(&ir, m, &mut obs, &mut ws);
            obs.into_iter().map(|o| o.id).collect::<Vec<_>>()
        };
        assert!(ids_for("bad_discard").contains(&"PO-CONSERVE-001".to_owned()));
        assert!(!ids_for("ok_match").contains(&"PO-CONSERVE-001".to_owned()));
        assert!(!ids_for("bad_pop").contains(&"PO-CONSERVE-001".to_owned()));
        assert!(ids_for("bad_early").contains(&"PO-CONSERVE-002".to_owned()));
        assert!(!ids_for("ok_early").contains(&"PO-CONSERVE-002".to_owned()));
        assert!(ids_for("bad_hash").contains(&"PO-CONSERVE-003".to_owned()));
    }

    #[test]
    fn emits_bound_monotone_complexity_obligations_and_skips_fixed_controls() {
        use super::{super::algebra_ir::WorkspaceAlgebraIr, collect_method_obligations};
        use crate::{graph, workspace::WorkspacePaths};
        let tmp = tempfile::TempDir::new().unwrap();
        let src = concat!(
            "pub struct S { items: Vec<i32>, last_items: usize, total: usize, last_total: usize }\n",
            "impl S {\n",
            "  fn mutate(&mut self) { self.items.push(1); self.items.retain(|x| *x > 0); self.total += 1; }\n",
            "  fn item_count(&self) -> usize { self.items.len() }\n",
            "  fn bad_bound(w: f32) -> f32 { (w - 24.0).max(200.0) }\n",
            "  fn ok_bound(w: f32) -> f32 { (w - 24.0).max(w.min(48.0)) }\n",
            "  fn ok_min1(w: usize) -> usize { (w - 1).max(1) }\n",
            "  fn bad_delta(&mut self) -> bool {\n",
            "    let n = self.item_count();\n",
            "    let ch = n > self.last_items;\n",
            "    self.last_items = n;\n",
            "    ch\n",
            "  }\n",
            "  fn ok_delta(&mut self) -> bool {\n",
            "    let ch = self.total > self.last_total;\n",
            "    self.last_total = self.total;\n",
            "    ch\n",
            "  }\n",
            "  fn measure(&mut self, _s: &[char], _max: f32) -> f32 { 1.0 }\n",
            "  fn bad_loop(&mut self, chars: &[char], max_w: f32) {\n",
            "    let mut keep = chars.len();\n",
            "    while keep > 1 {\n",
            "      let w = self.measure(&chars[..keep], max_w);\n",
            "      if w <= max_w { break; }\n",
            "      keep -= 1;\n",
            "    }\n",
            "  }\n",
            "  fn ok_binsearch(&mut self, chars: &[char], max_w: f32) {\n",
            "    let (mut lo, mut hi) = (1usize, chars.len());\n",
            "    while lo <= hi {\n",
            "      let mid = lo + (hi - lo) / 2;\n",
            "      let w = self.measure(&chars[..mid], max_w);\n",
            "      if w <= max_w { lo = mid + 1; } else { hi = mid.saturating_sub(1); }\n",
            "    }\n",
            "  }\n",
            "}\n",
            "fn shape_text(_s: &[char], _max: f32) -> f32 { 1.0 }\n",
            "fn bad_free_loop(chars: &[char], max_w: f32) {\n",
            "  let mut keep = chars.len();\n",
            "  while keep > 1 {\n",
            "    let w = shape_text(&chars[..keep], max_w);\n",
            "    if w <= max_w { break; }\n",
            "    keep -= 1;\n",
            "  }\n",
            "}\n",
        );
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), src).unwrap();
        let wp = WorkspacePaths::new(tmp.path(), None).unwrap();
        let g = graph::analyze_workspace(&wp).unwrap();
        let ir = WorkspaceAlgebraIr::build(&wp, &g);
        let ids_for = |name: &str| {
            let m = ir.method_fact("src/lib.rs", Some("S"), name).unwrap();
            let (mut obs, mut ws) = (Vec::new(), Vec::new());
            collect_method_obligations(&ir, m, &mut obs, &mut ws);
            obs.into_iter().map(|o| o.id).collect::<Vec<_>>()
        };
        assert!(ids_for("bad_bound").contains(&"PO-BOUND-001".to_owned()));
        assert!(!ids_for("ok_bound").contains(&"PO-BOUND-001".to_owned()));
        assert!(!ids_for("ok_min1").contains(&"PO-BOUND-001".to_owned()));
        assert!(ids_for("bad_delta").contains(&"PO-MONOTONE-001".to_owned()));
        assert!(!ids_for("ok_delta").contains(&"PO-MONOTONE-001".to_owned()));
        assert!(ids_for("bad_loop").contains(&"PO-COMPLEXITY-001".to_owned()));
        assert!(!ids_for("ok_binsearch").contains(&"PO-COMPLEXITY-001".to_owned()));
        assert!(super::fn_obligation_score(&ir, "src/lib.rs", "src/lib.rs::bad_free_loop") > 0);
        let free_m = ir.method_fact("src/lib.rs", None, "bad_free_loop").unwrap();
        let (mut free_obs, mut free_ws) = (Vec::new(), Vec::new());
        collect_method_obligations(&ir, free_m, &mut free_obs, &mut free_ws);
        assert!(free_obs.iter().any(|o| o.id == "PO-COMPLEXITY-001"));
    }

    #[test]
    fn emits_equiv_couple_state_fallback_domain_obligations_and_skips_fixed_controls() {
        use super::{
            super::algebra_ir::WorkspaceAlgebraIr, collect_cross_file_obligations,
            collect_method_obligations,
        };
        use crate::{graph, workspace::WorkspacePaths};
        use std::collections::BTreeSet;
        let tmp = tempfile::TempDir::new().unwrap();
        let a_rs = concat!(
            "mod sub;\n",
            "pub struct Out { pub scale: f32 }\n",
            "pub struct S { a: String, b: String, scale: f32, has_frame: bool, bg: u32, items: Vec<u32>, mode: u8, active: bool }\n",
            "impl S {\n",
            "  pub fn render(&mut self) -> f32 {\n",
            "    self.sub_step();\n",
            "    if self.has_frame { 1.0 } else { self.scale }\n",
            "  }\n",
            "  pub fn snapshot(&self) -> Out { Out { scale: self.scale } }\n",
            "  pub fn check_same(&self) -> bool { self.a == self.b }\n",
            "  pub fn start_or_fallback(&mut self) -> S {\n",
            "    S { a: self.a.clone(), b: String::new(), scale: 1.0, has_frame: false, bg: 0, items: Vec::new(), mode: 0, active: false }\n",
            "  }\n",
            "  pub fn poll(&self) -> usize { let mut s = 0; for _x in self.items.iter() { s += 1; } s }\n",
            "  pub fn sync_bad(&mut self) {\n",
            "    if self.has_frame { return; }\n",
            "    self.set_bg(self.bg);\n",
            "  }\n",
            "  pub fn bad_loop(&mut self, cols: &[(u32, bool)]) {\n",
            "    for (col, is_dark) in cols {\n",
            "      let _ = col;\n",
            "      self.set_bg(self.bg);\n",
            "    }\n",
            "  }\n",
            "  pub fn ok_loop(&mut self, cols: &[(u32, bool)]) {\n",
            "    for (col, is_dark) in cols {\n",
            "      let _ = col;\n",
            "      let c = if *is_dark { 0 } else { 1 };\n",
            "      self.set_bg(c);\n",
            "    }\n",
            "  }\n",
            "  pub fn set_bg(&mut self, v: u32) { self.bg = v; }\n",
            "  pub fn dup_a(&self) -> bool { self.has_frame && self.mode == 1 && self.active }\n",
            "}\n",
        );
        let sub_rs = concat!(
            "use super::S;\n",
            "impl S {\n",
            "  pub fn sub_step(&mut self) { let _ = self.render(); }\n",
            "  pub fn switch_host(&mut self) { self.b = \"host\".to_owned(); self.mode = 2; }\n",
            "  pub fn dup_b(&self) -> bool { self.has_frame && self.mode == 1 && self.active }\n",
            "}\n",
        );
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/lib.rs"), a_rs).unwrap();
        std::fs::write(tmp.path().join("src/sub.rs"), sub_rs).unwrap();
        let wp = WorkspacePaths::new(tmp.path(), None).unwrap();
        let g = graph::analyze_workspace(&wp).unwrap();
        let ir = WorkspaceAlgebraIr::build(&wp, &g);
        let diff = BTreeSet::from(["src/lib.rs".to_owned(), "src/sub.rs".to_owned()]);
        let cross: Vec<String> = collect_cross_file_obligations(&ir, &diff)
            .into_iter()
            .map(|o| o.id)
            .collect();
        assert!(cross.contains(&"PO-COUPLE-001".to_owned()), "{cross:?}");
        assert!(cross.contains(&"PO-EQUIV-001".to_owned()), "{cross:?}");
        assert!(cross.contains(&"PO-DERIVED-001".to_owned()), "{cross:?}");
        assert!(cross.contains(&"PO-STATE-001".to_owned()), "{cross:?}");
        assert!(cross.contains(&"PO-FALLBACK-001".to_owned()), "{cross:?}");

        let ids_for = |name: &str| {
            let m = ir.method_fact("src/lib.rs", Some("S"), name).unwrap();
            let (mut obs, mut ws) = (Vec::new(), Vec::new());
            collect_method_obligations(&ir, m, &mut obs, &mut ws);
            obs.into_iter().map(|o| o.id).collect::<Vec<_>>()
        };
        assert!(ids_for("sync_bad").contains(&"PO-SYNC-SKIP-001".to_owned()));
        assert!(ids_for("bad_loop").contains(&"PO-LOOP-POLARITY-001".to_owned()));
        assert!(!ids_for("ok_loop").contains(&"PO-LOOP-POLARITY-001".to_owned()));
    }

    #[test]
    fn emits_test_oracle_obligation_for_prefix_and_index_only_asserts() {
        use super::{super::algebra_ir::WorkspaceAlgebraIr, collect_candidate_obligations};
        use crate::graph::slice_facts::{
            LinkedContextSnippet, NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        let cand = SlmSliceCandidate {
            request_id: "test-scout-0001".to_owned(),
            task_kind: SlmTaskKind::TestOracleQuality,
            candidate_rule_id: "RG-SLM-006".to_owned(),
            target_line: 3,
            static_facts: StaticFacts {
                enclosing_fn: "checks_stage".to_owned(),
                linked_context: vec![LinkedContextSnippet {
                    relation: "prod_api".to_owned(),
                    symbol: "build_stage".to_owned(),
                    file: "src/stage.rs".to_owned(),
                    start_line: 1,
                    end_line: 10,
                    code: "if name.starts_with(\"px-\") { return out; } out.push(item);".to_owned(),
                }],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "tests/stage_e2e.rs".to_owned(),
                start_line: 1,
                end_line: 6,
                line_count: 6,
                numbered_code: concat!(
                    "   1  | fn checks_stage() {\n",
                    "   2+ |     let _ = build_stage(\"px-card\");\n",
                    "   3+ |     assert_eq!(items[0], 1);\n",
                    "   4  | }",
                )
                .to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let (obs, _) = collect_candidate_obligations(&WorkspaceAlgebraIr::default(), &cand, 40);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].id, "PO-ORACLE-001");
        assert!(obs[0].falsify_prompt.contains("px-card"));
        assert!(obs[0].falsify_prompt.contains("let _ ="));
        assert!(obs[0].falsify_prompt.contains("[0]"));
    }
}
