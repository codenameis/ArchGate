mod dominator_fold;
mod flow_facts;
mod visitor;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::Visit;
use syn::{Block, ImplItem, Item, Signature};

use super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use dominator_fold::{FoldSliceWindow, build_dominator_folded_slice};
use flow_facts::compute_param_to_return_connected;
pub(super) use flow_facts::is_mutating_method;
pub use flow_facts::{is_likely_result_swallow, render_receiver_chain};
use visitor::{FnFactVisitor, render_signature_line};

pub const MAX_SLM_SLICE_LINES: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlmTaskKind {
    UnsafeSafetyCommentAlignment,
    ErrSwallowVsFallback,
    BorrowEvasionCloneOrParseViolation,
    SemanticHollowStub,
    DiffLogicAndInvariantScout,
    TestOracleQuality,
}

impl SlmTaskKind {
    #[must_use]
    pub const fn candidate_rule_id(self) -> &'static str {
        match self {
            Self::ErrSwallowVsFallback => "RG-SLM-001",
            Self::BorrowEvasionCloneOrParseViolation => "RG-SLM-002",
            Self::SemanticHollowStub => "RG-SLM-003",
            Self::UnsafeSafetyCommentAlignment => "RG-SLM-004",
            Self::DiffLogicAndInvariantScout => "RG-SLM-005",
            Self::TestOracleQuality => "RG-SLM-006",
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeSafetyCommentAlignment => "UNSAFE_SAFETY_COMMENT_ALIGNMENT",
            Self::ErrSwallowVsFallback => "ERR_SWALLOW_VS_FALLBACK",
            Self::BorrowEvasionCloneOrParseViolation => "BORROW_EVASION_CLONE_OR_PARSE_VIOLATION",
            Self::SemanticHollowStub => "SEMANTIC_HOLLOW_STUB",
            Self::DiffLogicAndInvariantScout => "DIFF_LOGIC_AND_INVARIANT_SCOUT",
            Self::TestOracleQuality => "TEST_ORACLE_QUALITY",
        }
    }

    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::UnsafeSafetyCommentAlignment => 0,
            Self::SemanticHollowStub => 1,
            Self::ErrSwallowVsFallback => 2,
            Self::BorrowEvasionCloneOrParseViolation => 3,
            Self::DiffLogicAndInvariantScout => 4,
            Self::TestOracleQuality => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedContextSnippet {
    pub relation: String,
    pub symbol: String,
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub code: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFacts {
    pub enclosing_fn: String,
    pub layer_role: String,
    pub fn_signature: String,
    pub mutated_places: Vec<String>,
    pub early_return_lines: Vec<usize>,
    pub param_to_return_connected: bool,
    pub preceding_guards: Vec<String>,
    pub callee_signatures: Vec<String>,
    pub pointer_width_facts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paired_test_assertions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_context: Vec<LinkedContextSnippet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff_manifest: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumberedCodeSlice {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub line_count: usize,
    pub numbered_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlmSliceCandidate {
    pub request_id: String,
    pub task_kind: SlmTaskKind,
    pub candidate_rule_id: String,
    pub target_line: usize,
    pub static_facts: StaticFacts,
    pub code_slice: NumberedCodeSlice,
    pub referenced_callees: Vec<String>,
    #[serde(default)]
    pub in_diff: bool,
}

pub struct SlmExtractOptions<'a> {
    pub layer_role: &'a str,
    pub min_slice_lines: usize,
    pub max_slice_lines: usize,
    pub start_seq: usize,
    pub scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
    pub diff_lines: Option<&'a BTreeSet<usize>>,
    pub result_returning_fns: Option<&'a BTreeSet<String>>,
}

#[must_use]
pub fn extract_slm_candidates(
    rel_path: &str,
    source: &str,
    layer_role: &str,
    max_slice_lines: usize,
    start_seq: usize,
) -> Vec<SlmSliceCandidate> {
    extract_slm_candidates_with_opts(
        rel_path,
        source,
        &SlmExtractOptions {
            layer_role,
            min_slice_lines: 1,
            max_slice_lines,
            start_seq,
            scip_result_lines: None,
            diff_lines: None,
            result_returning_fns: None,
        },
    )
}

#[must_use]
pub fn extract_fn_static_facts(
    source: &str,
    layer_role: &str,
    start_line: usize,
    end_line: usize,
) -> Option<(String, StaticFacts)> {
    let (enclosing, facts, _) =
        extract_fn_static_facts_with_callees(source, layer_role, start_line, end_line)?;
    Some((enclosing, facts))
}

#[must_use]
pub fn extract_fn_static_facts_with_callees(
    source: &str,
    layer_role: &str,
    start_line: usize,
    end_line: usize,
) -> Option<(String, StaticFacts, Vec<String>)> {
    let ast = syn::parse_file(source).ok()?;
    let lines: Vec<&str> = source.lines().collect();
    let empty_fns = BTreeSet::new();
    find_fn_facts_in_items(
        &ast.items,
        None,
        &lines,
        layer_role,
        (start_line, end_line),
        &empty_fns,
    )
}

fn find_fn_facts_in_items(
    items: &[Item],
    owner: Option<&str>,
    lines: &[&str],
    layer_role: &str,
    span: (usize, usize),
    result_fns: &BTreeSet<String>,
) -> Option<(String, StaticFacts, Vec<String>)> {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content
                    && let Some(hit) =
                        find_fn_facts_in_items(inner, owner, lines, layer_role, span, result_fns)
                {
                    return Some(hit);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                let fs = f.sig.span().start().line;
                let fe = f.block.span().end().line;
                if fs <= span.1 && fe >= span.0 {
                    return Some(build_one_fn_facts(
                        owner, &f.sig, &f.block, lines, layer_role, result_fns,
                    ));
                }
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let ty = match &*imp.self_ty {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        let fs = f.sig.span().start().line;
                        let fe = f.block.span().end().line;
                        if fs <= span.1 && fe >= span.0 {
                            return Some(build_one_fn_facts(
                                ty.as_deref(),
                                &f.sig,
                                &f.block,
                                lines,
                                layer_role,
                                result_fns,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn build_one_fn_facts(
    owner: Option<&str>,
    sig: &Signature,
    block: &Block,
    lines: &[&str],
    layer_role: &str,
    result_fns: &BTreeSet<String>,
) -> (String, StaticFacts, Vec<String>) {
    let fn_start = sig.span().start().line.max(1);
    let enclosing_fn = match owner {
        Some(ty) => format!("{ty}::{}", sig.ident),
        None => sig.ident.to_string(),
    };
    let fn_signature = render_signature_line(lines, fn_start, block.span().start().line);
    let param_connected = compute_param_to_return_connected(sig, block);
    let mut visitor = FnFactVisitor::new(lines, None, result_fns, param_connected);
    visitor.visit_block(block);
    let callee_names = visitor.callee_names;
    let facts = StaticFacts {
        enclosing_fn: enclosing_fn.clone(),
        layer_role: layer_role.to_owned(),
        fn_signature,
        mutated_places: visitor.mutated_places,
        early_return_lines: visitor.early_return_lines,
        param_to_return_connected: visitor.param_return_connected,
        preceding_guards: visitor.guards.into_iter().map(|(_, g)| g).collect(),
        callee_signatures: callee_names.clone(),
        pointer_width_facts: visitor.pointer_width_facts,
        ..StaticFacts::default()
    };
    (enclosing_fn, facts, callee_names)
}

#[must_use]
pub fn extract_slm_candidates_with_opts(
    rel_path: &str,
    source: &str,
    opts: &SlmExtractOptions<'_>,
) -> Vec<SlmSliceCandidate> {
    let Ok(ast) = syn::parse_file(source) else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let cap = match opts.max_slice_lines {
        0 => 1,
        1..=MAX_SLM_SLICE_LINES => opts.max_slice_lines,
        _ => MAX_SLM_SLICE_LINES,
    };
    let empty_fns = BTreeSet::new();
    let min_lo = 1usize;
    let mut ctx = ExtractCtx {
        rel_path,
        lines: &lines,
        layer_role: opts.layer_role,
        min_cap: opts.min_slice_lines.clamp(min_lo, cap.max(min_lo)),
        cap,
        seq: opts.start_seq,
        cur_in_diff: false,
        scip_result_lines: opts.scip_result_lines,
        diff_lines: opts.diff_lines,
        result_returning_fns: opts.result_returning_fns.unwrap_or(&empty_fns),
        out: Vec::new(),
    };
    walk_extract_items(&ast.items, &mut ctx);
    ctx.out
        .sort_by_key(|c| (!c.in_diff, c.task_kind.priority(), c.target_line));
    ctx.out
}

fn walk_extract_items(items: &[Item], ctx: &mut ExtractCtx<'_>) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    walk_extract_items(inner, ctx);
                }
            }
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                inspect_fn(None, &f.sig, &f.block, ctx);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match &*imp.self_ty {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        inspect_fn(owner.as_deref(), &f.sig, &f.block, ctx);
                    }
                }
            }
            _ => {}
        }
    }
}

struct ExtractCtx<'a> {
    rel_path: &'a str,
    lines: &'a [&'a str],
    layer_role: &'a str,
    min_cap: usize,
    cap: usize,
    seq: usize,
    cur_in_diff: bool,
    scip_result_lines: Option<&'a BTreeMap<usize, bool>>,
    diff_lines: Option<&'a BTreeSet<usize>>,
    result_returning_fns: &'a BTreeSet<String>,
    out: Vec<SlmSliceCandidate>,
}

struct EmitReq {
    task_kind: SlmTaskKind,
    target_line: usize,
    facts: StaticFacts,
    slice: NumberedCodeSlice,
    referenced_callees: Vec<String>,
}

impl ExtractCtx<'_> {
    fn emit(&mut self, req: EmitReq) {
        self.seq += 1;
        let request_id = format!("triage-{:04}", self.seq);
        self.out.push(SlmSliceCandidate {
            request_id,
            task_kind: req.task_kind,
            candidate_rule_id: req.task_kind.candidate_rule_id().to_owned(),
            target_line: req.target_line,
            static_facts: req.facts,
            code_slice: req.slice,
            referenced_callees: req.referenced_callees,
            in_diff: self.cur_in_diff,
        });
    }
}

fn inspect_fn(owner: Option<&str>, sig: &Signature, block: &Block, ctx: &mut ExtractCtx<'_>) {
    let fn_start = sig.span().start().line.max(1);
    let fn_end = block.span().end().line.max(fn_start);
    ctx.cur_in_diff = ctx
        .diff_lines
        .is_some_and(|dl| dl.range(fn_start..=fn_end).next().is_some());
    let enclosing_fn = match owner {
        Some(ty) => format!("{ty}::{}", sig.ident),
        None => sig.ident.to_string(),
    };
    let fn_signature = render_signature_line(ctx.lines, fn_start, block.span().start().line);
    let param_connected = compute_param_to_return_connected(sig, block);
    let mut visitor = FnFactVisitor::new(
        ctx.lines,
        ctx.scip_result_lines,
        ctx.result_returning_fns,
        param_connected,
    );
    visitor.visit_block(block);
    emit_fn_candidates(
        ctx,
        &FnEmitTarget {
            fn_start,
            fn_end,
            sig,
            block,
            enclosing_fn: &enclosing_fn,
            fn_signature: &fn_signature,
        },
        &visitor,
    );
}

struct FnEmitTarget<'a> {
    fn_start: usize,
    fn_end: usize,
    sig: &'a Signature,
    block: &'a Block,
    enclosing_fn: &'a str,
    fn_signature: &'a str,
}

fn emit_fn_candidates(
    ctx: &mut ExtractCtx<'_>,
    target: &FnEmitTarget<'_>,
    visitor: &FnFactVisitor<'_>,
) {
    let fn_start = target.fn_start;
    let fn_end = target.fn_end;
    let sig = target.sig;
    let block = target.block;
    let enclosing_fn = target.enclosing_fn;
    let fn_signature = target.fn_signature;
    let make_facts = |target_line: usize| StaticFacts {
        enclosing_fn: enclosing_fn.to_owned(),
        layer_role: ctx.layer_role.to_owned(),
        fn_signature: fn_signature.to_owned(),
        mutated_places: visitor.mutated_places.clone(),
        early_return_lines: visitor.early_return_lines.clone(),
        param_to_return_connected: visitor.param_return_connected,
        preceding_guards: visitor
            .guards
            .iter()
            .filter(|(ln, _)| *ln <= target_line)
            .map(|(_, g)| g.clone())
            .collect(),
        callee_signatures: visitor.callee_names.clone(),
        pointer_width_facts: visitor.pointer_width_facts.clone(),
        ..StaticFacts::default()
    };
    let mut push_kind = |task_kind: SlmTaskKind, target_line: usize, fact_line: usize| {
        let slice = build_dominator_folded_slice(
            ctx.rel_path,
            block,
            ctx.lines,
            FoldSliceWindow {
                fn_start,
                fn_end,
                target_line,
                min_lines: ctx.min_cap,
                max_lines: ctx.cap,
            },
        );
        ctx.emit(EmitReq {
            task_kind,
            target_line: if task_kind == SlmTaskKind::SemanticHollowStub {
                fn_start
            } else {
                target_line
            },
            facts: make_facts(fact_line),
            slice,
            referenced_callees: visitor.callee_names.clone(),
        });
    };
    for &u_line in &visitor.unsafe_lines {
        push_kind(SlmTaskKind::UnsafeSafetyCommentAlignment, u_line, u_line);
    }
    if let Some(&s_line) = visitor.err_swallow_lines.first() {
        push_kind(SlmTaskKind::ErrSwallowVsFallback, s_line, s_line);
    }
    if let Some(&c_line) = visitor.clone_lines.first() {
        push_kind(
            SlmTaskKind::BorrowEvasionCloneOrParseViolation,
            c_line,
            c_line,
        );
    }
    if visitor.decoy_param_touch && !matches!(sig.output, syn::ReturnType::Default) {
        push_kind(SlmTaskKind::SemanticHollowStub, fn_end, fn_end);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn extracts_unsafe_pointer_width_facts_and_folds_long_slices() {
        use super::{SlmTaskKind, extract_slm_candidates};
        let src = concat!(
            "pub(super) fn load_pair_unchecked(buf: &[u8], idx: usize) -> Option<u16> {\n",
            "    if idx >= buf.len() {\n",
            "        return None;\n",
            "    }\n",
            "    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();\n",
            "    // SAFETY: idx was checked above.\n",
            "    let val = unsafe { core::ptr::read_unaligned(ptr) };\n",
            "    Some(val)\n",
            "}\n",
        );
        let cands = extract_slm_candidates("src/simd.rs", src, "app_shell", 80, 0);
        assert_eq!(cands.len(), 1);
        let c = &cands[0];
        assert_eq!(c.task_kind, SlmTaskKind::UnsafeSafetyCommentAlignment);
        assert_eq!(c.static_facts.early_return_lines, vec![3]);
        assert!(
            c.static_facts
                .pointer_width_facts
                .iter()
                .any(|f| f.contains("offset + 2 <= buf.len()"))
        );
        assert_eq!(c.code_slice.line_count, 9);
    }

    #[test]
    fn detects_cloned_wrapper_calls_as_borrow_evasion_candidates() {
        use super::{SlmTaskKind, extract_slm_candidates};
        let src = concat!(
            "fn process(platform: &Platform, adapter: &mut Adapter, ev: &Event) {\n",
            "    if let Some(win) = platform.window_cloned() {\n",
            "        adapter.process_event(&win, ev);\n",
            "    }\n",
            "}\n",
        );
        let cands = extract_slm_candidates("src/app.rs", src, "app_shell", 80, 0);
        assert_eq!(cands.len(), 1);
        assert_eq!(
            cands[0].task_kind,
            SlmTaskKind::BorrowEvasionCloneOrParseViolation
        );
        assert_eq!(cands[0].target_line, 2);
    }
}
