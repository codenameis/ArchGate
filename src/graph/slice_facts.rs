mod dominator_fold;
mod flow_facts;
mod visitor;

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::Span;
use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprMethodCall, ImplItem, Item, Member,
    Pat, ReturnType, Signature, Type, UnOp,
};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofObligation {
    pub id: String,
    pub axis: String,
    pub claim: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_sites: Vec<String>,
    pub falsify_prompt: String,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof_obligations: Vec<ProofObligation>,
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

pub(crate) fn span_text(lines: &[String], span: Span) -> String {
    let (s, e) = (span.start(), span.end());
    if s.line == 0 || e.line < s.line {
        return String::new();
    }
    let mut buf = String::new();
    for ln in s.line..=e.line {
        let Some(raw) = lines.get(ln.saturating_sub(1)) else {
            continue;
        };
        let from = if ln == s.line { s.column } else { 0 };
        let take = if ln == e.line {
            e.column.saturating_sub(from)
        } else {
            usize::MAX
        };
        buf.extend(raw.chars().skip(from).take(take));
        buf.push(' ');
    }
    buf.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn text_has_ident(txt: &str, target: &str) -> bool {
    txt.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|t| t == target)
}

pub(crate) fn first_self_field_in_text(txt: &str) -> Option<String> {
    let mut rest = txt;
    while let Some(idx) = rest.find("self.") {
        let after = rest.get(idx + 5..)?;
        let raw: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            .collect();
        let is_call = after
            .get(raw.len()..)
            .is_some_and(|t| t.trim_start().starts_with('('));
        let chain = raw.trim_end_matches('.');
        if is_call {
            if let Some((owner, _)) = chain.rsplit_once('.') {
                return Some(owner.to_owned());
            }
        } else if !chain.is_empty() {
            return Some(chain.to_owned());
        }
        rest = after;
    }
    None
}

pub(crate) fn first_sync_call_in_text(txt: &str) -> Option<String> {
    txt.split('(').take(txt.matches('(').count()).find_map(|s| {
        let id = s
            .trim_end()
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()?;
        is_sync_or_set_name(id).then(|| id.to_owned())
    })
}

pub(crate) fn extract_len_backing(
    sig: &Signature,
    block: &Block,
    lines: &[String],
) -> Option<String> {
    let ReturnType::Type(_, ty) = &sig.output else {
        return None;
    };
    if type_last_ident(ty).as_deref() != Some("usize") {
        return None;
    }
    let txt = span_text(lines, block.span());
    let (before, _) = txt.split_once(".len()")?;
    let tail = before.rsplit_once("self.").map_or(before, |(_, r)| r);
    first_self_field_in_text(&format!("self.{tail}"))
        .map(|p| p.rsplit('.').next().unwrap_or(&p).to_owned())
}

pub(crate) fn is_empty_collection_text(txt: &str) -> bool {
    let c: String = txt.chars().filter(|ch| !ch.is_whitespace()).collect();
    "Vec::new() HashMap::new() BTreeMap::new() HashSet::new() BTreeSet::new() String::new() Default::default()".split(' ').any(|t| t == c)
}

pub(crate) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_) | UnOp::Not(_)) => expr = &u.expr,
            _ => return expr,
        }
    }
}

pub(crate) fn expr_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

pub(crate) fn type_last_ident(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => type_last_ident(&r.elem),
        _ => None,
    }
}

pub(crate) fn pat_first_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        Pat::Type(pt) => pat_first_ident(&pt.pat),
        Pat::Reference(pr) => pat_first_ident(&pr.pat),
        _ => None,
    }
}

pub(crate) fn self_field_path(expr: &Expr) -> Option<String> {
    let (mut parts, mut cur) = (Vec::new(), unwrap_expr(expr));
    loop {
        match cur {
            Expr::Field(ef) => {
                let Member::Named(id) = &ef.member else {
                    return None;
                };
                parts.push(id.to_string());
                cur = unwrap_expr(&ef.base);
            }
            Expr::Path(ep) if ep.path.is_ident("self") => break,
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| {
        parts.reverse();
        parts.join(".")
    })
}

pub(crate) fn self_field_leaf(expr: &Expr) -> Option<String> {
    let p = self_field_path(expr)?;
    Some(p.rsplit('.').next().unwrap_or(&p).to_owned())
}

pub(crate) fn call_leaf_name(func: &Expr) -> Option<String> {
    match unwrap_expr(func) {
        Expr::Path(ep) => ep.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

pub(crate) fn is_hash_producing_expr(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            m == "finish" || m.starts_with("hash_") || m.contains("crc") || m.contains("fnv")
        }
        Expr::Call(c) => call_leaf_name(&c.func).is_some_and(|n| {
            let l = n.to_ascii_lowercase();
            l == "finish" || l.starts_with("hash_") || l.contains("crc") || l.contains("fnv")
        }),
        _ => false,
    }
}

pub(crate) fn positive_num_literal(expr: &Expr) -> Option<f64> {
    let Expr::Lit(l) = unwrap_expr(expr) else {
        return None;
    };
    let val = match &l.lit {
        syn::Lit::Int(li) => li.base10_parse::<f64>().ok()?,
        syn::Lit::Float(lf) => lf.base10_parse::<f64>().ok()?,
        _ => return None,
    };
    (val.is_finite() && val > 0.0).then_some(val)
}

pub(crate) fn is_int_lit(expr: &Expr, digits: &str) -> bool {
    matches!(unwrap_expr(expr), Expr::Lit(l) if matches!(&l.lit, syn::Lit::Int(li) if li.base10_digits() == digits))
}

pub(crate) fn expr_is_simple_literal(expr: &Expr) -> bool {
    match unwrap_expr(expr) {
        Expr::Lit(_) => true,
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident.to_string().starts_with(|c: char| c.is_uppercase())),
        _ => false,
    }
}

pub(crate) fn is_sync_or_set_name(name: &str) -> bool {
    "sync_ apply_ update_ set_ refresh_ draw_"
        .split(' ')
        .any(|p| name.starts_with(p))
}

pub(crate) fn fnv1a_hash(s: &str) -> u64 {
    s.bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'(' && *b != b')')
        .fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3_u64)
        })
}

pub(crate) fn scan_linear_loop(body: &Block, lines: &[String]) -> Option<(String, String)> {
    #[derive(Default)]
    struct LinearLoopScan {
        unit_step_var: Option<String>,
        costly_callee: Option<String>,
    }

    impl<'ast> Visit<'ast> for LinearLoopScan {
        fn visit_item(&mut self, _: &'ast Item) {}

        fn visit_expr_binary(&mut self, n: &'ast ExprBinary) {
            if matches!(n.op, BinOp::SubAssign(_) | BinOp::AddAssign(_))
                && is_int_lit(&n.right, "1")
            {
                self.unit_step_var = expr_ident(&n.left).or(self.unit_step_var.take());
            }
            visit::visit_expr_binary(self, n);
        }

        fn visit_expr_assign(&mut self, n: &'ast ExprAssign) {
            let rhs = unwrap_expr(&n.right);
            let unit = matches!(rhs, Expr::Binary(b) if matches!(b.op, BinOp::Sub(_) | BinOp::Add(_)) && is_int_lit(&b.right, "1"))
                || matches!(rhs, Expr::MethodCall(mc) if matches!(mc.method.to_string().as_str(), "saturating_sub" | "saturating_add") && mc.args.first().is_some_and(|a| is_int_lit(a, "1")));
            if unit && let Some(id) = expr_ident(&n.left) {
                self.unit_step_var = Some(id);
            }
            visit::visit_expr_assign(self, n);
        }

        fn visit_expr_call(&mut self, n: &'ast ExprCall) {
            if n.args.len() >= 2
                && let Some(name) = call_leaf_name(&n.func)
                && !["Some", "Ok", "Err"].contains(&name.as_str())
            {
                self.costly_callee = Some(name);
            }
            visit::visit_expr_call(self, n);
        }

        fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
            let m = n.method.to_string();
            if n.args.len() >= 2
                && !"push pop len is_empty iter collect saturating_sub saturating_add"
                    .split(' ')
                    .any(|t| t == m)
            {
                self.costly_callee = Some(m);
            }
            visit::visit_expr_method_call(self, n);
        }
    }

    let txt = span_text(lines, body.span());
    let c: String = txt.chars().filter(|ch| !ch.is_whitespace()).collect();
    let ok = !c.contains("/2")
        && !c.contains(">>1")
        && ["[..", ".take(", ".truncate(", ".get("]
            .iter()
            .any(|p| txt.contains(p))
        && ["<=", ">=", " < ", " > "].iter().any(|p| txt.contains(p));
    if !ok {
        return None;
    }
    let mut scan = LinearLoopScan::default();
    scan.visit_block(body);
    Some((scan.unit_step_var?, scan.costly_callee?))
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
