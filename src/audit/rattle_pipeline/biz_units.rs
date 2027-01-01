use std::cmp::Reverse;
use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, ExprBinary, ExprMethodCall, ExprPath, ExprUnary, Item, Lit, UnOp};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::graph::slice_facts::{
    NumberedCodeSlice, StaticFacts, extract_fn_static_facts_with_callees,
};

use super::super::frontier_packet::BusinessLogicUnit;

const MAX_BIZ_UNIT_LINES: usize = 60;
const MAX_BIZ_UNITS_PER_FILE: usize = 8;
const MAX_PAIRED_ASSERTS: usize = 8;
const MAX_FALLBACK_LINES: usize = 40;
const MAX_ASSERT_LEN: usize = 240;
const MAX_MATH_METHODS_LISTED: usize = 3;

const SIG_ARITH: &str = "formula:arithmetic_or_sign";
const SIG_CMP: &str = "formula:boundary_comparison";
const SIG_CONST: &str = "formula:numeric_const_change";
const SIG_CONCURRENCY: &str = "concurrency:lock_or_epoch";
const SIG_SHORTCIRCUIT_TAKE: &str = "state:shortcircuit_or_take";
const SIG_CLONED_WRAPPER: &str = "ownership:cloned_wrapper";
const SIG_MUT_UPDATE: &str = "state:mut_update";
const SIG_FALLIBLE_AFTER_MUT: &str = "state:fallible_after_mut";
const SIG_EARLY_RETURN_CACHE: &str = "state:early_return_cache";
const SIG_PATH_FS_POLICY: &str = "io:path_or_fs_policy";
const DEFAULT_SCOUT_MAX_LINES: usize = 120;

const CONCURRENCY_KEYWORDS: &str = "lock mutex rwlock borrow_mut epoch atomic fence";
const CACHE_KEYWORDS: &str = "hash cache unchanged banner dirty tracked";
const PATH_POLICY_KEYWORDS: &str = "extension is_file metadata btreemap hashset normalize";

pub(super) struct CollectedBizUnit {
    unit: BusinessLogicUnit,
    facts: StaticFacts,
    focus_reasons: Vec<String>,
    referenced_callees: Vec<String>,
    scout_slice: NumberedCodeSlice,
    target_line: usize,
    risk_score: u8,
}

impl CollectedBizUnit {
    pub(super) fn enclosing_fn(&self) -> &str {
        &self.facts.enclosing_fn
    }

    pub(super) fn referenced_callees(&self) -> &[String] {
        &self.referenced_callees
    }

    pub(super) const fn scout_span(&self) -> (usize, usize) {
        (self.scout_slice.start_line, self.scout_slice.end_line)
    }

    pub(super) const fn risk_score(&self) -> u8 {
        self.risk_score
    }

    pub(super) const fn target_line(&self) -> usize {
        self.target_line
    }

    pub(super) fn set_callee_signatures(&mut self, sigs: Vec<String>) {
        if !sigs.is_empty() {
            self.facts.callee_signatures = sigs;
        }
    }

    pub(super) fn set_scout_slice(&mut self, slice: NumberedCodeSlice) {
        self.scout_slice = slice;
    }

    pub(super) fn set_linked_context(
        &mut self,
        links: Vec<crate::graph::slice_facts::LinkedContextSnippet>,
    ) {
        self.facts.linked_context = links;
    }

    pub(super) fn owner_and_fn(&self) -> (Option<&str>, &str) {
        match self.facts.enclosing_fn.rsplit_once("::") {
            Some((owner, func)) => (Some(owner.rsplit("::").next().unwrap_or(owner)), func),
            None => (None, self.facts.enclosing_fn.as_str()),
        }
    }

    pub(super) fn to_scout_candidate(
        &self,
        request_id: String,
    ) -> crate::graph::slice_facts::SlmSliceCandidate {
        let kind = crate::graph::slice_facts::SlmTaskKind::DiffLogicAndInvariantScout;
        crate::graph::slice_facts::SlmSliceCandidate {
            request_id,
            task_kind: kind,
            candidate_rule_id: kind.candidate_rule_id().to_owned(),
            target_line: self.target_line,
            static_facts: self.facts.clone(),
            code_slice: self.scout_slice.clone(),
            referenced_callees: self.referenced_callees.clone(),
            in_diff: true,
        }
    }

    pub(super) fn into_unit_and_meta(self) -> (BusinessLogicUnit, (StaticFacts, Vec<String>)) {
        (self.unit, (self.facts, self.focus_reasons))
    }
}

fn is_math_method(name: &str) -> bool {
    const LIST: &str = concat!(
        "saturating_add saturating_sub saturating_mul saturating_div saturating_neg saturating_pow ",
        "checked_add checked_sub checked_mul checked_div checked_rem checked_neg checked_pow ",
        "wrapping_add wrapping_sub wrapping_mul wrapping_div wrapping_neg ",
        "overflowing_add overflowing_sub overflowing_mul overflowing_div ",
        "abs abs_diff clamp min max round floor ceil trunc div_ceil div_euclid rem_euclid"
    );
    LIST.split(' ').any(|m| m == name)
}

pub(super) struct TestAssertionEntry {
    referenced_idents: BTreeSet<String>,
    assertions: Vec<String>,
}

#[derive(Clone, Copy)]
struct UnitSpan {
    slice_start: usize,
    slice_end: usize,
    fact_start: usize,
    fact_end: usize,
}

pub(super) struct FileBizUnitsReq<'a> {
    pub(super) rel: &'a str,
    pub(super) src: &'a str,
    pub(super) layer_role: &'a str,
    pub(super) diff_lines: &'a BTreeSet<usize>,
    pub(super) workspace_test_entries: &'a [TestAssertionEntry],
}

struct ProdFnSpan<'a> {
    owner: Option<String>,
    name: String,
    span: (usize, usize),
    block: &'a Block,
    is_drop_impl: bool,
}

#[derive(Default)]
struct RiskVisitor {
    signals: BTreeSet<&'static str>,
    take_or_swap_count: usize,
    shortcircuit_depth: usize,
    saw_self_assign: bool,
}

impl RiskVisitor {
    fn check_ident(&mut self, ident: &str) {
        let lower = ident.to_ascii_lowercase();
        if CONCURRENCY_KEYWORDS.split(' ').any(|k| lower.contains(k)) {
            self.signals.insert(SIG_CONCURRENCY);
        }
        if CACHE_KEYWORDS.split(' ').any(|k| lower.contains(k)) {
            self.signals.insert(SIG_EARLY_RETURN_CACHE);
        }
        if PATH_POLICY_KEYWORDS.split(' ').any(|k| lower.contains(k)) {
            self.signals.insert(SIG_PATH_FS_POLICY);
        }
    }
}

impl<'ast> Visit<'ast> for RiskVisitor {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_assign(&mut self, n: &'ast syn::ExprAssign) {
        if let syn::Expr::Field(ef) = n.left.as_ref()
            && matches!(ef.base.as_ref(), syn::Expr::Path(p) if p.path.is_ident("self"))
        {
            self.saw_self_assign = true;
        }
        visit::visit_expr_assign(self, n);
    }

    fn visit_expr_try(&mut self, n: &'ast syn::ExprTry) {
        if self.saw_self_assign {
            self.signals.insert(SIG_FALLIBLE_AFTER_MUT);
        }
        visit::visit_expr_try(self, n);
    }

    fn visit_expr_match(&mut self, n: &'ast syn::ExprMatch) {
        if self.saw_self_assign {
            self.signals.insert(SIG_FALLIBLE_AFTER_MUT);
        }
        visit::visit_expr_match(self, n);
    }

    fn visit_expr_path(&mut self, n: &'ast ExprPath) {
        for seg in &n.path.segments {
            self.check_ident(&seg.ident.to_string());
        }
        visit::visit_expr_path(self, n);
    }

    fn visit_expr_binary(&mut self, n: &'ast ExprBinary) {
        let short_circuit = matches!(n.op, BinOp::Or(_) | BinOp::And(_));
        if short_circuit {
            self.shortcircuit_depth += 1;
        }
        visit::visit_expr_binary(self, n);
        if short_circuit {
            self.shortcircuit_depth -= 1;
        }
    }

    fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
        let m = n.method.to_string();
        self.check_ident(&m);
        if matches!(m.as_str(), "take" | "replace" | "swap") {
            self.take_or_swap_count += 1;
            if m == "take" && self.shortcircuit_depth > 0 {
                self.signals.insert(SIG_SHORTCIRCUIT_TAKE);
            }
        }
        if m == "clone" || m.ends_with("_cloned") {
            self.signals.insert(SIG_CLONED_WRAPPER);
        }
        visit::visit_expr_method_call(self, n);
    }
}

#[derive(Default)]
struct FormulaVisitor {
    math_methods: BTreeSet<String>,
    signals: BTreeSet<&'static str>,
}

impl<'ast> Visit<'ast> for FormulaVisitor {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_lit(&mut self, lit: &'ast Lit) {
        if matches!(lit, Lit::Int(_) | Lit::Float(_)) {
            self.signals.insert(SIG_CONST);
        }
    }

    fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
        let name = n.method.to_string();
        if is_math_method(&name) {
            self.math_methods.insert(name);
        }
        visit::visit_expr_method_call(self, n);
    }

    fn visit_expr_binary(&mut self, n: &'ast ExprBinary) {
        match n.op {
            BinOp::Add(_)
            | BinOp::Sub(_)
            | BinOp::Mul(_)
            | BinOp::Div(_)
            | BinOp::Rem(_)
            | BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_) => {
                self.signals.insert(SIG_ARITH);
            }
            BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_) => {
                self.signals.insert(SIG_CMP);
            }
            _ => {}
        }
        visit::visit_expr_binary(self, n);
    }

    fn visit_expr_unary(&mut self, n: &'ast ExprUnary) {
        if matches!(n.op, UnOp::Neg(_)) {
            self.signals.insert(SIG_ARITH);
        }
        visit::visit_expr_unary(self, n);
    }
}

pub(super) fn extract_file_test_entries(src: &str, out: &mut Vec<TestAssertionEntry>) {
    let Ok(ast) = syn::parse_file(src) else {
        return;
    };
    let lines: Vec<&str> = src.lines().collect();
    collect_test_entries(&ast.items, &lines, out);
}

pub(super) fn collect_file_biz_units(
    req: &FileBizUnitsReq<'_>,
    biz_units: &mut Vec<BusinessLogicUnit>,
    biz_meta: &mut Vec<(StaticFacts, Vec<String>)>,
) {
    for item in collect_file_biz_units_rich(req, DEFAULT_SCOUT_MAX_LINES) {
        biz_units.push(item.unit);
        biz_meta.push((item.facts, item.focus_reasons));
    }
}

pub(super) fn collect_file_biz_units_rich(
    req: &FileBizUnitsReq<'_>,
    scout_max_lines: usize,
) -> Vec<CollectedBizUnit> {
    let lines: Vec<&str> = req.src.lines().collect();
    if lines.is_empty() || req.diff_lines.is_empty() {
        return Vec::new();
    }
    let scout_cap = scout_max_lines.max(20);
    let fallback = |reasons: Vec<String>| -> Vec<CollectedBizUnit> {
        let Some((&first, &last)) = req.diff_lines.first().zip(req.diff_lines.last()) else {
            return Vec::new();
        };
        let start = first.saturating_sub(3).max(1);
        let end = (last + 3)
            .min(lines.len())
            .min(start + MAX_FALLBACK_LINES - 1);
        let Some((unit, facts, callees)) = make_unit(
            req,
            &lines,
            UnitSpan {
                slice_start: start,
                slice_end: end,
                fact_start: first,
                fact_end: last,
            },
            req.rel.to_owned(),
            Vec::new(),
        ) else {
            return Vec::new();
        };
        let scout_slice = build_marked_slice(req.rel, &lines, (start, end), req.diff_lines);
        let risk_score = u8::from(!reasons.is_empty());
        vec![CollectedBizUnit {
            unit,
            facts,
            focus_reasons: reasons,
            referenced_callees: callees,
            scout_slice,
            target_line: first,
            risk_score,
        }]
    };
    let Ok(ast) = syn::parse_file(req.src) else {
        return fallback(Vec::new());
    };
    let mut inline_tests = Vec::new();
    collect_test_entries(&ast.items, &lines, &mut inline_tests);
    let mut fns = Vec::new();
    collect_overlapping_prod_fns(&ast.items, req.diff_lines, &mut fns);
    if fns.is_empty() {
        let reasons = if touched_numeric_const(&ast.items, req.diff_lines) {
            vec![SIG_CONST.to_owned()]
        } else {
            Vec::new()
        };
        return fallback(reasons);
    }
    let mut collected: Vec<(usize, CollectedBizUnit)> = fns
        .into_iter()
        .filter_map(|f| {
            let slice = slice_window_cap(
                f.span.0,
                f.span.1,
                req.diff_lines,
                lines.len(),
                MAX_BIZ_UNIT_LINES,
            );
            let scout_span =
                slice_window_cap(f.span.0, f.span.1, req.diff_lines, lines.len(), scout_cap);
            let sym = f.owner.map_or_else(
                || format!("{}::{}", req.rel, f.name),
                |ty| format!("{}::{ty}::{}", req.rel, f.name),
            );
            let asserts = pair_assertions(&f.name, &inline_tests, req.workspace_test_entries);
            let (unit, facts, referenced_callees) = make_unit(
                req,
                &lines,
                UnitSpan {
                    slice_start: slice.0,
                    slice_end: slice.1,
                    fact_start: f.span.0,
                    fact_end: f.span.1,
                },
                sym,
                asserts,
            )?;
            let (focus_reasons, risk_score) =
                detect_focus_and_risk(f.block, &facts, f.is_drop_impl);
            let target_line = req
                .diff_lines
                .range(f.span.0..=f.span.1)
                .next()
                .copied()
                .unwrap_or(f.span.0);
            let scout_slice = build_marked_slice(req.rel, &lines, scout_span, req.diff_lines);
            Some((
                slice.0,
                CollectedBizUnit {
                    unit,
                    facts,
                    focus_reasons,
                    referenced_callees,
                    scout_slice,
                    target_line,
                    risk_score,
                },
            ))
        })
        .collect();
    collected.sort_by_key(|(start, item)| (Reverse(item.risk_score), *start));
    collected
        .into_iter()
        .take(MAX_BIZ_UNITS_PER_FILE)
        .map(|(_, item)| item)
        .collect()
}

fn build_marked_slice(
    rel: &str,
    lines: &[&str],
    span: (usize, usize),
    diff_lines: &BTreeSet<usize>,
) -> NumberedCodeSlice {
    let start_line = span.0.max(1);
    let end_line = span.1.min(lines.len()).max(start_line);
    let numbered: Vec<String> = lines
        .get(start_line.saturating_sub(1)..end_line)
        .unwrap_or(&[])
        .iter()
        .enumerate()
        .map(|(idx, text)| {
            let ln = start_line + idx;
            let marker = if diff_lines.contains(&ln) { '+' } else { ' ' };
            format!("{ln:>4}{marker} | {text}")
        })
        .collect();
    let line_count = numbered.len();
    NumberedCodeSlice {
        file: rel.to_owned(),
        start_line,
        end_line,
        line_count,
        numbered_code: numbered.join("\n"),
    }
}

fn make_unit(
    req: &FileBizUnitsReq<'_>,
    lines: &[&str],
    span: UnitSpan,
    fallback_sym: String,
    paired_test_assertions: Vec<String>,
) -> Option<(BusinessLogicUnit, StaticFacts, Vec<String>)> {
    let snippet = lines
        .get(span.slice_start.saturating_sub(1)..span.slice_end)
        .unwrap_or(&[])
        .join("\n");
    if snippet.trim().is_empty() {
        return None;
    }
    let (symbol_path, mut facts, callees) = extract_fn_static_facts_with_callees(
        req.src,
        req.layer_role,
        span.fact_start,
        span.fact_end,
    )
    .map_or(
        (fallback_sym, StaticFacts::default(), Vec::new()),
        |(enc, sf, cs)| (format!("{}::{enc}", req.rel), sf, cs),
    );
    facts
        .paired_test_assertions
        .clone_from(&paired_test_assertions);
    let file_range = format!("{}:{}-{}", req.rel, span.slice_start, span.slice_end);
    Some((
        BusinessLogicUnit {
            symbol_path,
            file_range,
            unified_diff_or_slice: snippet,
            paired_test_assertions,
        },
        facts,
        callees,
    ))
}

fn push_fn_hit<'a>(
    owner: Option<String>,
    f: (&syn::Signature, &'a Block, &[syn::Attribute]),
    diff_lines: &BTreeSet<usize>,
    is_drop_impl: bool,
    out: &mut Vec<ProdFnSpan<'a>>,
) {
    let (sig, block, attrs) = f;
    let s = sig.span().start().line.max(1);
    let span = (s, block.span().end().line.max(s));
    if !attrs_have_cfg_test(attrs)
        && !attrs.iter().any(is_test_fn_attr)
        && diff_lines.range(span.0..=span.1).next().is_some()
    {
        out.push(ProdFnSpan {
            owner,
            name: sig.ident.to_string(),
            span,
            block,
            is_drop_impl,
        });
    }
}

fn collect_overlapping_prod_fns<'a>(
    items: &'a [Item],
    diff_lines: &BTreeSet<usize>,
    out: &mut Vec<ProdFnSpan<'a>>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_overlapping_prod_fns(inner, diff_lines, out);
                }
            }
            Item::Fn(f) => push_fn_hit(None, (&f.sig, &f.block, &f.attrs), diff_lines, false, out),
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match imp.self_ty.as_ref() {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                let is_drop = imp.trait_.as_ref().is_some_and(|(_, path, _)| {
                    path.segments.last().is_some_and(|s| s.ident == "Drop")
                });
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(f) = ii {
                        push_fn_hit(
                            owner.clone(),
                            (&f.sig, &f.block, &f.attrs),
                            diff_lines,
                            is_drop,
                            out,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn slice_window_cap(
    s: usize,
    e: usize,
    diff_lines: &BTreeSet<usize>,
    total: usize,
    max_lines: usize,
) -> (usize, usize) {
    let clamped = e.min(total).max(s);
    if clamped.saturating_sub(s) < max_lines {
        return (s, clamped);
    }
    let first = diff_lines.range(s..=clamped).next().copied().unwrap_or(s);
    let end = (first.saturating_sub(max_lines / 2).max(s) + max_lines - 1).min(clamped);
    (end.saturating_sub(max_lines - 1).max(s), end)
}

fn touched_numeric_const(items: &[Item], diff_lines: &BTreeSet<usize>) -> bool {
    items.iter().any(|item| {
        let (attrs, span, expr) = match item {
            Item::Const(c) => (&c.attrs, c.span(), c.expr.as_ref()),
            Item::Static(s) => (&s.attrs, s.span(), s.expr.as_ref()),
            _ => return false,
        };
        if attrs_have_cfg_test(attrs)
            || diff_lines
                .range(span.start().line..=span.end().line)
                .next()
                .is_none()
        {
            return false;
        }
        let mut v = FormulaVisitor::default();
        v.visit_expr(expr);
        v.signals.contains(SIG_CONST) || v.signals.contains(SIG_ARITH) || !v.math_methods.is_empty()
    })
}

fn detect_focus_and_risk(
    block: &Block,
    facts: &StaticFacts,
    is_drop_impl: bool,
) -> (Vec<String>, u8) {
    let mut reasons = detect_formula_focus_reasons(block);
    let mut score: u8 = if reasons.is_empty() { 0 } else { 2 };
    let mut rv = RiskVisitor::default();
    rv.visit_block(block);
    if is_drop_impl || rv.signals.contains(SIG_CONCURRENCY) {
        reasons.push(SIG_CONCURRENCY.to_owned());
        score = score.saturating_add(3);
    }
    if rv.signals.contains(SIG_SHORTCIRCUIT_TAKE) || rv.take_or_swap_count >= 2 {
        reasons.push(SIG_SHORTCIRCUIT_TAKE.to_owned());
        score = score.saturating_add(3);
    }
    if rv.signals.contains(SIG_CLONED_WRAPPER) {
        reasons.push(SIG_CLONED_WRAPPER.to_owned());
        score = score.saturating_add(2);
    }
    if rv.signals.contains(SIG_FALLIBLE_AFTER_MUT) {
        reasons.push(SIG_FALLIBLE_AFTER_MUT.to_owned());
        score = score.saturating_add(3);
    }
    if rv.signals.contains(SIG_EARLY_RETURN_CACHE) && !facts.early_return_lines.is_empty() {
        reasons.push(SIG_EARLY_RETURN_CACHE.to_owned());
        score = score.saturating_add(2);
    }
    if rv.signals.contains(SIG_PATH_FS_POLICY) {
        reasons.push(SIG_PATH_FS_POLICY.to_owned());
        score = score.saturating_add(2);
    }
    if !facts.mutated_places.is_empty() {
        reasons.push(SIG_MUT_UPDATE.to_owned());
        score = score.saturating_add(1);
    }
    (reasons, score)
}

fn detect_formula_focus_reasons(block: &Block) -> Vec<String> {
    let mut v = FormulaVisitor::default();
    v.visit_block(block);
    v.math_methods
        .into_iter()
        .take(MAX_MATH_METHODS_LISTED)
        .map(|m| format!("formula:checked_math({m})"))
        .chain(
            v.signals
                .into_iter()
                .filter(|&s| s != SIG_CONST)
                .map(str::to_owned),
        )
        .collect()
}

fn collect_test_entries(items: &[Item], lines: &[&str], out: &mut Vec<TestAssertionEntry>) {
    struct IdentVisitor<'a> {
        lines: &'a [&'a str],
        idents: BTreeSet<String>,
        assertions: Vec<String>,
    }
    impl<'ast> Visit<'ast> for IdentVisitor<'_> {
        fn visit_expr_path(&mut self, n: &'ast ExprPath) {
            if let Some(last) = n.path.segments.last() {
                self.idents.insert(last.ident.to_string());
            }
            visit::visit_expr_path(self, n);
        }
        fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
            self.idents.insert(n.method.to_string());
            visit::visit_expr_method_call(self, n);
        }
        fn visit_macro(&mut self, n: &'ast syn::Macro) {
            collect_token_idents(n.tokens.clone(), &mut self.idents);
            let is_assert = n.path.segments.last().is_some_and(|s| {
                let name = s.ident.to_string();
                name.starts_with("assert") || name.starts_with("debug_assert")
            });
            if is_assert && let Some(stmt) = extract_macro_stmt(self.lines, n) {
                self.assertions.push(stmt);
            }
            visit::visit_macro(self, n);
        }
    }
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_test_entries(inner, lines, out);
                }
            }
            Item::Fn(f) if f.attrs.iter().any(is_test_fn_attr) => {
                let mut v = IdentVisitor {
                    lines,
                    idents: BTreeSet::new(),
                    assertions: Vec::new(),
                };
                v.visit_block(&f.block);
                if !v.assertions.is_empty() {
                    out.push(TestAssertionEntry {
                        referenced_idents: v.idents,
                        assertions: v.assertions,
                    });
                }
            }
            _ => {}
        }
    }
}

fn collect_token_idents(tokens: TokenStream, out: &mut BTreeSet<String>) {
    for tt in tokens {
        match tt {
            TokenTree::Ident(id) => {
                out.insert(id.to_string());
            }
            TokenTree::Group(group) => collect_token_idents(group.stream(), out),
            _ => {}
        }
    }
}

fn extract_macro_stmt(lines: &[&str], mac: &syn::Macro) -> Option<String> {
    let start = mac.path.span().start();
    let end = match &mac.delimiter {
        syn::MacroDelimiter::Paren(p) => p.span.close().end(),
        syn::MacroDelimiter::Brace(b) => b.span.close().end(),
        syn::MacroDelimiter::Bracket(b) => b.span.close().end(),
    };
    if start.line == 0 || end.line < start.line {
        return None;
    }
    let slice_line = |ln: usize| {
        let raw = lines.get(ln.saturating_sub(1))?;
        let from = if ln == start.line { start.column } else { 0 };
        let to = if ln == end.line {
            end.column
        } else {
            usize::MAX
        };
        Some(
            raw.chars()
                .skip(from)
                .take(to.saturating_sub(from))
                .collect::<String>(),
        )
    };
    let mut collapsed: String = (start.line..=end.line.min(lines.len()))
        .filter_map(slice_line)
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        return None;
    }
    collapsed.push(';');
    if collapsed.chars().count() <= MAX_ASSERT_LEN {
        return Some(collapsed);
    }
    let clipped: String = collapsed.chars().take(MAX_ASSERT_LEN).collect();
    Some(format!("{clipped}..."))
}

fn pair_assertions(
    short_fn: &str,
    inline_tests: &[TestAssertionEntry],
    workspace_tests: &[TestAssertionEntry],
) -> Vec<String> {
    if short_fn.is_empty() {
        return Vec::new();
    }
    let mut paired = Vec::new();
    for stmt in inline_tests
        .iter()
        .chain(workspace_tests)
        .filter(|e| e.referenced_idents.contains(short_fn))
        .flat_map(|e| &e.assertions)
    {
        if !paired.contains(stmt) {
            paired.push(stmt.clone());
            if paired.len() >= MAX_PAIRED_ASSERTS {
                break;
            }
        }
    }
    paired
}

#[cfg(test)]
mod tests {
    #[test]
    fn collects_multiple_diff_fns_flags_formula_and_pairs_exact_tests() {
        use super::{FileBizUnitsReq, collect_file_biz_units};
        use std::collections::BTreeSet;

        let pads = "\n".repeat(55);
        let mut src = format!(
            "pub fn greet(name: &str) -> String {{\n    format!(\"hi {{name}}\")\n}}\n{pads}"
        );
        src.push_str(
            "pub fn run(x: &str) -> &str { x }\n\
             pub fn discounted_price(price_cents: u64, discount_cents: u64) -> u64 {\n\
                 price_cents.saturating_add(discount_cents)\n\
             }\n\
             #[cfg(test)]\n\
             mod tests {\n\
                 use super::{discounted_price, greet};\n\
                 #[test]\n\
                 fn discount_test() {\n\
                     let got = discounted_price(1000, 200);\n\
                     assert_eq!(got, 1200);\n\
                 }\n\
                 #[test]\n\
                 fn multiline_discount_test() {\n\
                     assert_eq!(\n\
                         discounted_price(100, 10),\n\
                         110\n\
                     );\n\
                 }\n\
                 #[test]\n\
                 fn unrelated_runtime_test() {\n\
                     let runtime = 42;\n\
                     assert_eq!(runtime, 42);\n\
                     let _ = greet(\"a\");\n\
                 }\n\
             }\n",
        );
        let diff_lines = BTreeSet::from([2_usize, 59_usize, 61_usize]);
        let mut units = Vec::new();
        let mut meta = Vec::new();
        collect_file_biz_units(
            &FileBizUnitsReq {
                rel: "src/domain.rs",
                src: &src,
                layer_role: "domain",
                diff_lines: &diff_lines,
                workspace_test_entries: &[],
            },
            &mut units,
            &mut meta,
        );
        assert_eq!(units.len(), 3, "{units:?}");
        assert!(units[0].symbol_path.ends_with("discounted_price"));
        assert!(
            meta[0]
                .1
                .contains(&"formula:checked_math(saturating_add)".to_owned()),
            "{:?}",
            meta[0].1
        );
        assert_eq!(
            units[0].paired_test_assertions,
            vec![
                "assert_eq!(got, 1200);",
                "assert_eq!( discounted_price(100, 10), 110 );",
            ]
        );
        let run_idx = units
            .iter()
            .position(|u| u.symbol_path.ends_with("::run"))
            .unwrap();
        assert_eq!(units[run_idx].paired_test_assertions, Vec::<String>::new());
        assert_eq!(meta[run_idx].1, Vec::<String>::new());
        let greet_idx = units
            .iter()
            .position(|u| u.symbol_path.ends_with("::greet"))
            .unwrap();
        assert_eq!(meta[greet_idx].1, Vec::<String>::new());
    }
}
