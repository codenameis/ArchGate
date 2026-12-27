use std::collections::BTreeSet;

use proc_macro2::{TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, ExprBinary, ExprMethodCall, ExprPath, ExprUnary, Item, Lit, UnOp};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::graph::slice_facts::{StaticFacts, extract_fn_static_facts};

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
    let lines: Vec<&str> = req.src.lines().collect();
    if lines.is_empty() || req.diff_lines.is_empty() {
        return;
    }
    let fallback = |reasons: Vec<String>,
                    units: &mut Vec<BusinessLogicUnit>,
                    meta: &mut Vec<(StaticFacts, Vec<String>)>| {
        if let (Some(&first), Some(&last)) = (req.diff_lines.first(), req.diff_lines.last()) {
            let start = first.saturating_sub(3).max(1);
            let end = (last + 3)
                .min(lines.len())
                .min(start + MAX_FALLBACK_LINES - 1);
            if let Some((u, f)) = make_unit(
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
            ) {
                units.push(u);
                meta.push((f, reasons));
            }
        }
    };
    let Ok(ast) = syn::parse_file(req.src) else {
        fallback(Vec::new(), biz_units, biz_meta);
        return;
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
        fallback(reasons, biz_units, biz_meta);
        return;
    }
    let mut collected: Vec<_> = fns
        .into_iter()
        .filter_map(|f| {
            let slice = slice_window(f.span.0, f.span.1, req.diff_lines, lines.len());
            let sym = f.owner.map_or_else(
                || format!("{}::{}", req.rel, f.name),
                |ty| format!("{}::{ty}::{}", req.rel, f.name),
            );
            let asserts = pair_assertions(&f.name, &inline_tests, req.workspace_test_entries);
            let (unit, facts) = make_unit(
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
            Some((slice.0, unit, facts, detect_formula_focus_reasons(f.block)))
        })
        .collect();
    collected.sort_by_key(|(start, _, _, focus)| (focus.is_empty(), *start));
    for (_, unit, facts, focus) in collected.into_iter().take(MAX_BIZ_UNITS_PER_FILE) {
        biz_units.push(unit);
        biz_meta.push((facts, focus));
    }
}

fn make_unit(
    req: &FileBizUnitsReq<'_>,
    lines: &[&str],
    span: UnitSpan,
    fallback_sym: String,
    paired_test_assertions: Vec<String>,
) -> Option<(BusinessLogicUnit, StaticFacts)> {
    let snippet = lines
        .get(span.slice_start.saturating_sub(1)..span.slice_end)
        .unwrap_or(&[])
        .join("\n");
    if snippet.trim().is_empty() {
        return None;
    }
    let (symbol_path, facts) =
        extract_fn_static_facts(req.src, req.layer_role, span.fact_start, span.fact_end)
            .map_or((fallback_sym, StaticFacts::default()), |(enc, sf)| {
                (format!("{}::{enc}", req.rel), sf)
            });
    let file_range = format!("{}:{}-{}", req.rel, span.slice_start, span.slice_end);
    Some((
        BusinessLogicUnit {
            symbol_path,
            file_range,
            unified_diff_or_slice: snippet,
            paired_test_assertions,
        },
        facts,
    ))
}

fn push_fn_hit<'a>(
    owner: Option<String>,
    f: (&syn::Signature, &'a Block, &[syn::Attribute]),
    diff_lines: &BTreeSet<usize>,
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
            Item::Fn(f) => push_fn_hit(None, (&f.sig, &f.block, &f.attrs), diff_lines, out),
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match imp.self_ty.as_ref() {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(f) = ii {
                        push_fn_hit(owner.clone(), (&f.sig, &f.block, &f.attrs), diff_lines, out);
                    }
                }
            }
            _ => {}
        }
    }
}

fn slice_window(s: usize, e: usize, diff_lines: &BTreeSet<usize>, total: usize) -> (usize, usize) {
    let clamped = e.min(total).max(s);
    if clamped.saturating_sub(s) < MAX_BIZ_UNIT_LINES {
        return (s, clamped);
    }
    let first = diff_lines.range(s..=clamped).next().copied().unwrap_or(s);
    let end =
        (first.saturating_sub(MAX_BIZ_UNIT_LINES / 2).max(s) + MAX_BIZ_UNIT_LINES - 1).min(clamped);
    (end.saturating_sub(MAX_BIZ_UNIT_LINES - 1).max(s), end)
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
