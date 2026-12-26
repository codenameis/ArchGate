use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr};

use super::NumberedCodeSlice;

#[derive(Clone, Copy)]
pub(super) struct FoldSliceWindow {
    pub(super) fn_start: usize,
    pub(super) fn_end: usize,
    pub(super) target_line: usize,
    pub(super) min_lines: usize,
    pub(super) max_lines: usize,
}

#[derive(Clone, Copy)]
struct BranchFlags(u8);

impl BranchFlags {
    const CONTAINS_TARGET: u8 = 1 << 0;
    const HAS_DIVERGE: u8 = 1 << 1;
    const BEFORE_TARGET: u8 = 1 << 2;

    const fn from_span(start: usize, end: usize, target_line: usize, has_diverge: bool) -> Self {
        let mut bits = 0u8;
        if target_line >= start && target_line <= end {
            bits |= Self::CONTAINS_TARGET;
        }
        if has_diverge {
            bits |= Self::HAS_DIVERGE;
        }
        if end < target_line {
            bits |= Self::BEFORE_TARGET;
        }
        Self(bits)
    }

    const fn is_non_dominating(self) -> bool {
        let contains = (self.0 & Self::CONTAINS_TARGET) != 0;
        let pre_guard = (self.0 & Self::BEFORE_TARGET) != 0 && (self.0 & Self::HAS_DIVERGE) != 0;
        !contains && !pre_guard
    }
}

#[derive(Clone, Copy)]
struct BranchRange {
    start: usize,
    end: usize,
    flags: BranchFlags,
}

pub(super) fn build_dominator_folded_slice(
    rel_path: &str,
    block: &Block,
    lines: &[&str],
    win: FoldSliceWindow,
) -> NumberedCodeSlice {
    let total = lines.len().max(1);
    let max_l = win.max_lines.max(1);
    let min_lo = 1usize;
    let min_l = win.min_lines.clamp(min_lo, max_l.max(min_lo));
    let mut s = win.fn_start.max(1).min(total);
    let mut e = win.fn_end.min(total).max(s);
    let fn_len = e.saturating_sub(s) + 1;

    if fn_len <= max_l {
        if fn_len < min_l && min_l > 1 {
            let target_len = min_l.min(total);
            let deficit = target_len.saturating_sub(fn_len);
            let add_before = deficit / 2;
            let new_s = s.saturating_sub(add_before).max(1);
            let used_before = s.saturating_sub(new_s);
            let new_e = (e + deficit.saturating_sub(used_before)).min(total);
            let used_after = new_e.saturating_sub(e);
            s = new_s
                .saturating_sub(deficit.saturating_sub(used_before + used_after))
                .max(1);
            e = new_e;
        }
        return render_plain(rel_path, lines, s, e);
    }

    let mut collector = BranchCollector {
        target_line: win.target_line.clamp(s, e.max(s)),
        ranges: Vec::new(),
    };
    collector.visit_block(block);
    let mut foldables: Vec<BranchRange> = collector
        .ranges
        .into_iter()
        .filter(|r| {
            r.start >= s
                && r.end <= e
                && r.flags.is_non_dominating()
                && r.end.saturating_sub(r.start) >= 2
        })
        .collect();
    foldables = prune_nested(foldables);
    foldables.sort_by_key(|r| {
        let mid = r.start + (r.end - r.start) / 2;
        let dist = mid.abs_diff(win.target_line);
        (std::cmp::Reverse(dist), std::cmp::Reverse(r.end - r.start))
    });

    let mut folded: Vec<BranchRange> = Vec::new();
    let mut current_len = fn_len;
    for cand in foldables {
        if current_len <= max_l {
            break;
        }
        let saved = (cand.end - cand.start).saturating_sub(2);
        if saved == 0 {
            continue;
        }
        folded.push(cand);
        current_len = current_len.saturating_sub(saved);
    }

    let mut rendered = render_with_folds(lines, s, e, &folded);
    if rendered.len() > max_l {
        rendered = clamp_preserving_dominators(lines, s, e, win.target_line, max_l, &rendered);
    }
    let line_count = rendered.len();
    NumberedCodeSlice {
        file: rel_path.to_owned(),
        start_line: s,
        end_line: e,
        line_count,
        numbered_code: rendered.join("\n"),
    }
}

fn render_plain(rel_path: &str, lines: &[&str], s: usize, e: usize) -> NumberedCodeSlice {
    let rendered: Vec<String> = (s..=e)
        .filter_map(|ln| lines.get(ln - 1).map(|txt| format!("{ln}: {txt}")))
        .collect();
    let line_count = rendered.len();
    NumberedCodeSlice {
        file: rel_path.to_owned(),
        start_line: s,
        end_line: e,
        line_count,
        numbered_code: rendered.join("\n"),
    }
}

fn prune_nested(mut ranges: Vec<BranchRange>) -> Vec<BranchRange> {
    ranges.sort_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
    let mut kept: Vec<BranchRange> = Vec::new();
    for r in ranges {
        if kept.last().is_some_and(|outer| r.start < outer.end) {
            continue;
        }
        kept.push(r);
    }
    kept
}

fn render_with_folds(lines: &[&str], s: usize, e: usize, folds: &[BranchRange]) -> Vec<String> {
    let mut sorted = folds.to_vec();
    sorted.sort_by_key(|r| r.start);
    let mut out = Vec::new();
    let mut ln = s;
    let mut fold_idx = 0usize;
    while ln <= e {
        while sorted.get(fold_idx).is_some_and(|f| f.start + 1 < ln) {
            fold_idx += 1;
        }
        if let Some(f) = sorted.get(fold_idx)
            && ln == f.start + 1
        {
            let hidden = f.end.saturating_sub(f.start + 1);
            out.push(format!(
                "{ln}: /* ... folded non-target branch ({hidden} lines) ... */"
            ));
            ln = f.end;
            fold_idx += 1;
            continue;
        }
        if let Some(txt) = lines.get(ln - 1) {
            out.push(format!("{ln}: {txt}"));
        }
        ln += 1;
    }
    out
}

fn clamp_preserving_dominators(
    lines: &[&str],
    s: usize,
    e: usize,
    target_line: usize,
    max_l: usize,
    existing: &[String],
) -> Vec<String> {
    let mut keep_lines = BTreeSet::new();
    keep_lines.insert(s);
    let guard_budget = (max_l / 4).max(1);
    let mut guards_kept = 0usize;
    for ln in s + 1..target_line.min(e + 1) {
        if guards_kept >= guard_budget {
            break;
        }
        let txt = lines.get(ln - 1).map_or("", |t| t.trim());
        if txt.starts_with("if ")
            || txt.starts_with("let ")
            || txt.starts_with("assert")
            || txt.contains("return ")
        {
            keep_lines.insert(ln);
            guards_kept += 1;
        }
    }
    let remaining = max_l.saturating_sub(keep_lines.len());
    let clamped_target = target_line.clamp(s, e.max(s));
    let half = remaining / 2;
    let w_start = clamped_target.saturating_sub(half).max(s);
    let w_end = (w_start + remaining.saturating_sub(1)).min(e);
    let adj_start = w_end.saturating_sub(remaining.saturating_sub(1)).max(s);
    for ln in adj_start..=w_end {
        if keep_lines.len() >= max_l {
            break;
        }
        keep_lines.insert(ln);
    }
    let mut out = Vec::with_capacity(keep_lines.len());
    for entry in existing {
        let ln_opt = entry
            .split_once(':')
            .and_then(|(num, _)| num.trim().parse::<usize>().ok());
        if let Some(ln) = ln_opt
            && keep_lines.contains(&ln)
        {
            out.push(entry.clone());
        }
    }
    out.into_iter().take(max_l).collect()
}

struct BranchCollector {
    target_line: usize,
    ranges: Vec<BranchRange>,
}

impl BranchCollector {
    fn record_span(&mut self, start: usize, end: usize, has_diverge: bool) {
        self.ranges.push(BranchRange {
            start,
            end,
            flags: BranchFlags::from_span(start, end, self.target_line, has_diverge),
        });
    }
}

impl<'ast> Visit<'ast> for BranchCollector {
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let ts = node.then_branch.span().start().line;
        let te = node.then_branch.span().end().line;
        self.record_span(ts, te, block_has_diverge(&node.then_branch));
        if let Some((_, el)) = &node.else_branch {
            self.record_span(
                el.span().start().line,
                el.span().end().line,
                expr_has_diverge(el),
            );
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        for arm in &node.arms {
            let start = arm.span().start().line;
            let end = arm.span().end().line;
            self.record_span(start, end, expr_has_diverge(&arm.body));
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast syn::ExprForLoop) {
        self.record_span(
            node.body.span().start().line,
            node.body.span().end().line,
            block_has_diverge(&node.body),
        );
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
        self.record_span(
            node.body.span().start().line,
            node.body.span().end().line,
            block_has_diverge(&node.body),
        );
        visit::visit_expr_while(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast syn::ExprLoop) {
        self.record_span(
            node.body.span().start().line,
            node.body.span().end().line,
            block_has_diverge(&node.body),
        );
        visit::visit_expr_loop(self, node);
    }
}

fn block_has_diverge(block: &Block) -> bool {
    let mut found = DivergeScan(false);
    found.visit_block(block);
    found.0
}

fn expr_has_diverge(expr: &Expr) -> bool {
    let mut found = DivergeScan(false);
    found.visit_expr(expr);
    found.0
}

struct DivergeScan(bool);

impl<'ast> Visit<'ast> for DivergeScan {
    fn visit_expr_return(&mut self, _node: &'ast syn::ExprReturn) {
        self.0 = true;
    }
    fn visit_expr_break(&mut self, _node: &'ast syn::ExprBreak) {
        self.0 = true;
    }
    fn visit_expr_continue(&mut self, _node: &'ast syn::ExprContinue) {
        self.0 = true;
    }
    fn visit_expr_closure(&mut self, _node: &'ast syn::ExprClosure) {}
}

#[cfg(test)]
mod tests {
    #[test]
    fn folds_non_target_match_arms_while_preserving_guard_and_target() {
        use super::{FoldSliceWindow, build_dominator_folded_slice};
        use std::fmt::Write;
        let mut src = String::from("pub fn dispatch(code: u32, buf: &[u8]) -> u32 {\n");
        src.push_str("    if buf.is_empty() {\n        return 0;\n    }\n");
        src.push_str("    match code {\n");
        for arm in 0..16_u32 {
            writeln!(
                src,
                "        {arm} => {{\n            let a = {arm};\n            let b = a + 1;\n            let c = b + 2;\n            let d = c + 3;\n            let e = d + 4;\n            e\n        }}"
            )
            .unwrap();
        }
        src.push_str("        _ => 99,\n    }\n}\n");
        let lines: Vec<&str> = src.lines().collect();
        let arm8_idx = lines
            .iter()
            .position(|l| l.contains("8 =>"))
            .expect("arm 8 header");
        let target_line = lines
            .get(arm8_idx..)
            .and_then(|tail| tail.iter().position(|l| l.contains("let c = b + 2;")))
            .map(|off| arm8_idx + off + 1)
            .expect("arm 8 target line");
        let ast = syn::parse_file(&src).unwrap();
        let syn::Item::Fn(f) = &ast.items[0] else {
            panic!("expected fn");
        };
        let sliced = build_dominator_folded_slice(
            "src/disp.rs",
            &f.block,
            &lines,
            FoldSliceWindow {
                fn_start: 1,
                fn_end: lines.len(),
                target_line,
                min_lines: 40,
                max_lines: 80,
            },
        );
        assert!(sliced.line_count <= 80, "count={}", sliced.line_count);
        assert!(sliced.numbered_code.contains("folded non-target branch"));
        assert!(sliced.numbered_code.contains("if buf.is_empty()"));
        assert!(sliced.numbered_code.contains("pub fn dispatch"));
        assert!(
            sliced.numbered_code.contains(&format!("{target_line}:")),
            "missing target line {target_line}:\n{}",
            sliced.numbered_code
        );
        assert!(
            sliced.numbered_code.contains("8 =>"),
            "missing arm 8:\n{}",
            sliced.numbered_code
        );
    }
}
