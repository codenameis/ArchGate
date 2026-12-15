use syn::spanned::Spanned;
use syn::{Attribute, File, Item};

use super::normalize::attrs_have_cfg_test;
use super::walk::{impl_item_attrs, item_attrs, trait_item_attrs};

pub(super) fn compute_dual_loc(file: &File, src: &str) -> (usize, usize) {
    let total_lines = src.lines().count();
    if total_lines == 0 {
        return (0, 0);
    }
    if attrs_have_cfg_test(&file.attrs) {
        return (0, total_lines);
    }

    let mut spans = Vec::new();
    collect_cfg_test_spans(&file.items, total_lines, &mut spans);
    spans.sort_unstable();

    let mut excluded_lines = 0_usize;
    let mut cur: Option<(usize, usize)> = None;
    for (start, end) in spans {
        match cur {
            Some((cs, ce)) if start <= ce.saturating_add(1) => {
                cur = Some((cs, ce.max(end)));
            }
            Some((cs, ce)) => {
                excluded_lines += ce - cs + 1;
                cur = Some((start, end));
            }
            None => cur = Some((start, end)),
        }
    }
    if let Some((cs, ce)) = cur {
        excluded_lines += ce - cs + 1;
    }
    (total_lines.saturating_sub(excluded_lines), total_lines)
}

fn collect_cfg_test_spans(items: &[Item], total_lines: usize, spans: &mut Vec<(usize, usize)>) {
    for item in items {
        let attrs = item_attrs(item).unwrap_or(&[]);
        if attrs_have_cfg_test(attrs) {
            push_span_with_attrs(item.span(), attrs, total_lines, spans);
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_cfg_test_spans(inner, total_lines, spans);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    let ii_attrs = impl_item_attrs(ii).unwrap_or(&[]);
                    if attrs_have_cfg_test(ii_attrs) {
                        push_span_with_attrs(ii.span(), ii_attrs, total_lines, spans);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    let ti_attrs = trait_item_attrs(ti).unwrap_or(&[]);
                    if attrs_have_cfg_test(ti_attrs) {
                        push_span_with_attrs(ti.span(), ti_attrs, total_lines, spans);
                    }
                }
            }
            _ => {}
        }
    }
}

fn push_span_with_attrs(
    item_span: proc_macro2::Span,
    attrs: &[Attribute],
    total_lines: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    let mut start = item_span.start().line;
    let mut end = item_span.end().line;
    for attr in attrs {
        start = start.min(attr.span().start().line);
        end = end.max(attr.span().end().line);
    }
    let clamped_start = start.max(1).min(total_lines);
    let clamped_end = end.max(clamped_start).min(total_lines);
    spans.push((clamped_start, clamped_end));
}
