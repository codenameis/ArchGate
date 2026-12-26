use std::collections::{BTreeMap, BTreeSet};

use syn::parse::Parser;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Pat};

use crate::boundary::mermaid_spec::{FnStateTransitions, MermaidCodeFacts};

#[derive(Clone, Copy)]
pub(super) struct EnumIndex<'a> {
    pub(super) variants: &'a BTreeMap<String, BTreeSet<String>>,
    pub(super) shorts: &'a BTreeMap<String, Option<String>>,
}

pub(super) fn record_short_index(
    index: &mut BTreeMap<String, Option<String>>,
    short: String,
    qual: String,
) {
    index
        .entry(short)
        .and_modify(|slot| {
            if slot.as_deref() != Some(qual.as_str()) {
                *slot = None;
            }
        })
        .or_insert(Some(qual));
}

pub(super) fn join_mod(prefix: &str, suffix: &str) -> String {
    match (prefix.is_empty(), suffix.is_empty()) {
        (true, _) => suffix.to_owned(),
        (false, true) => prefix.to_owned(),
        (false, false) => format!("{prefix}::{suffix}"),
    }
}

pub(super) fn collect_item_transitions(
    pkg_name: &str,
    mod_path: &str,
    items: &[Item],
    enum_info: EnumIndex<'_>,
    facts: &mut MermaidCodeFacts,
) {
    let full_mod = join_mod(pkg_name, mod_path);
    for item in items {
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    let sub_mod = join_mod(mod_path, &m.ident.to_string());
                    collect_item_transitions(pkg_name, &sub_mod, inner, enum_info, facts);
                }
            }
            Item::Fn(f) => {
                let tr = analyze_fn_transitions(pkg_name, &full_mod, &f.sig, &f.block, enum_info);
                let name = f.sig.ident.to_string();
                let qual = format!("{full_mod}::{name}");
                record_short_index(&mut facts.fn_short_index, name, qual.clone());
                facts.fn_transitions.insert(qual, tr);
            }
            Item::Impl(imp) => {
                let owner = match &*imp.self_ty {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let syn::ImplItem::Fn(f) = ii {
                        let tr = analyze_fn_transitions(
                            pkg_name, &full_mod, &f.sig, &f.block, enum_info,
                        );
                        let name = f.sig.ident.to_string();
                        let qual = if let Some(ty) = &owner {
                            format!("{full_mod}::{ty}::{name}")
                        } else {
                            format!("{full_mod}::{name}")
                        };
                        record_short_index(&mut facts.fn_short_index, name, qual.clone());
                        facts.fn_transitions.insert(qual, tr);
                    }
                }
            }
            _ => {}
        }
    }
}

fn analyze_fn_transitions(
    pkg_name: &str,
    full_mod: &str,
    sig: &syn::Signature,
    block: &syn::Block,
    enum_info: EnumIndex<'_>,
) -> FnStateTransitions {
    let takes_state_param = sig.inputs.iter().any(|arg| {
        matches!(arg, syn::FnArg::Typed(pt) if enum_info.variants.keys().any(|k| {
            let short = k.rsplit("::").next().unwrap_or(k);
            type_mentions_ident(&pt.ty, short)
        }))
    });
    let mut visitor = TransitionVisitor {
        pkg_name,
        full_mod,
        enum_info,
        matched: BTreeSet::new(),
        constructed: BTreeSet::new(),
    };
    visitor.visit_block(block);
    FnStateTransitions {
        matched_source_variants: visitor.matched,
        constructed_variants: visitor.constructed,
        takes_state_param,
        has_source_guard_facts: true,
    }
}

fn type_mentions_ident(ty: &syn::Type, target: &str) -> bool {
    match ty {
        syn::Type::Reference(r) => type_mentions_ident(&r.elem, target),
        syn::Type::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == target),
        _ => false,
    }
}

struct TransitionVisitor<'a> {
    pkg_name: &'a str,
    full_mod: &'a str,
    enum_info: EnumIndex<'a>,
    matched: BTreeSet<(String, String)>,
    constructed: BTreeSet<(String, String)>,
}

fn unwrap_expr_wrappers(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Reference(r) => expr = &r.expr,
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn record_enum_path(
    pkg_name: &str,
    full_mod: &str,
    enum_info: EnumIndex<'_>,
    path: &syn::Path,
    target: &mut BTreeSet<(String, String)>,
) {
    if path.segments.len() < 2 {
        return;
    }
    let Some(ename) = path.segments.iter().rev().nth(1) else {
        return;
    };
    let Some(vname) = path.segments.last() else {
        return;
    };
    let en = ename.ident.to_string();
    let vn = vname.ident.to_string();
    let resolved_key = if path.segments.len() >= 3 {
        let prefix_segs: Vec<String> = path
            .segments
            .iter()
            .take(path.segments.len() - 2)
            .map(|s| s.ident.to_string())
            .collect();
        resolve_qualified_enum(pkg_name, full_mod, &prefix_segs, &en, enum_info.variants)
    } else {
        let local_key = format!("{full_mod}::{en}");
        if enum_info.variants.contains_key(&local_key) {
            Some(local_key)
        } else {
            enum_info
                .shorts
                .get(&en)
                .and_then(Option::as_deref)
                .map(str::to_owned)
        }
    };
    if let Some(key) = resolved_key
        && enum_info
            .variants
            .get(&key)
            .is_some_and(|set| set.contains(&vn))
    {
        target.insert((key, vn));
    }
}

fn resolve_qualified_enum(
    pkg_name: &str,
    full_mod: &str,
    prefix_segs: &[String],
    enum_name: &str,
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    match prefix_segs {
        [first, rest @ ..] if first == "crate" => {
            probe_pkg_root_candidates(pkg_name, rest, enum_name, enum_variants)
        }
        [first, rest @ ..] if first == "self" => {
            let tail = join_prefix_and_enum(rest, enum_name);
            let direct = format!("{full_mod}::{tail}");
            if enum_variants.contains_key(&direct) {
                return Some(direct);
            }
            if full_mod == format!("{pkg_name}::lib") || full_mod == format!("{pkg_name}::main") {
                return probe_pkg_root_candidates(pkg_name, rest, enum_name, enum_variants);
            }
            None
        }
        [first, ..] if first == "super" => {
            let mut base = full_mod;
            let mut rest = prefix_segs;
            while let Some((head, tail)) = rest.split_first() {
                if head != "super" {
                    break;
                }
                base = base.rsplit_once("::").map_or(base, |(p, _)| p);
                rest = tail;
            }
            if base == pkg_name {
                return probe_pkg_root_candidates(pkg_name, rest, enum_name, enum_variants);
            }
            let tail = join_prefix_and_enum(rest, enum_name);
            let candidate = format!("{base}::{tail}");
            enum_variants.contains_key(&candidate).then_some(candidate)
        }
        [first, rest @ ..] => {
            if let Some(hit) = probe_pkg_root_candidates(first, rest, enum_name, enum_variants) {
                return Some(hit);
            }
            let candidate = format!("{}::{enum_name}", prefix_segs.join("::"));
            let suffix = format!("::{candidate}");
            let mut matches = enum_variants.keys().filter(|k| k.ends_with(&suffix));
            let first_match = matches.next()?;
            matches.next().is_none().then(|| first_match.clone())
        }
        [] => None,
    }
}

fn join_prefix_and_enum(rest: &[String], enum_name: &str) -> String {
    if rest.is_empty() {
        enum_name.to_owned()
    } else {
        format!("{}::{enum_name}", rest.join("::"))
    }
}

fn probe_pkg_root_candidates(
    pkg: &str,
    rest: &[String],
    enum_name: &str,
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
) -> Option<String> {
    let tail = join_prefix_and_enum(rest, enum_name);
    [
        format!("{pkg}::{tail}"),
        format!("{pkg}::lib::{tail}"),
        format!("{pkg}::main::{tail}"),
    ]
    .into_iter()
    .find(|candidate| enum_variants.contains_key(candidate))
}

impl<'ast> Visit<'ast> for TransitionVisitor<'_> {
    fn visit_pat(&mut self, node: &'ast Pat) {
        let path_opt = match node {
            Pat::Path(pp) => Some(&pp.path),
            Pat::TupleStruct(ts) => Some(&ts.path),
            Pat::Struct(ps) => Some(&ps.path),
            _ => None,
        };
        if let Some(path) = path_opt {
            record_enum_path(
                self.pkg_name,
                self.full_mod,
                self.enum_info,
                path,
                &mut self.matched,
            );
        }
        visit::visit_pat(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, syn::BinOp::Eq(_)) {
            for side in [&*node.left, &*node.right] {
                if let Expr::Path(ep) = unwrap_expr_wrappers(side) {
                    record_enum_path(
                        self.pkg_name,
                        self.full_mod,
                        self.enum_info,
                        &ep.path,
                        &mut self.matched,
                    );
                } else {
                    self.visit_expr(side);
                }
            }
            return;
        }
        if matches!(node.op, syn::BinOp::Ne(_)) {
            for side in [&*node.left, &*node.right] {
                if !matches!(unwrap_expr_wrappers(side), Expr::Path(_)) {
                    self.visit_expr(side);
                }
            }
            return;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        record_enum_path(
            self.pkg_name,
            self.full_mod,
            self.enum_info,
            &node.path,
            &mut self.constructed,
        );
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        record_enum_path(
            self.pkg_name,
            self.full_mod,
            self.enum_info,
            &node.path,
            &mut self.constructed,
        );
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if node.mac.path.is_ident("matches") {
            let txt = node.mac.tokens.to_string();
            if let Some(pat_txt) = extract_matches_pattern(&txt)
                && let Ok(pat) = Pat::parse_multi.parse_str(pat_txt)
            {
                self.visit_pat(&pat);
            }
            return;
        }
        visit::visit_expr_macro(self, node);
    }
}

fn extract_matches_pattern(tokens: &str) -> Option<&str> {
    let comma_idx = find_top_level_comma(tokens)?;
    let rhs = tokens.get(comma_idx + 1..)?.trim();
    Some(strip_top_level_if_guard(rhs))
}

fn find_top_level_comma(input: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut prev_bs = false;
    for (idx, ch) in input.char_indices() {
        if in_str {
            if prev_bs {
                prev_bs = false;
            } else if ch == '\\' {
                prev_bs = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

fn strip_top_level_if_guard(pat_and_guard: &str) -> &str {
    let bytes = pat_and_guard.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut prev_bs = false;
    for (idx, ch) in pat_and_guard.char_indices() {
        if in_str {
            if prev_bs {
                prev_bs = false;
            } else if ch == '\\' {
                prev_bs = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            'i' if depth == 0 => {
                let prev_ok = idx == 0
                    || bytes
                        .get(idx - 1)
                        .is_some_and(|b| b.is_ascii_whitespace() || *b == b')');
                let rest = pat_and_guard.get(idx..).unwrap_or("");
                if prev_ok
                    && rest.starts_with("if")
                    && rest.as_bytes().get(2).is_some_and(u8::is_ascii_whitespace)
                {
                    return pat_and_guard.get(..idx).unwrap_or(pat_and_guard).trim();
                }
            }
            _ => {}
        }
    }
    pat_and_guard
}

#[cfg(test)]
mod tests {
    #[test]
    fn resolves_crate_and_super_root_enums_without_ne_guard_false_positive() {
        use super::{EnumIndex, collect_item_transitions, record_short_index};
        use crate::boundary::mermaid_spec::MermaidCodeFacts;
        use std::collections::{BTreeMap, BTreeSet};

        let mut variants = BTreeMap::new();
        let mut shorts = BTreeMap::new();
        let vs = BTreeSet::from(["Draft".to_owned(), "Paid".to_owned()]);
        variants.insert("pkg::lib::RootState".to_owned(), vs.clone());
        variants.insert("pkg::other::RootState".to_owned(), vs);
        record_short_index(
            &mut shorts,
            "RootState".to_owned(),
            "pkg::lib::RootState".to_owned(),
        );
        record_short_index(
            &mut shorts,
            "RootState".to_owned(),
            "pkg::other::RootState".to_owned(),
        );

        let src = concat!(
            "pub fn advance(s: crate::RootState) -> crate::RootState {\n",
            "    if s != crate::RootState::Draft {\n",
            "        return crate::RootState::Paid;\n",
            "    }\n",
            "    super::RootState::Draft\n",
            "}\n",
        );
        let ast = syn::parse_file(src).unwrap();
        let mut facts = MermaidCodeFacts::default();
        collect_item_transitions(
            "pkg",
            "worker",
            &ast.items,
            EnumIndex {
                variants: &variants,
                shorts: &shorts,
            },
            &mut facts,
        );
        let tr = facts
            .fn_transitions
            .get("pkg::worker::advance")
            .expect("worker::advance");
        assert!(tr.matched_source_variants.is_empty());
        assert_eq!(
            tr.constructed_variants,
            BTreeSet::from([
                ("pkg::lib::RootState".to_owned(), "Draft".to_owned()),
                ("pkg::lib::RootState".to_owned(), "Paid".to_owned()),
            ])
        );
    }
}
