use std::collections::BTreeMap;

use syn::visit::{self, Visit};
use syn::{FnArg, GenericArgument, ImplItemFn, PathArguments, Type, TypePath, TypeReference};

use super::{ScipIndex, ScipSymbolInfo, ScipSymbolKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScipTruncateType {
    Vec,
    String,
    Other,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverAccess {
    Write,
    Read,
    ConsumingWrite,
}

const FLAG_MUT_REF: u8 = 0b001;
const FLAG_SHARED_REF: u8 = 0b010;
const FLAG_SHARED_PTR: u8 = 0b100;

struct ReceiverTypeVisitor {
    flags: u8,
}

impl<'ast> Visit<'ast> for ReceiverTypeVisitor {
    fn visit_type_reference(&mut self, node: &'ast TypeReference) {
        if node.mutability.is_some() {
            self.flags |= FLAG_MUT_REF;
        } else {
            self.flags |= FLAG_SHARED_REF;
        }
        visit::visit_type_reference(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        if let Some(last) = node.path.segments.last() {
            let ident = last.ident.to_string();
            if matches!(ident.as_str(), "Arc" | "Rc" | "Weak") {
                self.flags |= FLAG_SHARED_PTR;
            }
        }
        visit::visit_type_path(self, node);
    }
}

#[must_use]
pub fn parse_receiver_access(signature_text: &str) -> Option<ReceiverAccess> {
    let fn_header = strip_leading_context_lines(signature_text);
    let trimmed = fn_header.trim_end().trim_end_matches(';').trim_end();
    if trimmed.is_empty() {
        return None;
    }

    let synthetic = if trimmed.ends_with('}') {
        trimmed.to_owned()
    } else {
        format!("{trimmed} {{}}")
    };
    let parsed: ImplItemFn = syn::parse_str(&synthetic).ok()?;
    let first_arg = parsed.sig.inputs.first()?;
    let FnArg::Receiver(receiver) = first_arg else {
        return None;
    };

    Some(classify_receiver_type(&receiver.ty))
}

fn classify_receiver_type(ty: &Type) -> ReceiverAccess {
    let mut visitor = ReceiverTypeVisitor { flags: 0 };
    visitor.visit_type(ty);
    if visitor.flags & FLAG_MUT_REF != 0 {
        ReceiverAccess::Write
    } else if visitor.flags & FLAG_SHARED_REF != 0 || visitor.flags & FLAG_SHARED_PTR != 0 {
        ReceiverAccess::Read
    } else {
        ReceiverAccess::ConsumingWrite
    }
}

fn strip_leading_context_lines(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut start_idx = 0usize;

    while let Some(line) = lines.get(start_idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_leading_container_line(trimmed) {
            start_idx += 1;
        } else {
            break;
        }
    }

    lines.get(start_idx..).unwrap_or(&[]).join("\n")
}

fn is_leading_container_line(trimmed: &str) -> bool {
    const CONTAINER_PREFIXES: [&str; 14] = [
        "impl ",
        "impl<",
        "unsafe impl ",
        "unsafe impl<",
        "trait ",
        "pub trait ",
        "unsafe trait ",
        "mod ",
        "pub mod ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "type ",
    ];
    if trimmed.starts_with("#[") || has_fn_signature_start(trimmed) {
        return false;
    }
    if CONTAINER_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    !contains_word_fn(trimmed)
}

fn has_fn_signature_start(trimmed: &str) -> bool {
    trimmed.starts_with("fn ")
        || (trimmed.starts_with("pub")
            || trimmed.starts_with("async ")
            || trimmed.starts_with("unsafe ")
            || trimmed.starts_with("const ")
            || trimmed.starts_with("extern "))
            && contains_word_fn(trimmed)
}

fn contains_word_fn(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == "fn")
}

#[must_use]
pub fn resolve_scip_truncate_receiver(
    scip: &ScipIndex,
    rel_path: &str,
    line: usize,
    receiver_ident: Option<&str>,
) -> ScipTruncateType {
    let Some(doc) = scip.documents.iter().find(|d| d.relative_path == rel_path) else {
        return ScipTruncateType::Unknown;
    };
    for occ in &doc.occurrences {
        if occ.range.is_some_and(|r| r.start_line == line)
            && let ScipSymbolKey::Global(raw) = &occ.symbol
            && raw.ends_with("#truncate().")
        {
            if raw.ends_with("Vec#truncate().") || raw.contains("/Vec#truncate().") {
                return ScipTruncateType::Vec;
            }
            if raw.ends_with("String#truncate().") || raw.contains("/String#truncate().") {
                return ScipTruncateType::String;
            }
            return ScipTruncateType::Other;
        }
    }

    let sym_map = build_symbol_map(doc, scip);
    for occ in &doc.occurrences {
        if occ.range.is_some_and(|r| r.start_line == line)
            && let Some(info) = sym_map.get(&occ.symbol)
            && let Some(res) = classify_sig_text_truncate(info.signature_text.as_deref())
        {
            return res;
        }
    }
    if let Some(ident) = receiver_ident {
        for sym in &doc.symbols {
            if sym.display_name == ident
                && let Some(res) = classify_sig_text_truncate(sym.signature_text.as_deref())
            {
                return res;
            }
        }
    }
    ScipTruncateType::Unknown
}

#[must_use]
pub fn classify_scip_use_target_is_trait(
    scip: &ScipIndex,
    rel_path: &str,
    line: usize,
    leaf_ident: &str,
) -> Option<bool> {
    let doc = scip
        .documents
        .iter()
        .find(|d| d.relative_path == rel_path)?;
    let sym_map = build_symbol_map(doc, scip);
    for occ in &doc.occurrences {
        if occ.range.is_none_or(|r| r.start_line != line) {
            continue;
        }
        let info_opt = sym_map.get(&occ.symbol).copied();
        let matches_leaf = info_opt.is_some_and(|s| s.display_name == leaf_ident)
            || symbol_matches_leaf(&occ.symbol, leaf_ident);
        if !matches_leaf {
            continue;
        }
        if let Some(info) = info_opt {
            if info.kind == 53 || info.kind == 21 {
                return Some(true);
            }
            if info.kind != 0 {
                return Some(false);
            }
            if let Some(sig) = &info.signature_text {
                return classify_decl_sig_is_trait(sig);
            }
            return None;
        }
        if let ScipSymbolKey::Global(raw) = &occ.symbol {
            if raw.ends_with('/') || raw.ends_with("().") || raw.ends_with("!.") {
                return Some(false);
            }
            if raw.ends_with('#') {
                return None;
            }
        }
    }
    None
}

fn build_symbol_map<'a>(
    doc: &'a super::ScipDocument,
    scip: &'a ScipIndex,
) -> BTreeMap<&'a ScipSymbolKey, &'a ScipSymbolInfo> {
    let mut map = BTreeMap::new();
    for s in &scip.external_symbols {
        map.insert(&s.key, s);
    }
    for s in &doc.symbols {
        map.insert(&s.key, s);
    }
    map
}

fn symbol_matches_leaf(sym: &ScipSymbolKey, leaf: &str) -> bool {
    let ScipSymbolKey::Global(raw) = sym else {
        return false;
    };
    let tail = raw.rsplit('/').next().unwrap_or(raw);
    let clean = tail.trim_end_matches(['#', '.', '(', ')', '!']);
    clean == leaf
}

fn classify_decl_sig_is_trait(sig: &str) -> Option<bool> {
    for line in sig.lines() {
        let words: Vec<&str> = line
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|w| !w.is_empty())
            .collect();
        if words.contains(&"trait") {
            return Some(true);
        }
        if words.iter().any(|w| {
            matches!(
                *w,
                "struct" | "enum" | "fn" | "mod" | "type" | "const" | "static" | "union" | "macro"
            )
        }) {
            return Some(false);
        }
    }
    None
}

fn classify_sig_text_truncate(sig_opt: Option<&str>) -> Option<ScipTruncateType> {
    let sig = sig_opt?;
    let trimmed = sig.trim();
    if let Some((_, rhs)) = trimmed.split_once("->") {
        let synthetic = format!("fn __r() -> {} {{}}", rhs.trim().trim_end_matches(';'));
        if let Ok(parsed) = syn::parse_str::<ImplItemFn>(&synthetic)
            && let syn::ReturnType::Type(_, ty) = parsed.sig.output
        {
            return unwrap_scip_type(&ty, 0);
        }
    }
    if let Some((_, ty_str)) = trimmed.split_once(':') {
        let rhs = ty_str
            .split('=')
            .next()
            .unwrap_or(ty_str)
            .trim()
            .trim_end_matches(';');
        if let Ok(ty) = syn::parse_str::<Type>(rhs) {
            return unwrap_scip_type(&ty, 0);
        }
    }
    None
}

fn unwrap_scip_type(mut ty: &Type, depth: usize) -> Option<ScipTruncateType> {
    if depth > 8 {
        return None;
    }
    loop {
        match ty {
            Type::Paren(p) => ty = &p.elem,
            Type::Group(g) => ty = &g.elem,
            Type::Reference(r) => ty = &r.elem,
            _ => break,
        }
    }
    let Type::Path(tp) = ty else {
        return None;
    };
    let last = tp.path.segments.last()?;
    match last.ident.to_string().as_str() {
        "Vec" => Some(ScipTruncateType::Vec),
        "String" => Some(ScipTruncateType::String),
        "Result" | "Option" | "Box" | "Arc" | "Rc" => {
            if let PathArguments::AngleBracketed(ab) = &last.arguments
                && let Some(GenericArgument::Type(inner)) = ab.args.first()
            {
                unwrap_scip_type(inner, depth + 1)
            } else {
                None
            }
        }
        _ => Some(ScipTruncateType::Other),
    }
}
