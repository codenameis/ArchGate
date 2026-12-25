use std::collections::BTreeMap;

use syn::{GenericArgument, ImplItemFn, PathArguments, Type};

use super::{ScipIndex, ScipSymbolInfo, ScipSymbolKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScipTruncateType {
    Vec,
    String,
    Other,
    Unknown,
}

pub struct ScipSymbolLookup<'a> {
    doc_map: BTreeMap<&'a str, &'a super::ScipDocument>,
    sym_map: BTreeMap<&'a ScipSymbolKey, &'a ScipSymbolInfo>,
}

impl<'a> ScipSymbolLookup<'a> {
    #[must_use]
    pub fn new(scip: &'a ScipIndex) -> Self {
        let mut doc_map = BTreeMap::new();
        let mut sym_map = BTreeMap::new();
        for s in &scip.external_symbols {
            sym_map.insert(&s.key, s);
        }
        for doc in &scip.documents {
            doc_map.insert(doc.relative_path.as_str(), doc);
            for s in &doc.symbols {
                sym_map.insert(&s.key, s);
            }
        }
        Self { doc_map, sym_map }
    }

    #[must_use]
    pub fn resolve_truncate_receiver(
        &self,
        rel_path: &str,
        line: usize,
        receiver_ident: Option<&str>,
        truncate_col: Option<usize>,
    ) -> ScipTruncateType {
        let Some(doc) = self.doc_map.get(rel_path).copied() else {
            return ScipTruncateType::Unknown;
        };
        if let Some(ty) = match_truncate_method_occ(doc, line, truncate_col) {
            return ty;
        }
        let leaf = receiver_ident.map(|r| r.rsplit('.').next().unwrap_or(r));
        self.match_receiver_occ(doc, line, leaf, truncate_col)
    }

    fn match_receiver_occ(
        &self,
        doc: &super::ScipDocument,
        line: usize,
        leaf: Option<&str>,
        truncate_col: Option<usize>,
    ) -> ScipTruncateType {
        let mut best: Option<(u8, usize, ScipTruncateType)> = None;
        for occ in &doc.occurrences {
            let Some(range) = occ.range else {
                continue;
            };
            if range.start_line != line {
                continue;
            }
            let Some(info) = self.sym_map.get(&occ.symbol).copied() else {
                continue;
            };
            let rank = match (leaf, truncate_col) {
                (Some(name), col_opt) if occ_matches_leaf(&occ.symbol, info, name) => match col_opt
                {
                    Some(col) if range.start_col <= col => {
                        (0_u8, col.saturating_sub(range.end_col))
                    }
                    Some(col) => (1_u8, range.start_col.saturating_sub(col)),
                    None => (0_u8, range.start_col),
                },
                (None, Some(col)) if range.end_col <= col => (0_u8, col - range.end_col),
                _ => continue,
            };
            let Some(ty) = classify_sig_text_truncate(info.signature_text.as_deref()) else {
                continue;
            };
            if best.is_none_or(|(bt, bd, _)| rank < (bt, bd)) {
                best = Some((rank.0, rank.1, ty));
            }
        }
        best.map_or(ScipTruncateType::Unknown, |(_, _, ty)| ty)
    }

    #[must_use]
    pub fn classify_result_or_option_call(&self, rel_path: &str, line: usize) -> Option<bool> {
        let doc = self.doc_map.get(rel_path).copied()?;
        let mut saw_option = false;
        for occ in &doc.occurrences {
            let Some(range) = occ.range else {
                continue;
            };
            if range.start_line != line {
                continue;
            }
            let raw = match &occ.symbol {
                ScipSymbolKey::Global(s) => s.as_str(),
                ScipSymbolKey::Local { symbol, .. } => symbol.as_str(),
            };
            if raw.contains("core/result/Result#")
                && (raw.contains("unwrap_or") || raw.contains("ok("))
            {
                return Some(true);
            }
            if raw.contains("core/option/Option#") && raw.contains("unwrap_or") {
                saw_option = true;
            }
        }
        if saw_option { Some(false) } else { None }
    }

    #[must_use]
    pub fn classify_use_target_is_trait(
        &self,
        rel_path: &str,
        line: usize,
        leaf_ident: &str,
    ) -> Option<bool> {
        let doc = self.doc_map.get(rel_path).copied()?;
        for occ in &doc.occurrences {
            if occ.range.is_none_or(|r| r.start_line != line) {
                continue;
            }
            let info_opt = self.sym_map.get(&occ.symbol).copied();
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
}

fn match_truncate_method_occ(
    doc: &super::ScipDocument,
    line: usize,
    truncate_col: Option<usize>,
) -> Option<ScipTruncateType> {
    let mut best: Option<(usize, ScipTruncateType)> = None;
    for occ in &doc.occurrences {
        let Some(range) = occ.range else {
            continue;
        };
        if range.start_line != line {
            continue;
        }
        let ScipSymbolKey::Global(raw) = &occ.symbol else {
            continue;
        };
        if !raw.ends_with("#truncate().") {
            continue;
        }
        let ty = if raw.ends_with("Vec#truncate().") || raw.contains("/Vec#truncate().") {
            ScipTruncateType::Vec
        } else if raw.ends_with("String#truncate().") || raw.contains("/String#truncate().") {
            ScipTruncateType::String
        } else {
            ScipTruncateType::Other
        };
        let Some(col) = truncate_col else {
            return Some(ty);
        };
        let dist = range.start_col.abs_diff(col);
        if best.is_none_or(|(bd, _)| dist < bd) {
            best = Some((dist, ty));
        }
    }
    best.map(|(_, ty)| ty)
}

#[must_use]
pub fn resolve_scip_truncate_receiver(
    scip: &ScipIndex,
    rel_path: &str,
    line: usize,
    receiver_ident: Option<&str>,
) -> ScipTruncateType {
    ScipSymbolLookup::new(scip).resolve_truncate_receiver(rel_path, line, receiver_ident, None)
}

#[must_use]
pub fn classify_scip_use_target_is_trait(
    scip: &ScipIndex,
    rel_path: &str,
    line: usize,
    leaf_ident: &str,
) -> Option<bool> {
    ScipSymbolLookup::new(scip).classify_use_target_is_trait(rel_path, line, leaf_ident)
}

fn occ_matches_leaf(sym: &ScipSymbolKey, info: &ScipSymbolInfo, leaf: &str) -> bool {
    info.display_name == leaf
        || symbol_matches_leaf(sym, leaf)
        || sig_declares_ident(info.signature_text.as_deref(), leaf)
}

fn sig_declares_ident(sig_opt: Option<&str>, leaf: &str) -> bool {
    let Some(sig) = sig_opt else {
        return false;
    };
    let bytes = sig.as_bytes();
    let Some(colon_idx) = bytes.iter().enumerate().find_map(|(idx, &b)| {
        let prev_colon = idx > 0 && bytes.get(idx - 1) == Some(&b':');
        let next_colon = bytes.get(idx + 1) == Some(&b':');
        (b == b':' && !prev_colon && !next_colon).then_some(idx)
    }) else {
        return false;
    };
    let lhs = sig.get(..colon_idx).unwrap_or("");
    lhs.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .rfind(|w| !w.is_empty())
        == Some(leaf)
}

fn symbol_matches_leaf(sym: &ScipSymbolKey, leaf: &str) -> bool {
    let ScipSymbolKey::Global(raw) = sym else {
        return false;
    };
    let clean = raw.trim_end_matches(['#', '.', '(', ')', '!']);
    let tail = clean.rsplit(['/', '#', ' ']).next().unwrap_or(clean);
    tail == leaf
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
