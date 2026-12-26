use std::collections::BTreeMap;

pub use super::symbol_paths::ScipTruncateType;
use super::symbol_paths::{
    classify_decl_sig_is_trait, classify_sig_text_truncate, format_scip_symbol_path,
    parse_scip_global, scip_doc_to_mod_path,
};
use super::{ScipIndex, ScipSymbolInfo, ScipSymbolKey};

pub(crate) type EdgeSet = std::collections::BTreeSet<(String, String)>;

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
    pub fn resolve_signatures_in_span(
        &self,
        rel_path: &str,
        start_line: usize,
        end_line: usize,
    ) -> Vec<(String, String, String)> {
        let Some(doc) = self.doc_map.get(rel_path).copied() else {
            return Vec::new();
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for occ in &doc.occurrences {
            let Some(range) = occ.range else {
                continue;
            };
            if range.start_line < start_line || range.start_line > end_line {
                continue;
            }
            if occ.is_definition() {
                continue;
            }
            let Some(info) = self.sym_map.get(&occ.symbol).copied() else {
                continue;
            };
            let Some(sig) = info.signature_text.as_deref() else {
                continue;
            };
            let sym_path = format_scip_symbol_path(&occ.symbol, info);
            if seen.insert(sym_path.clone()) {
                let def_at = match &occ.symbol {
                    ScipSymbolKey::Local { file, .. } => file.clone(),
                    ScipSymbolKey::Global(raw) => {
                        parse_scip_global(raw).map_or_else(|| "external".to_owned(), |p| p.pkg)
                    }
                };
                out.push((sym_path, def_at, sig.trim().to_owned()));
            }
        }
        out
    }

    #[must_use]
    pub fn resolve_enum_at(
        &self,
        rel_path: &str,
        line: usize,
        col: usize,
    ) -> Option<(String, String)> {
        let doc = self.doc_map.get(rel_path).copied()?;
        let mut best: Option<(usize, String, String)> = None;
        for occ in &doc.occurrences {
            let Some(range) = occ.range else {
                continue;
            };
            if range.start_line != line {
                continue;
            }
            let dist = if col >= range.start_col && col <= range.end_col {
                0
            } else {
                range.start_col.abs_diff(col)
            };
            if dist > 1 {
                continue;
            }
            let ScipSymbolKey::Global(raw) = &occ.symbol else {
                continue;
            };
            let Some(parsed) = parse_scip_global(raw) else {
                continue;
            };
            let Some(enum_name) = parsed.type_or_trait else {
                continue;
            };
            let pkg_mod = if parsed.mod_path.is_empty() {
                format!("{}::lib", parsed.pkg)
            } else {
                format!("{}::{}", parsed.pkg, parsed.mod_path)
            };
            if !enum_name.is_empty() && best.as_ref().is_none_or(|(bd, _, _)| dist < *bd) {
                best = Some((dist, pkg_mod, enum_name));
            }
        }
        best.map(|(_, m, e)| (m, e))
    }

    #[must_use]
    pub(crate) fn collect_trait_impl_and_ref_edges(&self) -> (EdgeSet, EdgeSet) {
        let mut ref_edges = std::collections::BTreeSet::new();
        let mut impl_edges = std::collections::BTreeSet::new();
        let mut mod_pkgs: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
        let doc_infos: Vec<(&super::ScipDocument, Option<String>, String)> = self
            .doc_map
            .values()
            .map(|&doc| {
                let src_mod = scip_doc_to_mod_path(&doc.relative_path);
                let src_pkg = doc.symbols.iter().find_map(|s| match &s.key {
                    ScipSymbolKey::Global(raw) => parse_scip_global(raw).map(|p| p.pkg),
                    ScipSymbolKey::Local { .. } => None,
                });
                if let Some(pkg) = &src_pkg {
                    mod_pkgs
                        .entry(src_mod.clone())
                        .or_default()
                        .insert(pkg.clone());
                }
                (doc, src_pkg, src_mod)
            })
            .collect();
        for (doc, src_pkg, src_mod) in doc_infos {
            let unique_src_mod = mod_pkgs.get(&src_mod).is_some_and(|pkgs| pkgs.len() == 1);
            let qual_src_mod = src_pkg.as_ref().map(|pkg| {
                if src_mod.is_empty() {
                    pkg.clone()
                } else {
                    format!("{pkg}::{src_mod}")
                }
            });
            for sym in &doc.symbols {
                for rel in &sym.relationships {
                    if rel.is_implementation()
                        && let ScipSymbolKey::Global(raw) = &rel.target_symbol
                        && let Some(parsed) = parse_scip_global(raw)
                        && let Some(trait_name) = parsed.type_or_trait
                    {
                        let local_trait = if parsed.mod_path.is_empty() {
                            trait_name
                        } else {
                            format!("{}::{trait_name}", parsed.mod_path)
                        };
                        let qual_trait = format!("{}::{local_trait}", parsed.pkg);
                        if let Some(qsrc) = &qual_src_mod {
                            impl_edges.insert((qsrc.clone(), qual_trait.clone()));
                        }
                        if unique_src_mod {
                            impl_edges.insert((src_mod.clone(), qual_trait));
                            impl_edges.insert((src_mod.clone(), local_trait));
                        }
                    }
                }
            }
            for occ in &doc.occurrences {
                if !occ.is_definition()
                    && let ScipSymbolKey::Global(raw) = &occ.symbol
                    && let Some(parsed) = parse_scip_global(raw)
                    && !parsed.mod_path.is_empty()
                    && (src_pkg.as_deref(), src_mod.as_str())
                        != (Some(parsed.pkg.as_str()), parsed.mod_path.as_str())
                {
                    let qual_mod = format!("{}::{}", parsed.pkg, parsed.mod_path);
                    if let Some(qsrc) = &qual_src_mod {
                        ref_edges.insert((qsrc.clone(), qual_mod.clone()));
                    }
                    if unique_src_mod {
                        ref_edges.insert((src_mod.clone(), qual_mod));
                        ref_edges.insert((src_mod.clone(), parsed.mod_path));
                    }
                }
            }
        }
        (ref_edges, impl_edges)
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
