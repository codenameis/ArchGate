use syn::{GenericArgument, ImplItemFn, PathArguments, Type};

use super::{ScipSymbolInfo, ScipSymbolKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedScipGlobal {
    pub(super) pkg: String,
    pub(super) mod_path: String,
    pub(super) type_or_trait: Option<String>,
    full_symbol_path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScipTruncateType {
    Vec,
    String,
    Other,
    Unknown,
}

pub(super) fn parse_scip_global(raw: &str) -> Option<ParsedScipGlobal> {
    let mut parts = raw.splitn(5, ' ');
    let _scheme = parts.next()?;
    let _manager = parts.next()?;
    let pkg = parts.next()?.trim();
    let _version = parts.next()?;
    let body = parts.next()?.trim();
    if pkg.is_empty() || body.is_empty() {
        return None;
    }

    let (mod_path, type_or_trait) = if let Some((before_hash, _)) = body.split_once('#') {
        if let Some((mp, ty)) = before_hash.rsplit_once('/') {
            (
                mp.trim_matches('/').replace('/', "::"),
                (!ty.is_empty()).then(|| ty.to_owned()),
            )
        } else {
            let ty = before_hash.trim_matches('/');
            (String::new(), (!ty.is_empty()).then(|| ty.to_owned()))
        }
    } else if body.ends_with('/') {
        (body.trim_matches('/').replace('/', "::"), None)
    } else if let Some((mp, _)) = body.rsplit_once('/') {
        (mp.trim_matches('/').replace('/', "::"), None)
    } else {
        (String::new(), None)
    };

    let clean_body = body
        .trim_end_matches(['.', '(', ')', '#', '!'])
        .replace(['/', '#'], "::");
    let full_symbol_path = if clean_body.is_empty() {
        pkg.to_owned()
    } else {
        format!("{pkg}::{clean_body}")
    };

    Some(ParsedScipGlobal {
        pkg: pkg.to_owned(),
        mod_path,
        type_or_trait,
        full_symbol_path,
    })
}

pub(super) fn scip_doc_to_mod_path(rel_path: &str) -> String {
    let norm = rel_path.replace('\\', "/");
    let after_src = if let Some((_, tail)) = norm.split_once("/src/") {
        tail
    } else if let Some(tail) = norm.strip_prefix("src/") {
        tail
    } else {
        norm.as_str()
    };
    let stem = after_src.strip_suffix(".rs").unwrap_or(after_src);
    let stem = stem.strip_suffix("/mod").unwrap_or(stem);
    if stem == "lib" || stem == "main" || stem == "mod" {
        return String::new();
    }
    stem.trim_matches('/').replace('/', "::")
}

pub(super) fn format_scip_symbol_path(sym: &ScipSymbolKey, info: &ScipSymbolInfo) -> String {
    match sym {
        ScipSymbolKey::Local { .. } => info.display_name.clone(),
        ScipSymbolKey::Global(raw) => {
            parse_scip_global(raw).map_or_else(|| raw.clone(), |p| p.full_symbol_path)
        }
    }
}

pub(super) fn classify_decl_sig_is_trait(sig: &str) -> Option<bool> {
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

pub(super) fn classify_sig_text_truncate(sig_opt: Option<&str>) -> Option<ScipTruncateType> {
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
