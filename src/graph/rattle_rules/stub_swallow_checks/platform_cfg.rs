use std::collections::BTreeMap;

use syn::Expr;

const PURE_DECOY_METHODS: &str = "len is_empty clone to_owned to_string as_str as_ref as_bytes iter chars bytes abs min max clamp trim trim_start trim_end to_lowercase to_uppercase to_ascii_lowercase to_ascii_uppercase first last into";
const PURE_DECOY_CALLS: &str = "drop forget Some Ok Err Box::new Arc::new Rc::new";
const PLATFORM_CFG_TOKENS: &str = "windows unix macos linux ios android wasm target_os target_arch target_family target_env target_pointer_width target_feature";

pub(super) fn is_pure_decoy_method(name: &str) -> bool {
    PURE_DECOY_METHODS.split(' ').any(|m| m == name)
}

pub(super) fn is_pure_decoy_call(name: &str, leaf: &str) -> bool {
    PURE_DECOY_CALLS.split(' ').any(|c| {
        if c.contains("::") {
            name == c || name.strip_suffix(c).is_some_and(|p| p.ends_with("::"))
        } else {
            leaf == c
        }
    })
}

fn is_platform_token(ident: &syn::Ident) -> bool {
    let s = ident.to_string();
    PLATFORM_CFG_TOKENS.split(' ').any(|t| t == s)
}

fn cfg_atom_key(m: &syn::Meta) -> Option<(bool, String)> {
    match m {
        syn::Meta::Path(p) => Some((false, p.get_ident()?.to_string())),
        syn::Meta::NameValue(nv) => {
            let k = nv.path.get_ident()?.to_string();
            let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            else {
                return None;
            };
            Some((false, format!("{k}={}", s.value())))
        }
        syn::Meta::List(l) if l.path.is_ident("not") => {
            let (neg, k) = cfg_atom_key(&l.parse_args::<syn::Meta>().ok()?)?;
            Some((!neg, k))
        }
        syn::Meta::List(_) => None,
    }
}

fn meta_is_platform_cfg(meta: &syn::Meta) -> bool {
    match meta {
        syn::Meta::Path(p) => p.get_ident().is_some_and(is_platform_token),
        syn::Meta::NameValue(nv) => nv.path.get_ident().is_some_and(is_platform_token),
        syn::Meta::List(l) => {
            let Ok(args) = l.parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            ) else {
                return false;
            };
            if l.path.is_ident("not") {
                return args.len() == 1 && args.first().is_some_and(meta_is_platform_cfg);
            }
            if l.path.is_ident("all") {
                return args.iter().any(meta_is_platform_cfg);
            }
            if l.path.is_ident("any") {
                if args.is_empty() || !args.iter().all(meta_is_platform_cfg) {
                    return false;
                }
                let mut seen: BTreeMap<String, (bool, bool)> = BTreeMap::new();
                for arg in &args {
                    if let Some((neg, key)) = cfg_atom_key(arg) {
                        let e = seen.entry(key).or_default();
                        if neg {
                            e.1 = true;
                        } else {
                            e.0 = true;
                        }
                        if e.0 && e.1 {
                            return false;
                        }
                    } else if matches!(arg, syn::Meta::List(inner) if inner.path.is_ident("not")) {
                        return false;
                    }
                }
                return true;
            }
            false
        }
    }
}

pub(super) fn has_platform_cfg_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .parse_args::<syn::Meta>()
                .is_ok_and(|m| meta_is_platform_cfg(&m))
    })
}

const DEFAULT_CTORS: &str = "Default::default Self::default Vec::new String::new BTreeMap::new HashMap::new BTreeSet::new HashSet::new";

pub(super) fn is_compound_assign_binop(op: &syn::BinOp) -> bool {
    use syn::BinOp as B;
    matches!(
        op,
        B::AddAssign(_)
            | B::SubAssign(_)
            | B::MulAssign(_)
            | B::DivAssign(_)
            | B::RemAssign(_)
            | B::BitXorAssign(_)
            | B::BitAndAssign(_)
            | B::BitOrAssign(_)
            | B::ShlAssign(_)
            | B::ShrAssign(_)
    )
}

pub(super) fn expr_local_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Paren(p) => expr_local_ident(&p.expr),
        Expr::Group(g) => expr_local_ident(&g.expr),
        _ => None,
    }
}

pub(super) fn is_bare_decoy_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Path(ep) => ep.path.segments.len() == 1,
        Expr::Reference(r) => is_bare_decoy_expr(&r.expr),
        Expr::MethodCall(mc) => {
            mc.args.is_empty()
                && is_pure_decoy_method(&mc.method.to_string())
                && is_bare_decoy_expr(&mc.receiver)
        }
        _ => false,
    }
}

pub(super) fn callee_path_name(func: &Expr) -> String {
    match func {
        Expr::Path(ep) => ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::"),
        _ => String::new(),
    }
}

pub(super) fn expr_is_default_or_const(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Return(r) => r.expr.as_deref().is_some_and(expr_is_default_or_const),
        Expr::Path(p) => p.path.segments.last().is_some_and(|s| s.ident == "None"),
        Expr::Macro(m) => m.mac.path.is_ident("vec") && m.mac.tokens.is_empty(),
        Expr::Call(c) => {
            let callee = match &*c.func {
                Expr::Path(p) => p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
                _ => String::new(),
            };
            DEFAULT_CTORS.split(' ').any(|x| x == callee)
                || (callee == "Ok"
                    && c.args.len() == 1
                    && c.args.first().is_some_and(expr_is_default_or_const))
        }
        _ => false,
    }
}
