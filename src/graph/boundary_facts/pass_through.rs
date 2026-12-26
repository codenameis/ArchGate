use syn::{Block, Expr, FnArg, Pat, Signature, Stmt, Type};

use super::PubPassThroughFact;

const SKIP_PASSTHROUGH_NAMES: [&str; 10] = [
    "new",
    "default",
    "from",
    "try_from",
    "into",
    "as_ref",
    "as_mut",
    "deref",
    "deref_mut",
    "clone",
];

pub(super) fn inspect_pass_through(
    sig: &Signature,
    block: &Block,
    owner_type: Option<&str>,
    out: &mut Vec<PubPassThroughFact>,
) {
    let fn_name = sig.ident.to_string();
    if SKIP_PASSTHROUGH_NAMES.contains(&fn_name.as_str()) {
        return;
    }
    // [Domain Why]: Skip generic and `impl Trait` wrappers so thin `impl AsRef<Path>` delegates stay clean.
    if sig.generics.type_params().next().is_some() || has_impl_trait_param(sig) {
        return;
    }
    let Some(params) = extract_simple_params(sig) else {
        return;
    };
    if params.is_empty() {
        return;
    }
    let [Stmt::Expr(expr, _)] = block.stmts.as_slice() else {
        return;
    };
    let Some(callee) = match_direct_pass_through(expr, &params) else {
        return;
    };
    out.push(PubPassThroughFact {
        fn_name,
        owner_type: owner_type.map(str::to_owned),
        callee,
        param_count: params.len(),
        line: sig.ident.span().start().line,
    });
}

fn has_impl_trait_param(sig: &Signature) -> bool {
    sig.inputs.iter().any(|arg| {
        matches!(arg, FnArg::Typed(pt) if matches!(pt.ty.as_ref(), Type::ImplTrait(_))
            || matches!(pt.ty.as_ref(), Type::Reference(r) if matches!(r.elem.as_ref(), Type::ImplTrait(_))))
    })
}

fn extract_simple_params(sig: &Signature) -> Option<Vec<String>> {
    let mut params = Vec::new();
    for arg in &sig.inputs {
        if let FnArg::Typed(pt) = arg {
            let Pat::Ident(pi) = pt.pat.as_ref() else {
                return None;
            };
            params.push(pi.ident.to_string());
        }
    }
    Some(params)
}

fn match_direct_pass_through(expr: &Expr, params: &[String]) -> Option<String> {
    match expr {
        Expr::Call(call) => {
            let Expr::Path(callee_path) = call.func.as_ref() else {
                return None;
            };
            let last = callee_path.path.segments.last()?.ident.to_string();
            if !last.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
                return None;
            }
            if call.args.len() != params.len() {
                return None;
            }
            for (arg, expected) in call.args.iter().zip(params.iter()) {
                if extract_forwarded_ident(arg).as_deref() != Some(expected.as_str()) {
                    return None;
                }
            }
            Some(
                callee_path
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::"),
            )
        }
        Expr::MethodCall(mc) => {
            // [Domain Why]: Restrict method pass-through to `self`/`self.<field>` delegation so
            // transforms like `raw.parse()`, `s.trim()`, and `x.clone()` never false-positive.
            if !is_self_or_self_field(&mc.receiver) || mc.args.len() != params.len() {
                return None;
            }
            for (arg, expected) in mc.args.iter().zip(params.iter()) {
                if extract_forwarded_ident(arg).as_deref() != Some(expected.as_str()) {
                    return None;
                }
            }
            Some(format!("self.{}", mc.method))
        }
        _ => None,
    }
}

fn is_self_or_self_field(expr: &Expr) -> bool {
    match expr {
        Expr::Path(p) => p.path.is_ident("self"),
        Expr::Field(f) => is_self_or_self_field(&f.base),
        _ => false,
    }
}

fn extract_forwarded_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        Expr::Reference(r) => extract_forwarded_ident(&r.expr),
        _ => None,
    }
}
