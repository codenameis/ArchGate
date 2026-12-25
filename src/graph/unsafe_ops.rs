use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ForeignItem, ImplItem, Item, Local, Pat, Path, Signature, StaticMutability, Stmt,
    TraitItem, Type, UnOp,
};

use super::normalize::attrs_have_cfg_test;

const UNSAFE_FNS: &[&str] = &[
    "transmute",
    "transmute_copy",
    "zeroed",
    "assume_init",
    "assume_init_read",
    "assume_init_drop",
    "assume_init_mut",
    "assume_init_ref",
    "from_raw_parts",
    "from_raw_parts_mut",
    "set_len",
    "drop_in_place",
    "write_bytes",
    "from_raw",
    "from_raw_in",
    "offset_from",
    "sub_ptr",
    "from_utf8_unchecked",
    "from_utf8_unchecked_mut",
];
const PTR_FNS: &[&str] = &[
    "read",
    "write",
    "copy",
    "swap",
    "replace",
    "swap_nonoverlapping",
];
const PTR_METHODS: &[&str] = &[
    "read",
    "write",
    "as_ref",
    "as_mut",
    "as_uninit_ref",
    "as_uninit_mut",
    "offset",
    "add",
    "sub",
    "replace",
    "swap",
];
const RAW_METHODS: &[&str] = &[
    "set_len",
    "assume_init",
    "assume_init_read",
    "assume_init_drop",
    "assume_init_mut",
    "assume_init_ref",
    "byte_offset",
    "byte_add",
    "byte_sub",
    "drop_in_place",
];

#[derive(Default)]
pub(super) struct FileUnsafeSymbols {
    unsafe_free_fns: BTreeSet<String>,
    unsafe_methods: BTreeSet<String>,
    mut_statics: BTreeSet<String>,
}

pub(super) fn collect_file_unsafe_symbols(items: &[Item]) -> FileUnsafeSymbols {
    let mut out = FileUnsafeSymbols::default();
    collect_items_unsafe_symbols(items, &mut out);
    out
}

fn collect_items_unsafe_symbols(items: &[Item], out: &mut FileUnsafeSymbols) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_items_unsafe_symbols(inner, out);
                }
            }
            Item::Fn(f) if !attrs_have_cfg_test(&f.attrs) && f.sig.unsafety.is_some() => {
                out.unsafe_free_fns.insert(f.sig.ident.to_string());
            }
            Item::Static(s)
                if !attrs_have_cfg_test(&s.attrs)
                    && matches!(s.mutability, StaticMutability::Mut(_)) =>
            {
                out.mut_statics.insert(s.ident.to_string());
            }
            Item::ForeignMod(fm) if !attrs_have_cfg_test(&fm.attrs) => {
                collect_foreign_mod_symbols(&fm.items, out);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                collect_impl_unsafe_methods(&imp.items, out);
            }
            Item::Trait(tr) if !attrs_have_cfg_test(&tr.attrs) => {
                collect_trait_unsafe_methods(&tr.items, out);
            }
            _ => {}
        }
    }
}

fn collect_foreign_mod_symbols(items: &[ForeignItem], out: &mut FileUnsafeSymbols) {
    for fi in items {
        if let ForeignItem::Fn(f) = fi {
            out.unsafe_free_fns.insert(f.sig.ident.to_string());
        } else if let ForeignItem::Static(s) = fi
            && matches!(s.mutability, StaticMutability::Mut(_))
        {
            out.mut_statics.insert(s.ident.to_string());
        }
    }
}

fn collect_impl_unsafe_methods(items: &[ImplItem], out: &mut FileUnsafeSymbols) {
    for ii in items {
        if let ImplItem::Fn(f) = ii
            && f.sig.unsafety.is_some()
        {
            out.unsafe_methods.insert(f.sig.ident.to_string());
        }
    }
}

fn collect_trait_unsafe_methods(items: &[TraitItem], out: &mut FileUnsafeSymbols) {
    for ti in items {
        if let TraitItem::Fn(f) = ti
            && f.sig.unsafety.is_some()
        {
            out.unsafe_methods.insert(f.sig.ident.to_string());
        }
    }
}

pub(super) fn raw_ptr_params_from_sig(sig: &Signature) -> BTreeSet<String> {
    sig.inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pt) if matches!(&*pt.ty, Type::Ptr(_)) => match &*pt.pat {
                Pat::Ident(pi) => Some(pi.ident.to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

pub(super) fn raw_ptr_binding_from_local(
    local: &Local,
    raw_ptrs: &BTreeSet<String>,
) -> Option<String> {
    let name = match &local.pat {
        Pat::Ident(pi) => pi.ident.to_string(),
        Pat::Type(pt) if matches!(&*pt.ty, Type::Ptr(_)) => match &*pt.pat {
            Pat::Ident(pi) => return Some(pi.ident.to_string()),
            _ => return None,
        },
        _ => return None,
    };
    local
        .init
        .as_ref()
        .filter(|init| expr_is_raw_ptr(&init.expr, raw_ptrs))
        .map(|_| name)
}

pub(super) fn count_unsafe_ops_in_block(
    block: &Block,
    file_syms: &FileUnsafeSymbols,
    outer_ptrs: &BTreeSet<String>,
) -> usize {
    let mut counter = UnsafeOpCounter {
        file_syms,
        raw_ptrs: outer_ptrs.clone(),
        count: 0,
    };
    counter.visit_block(block);
    counter.count
}

struct UnsafeOpCounter<'a> {
    file_syms: &'a FileUnsafeSymbols,
    raw_ptrs: BTreeSet<String>,
    count: usize,
}

impl<'ast> Visit<'ast> for UnsafeOpCounter<'_> {
    fn visit_item(&mut self, _node: &'ast Item) {}

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        match node {
            Stmt::Local(local) => {
                visit::visit_local(self, local);
                if let Some(name) = raw_ptr_binding_from_local(local, &self.raw_ptrs) {
                    self.raw_ptrs.insert(name);
                }
            }
            Stmt::Macro(sm) if is_asm_macro(&sm.mac.path) => self.count += 1,
            _ => visit::visit_stmt(self, node),
        }
    }

    fn visit_expr(&mut self, node: &'ast Expr) {
        match node {
            Expr::Unsafe(_) | Expr::Closure(_) => {}
            Expr::Block(eb) => {
                let saved = self.raw_ptrs.clone();
                visit::visit_expr_block(self, eb);
                self.raw_ptrs = saved;
            }
            Expr::Unary(u) => {
                if matches!(u.op, UnOp::Deref(_)) && expr_is_raw_ptr(&u.expr, &self.raw_ptrs) {
                    self.count += 1;
                }
                visit::visit_expr_unary(self, u);
            }
            Expr::Call(call) => {
                if is_unsafe_call(call, self.file_syms) {
                    self.count += 1;
                }
                visit::visit_expr_call(self, call);
            }
            Expr::MethodCall(mc) => {
                if is_unsafe_method_call(mc, self.file_syms, &self.raw_ptrs) {
                    self.count += 1;
                }
                visit::visit_expr_method_call(self, mc);
            }
            Expr::Path(ep) => {
                if ep.path.segments.len() == 1
                    && ep
                        .path
                        .segments
                        .first()
                        .is_some_and(|s| self.file_syms.mut_statics.contains(&s.ident.to_string()))
                {
                    self.count += 1;
                }
            }
            Expr::Macro(em) if is_asm_macro(&em.mac.path) => self.count += 1,
            _ => visit::visit_expr(self, node),
        }
    }
}

fn unwrap_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            _ => return expr,
        }
    }
}

fn expr_is_raw_ptr(expr: &Expr, raw_ptrs: &BTreeSet<String>) -> bool {
    match unwrap_parens(expr) {
        Expr::Path(ep) => ep
            .path
            .segments
            .last()
            .filter(|_| ep.path.segments.len() == 1)
            .is_some_and(|s| raw_ptrs.contains(&s.ident.to_string())),
        Expr::Cast(ec) => matches!(&*ec.ty, Type::Ptr(_)),
        Expr::RawAddr(_) => true,
        Expr::MethodCall(mc) => matches!(
            mc.method.to_string().as_str(),
            "as_ptr"
                | "as_mut_ptr"
                | "cast"
                | "cast_const"
                | "cast_mut"
                | "add"
                | "sub"
                | "offset"
                | "byte_add"
                | "byte_sub"
                | "byte_offset"
                | "wrapping_add"
                | "wrapping_sub"
                | "wrapping_offset"
        ),
        Expr::Call(call) => {
            if let Expr::Path(ep) = &*call.func
                && let Some(last) = ep.path.segments.last()
            {
                let is_ptr = ep
                    .path
                    .segments
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|p| matches!(p.ident.to_string().as_str(), "ptr" | "NonNull"));
                return is_ptr
                    && matches!(
                        last.ident.to_string().as_str(),
                        "null"
                            | "null_mut"
                            | "dangling"
                            | "dangling_mut"
                            | "from_ref"
                            | "from_mut"
                            | "without_provenance"
                            | "without_provenance_mut"
                    );
            }
            false
        }
        Expr::Macro(em) => em
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "addr_of" | "addr_of_mut")),
        _ => false,
    }
}

fn has_unsafe_op_suffix(name: &str) -> bool {
    name.ends_with("_unchecked")
        || name.ends_with("_unchecked_mut")
        || name.ends_with("_volatile")
        || name.ends_with("_unaligned")
        || name.ends_with("_nonoverlapping")
}

fn is_unsafe_call(call: &syn::ExprCall, file_syms: &FileUnsafeSymbols) -> bool {
    let Expr::Path(ep) = &*call.func else {
        return false;
    };
    let Some(last) = ep.path.segments.last() else {
        return false;
    };
    let name = last.ident.to_string();
    if UNSAFE_FNS.contains(&name.as_str()) || has_unsafe_op_suffix(&name) {
        return true;
    }
    let prev = ep
        .path
        .segments
        .iter()
        .rev()
        .nth(1)
        .map(|s| s.ident.to_string());
    if prev.as_deref() == Some("ptr") && PTR_FNS.contains(&name.as_str()) {
        return true;
    }
    let local_ns =
        ep.path.segments.len() == 1
            || ep.path.segments.first().is_some_and(|s| {
                matches!(s.ident.to_string().as_str(), "self" | "super" | "crate")
            });
    local_ns && file_syms.unsafe_free_fns.contains(&name)
}

fn is_unsafe_method_call(
    mc: &syn::ExprMethodCall,
    file_syms: &FileUnsafeSymbols,
    raw_ptrs: &BTreeSet<String>,
) -> bool {
    let method = mc.method.to_string();
    if RAW_METHODS.contains(&method.as_str()) || has_unsafe_op_suffix(&method) {
        return true;
    }
    (PTR_METHODS.contains(&method.as_str()) && expr_is_raw_ptr(&mc.receiver, raw_ptrs))
        || file_syms.unsafe_methods.contains(&method)
}

fn is_asm_macro(path: &Path) -> bool {
    path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "asm" | "naked_asm" | "global_asm"
        )
    })
}
