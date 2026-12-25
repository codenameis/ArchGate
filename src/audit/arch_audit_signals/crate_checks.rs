use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Expr, Item, Macro, Visibility};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

use super::super::match_cqs_signals::push_sig;
use super::super::signals::SignalFinding;

const DEAD_MOD_MIN_PROD_LINES: usize = 100;

struct PendingTlsHit {
    file: String,
    line: usize,
    detail: String,
    message: String,
}

struct LargePubModule {
    file: String,
    stem: String,
    pub_items: Vec<String>,
}

#[derive(Default)]
pub(super) struct CrateAuditCollector {
    ffi_crates: BTreeSet<String>,
    pending_tls: BTreeMap<String, Vec<PendingTlsHit>>,
    large_pub_mods: Vec<LargePubModule>,
    ident_refs: BTreeMap<String, BTreeSet<String>>,
}

impl CrateAuditCollector {
    pub(super) fn visit_file(
        &mut self,
        rel_path: &str,
        prod_lines: usize,
        ast: &syn::File,
        in_scope: bool,
    ) {
        if attrs_have_cfg_test(&ast.attrs) {
            return;
        }
        let crate_key = crate_prefix(rel_path);
        let mut tls_scan = FfiTlsScan {
            rel_path,
            in_scope,
            found_ffi_entry: false,
            hits: Vec::new(),
        };
        tls_scan.visit_file(ast);
        if tls_scan.found_ffi_entry {
            self.ffi_crates.insert(crate_key.clone());
        }
        if !tls_scan.hits.is_empty() {
            self.pending_tls
                .entry(crate_key)
                .or_default()
                .extend(tls_scan.hits);
        }

        let is_entry = rel_path == "src/lib.rs"
            || rel_path.ends_with("/lib.rs")
            || rel_path == "src/main.rs"
            || rel_path.ends_with("/main.rs")
            || rel_path == "build.rs"
            || rel_path.ends_with("/build.rs");
        if !is_entry && prod_lines > DEAD_MOD_MIN_PROD_LINES {
            let pub_items: Vec<String> = ast.items.iter().filter_map(pub_item_name).collect();
            if !pub_items.is_empty() {
                let stem = std::path::Path::new(rel_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_owned();
                self.large_pub_mods.push(LargePubModule {
                    file: rel_path.to_owned(),
                    stem,
                    pub_items,
                });
            }
        }
        ProdRefScan {
            rel_path,
            refs: &mut self.ident_refs,
        }
        .visit_file(ast);
    }

    pub(super) fn finish(
        self,
        scope_files: Option<&BTreeSet<String>>,
        findings: &mut Vec<SignalFinding>,
    ) {
        for (crate_key, hits) in self.pending_tls {
            if !self.ffi_crates.contains(&crate_key) {
                continue;
            }
            for hit in hits {
                push_sig(
                    findings,
                    "SIG-FFI-TLS-HANDLE-001",
                    &hit.file,
                    hit.line,
                    hit.detail,
                    hit.message,
                );
            }
        }
        for m in self.large_pub_mods {
            if scope_files.is_some_and(|s| !s.contains(&m.file)) {
                continue;
            }
            let stem_used = self
                .ident_refs
                .get(&m.stem)
                .is_some_and(|files| files.iter().any(|f| f != &m.file));
            let any_item_used = m.pub_items.iter().any(|item| {
                self.ident_refs
                    .get(item)
                    .is_some_and(|files| files.iter().any(|f| f != &m.file))
            });
            if !stem_used && !any_item_used {
                push_sig(
                    findings,
                    "SIG-FACADE-001",
                    &m.file,
                    1,
                    format!("dead_pub_module:{}", m.stem),
                    format!(
                        "large pub module `{}` (>100 prod LOC) has 0 external production references to its pub items",
                        m.file
                    ),
                );
            }
        }
    }
}

fn crate_prefix(rel_path: &str) -> String {
    rel_path
        .split_once("/src/")
        .map_or_else(String::new, |(prefix, _)| prefix.to_owned())
}

fn pub_item_name(item: &Item) -> Option<String> {
    match item {
        Item::Fn(f) if matches!(f.vis, Visibility::Public(_)) && !attrs_have_cfg_test(&f.attrs) => {
            Some(f.sig.ident.to_string())
        }
        Item::Struct(s)
            if matches!(s.vis, Visibility::Public(_)) && !attrs_have_cfg_test(&s.attrs) =>
        {
            Some(s.ident.to_string())
        }
        Item::Enum(e)
            if matches!(e.vis, Visibility::Public(_)) && !attrs_have_cfg_test(&e.attrs) =>
        {
            Some(e.ident.to_string())
        }
        Item::Const(c)
            if matches!(c.vis, Visibility::Public(_)) && !attrs_have_cfg_test(&c.attrs) =>
        {
            Some(c.ident.to_string())
        }
        Item::Static(s)
            if matches!(s.vis, Visibility::Public(_)) && !attrs_have_cfg_test(&s.attrs) =>
        {
            Some(s.ident.to_string())
        }
        _ => None,
    }
}

struct FfiTlsScan<'a> {
    rel_path: &'a str,
    in_scope: bool,
    found_ffi_entry: bool,
    hits: Vec<PendingTlsHit>,
}

impl<'ast> Visit<'ast> for FfiTlsScan<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        let is_test = match node {
            Item::Mod(m) => attrs_have_cfg_test(&m.attrs),
            Item::Fn(f) => attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr),
            Item::Impl(i) => attrs_have_cfg_test(&i.attrs),
            _ => false,
        };
        if is_test {
            return;
        }
        if let Item::Fn(f) = node
            && is_ffi_fn(f)
        {
            self.found_ffi_entry = true;
        }
        visit::visit_item(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if self.in_scope
            && mac
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "thread_local")
        {
            let tokens = mac.tokens.to_string();
            let has_registry = tokens.contains("RefCell")
                && (tokens.contains("HashMap")
                    || tokens.contains("BTreeMap")
                    || tokens.contains("Vec"));
            if has_registry {
                self.hits.push(PendingTlsHit {
                    file: self.rel_path.to_owned(),
                    line: mac.path.span().start().line,
                    detail: "thread_local_handle_map".to_owned(),
                    message: "FFI crate stores handle/session registry in `thread_local!` (fails/leaks across host threads)".to_owned(),
                });
            }
        }
        visit::visit_macro(self, mac);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.in_scope
            && node.method == "with"
            && let Some(Expr::Closure(cl)) = node.args.first().map(unwrap_expr)
            && closure_has_try_borrow_ok(&cl.body)
        {
            self.hits.push(PendingTlsHit {
                file: self.rel_path.to_owned(),
                line: node.method.span().start().line,
                detail: "try_borrow_mut_ok".to_owned(),
                message: "FFI crate swallows `RefCell::try_borrow_mut()` contention via `.ok()`"
                    .to_owned(),
            });
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn closure_has_try_borrow_ok(expr: &Expr) -> bool {
    struct Scan(bool);
    impl<'ast> Visit<'ast> for Scan {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if node.method == "ok"
                && node.args.is_empty()
                && matches!(unwrap_expr(&node.receiver), Expr::MethodCall(inner) if inner.method == "try_borrow_mut")
            {
                self.0 = true;
                return;
            }
            visit::visit_expr_method_call(self, node);
        }
    }
    let mut s = Scan(false);
    s.visit_expr(expr);
    s.0
}

fn is_ffi_fn(f: &syn::ItemFn) -> bool {
    let has_no_mangle = f.attrs.iter().any(|a| {
        let p = a.path();
        p.is_ident("no_mangle")
            || (p.is_ident("unsafe")
                && a.parse_args::<syn::Path>()
                    .is_ok_and(|inner| inner.is_ident("no_mangle")))
    });
    let has_c_abi = f.sig.abi.as_ref().is_some_and(|abi| {
        abi.name
            .as_ref()
            .is_none_or(|n| matches!(n.value().as_str(), "C" | "system" | "C-unwind"))
    });
    has_no_mangle || has_c_abi
}

struct ProdRefScan<'a> {
    rel_path: &'a str,
    refs: &'a mut BTreeMap<String, BTreeSet<String>>,
}

impl<'ast> Visit<'ast> for ProdRefScan<'_> {
    fn visit_item(&mut self, node: &'ast Item) {
        match node {
            Item::Use(_) => return,
            Item::Mod(m) => {
                if attrs_have_cfg_test(&m.attrs) {
                    return;
                }
                if let Some((_, inner)) = &m.content {
                    for it in inner {
                        self.visit_item(it);
                    }
                }
                return;
            }
            Item::Fn(f) if attrs_have_cfg_test(&f.attrs) || f.attrs.iter().any(is_test_fn_attr) => {
                return;
            }
            Item::Impl(i) if attrs_have_cfg_test(&i.attrs) => return,
            _ => {}
        }
        visit::visit_item(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        for seg in &node.segments {
            self.refs
                .entry(seg.ident.to_string())
                .or_default()
                .insert(self.rel_path.to_owned());
        }
        visit::visit_path(self, node);
    }
}

fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}
