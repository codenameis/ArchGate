use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{BinOp, File, Lit};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};

pub(super) fn collect_prod_const_literals(ast: &File, out: &mut BTreeSet<String>) {
    struct ConstLitScan<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for ConstLitScan<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if !attrs_have_cfg_test(&node.attrs) {
                visit::visit_item_mod(self, node);
            }
        }
        fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
            if !attrs_have_cfg_test(&node.attrs) {
                visit::visit_expr(self, &node.expr);
            }
        }
        fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
            if !attrs_have_cfg_test(&node.attrs) {
                visit::visit_expr(self, &node.expr);
            }
        }
        fn visit_impl_item_const(&mut self, node: &'ast syn::ImplItemConst) {
            if !attrs_have_cfg_test(&node.attrs) {
                visit::visit_expr(self, &node.expr);
            }
        }
        fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
            match &node.lit {
                Lit::Str(ls) => {
                    self.0.insert(ls.value());
                }
                Lit::Int(li) => {
                    self.0.insert(li.base10_digits().to_owned());
                }
                _ => {}
            }
        }
        fn visit_item_fn(&mut self, _node: &'ast syn::ItemFn) {}
        fn visit_impl_item_fn(&mut self, _node: &'ast syn::ImplItemFn) {}
    }
    ConstLitScan(out).visit_file(ast);
}

pub(super) fn collect_test_fixture_literals(
    rel_path: &str,
    ast: &File,
    min_str_len: usize,
    out: &mut BTreeMap<String, (String, usize)>,
) {
    let mut dummy_branches = Vec::new();
    let mut scan = LiteralScan {
        mode: ScanMode::TestFixtures {
            rel_path,
            min_str_len,
            out,
        },
        active: crate::workspace::is_dedicated_test_file(rel_path)
            || attrs_have_cfg_test(&ast.attrs),
        branch_out: &mut dummy_branches,
    };
    scan.visit_file(ast);
}

pub(super) fn collect_diff_prod_branch_literals(
    source: &str,
    added_lines: &BTreeSet<usize>,
) -> Vec<(String, usize, usize)> {
    let Ok(ast) = syn::parse_file(source) else {
        return Vec::new();
    };
    let mut branch_out = Vec::new();
    let mut scan = LiteralScan {
        mode: ScanMode::ProdBranches { added_lines },
        active: false,
        branch_out: &mut branch_out,
    };
    scan.visit_file(&ast);
    branch_out
}

enum ScanMode<'a> {
    TestFixtures {
        rel_path: &'a str,
        min_str_len: usize,
        out: &'a mut BTreeMap<String, (String, usize)>,
    },
    ProdBranches {
        added_lines: &'a BTreeSet<usize>,
    },
}

struct LiteralScan<'a> {
    mode: ScanMode<'a>,
    active: bool,
    branch_out: &'a mut Vec<(String, usize, usize)>,
}

impl<'ast> Visit<'ast> for LiteralScan<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        match &self.mode {
            ScanMode::TestFixtures { .. } => {
                let prev = self.active;
                self.active = prev || attrs_have_cfg_test(&node.attrs);
                visit::visit_item_mod(self, node);
                self.active = prev;
            }
            ScanMode::ProdBranches { .. } => {
                if !attrs_have_cfg_test(&node.attrs) {
                    visit::visit_item_mod(self, node);
                }
            }
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if matches!(self.mode, ScanMode::TestFixtures { .. }) {
            let prev = self.active;
            self.active = prev || node.attrs.iter().any(is_test_fn_attr);
            visit::visit_item_fn(self, node);
            self.active = prev;
        } else {
            visit::visit_item_fn(self, node);
        }
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(self.mode, ScanMode::ProdBranches { .. }) {
            let cmp = matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_));
            let prev = self.active;
            self.active = prev || cmp;
            self.visit_expr(&node.left);
            self.visit_expr(&node.right);
            self.active = prev;
        } else {
            visit::visit_expr_binary(self, node);
        }
    }

    fn visit_pat(&mut self, node: &'ast syn::Pat) {
        if let syn::Pat::Lit(lit) = node
            && matches!(self.mode, ScanMode::ProdBranches { .. })
        {
            let prev = self.active;
            self.active = true;
            self.check_lit(&lit.lit);
            self.active = prev;
            return;
        }
        visit::visit_pat(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if matches!(self.mode, ScanMode::TestFixtures { .. }) && is_assert_macro(&node.mac) {
            return;
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        if matches!(self.mode, ScanMode::TestFixtures { .. }) && is_assert_macro(&node.mac) {
            return;
        }
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let is_str_match = matches!(method.as_str(), "starts_with" | "ends_with" | "contains");
        match &self.mode {
            ScanMode::ProdBranches { .. } if is_str_match => {
                let prev = self.active;
                self.active = true;
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                self.active = prev;
                self.visit_expr(&node.receiver);
            }
            ScanMode::TestFixtures { .. } if is_str_match => {
                self.visit_expr(&node.receiver);
            }
            _ => visit::visit_expr_method_call(self, node),
        }
    }

    fn visit_expr_lit(&mut self, node: &'ast syn::ExprLit) {
        self.check_lit(&node.lit);
    }
}

impl LiteralScan<'_> {
    fn check_lit(&mut self, lit: &Lit) {
        if !self.active {
            return;
        }
        let (val, line, col) = match lit {
            Lit::Str(ls) => (
                ls.value(),
                ls.span().start().line,
                ls.span().start().column + 1,
            ),
            Lit::Int(li) => {
                let raw = li.base10_digits();
                if matches!(raw, "0" | "1" | "2") {
                    return;
                }
                (
                    raw.to_owned(),
                    li.span().start().line,
                    li.span().start().column + 1,
                )
            }
            _ => return,
        };
        match &mut self.mode {
            ScanMode::TestFixtures {
                rel_path,
                min_str_len,
                out,
            } => {
                let keep = match lit {
                    Lit::Str(_) => val.len() >= *min_str_len,
                    Lit::Int(_) => val.len() >= 2,
                    _ => false,
                };
                if keep {
                    out.entry(val)
                        .or_insert_with(|| ((*rel_path).to_owned(), line));
                }
            }
            ScanMode::ProdBranches { added_lines } => {
                if added_lines.contains(&line) {
                    self.branch_out.push((val, line, col));
                }
            }
        }
    }
}

fn is_assert_macro(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|seg| {
        let name = seg.ident.to_string();
        name.starts_with("assert") || name.starts_with("debug_assert")
    })
}
