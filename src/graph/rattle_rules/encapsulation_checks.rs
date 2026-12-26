use std::collections::BTreeMap;

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{File, Item, Pat, UseTree, Visibility};

use crate::policy::{LayerRole, RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::attrs_have_cfg_test;
use super::{
    DiagMeta, RattleWorkspaceFacts, attrs_have_derive_named, file_mod_stem, is_vertical_ancestor,
    push_diag,
};

const STD_OPEN_ENUMS: [&str; 5] = ["Option", "Result", "Ordering", "Poll", "ControlFlow"];

pub(super) struct EncapCheckInput<'a> {
    pub(super) file: &'a super::RattleFileInput<'a>,
    pub(super) ast: &'a File,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) facts: &'a RattleWorkspaceFacts,
    pub(super) role: LayerRole,
    pub(super) scip_enums: Option<&'a super::ScipEnumMap>,
}

pub(super) fn check_struct_fields_and_enums(
    input: &EncapCheckInput<'_>,
    out: &mut Vec<RattleDiagnostic>,
) {
    let is_dto_or_cfg = matches!(
        input.role,
        LayerRole::Dto | LayerRole::Config | LayerRole::IngressParser
    );
    check_struct_items(
        input.file.rel_path,
        &input.ast.items,
        input.cfg,
        is_dto_or_cfg,
        out,
    );
    let mut aliases = BTreeMap::new();
    let mut glob_enums = BTreeMap::new();
    collect_enum_imports(&input.ast.items, input.facts, &mut aliases, &mut glob_enums);
    let caller_mod = file_mod_stem(input.file.rel_path);
    EnumBranchVisitor {
        crate_name: input.file.crate_name,
        rel_path: input.file.rel_path,
        caller_mod: &caller_mod,
        facts: input.facts,
        aliases: &aliases,
        glob_enums: &glob_enums,
        scip_enums: input.scip_enums,
        in_branch_pat_depth: 0,
        out,
    }
    .visit_file(input.ast);
}

fn check_struct_items(
    rel_path: &str,
    items: &[Item],
    cfg: &RattleGateConfig,
    is_dto_or_cfg: bool,
    out: &mut Vec<RattleDiagnostic>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    check_struct_items(rel_path, inner, cfg, is_dto_or_cfg, out);
                }
            }
            Item::Struct(st) => {
                let st_name = st.ident.to_string();
                let exempt_dto = is_dto_or_cfg
                    && attrs_have_derive_named(
                        &st.attrs,
                        &["Serialize", "Deserialize", "Parser", "Args", "Subcommand"],
                    );
                let exempt_val = cfg
                    .cohesion()
                    .public_value_structs
                    .iter()
                    .any(|v| v == &st_name);
                if exempt_dto || exempt_val {
                    continue;
                }
                for field in &st.fields {
                    let exposed = matches!(field.vis, Visibility::Public(_))
                        || matches!(
                            &field.vis,
                            Visibility::Restricted(r) if r.path.is_ident("crate")
                        );
                    if exposed {
                        let fname = field
                            .ident
                            .as_ref()
                            .map_or_else(|| "<tuple>".to_owned(), ToString::to_string);
                        push_diag(
                            out,
                            DiagMeta {
                                rule_id: "RG-COH-003",
                                exit_code: RattleExitCode::ArchOrAntipattern.code(),
                                file: rel_path,
                                line: field.span().start().line,
                                col: field.span().start().column + 1,
                            },
                            format!("domain struct '{st_name}' exposes public field '{fname}'"),
                            "make field private or pub(super) and expose domain methods",
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_enum_imports(
    items: &[Item],
    facts: &RattleWorkspaceFacts,
    aliases: &mut BTreeMap<String, String>,
    glob_enums: &mut BTreeMap<String, String>,
) {
    for item in items {
        if let Item::Use(u) = item
            && !attrs_have_cfg_test(&u.attrs)
        {
            walk_use_tree(&u.tree, "", facts, aliases, glob_enums);
        }
    }
}

fn walk_use_tree(
    tree: &UseTree,
    last_seg: &str,
    facts: &RattleWorkspaceFacts,
    aliases: &mut BTreeMap<String, String>,
    glob_enums: &mut BTreeMap<String, String>,
) {
    match tree {
        UseTree::Path(p) => {
            let next = p.ident.to_string();
            walk_use_tree(&p.tree, &next, facts, aliases, glob_enums);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                walk_use_tree(item, last_seg, facts, aliases, glob_enums);
            }
        }
        UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            if facts.pub_enums.contains_key(&orig) {
                aliases.insert(r.rename.to_string(), orig);
            }
        }
        UseTree::Glob(_) if facts.pub_enums.contains_key(last_seg) => {
            glob_enums.insert(last_seg.to_owned(), last_seg.to_owned());
        }
        _ => {}
    }
}

struct EnumBranchVisitor<'a> {
    crate_name: &'a str,
    rel_path: &'a str,
    caller_mod: &'a str,
    facts: &'a RattleWorkspaceFacts,
    aliases: &'a BTreeMap<String, String>,
    glob_enums: &'a BTreeMap<String, String>,
    scip_enums: Option<&'a super::ScipEnumMap>,
    in_branch_pat_depth: usize,
    out: &'a mut Vec<RattleDiagnostic>,
}

impl EnumBranchVisitor<'_> {
    fn lookup_scip_enum(&self, line: usize, col: usize) -> Option<(String, String)> {
        self.scip_enums
            .and_then(|map| map.get(&(line, col)).or_else(|| map.get(&(line, col + 1))))
            .cloned()
    }

    fn resolve_pat_target(&self, pat: &Pat) -> Option<(usize, usize, Option<String>, String)> {
        if let Pat::Ident(pi) = pat {
            if pi.by_ref.is_some() || pi.mutability.is_some() || pi.subpat.is_some() {
                return None;
            }
            let start = pi.ident.span().start();
            let (line, col) = (start.line, start.column);
            if let Some((sm, en)) = self.lookup_scip_enum(line, col) {
                return Some((line, col, Some(sm), en));
            }
            if self.in_branch_pat_depth == 0 || self.glob_enums.is_empty() {
                return None;
            }
            let matched = self.disambiguate_glob_enum(&pi.ident.to_string())?;
            return Some((line, col, None, matched));
        }
        let path = match pat {
            Pat::TupleStruct(ts) => &ts.path,
            Pat::Struct(ps) => &ps.path,
            Pat::Path(pp) => &pp.path,
            _ => return None,
        };
        let start = path.span().start();
        let (line, col) = (start.line, start.column);
        if let Some((sm, en)) = self.lookup_scip_enum(line, col) {
            return Some((line, col, Some(sm), en));
        }
        if path.segments.len() >= 2 {
            let enum_seg = path.segments.iter().rev().nth(1)?;
            let raw = enum_seg.ident.to_string();
            let resolved = self.aliases.get(&raw).cloned().unwrap_or(raw);
            return Some((line, col, None, resolved));
        }
        if path.segments.len() == 1
            && let Some(var_seg) = path.segments.first()
        {
            let matched = self.disambiguate_glob_enum(&var_seg.ident.to_string())?;
            return Some((line, col, None, matched));
        }
        None
    }

    fn check_pat(&mut self, pat: &Pat) {
        let Some((line, col, scip_mod_opt, raw_enum)) = self.resolve_pat_target(pat) else {
            return;
        };
        if STD_OPEN_ENUMS.contains(&raw_enum.as_str())
            || self.facts.thiserror_enums.contains(&raw_enum)
            || self.facts.open_enums.contains(&raw_enum)
        {
            return;
        }
        let Some(def_sites) = self.facts.pub_enums.get(&raw_enum) else {
            return;
        };
        let same_vertical = if let Some(sm) = &scip_mod_opt {
            def_sites.iter().any(|(dc, dm)| {
                let expected_full = format!("{dc}::{dm}");
                let expected_alt = if dm == "lib" || dm == "main" {
                    dc.as_str()
                } else {
                    expected_full.as_str()
                };
                dc == self.crate_name
                    && (sm == &expected_full || sm == expected_alt)
                    && is_vertical_ancestor(self.caller_mod, dm)
            })
        } else {
            def_sites
                .iter()
                .any(|(dc, dm)| dc == self.crate_name && is_vertical_ancestor(self.caller_mod, dm))
        };
        if !same_vertical {
            let display_mod = def_sites.iter().next().map_or("?", |(_, m)| m.as_str());
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-COH-004",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: self.rel_path,
                    line,
                    col: col + 1,
                },
                format!("external branching on domain enum '{raw_enum}' outside '{display_mod}'"),
                format!("delegate behavior to a method on 'impl {raw_enum}'"),
            );
        }
    }

    fn disambiguate_glob_enum(&self, variant_ident: &str) -> Option<String> {
        let mut hits = self.glob_enums.keys().filter(|enum_name| {
            self.facts
                .pub_enum_variants
                .get(*enum_name)
                .is_some_and(|vars| vars.contains(variant_ident))
        });
        let first = hits.next()?;
        if hits.next().is_some() {
            return None;
        }
        Some(first.clone())
    }
}

impl<'ast> Visit<'ast> for EnumBranchVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }
    fn visit_arm(&mut self, node: &'ast syn::Arm) {
        self.in_branch_pat_depth += 1;
        self.visit_pat(&node.pat);
        self.in_branch_pat_depth = self.in_branch_pat_depth.saturating_sub(1);
        if let Some((_, guard)) = &node.guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&node.body);
    }
    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        self.in_branch_pat_depth += 1;
        self.visit_pat(&node.pat);
        self.in_branch_pat_depth = self.in_branch_pat_depth.saturating_sub(1);
        self.visit_expr(&node.expr);
    }
    fn visit_pat(&mut self, node: &'ast Pat) {
        self.check_pat(node);
        visit::visit_pat(self, node);
    }
}
