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
    out: &'a mut Vec<RattleDiagnostic>,
}

impl EnumBranchVisitor<'_> {
    fn check_pat(&mut self, pat: &Pat) {
        let path_opt = match pat {
            Pat::TupleStruct(ts) => Some(&ts.path),
            Pat::Struct(ps) => Some(&ps.path),
            Pat::Path(pp) => Some(&pp.path),
            _ => None,
        };
        let Some(path) = path_opt else {
            return;
        };
        let raw_enum = if path.segments.len() >= 2 {
            let Some(enum_seg) = path.segments.iter().rev().nth(1) else {
                return;
            };
            let raw = enum_seg.ident.to_string();
            self.aliases.get(&raw).cloned().unwrap_or(raw)
        } else if path.segments.len() == 1
            && let Some(first_glob) = self.glob_enums.keys().next()
        {
            first_glob.clone()
        } else {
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
        let same_vertical = def_sites
            .iter()
            .any(|(dc, dm)| dc == self.crate_name && is_vertical_ancestor(self.caller_mod, dm));
        if !same_vertical {
            let display_mod = def_sites.iter().next().map_or("?", |(_, m)| m.as_str());
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-COH-004",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: self.rel_path,
                    line: path.span().start().line,
                    col: path.span().start().column + 1,
                },
                format!("external branching on domain enum '{raw_enum}' outside '{display_mod}'"),
                format!("delegate behavior to a method on 'impl {raw_enum}'"),
            );
        }
    }
}

impl<'ast> Visit<'ast> for EnumBranchVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if attrs_have_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }
    fn visit_pat(&mut self, node: &'ast Pat) {
        self.check_pat(node);
        visit::visit_pat(self, node);
    }
}
