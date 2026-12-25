use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{File, Item, Pat, Visibility};

use crate::policy::{LayerRole, RattleDiagnostic, RattleExitCode, RattleGateConfig};

use super::super::rules::attrs_have_cfg_test;
use super::{
    DiagMeta, RattleWorkspaceFacts, attrs_have_derive_named, file_mod_stem, is_vertical_ancestor,
    push_diag,
};

const STD_OPEN_ENUMS: [&str; 5] = ["Option", "Result", "Ordering", "Poll", "ControlFlow"];

pub(super) fn check_struct_fields_and_enums(
    rel_path: &str,
    ast: &File,
    cfg: &RattleGateConfig,
    facts: &RattleWorkspaceFacts,
    role: LayerRole,
    out: &mut Vec<RattleDiagnostic>,
) {
    let is_dto_or_cfg = matches!(
        role,
        LayerRole::Dto | LayerRole::Config | LayerRole::IngressParser
    );
    for item in &ast.items {
        if let Item::Struct(st) = item {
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
            if !exempt_dto && !exempt_val {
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
        }
    }
    let caller_mod = file_mod_stem(rel_path);
    EnumBranchVisitor {
        rel_path,
        caller_mod: &caller_mod,
        facts,
        out,
    }
    .visit_file(ast);
}

struct EnumBranchVisitor<'a> {
    rel_path: &'a str,
    caller_mod: &'a str,
    facts: &'a RattleWorkspaceFacts,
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
        if path.segments.len() < 2 {
            return;
        }
        let Some(enum_seg) = path.segments.iter().rev().nth(1) else {
            return;
        };
        let enum_name = enum_seg.ident.to_string();
        if STD_OPEN_ENUMS.contains(&enum_name.as_str())
            || self.facts.thiserror_enums.contains(&enum_name)
            || self.facts.open_enums.contains(&enum_name)
        {
            return;
        }
        if let Some(def_mod) = self.facts.pub_enums.get(&enum_name)
            && !is_vertical_ancestor(self.caller_mod, def_mod)
        {
            push_diag(
                self.out,
                DiagMeta {
                    rule_id: "RG-COH-004",
                    exit_code: RattleExitCode::ArchOrAntipattern.code(),
                    file: self.rel_path,
                    line: path.span().start().line,
                    col: path.span().start().column + 1,
                },
                format!("external branching on domain enum '{enum_name}' outside '{def_mod}'"),
                format!("delegate behavior to a method on 'impl {enum_name}'"),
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
