use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Expr, Fields, GenericArgument, Item, Member, PathArguments, Type, Visibility};

use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};

const MIN_BUCKETS_WITH_FIELDS: usize = 3;
const MIN_TRANSITIVE_EXPOSED_FIELDS: usize = 24;
const MIN_BUCKETS_WITH_FANOUT: usize = 2;
const MIN_EXTERNAL_WRITE_FILES: usize = 5;
const MIN_SUBBUCKET_EXPOSED_FIELDS: usize = 2;
const STD_CONTAINERS: [&str; 12] = [
    "Vec", "Option", "Result", "Box", "Rc", "Arc", "RefCell", "Mutex", "RwLock", "BTreeMap",
    "HashMap", "BTreeSet",
];
const TRANSFER_SUFFIXES: [&str; 14] = [
    "Input", "Inputs", "Output", "Outputs", "Ctx", "Context", "Bundle", "Report", "Options",
    "Config", "Args", "Facts", "Result", "Snapshot",
];
const DTO_DERIVES: [&str; 5] = ["Serialize", "Deserialize", "Parser", "Args", "Subcommand"];

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh005Finding {
    pub file: String,
    pub line: usize,
    pub struct_name: String,
    pub exposed_buckets: usize,
    pub transitive_exposed_fields: usize,
    pub external_write_files: usize,
    pub detail: String,
}

struct StructBucketDef {
    file: String,
    line: usize,
    in_scope: bool,
    is_transfer_or_dto: bool,
    exposed_fields: Vec<(String, Option<String>)>,
}

#[derive(Default)]
pub(super) struct GodBucketStream {
    structs: BTreeMap<(String, String), StructBucketDef>,
    nested_writes: BTreeMap<(String, String), BTreeSet<String>>,
}

impl GodBucketStream {
    pub(super) fn visit_file(&mut self, rel_path: &str, ast: &syn::File, in_scope: bool) {
        if attrs_have_cfg_test(&ast.attrs) {
            return;
        }
        let crate_key = crate_prefix(rel_path);
        collect_structs(
            &crate_key,
            rel_path,
            in_scope,
            &ast.items,
            &mut self.structs,
        );
        NestedWriteVisitor {
            crate_key: &crate_key,
            rel_path,
            writes: &mut self.nested_writes,
        }
        .visit_file(ast);
    }

    pub(super) fn finish(self) -> Vec<Coh005Finding> {
        let mut out = Vec::new();
        for ((crate_key, struct_name), def) in &self.structs {
            if !def.in_scope || def.exposed_fields.len() < MIN_BUCKETS_WITH_FANOUT {
                continue;
            }
            let mut exposed_buckets = 0usize;
            let mut transitive_fields = def.exposed_fields.len();
            let mut bucket_files = BTreeSet::new();
            let mut bucket_names = Vec::new();
            for (field_name, ty_leaf_opt) in &def.exposed_fields {
                let Some(ty_leaf) = ty_leaf_opt else {
                    continue;
                };
                if STD_CONTAINERS.contains(&ty_leaf.as_str()) {
                    continue;
                }
                let mut seen = BTreeSet::from([(crate_key.clone(), struct_name.clone())]);
                let sub_count =
                    count_transitive_exposed(&self.structs, crate_key, ty_leaf, 0, &mut seen);
                if sub_count >= MIN_SUBBUCKET_EXPOSED_FIELDS {
                    exposed_buckets += 1;
                    transitive_fields += sub_count;
                    bucket_names.push(format!("{field_name}:{ty_leaf}({sub_count})"));
                    if let Some(writers) = self
                        .nested_writes
                        .get(&(crate_key.clone(), field_name.clone()))
                    {
                        for w in writers {
                            if w != &def.file {
                                bucket_files.insert(w.clone());
                            }
                        }
                    }
                }
            }
            let external_write_files = bucket_files.len();
            let hit_fields = exposed_buckets >= MIN_BUCKETS_WITH_FIELDS
                && transitive_fields >= MIN_TRANSITIVE_EXPOSED_FIELDS
                && !(def.is_transfer_or_dto && external_write_files == 0);
            let hit_fanout = exposed_buckets >= MIN_BUCKETS_WITH_FANOUT
                && external_write_files >= MIN_EXTERNAL_WRITE_FILES;
            if hit_fields || hit_fanout {
                out.push(Coh005Finding {
                    file: def.file.clone(),
                    line: def.line,
                    struct_name: struct_name.clone(),
                    exposed_buckets,
                    transitive_exposed_fields: transitive_fields,
                    external_write_files,
                    detail: format!(
                        "sub-bucket stuffing: {exposed_buckets} exposed buckets, {transitive_fields} transitive exposed fields, {external_write_files} external mutating files ({})",
                        bucket_names.join(", ")
                    ),
                });
            }
        }
        out.sort_by(|a, b| {
            (&a.file, a.line, &a.struct_name).cmp(&(&b.file, b.line, &b.struct_name))
        });
        out
    }
}

fn crate_prefix(rel_path: &str) -> String {
    rel_path
        .split_once("/src/")
        .map_or_else(String::new, |(prefix, _)| prefix.to_owned())
}

fn collect_structs(
    crate_key: &str,
    rel_path: &str,
    in_scope: bool,
    items: &[Item],
    out: &mut BTreeMap<(String, String), StructBucketDef>,
) {
    for item in items {
        match item {
            Item::Mod(m) if !attrs_have_cfg_test(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    collect_structs(crate_key, rel_path, in_scope, inner, out);
                }
            }
            Item::Struct(s) if !attrs_have_cfg_test(&s.attrs) => {
                let Fields::Named(named) = &s.fields else {
                    continue;
                };
                let mut exposed = Vec::new();
                for f in &named.named {
                    if !matches!(f.vis, Visibility::Inherited)
                        && let Some(id) = &f.ident
                    {
                        exposed.push((id.to_string(), type_struct_leaf(&f.ty)));
                    }
                }
                if !exposed.is_empty() {
                    let sname = s.ident.to_string();
                    let is_transfer_or_dto =
                        TRANSFER_SUFFIXES.iter().any(|suf| sname.ends_with(suf))
                            || has_dto_derive(&s.attrs);
                    let key = (crate_key.to_owned(), sname);
                    out.entry(key).or_insert_with(|| StructBucketDef {
                        file: rel_path.to_owned(),
                        line: s.ident.span().start().line,
                        in_scope,
                        is_transfer_or_dto,
                        exposed_fields: exposed,
                    });
                }
            }
            _ => {}
        }
    }
}

fn has_dto_derive(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("derive")
            && attr.meta.require_list().is_ok_and(|list| {
                let text = list.tokens.to_string();
                DTO_DERIVES.iter().any(|d| text.contains(d))
            })
    })
}

fn type_struct_leaf(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(tp) => {
            let last = tp.path.segments.last()?;
            let name = last.ident.to_string();
            if matches!(
                name.as_str(),
                "Box" | "RefCell" | "Rc" | "Arc" | "Mutex" | "RwLock" | "Option"
            ) && let PathArguments::AngleBracketed(ab) = &last.arguments
                && let Some(GenericArgument::Type(inner)) = ab.args.first()
            {
                return type_struct_leaf(inner);
            }
            Some(name)
        }
        Type::Paren(p) => type_struct_leaf(&p.elem),
        Type::Group(g) => type_struct_leaf(&g.elem),
        _ => None,
    }
}

fn count_transitive_exposed(
    structs: &BTreeMap<(String, String), StructBucketDef>,
    crate_key: &str,
    name: &str,
    depth: usize,
    seen: &mut BTreeSet<(String, String)>,
) -> usize {
    if depth >= 2 || !seen.insert((crate_key.to_owned(), name.to_owned())) {
        return 0;
    }
    let Some(def) = structs.get(&(crate_key.to_owned(), name.to_owned())) else {
        return 0;
    };
    let mut total = def.exposed_fields.len();
    for (_, leaf_opt) in &def.exposed_fields {
        if let Some(leaf) = leaf_opt
            && !STD_CONTAINERS.contains(&leaf.as_str())
        {
            total += count_transitive_exposed(structs, crate_key, leaf, depth + 1, seen);
        }
    }
    total
}

struct NestedWriteVisitor<'a> {
    crate_key: &'a str,
    rel_path: &'a str,
    writes: &'a mut BTreeMap<(String, String), BTreeSet<String>>,
}

impl NestedWriteVisitor<'_> {
    fn record_chain_lhs(&mut self, expr: &Expr) {
        let mut names = Vec::new();
        let mut cur = expr;
        loop {
            match cur {
                Expr::Field(ef) => {
                    if let Member::Named(id) = &ef.member {
                        names.push(id.to_string());
                    } else {
                        break;
                    }
                    cur = &ef.base;
                }
                Expr::Paren(p) => cur = &p.expr,
                Expr::Group(g) => cur = &g.expr,
                Expr::Reference(r) => cur = &r.expr,
                _ => break,
            }
        }
        if names.len() >= 2 {
            // names is innermost-first: [sub_field, bucket_field, ...]
            names.reverse();
            for bucket in names.iter().take(names.len().saturating_sub(1)) {
                self.writes
                    .entry((self.crate_key.to_owned(), bucket.clone()))
                    .or_default()
                    .insert(self.rel_path.to_owned());
            }
        }
    }
}

impl<'ast> Visit<'ast> for NestedWriteVisitor<'_> {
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
        visit::visit_item(self, node);
    }

    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.record_chain_lhs(&node.left);
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
            syn::BinOp::AddAssign(_)
                | syn::BinOp::SubAssign(_)
                | syn::BinOp::MulAssign(_)
                | syn::BinOp::DivAssign(_)
                | syn::BinOp::BitOrAssign(_)
                | syn::BinOp::BitAndAssign(_)
        ) {
            self.record_chain_lhs(&node.left);
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(
            m.as_str(),
            "insert" | "remove" | "push" | "pop" | "clear" | "retain" | "set" | "swap_remove"
        ) {
            self.record_chain_lhs(&node.receiver);
        }
        visit::visit_expr_method_call(self, node);
    }
}
