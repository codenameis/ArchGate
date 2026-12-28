mod god_bucket;
mod islands;
mod visibility;
mod write_partition;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use syn::{Attribute, Expr, File, Item, Meta, MetaList};

use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;
use crate::scip::ScipIndex;

pub use god_bucket::Coh005Finding;
pub use islands::Coh002Finding;
pub use visibility::{Coh003Finding, VisibilityLeakFinding};
pub use write_partition::{Coh001Finding, WritePartition, WritePartitionPattern};

use write_partition::{MutMethodEffects, StructWriteFacts};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "rule_id")]
pub enum CohesionFinding {
    #[serde(rename = "COH-001")]
    WritePartition(Coh001Finding),
    #[serde(rename = "COH-002")]
    DisconnectedIslands(Coh002Finding),
    #[serde(rename = "COH-003")]
    RestrictedCoupling(Coh003Finding),
    #[serde(rename = "COH-004")]
    CfgScattering(Coh004Finding),
    #[serde(rename = "COH-005")]
    GodBucket(Coh005Finding),
}

impl CohesionFinding {
    #[must_use]
    pub fn rule_id(&self) -> &'static str {
        match self {
            Self::WritePartition(_) => "COH-001",
            Self::DisconnectedIslands(_) => "COH-002",
            Self::RestrictedCoupling(_) => "COH-003",
            Self::CfgScattering(_) => "COH-004",
            Self::GodBucket(_) => "COH-005",
        }
    }

    #[must_use]
    pub fn primary_file(&self) -> &str {
        match self {
            Self::WritePartition(f) => &f.file,
            Self::DisconnectedIslands(f) => &f.file,
            Self::RestrictedCoupling(f) => &f.file,
            Self::CfgScattering(f) => &f.file,
            Self::GodBucket(f) => &f.file,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct CohesionReport {
    pub findings: Vec<CohesionFinding>,
    pub visibility_leaks: Vec<VisibilityLeakFinding>,
    pub scip_used: bool,
}

pub struct CohesionStream<'a> {
    write_idx: write_partition::WritePartitionIndex<'a>,
    islands_idx: islands::IslandsIndex<'a>,
    visibility: visibility::VisibilityStream<'a>,
    god_buckets: god_bucket::GodBucketStream,
    scope_files: Option<&'a BTreeSet<String>>,
    coh001: Vec<CohesionFinding>,
    coh002: Vec<CohesionFinding>,
    coh004: Vec<CohesionFinding>,
    scip_used: bool,
}

impl<'a> CohesionStream<'a> {
    #[must_use]
    pub fn new(
        graph: &'a WorkspaceGraph,
        scip: Option<&'a ScipIndex>,
        scope_files: Option<&'a BTreeSet<String>>,
    ) -> Self {
        Self {
            write_idx: write_partition::WritePartitionIndex::new(graph, scip),
            islands_idx: islands::IslandsIndex::new(scip),
            visibility: visibility::VisibilityStream::new(graph, scip),
            god_buckets: god_bucket::GodBucketStream::default(),
            scope_files,
            coh001: Vec::new(),
            coh002: Vec::new(),
            coh004: Vec::new(),
            scip_used: scip.is_some(),
        }
    }

    pub fn visit_prod_file(&mut self, rel_path: &str, ast: &syn::File) {
        let in_scope = self.scope_files.is_none_or(|s| s.contains(rel_path));
        if in_scope {
            for facts in write_partition::collect_file_write_facts(rel_path, ast, &self.write_idx) {
                if let Some(finding) = evaluate_struct_partitions(facts) {
                    self.coh001.push(CohesionFinding::WritePartition(finding));
                }
            }
            if let Some(f) = islands::analyze_file_islands(rel_path, ast, &self.islands_idx) {
                self.coh002.push(CohesionFinding::DisconnectedIslands(f));
            }
        }
        self.visibility.visit_file(rel_path, ast, in_scope);
        self.god_buckets.visit_file(rel_path, ast, in_scope);
        if in_scope {
            let mut cfg_out = Vec::new();
            collect_file_cfg_scatter(rel_path, ast, &mut cfg_out);
            for f in cfg_out {
                self.coh004.push(CohesionFinding::CfgScattering(f));
            }
        }
    }

    #[must_use]
    pub fn finish(self) -> CohesionReport {
        let vis = self.visibility.finish();
        let mut findings = self.coh001;
        findings.extend(self.coh002);
        for f in vis.coh003 {
            findings.push(CohesionFinding::RestrictedCoupling(f));
        }
        findings.extend(self.coh004);
        for f in self.god_buckets.finish() {
            findings.push(CohesionFinding::GodBucket(f));
        }
        CohesionReport {
            findings,
            visibility_leaks: vis.visibility_leaks,
            scip_used: self.scip_used,
        }
    }
}

#[must_use]
pub fn analyze_cohesion(
    root: &Path,
    graph: &WorkspaceGraph,
    scip: Option<&ScipIndex>,
    scope_files: Option<&BTreeSet<String>>,
) -> CohesionReport {
    let mut stream = CohesionStream::new(graph, scip, scope_files);
    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if scip.is_none() && scope_files.is_some_and(|s| !s.contains(rel_path)) {
            continue;
        }
        if let Ok(src) = std::fs::read_to_string(root.join(rel_path))
            && let Ok(ast) = syn::parse_file(&src)
        {
            stream.visit_prod_file(rel_path, &ast);
        }
    }
    stream.finish()
}

const MIN_COH001_TOTAL_FIELDS: usize = 5;
const MIN_COH001_PARTITION_SIZE: usize = 2;

fn evaluate_struct_partitions(facts: StructWriteFacts) -> Option<Coh001Finding> {
    if facts.all_fields.len() < MIN_COH001_TOTAL_FIELDS {
        return None;
    }
    let components = build_write_components(&facts.methods, &facts.all_fields);
    let substantial: Vec<(BTreeSet<String>, BTreeSet<String>)> = components
        .into_iter()
        .filter(|(fns, fields)| {
            fns.len() >= MIN_COH001_PARTITION_SIZE || fields.len() >= MIN_COH001_PARTITION_SIZE
        })
        .collect();
    if substantial.len() < 2 {
        return None;
    }

    let mut read_partition_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut partitions = Vec::with_capacity(substantial.len());

    for (fns, written_fields) in substantial {
        let mut part_reads = BTreeSet::new();
        for fn_name in &fns {
            if let Some(eff) = facts.methods.get(fn_name) {
                part_reads.extend(eff.reads.iter().cloned());
            }
        }
        for field in part_reads {
            if !written_fields.contains(&field) {
                *read_partition_counts.entry(field).or_insert(0) += 1;
            }
        }
        partitions.push(WritePartition {
            fns: fns.into_iter().collect(),
            fields: written_fields.into_iter().collect(),
        });
    }

    let shared_readonly: Vec<String> = read_partition_counts
        .into_iter()
        .filter(|(_, count)| *count >= 2)
        .map(|(field, _)| field)
        .collect();
    let pattern = if shared_readonly.is_empty() {
        WritePartitionPattern::SplitIndependentStructs
    } else {
        WritePartitionPattern::ExtractSubstructBorrowFields
    };

    Some(Coh001Finding {
        file: facts.file,
        line: facts.line,
        struct_name: facts.struct_name,
        partitions,
        shared_readonly,
        pattern,
    })
}

fn build_write_components(
    methods: &BTreeMap<String, MutMethodEffects>,
    owned_fields: &BTreeSet<String>,
) -> Vec<(BTreeSet<String>, BTreeSet<String>)> {
    let mut all_written_fields = BTreeSet::new();
    for eff in methods.values() {
        for field in &eff.writes {
            if owned_fields.contains(field) {
                all_written_fields.insert(field.clone());
            }
        }
    }
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (fn_name, eff) in methods {
        let fn_node = format!("fn:{fn_name}");
        adj.entry(fn_node.clone()).or_default();
        for field in &eff.writes {
            if owned_fields.contains(field) {
                let field_node = format!("field:{field}");
                adj.entry(fn_node.clone())
                    .or_default()
                    .insert(field_node.clone());
                adj.entry(field_node).or_default().insert(fn_node.clone());
            }
        }
        for field in &eff.reads {
            if all_written_fields.contains(field) {
                let field_node = format!("field:{field}");
                adj.entry(fn_node.clone())
                    .or_default()
                    .insert(field_node.clone());
                adj.entry(field_node).or_default().insert(fn_node.clone());
            }
        }
        for callee in &eff.calls_self_mut {
            if methods.contains_key(callee) {
                let callee_node = format!("fn:{callee}");
                adj.entry(fn_node.clone())
                    .or_default()
                    .insert(callee_node.clone());
                adj.entry(callee_node).or_default().insert(fn_node.clone());
            }
        }
    }

    let mut visited = BTreeSet::new();
    let mut qualifying = Vec::new();
    for node in adj.keys() {
        if !visited.insert(node.clone()) {
            continue;
        }
        let mut queue = VecDeque::from([node.clone()]);
        let mut fns = BTreeSet::new();
        let mut fields = BTreeSet::new();
        while let Some(cur) = queue.pop_front() {
            if let Some(f) = cur.strip_prefix("fn:") {
                fns.insert(f.to_owned());
            } else if let Some(fld) = cur.strip_prefix("field:") {
                fields.insert(fld.to_owned());
            }
            if let Some(neighbors) = adj.get(&cur) {
                for nxt in neighbors {
                    if visited.insert(nxt.clone()) {
                        queue.push_back(nxt.clone());
                    }
                }
            }
        }
        if !fns.is_empty() && !fields.is_empty() {
            qualifying.push((fns, fields));
        }
    }
    qualifying
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ScatteredCfgItem {
    pub name: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Coh004Finding {
    pub file: String,
    pub condition: String,
    pub count: usize,
    pub items: Vec<ScatteredCfgItem>,
}

const MIN_SCATTERED_CFG_ITEMS: usize = 4;

fn collect_file_cfg_scatter(rel_path: &str, ast: &File, out: &mut Vec<Coh004Finding>) {
    let mut groups: BTreeMap<String, (Vec<ScatteredCfgItem>, usize)> = BTreeMap::new();
    let mut prev_features = BTreeSet::new();
    for item in &ast.items {
        let Some((name, line, attrs)) = top_level_item_info(item) else {
            continue;
        };
        if crate::graph::rules::attrs_have_cfg_test(attrs) {
            continue;
        }
        let cur_features = extract_cfg_features(attrs);
        for feat in &cur_features {
            let entry = groups
                .entry(feat.clone())
                .or_insert_with(|| (Vec::new(), 0));
            if !prev_features.contains(feat) {
                entry.1 += 1;
            }
            entry.0.push(ScatteredCfgItem {
                name: name.clone(),
                line,
            });
        }
        prev_features = cur_features;
    }

    for (condition, (items, runs)) in groups {
        if items.len() >= MIN_SCATTERED_CFG_ITEMS && runs >= 2 {
            out.push(Coh004Finding {
                file: rel_path.to_owned(),
                condition,
                count: items.len(),
                items,
            });
        }
    }
}

fn top_level_item_info(item: &Item) -> Option<(String, usize, &[Attribute])> {
    match item {
        Item::Fn(i) => Some((
            i.sig.ident.to_string(),
            i.sig.ident.span().start().line,
            &i.attrs,
        )),
        Item::Struct(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Enum(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Trait(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Type(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Const(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Static(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Mod(i) => Some((i.ident.to_string(), i.ident.span().start().line, &i.attrs)),
        Item::Impl(i) => Some(("impl".to_owned(), i.impl_token.span.start().line, &i.attrs)),
        _ => None,
    }
}

fn extract_cfg_features(attrs: &[Attribute]) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    for attr in attrs {
        if attr.path().is_ident("cfg")
            && let Meta::List(list) = &attr.meta
        {
            collect_features_in_list(list, &mut features);
        }
    }
    features
}

fn collect_features_in_list(list: &MetaList, features: &mut BTreeSet<String>) {
    let parse_res = list.parse_nested_meta(|nested| {
        if nested.path.is_ident("feature") {
            if let Ok(Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            })) = nested.value()?.parse::<Expr>()
            {
                features.insert(format!("feature = \"{}\"", s.value()));
            }
            return Ok(());
        }
        if nested.input.peek(syn::token::Paren) {
            let inner;
            let _p = syn::parenthesized!(inner in nested.input);
            let inner_list = MetaList {
                path: nested.path.clone(),
                delimiter: syn::MacroDelimiter::Paren(syn::token::Paren::default()),
                tokens: inner.parse()?,
            };
            collect_features_in_list(&inner_list, features);
        } else if nested.input.peek(syn::Token![=]) {
            drop(nested.value()?.parse::<Expr>()?);
        }
        Ok(())
    });
    if parse_res.is_err() {
        features.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::analyze_cohesion;
    use crate::graph::analyze_workspace;
    use crate::workspace::WorkspacePaths;
    use tempfile::TempDir;

    #[test]
    fn dto_and_setter_structs_do_not_trigger_coh001_or_coh004() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"dto_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub struct Dto { a: i32, b: i32 }\nimpl Dto {\n    pub fn set_a(&mut self, v: i32) { self.a = v; }\n    pub fn set_b(&mut self, v: i32) { self.b = v; }\n}\n",
        )
        .unwrap();
        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let graph = analyze_workspace(&paths).unwrap();
        let rep = analyze_cohesion(tmp.path(), &graph, None, None);
        assert_eq!(rep.findings, Vec::new());
        assert!(!rep.scip_used);
    }
}
