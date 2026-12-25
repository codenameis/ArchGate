use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::boundary::{self, mermaid_spec};
use crate::graph::WorkspaceGraph;
use crate::graph::rattle_rules::{
    RattleFileInput, check_file_rattle_rules_with_context, check_workspace_data_clumps,
    collect_workspace_facts,
};
use crate::policy::{
    FileRole, RattleDiagnostic, RattleExitCode, RattleGateConfig, normalize_rel_path,
};
use crate::scip::ScipSymbolLookup;
use crate::vcs::WorkspaceContext;
use crate::workspace::{self, WorkspacePaths};

use super::super::frontier_packet::FrontierReviewPacket;
use super::packet_collect::build_scip_result_map;
use super::{RattleRunOutput, RattleScopeMode};

pub(super) struct Tier2RunInput<'a> {
    pub(super) paths: &'a WorkspacePaths,
    pub(super) ctx: &'a WorkspaceContext,
    pub(super) cfg: &'a RattleGateConfig,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) scope: RattleScopeMode,
    pub(super) target_files: &'a BTreeSet<String>,
    pub(super) diff_lines_by_file: &'a BTreeMap<String, BTreeSet<usize>>,
    pub(super) scip_lookup: Option<&'a ScipSymbolLookup<'a>>,
}

pub(super) fn run_tier2_static(input: &Tier2RunInput<'_>) -> (Vec<RattleDiagnostic>, usize) {
    let pkg_map =
        boundary::resolve_file_packages(&input.paths.root, &input.ctx.metadata, input.graph);
    let mut loaded: Vec<(String, String, String, bool)> = Vec::new();
    for (rel, analyzed) in &input.graph.files {
        let Ok(src) = std::fs::read_to_string(input.paths.root.join(rel)) else {
            continue;
        };
        let pkg = pkg_map
            .get(rel)
            .map_or_else(|| "workspace".to_owned(), |(p, _)| p.clone());
        loaded.push((rel.clone(), pkg, src, analyzed.role == FileRole::Test));
    }
    let inputs: Vec<RattleFileInput<'_>> = loaded
        .iter()
        .map(|(rel, pkg, src, is_test)| RattleFileInput {
            rel_path: rel,
            crate_name: pkg,
            source: src,
            is_dedicated_test: *is_test,
            is_workspace_lib_or_mod: rel.ends_with("lib.rs"),
        })
        .collect();
    let facts = collect_workspace_facts(&inputs, input.cfg);
    let mut diags = Vec::new();
    for inp in &inputs {
        if input.scope != RattleScopeMode::Full && !input.target_files.contains(inp.rel_path) {
            continue;
        }
        let scip_map = input
            .scip_lookup
            .map(|lk| build_scip_result_map(lk, inp.rel_path, inp.source));
        diags.extend(check_file_rattle_rules_with_context(
            inp,
            input.cfg,
            &facts,
            input.diff_lines_by_file.get(inp.rel_path),
            scip_map.as_ref(),
        ));
    }
    if input.scope == RattleScopeMode::Full {
        diags.extend(check_workspace_data_clumps(input.cfg, &facts));
    }
    (diags, inputs.len())
}

pub(super) fn run_mermaid_diff_checks(
    root: &Path,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
) -> (Vec<RattleDiagnostic>, Vec<String>) {
    let specs = resolve_spec_list(root, cfg, &[]);
    if specs.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (module_edges, enum_variants, parsed_files) = collect_mermaid_graph_facts(root, ctx, graph);
    let fn_variants = collect_fn_constructed_variants(&parsed_files, &enum_variants);
    let mut out = Vec::new();
    for rel in &specs {
        if let Ok(raw) = std::fs::read_to_string(root.join(rel))
            && let Ok(spec) = mermaid_spec::parse_mermaid_spec(rel, &raw)
        {
            out.extend(mermaid_spec::check_mermaid_code_diff(
                &spec,
                &module_edges,
                &enum_variants,
                &fn_variants,
            ));
        }
    }
    (out, specs)
}

type MermaidFacts = (
    BTreeSet<(String, String)>,
    BTreeMap<String, BTreeSet<String>>,
    Vec<syn::File>,
);

fn collect_mermaid_graph_facts(
    root: &Path,
    ctx: &WorkspaceContext,
    graph: &WorkspaceGraph,
) -> MermaidFacts {
    let pkg_map = boundary::resolve_file_packages(root, &ctx.metadata, graph);
    let mut module_edges = BTreeSet::new();
    let mut enum_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut parsed_files = Vec::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let (pkg_name, mod_path) = pkg_map
            .get(rel)
            .map_or(("workspace", ""), |(p, m)| (p.as_str(), m.as_str()));
        let full_src_mod = format!("{pkg_name}::{mod_path}");
        for edge in &analyzed.summary.use_edges {
            if let Some(first) = edge.segments.first() {
                let target_mod = if first == "crate" {
                    let tail = edge
                        .segments
                        .get(1..edge.segments.len().saturating_sub(1))
                        .unwrap_or(&[])
                        .join("::");
                    if tail.is_empty() {
                        pkg_name.to_owned()
                    } else {
                        format!("{pkg_name}::{tail}")
                    }
                } else {
                    edge.segments.join("::")
                };
                module_edges.insert((full_src_mod.clone(), target_mod.clone()));
                module_edges.insert((mod_path.to_owned(), target_mod));
            }
        }
        if let Ok(src) = std::fs::read_to_string(root.join(rel))
            && let Ok(ast) = syn::parse_file(&src)
        {
            for item in &ast.items {
                if let syn::Item::Enum(en) = item {
                    let set = enum_variants.entry(en.ident.to_string()).or_default();
                    for v in &en.variants {
                        set.insert(v.ident.to_string());
                    }
                }
            }
            parsed_files.push(ast);
        }
    }
    (module_edges, enum_variants, parsed_files)
}

fn collect_fn_constructed_variants(
    parsed_files: &[syn::File],
    enum_variants: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut fn_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut record = |name: &syn::Ident, block: &syn::Block| {
        let mut created = BTreeSet::new();
        let mut ctor_v = VariantCtorVisitor {
            enum_variants,
            out: &mut created,
        };
        syn::visit::Visit::visit_block(&mut ctor_v, block);
        fn_variants.insert(name.to_string(), created);
    };
    for ast in parsed_files {
        for item in &ast.items {
            match item {
                syn::Item::Fn(f) => record(&f.sig.ident, &f.block),
                syn::Item::Impl(imp) => {
                    for ii in &imp.items {
                        if let syn::ImplItem::Fn(f) = ii {
                            record(&f.sig.ident, &f.block);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    fn_variants
}

struct VariantCtorVisitor<'a> {
    enum_variants: &'a BTreeMap<String, BTreeSet<String>>,
    out: &'a mut BTreeSet<String>,
}

impl<'ast> syn::visit::Visit<'ast> for VariantCtorVisitor<'_> {
    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        if node.path.segments.len() >= 2
            && let Some(ename) = node.path.segments.iter().rev().nth(1)
            && let Some(vname) = node.path.segments.last()
            && self
                .enum_variants
                .get(&ename.ident.to_string())
                .is_some_and(|set| set.contains(&vname.ident.to_string()))
        {
            self.out.insert(vname.ident.to_string());
        }
        syn::visit::visit_expr_path(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        if node.path.segments.len() >= 2
            && let Some(ename) = node.path.segments.iter().rev().nth(1)
            && let Some(vname) = node.path.segments.last()
            && self
                .enum_variants
                .get(&ename.ident.to_string())
                .is_some_and(|set| set.contains(&vname.ident.to_string()))
        {
            self.out.insert(vname.ident.to_string());
        }
        syn::visit::visit_expr_struct(self, node);
    }
}

pub(super) fn resolve_spec_list(
    root: &Path,
    cfg: &RattleGateConfig,
    explicit: &[PathBuf],
) -> Vec<String> {
    if !explicit.is_empty() {
        return explicit
            .iter()
            .map(|p| normalize_rel_path(&p.to_string_lossy()))
            .collect();
    }
    let dir = root.join(&cfg.mermaid().spec_dir);
    if !dir.is_dir() {
        return Vec::new();
    }
    WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("mmd"))
        })
        .filter_map(|e| {
            e.path()
                .strip_prefix(root)
                .ok()
                .map(|p| normalize_rel_path(&p.to_string_lossy()))
        })
        .collect()
}

pub(super) fn format_failure_output(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    code: RattleExitCode,
    hook_override: Option<u8>,
    diags: &[RattleDiagnostic],
) -> RattleRunOutput {
    let all_lines: Vec<String> = diags.iter().map(RattleDiagnostic::format_inline).collect();
    let cap = cfg.workspace().max_inline_diagnostics.max(1);
    let mut rendered: Vec<String> = all_lines.iter().take(cap).cloned().collect();
    if all_lines.len() > cap {
        let log_path = paths.root.join(&cfg.workspace().fail_log);
        let full = all_lines.join("\n") + "\n";
        if let Err(err) = workspace::write_bytes_atomic(&log_path, full.as_bytes()) {
            rendered.push(format!("(failed to write fail log: {err})"));
        } else {
            rendered.push(format!(
                "... (+{} more in {})",
                all_lines.len() - cap,
                cfg.workspace().fail_log
            ));
        }
    }
    RattleRunOutput {
        exit_code: code.apply_hook_override(hook_override),
        stdout: rendered.join("\n") + "\n",
    }
}

pub(super) fn format_compact_review_summary(packet: &FrontierReviewPacket) -> String {
    if packet.escalated_suspicious_slices.is_empty() {
        return format!(
            "OK slm={} escalated=0 est_tokens={}\n",
            packet.slm_status(),
            packet.estimated_tokens()
        );
    }
    let mut lines = vec![format!(
        "ESCALATED slm={} count={} est_tokens={}",
        packet.slm_status(),
        packet.escalated_suspicious_slices.len(),
        packet.estimated_tokens()
    )];
    for esc in &packet.escalated_suspicious_slices {
        lines.push(format!(
            "[{}] {}:{}: {} (conf={:.2}) — {}",
            esc.task_kind,
            esc.code_slice.file,
            esc.code_slice.start_line,
            esc.slm_verdict,
            esc.slm_confidence,
            esc.slm_rationale
        ));
    }
    lines.join("\n") + "\n"
}

pub(super) const fn exit_code_from_u8(code: u8) -> RattleExitCode {
    match code {
        10 => RattleExitCode::TrustViolation,
        11 => RattleExitCode::ClippyForbid,
        13 => RattleExitCode::HackOrWeakTest,
        14 => RattleExitCode::MutationFailure,
        15 => RattleExitCode::MermaidMismatch,
        16 => RattleExitCode::SlmEscalation,
        _ => RattleExitCode::ArchOrAntipattern,
    }
}
