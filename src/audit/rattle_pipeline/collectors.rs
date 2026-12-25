use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::boundary::mermaid_spec;
use crate::compressor::{MutantStatus, parse_mutants_outcomes_json};
use crate::graph::WorkspaceGraph;
use crate::graph::rattle_rules::{
    RattleFileInput, check_file_rattle_rules, check_workspace_data_clumps, collect_workspace_facts,
};
use crate::graph::slice_facts::{SlmSliceCandidate, extract_slm_candidates};
use crate::policy::{
    FileRole, RattleDiagnostic, RattleExitCode, RattleGateConfig, normalize_rel_path,
};
use crate::vcs::WorkspaceContext;
use crate::workspace::{self, WorkspacePaths};

use super::super::frontier_packet::{
    BusinessLogicUnit, FrontierReviewPacket, MutationSummary, ResolvedSignature,
};
use super::{RattleRunOutput, RattleScopeMode};

pub(super) fn run_tier2_static(
    paths: &WorkspacePaths,
    ctx: &WorkspaceContext,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
    scope: RattleScopeMode,
    dirty: &BTreeSet<String>,
) -> (Vec<RattleDiagnostic>, usize) {
    let mut loaded: Vec<(String, String, String, bool)> = Vec::new();
    for (rel, analyzed) in &graph.files {
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) else {
            continue;
        };
        let pkg = ctx
            .metadata
            .packages
            .first()
            .map_or("workspace", |p| p.name.as_str())
            .to_owned();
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
    let facts = collect_workspace_facts(&inputs, cfg);
    let mut diags = Vec::new();
    for inp in &inputs {
        if scope == RattleScopeMode::Diff && !dirty.contains(inp.rel_path) {
            continue;
        }
        diags.extend(check_file_rattle_rules(inp, cfg, &facts, None));
    }
    if scope == RattleScopeMode::Full {
        diags.extend(check_workspace_data_clumps(cfg, &facts));
    }
    (diags, inputs.len())
}

pub(super) fn run_mermaid_diff_checks(
    root: &Path,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
) -> Vec<RattleDiagnostic> {
    let specs = resolve_spec_list(root, cfg, &[]);
    if specs.is_empty() {
        return Vec::new();
    }
    let mut module_edges = BTreeSet::new();
    let mut enum_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fn_variants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let mod_name = rel.strip_suffix(".rs").unwrap_or(rel).replace('/', "::");
        for edge in &analyzed.summary.use_edges {
            if let Some(target) = edge.segments.first() {
                module_edges.insert((mod_name.clone(), target.clone()));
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
                } else if let syn::Item::Fn(f) = item {
                    let mut created = BTreeSet::new();
                    let mut ctor_v = VariantCtorVisitor {
                        enum_variants: &enum_variants,
                        out: &mut created,
                    };
                    syn::visit::Visit::visit_block(&mut ctor_v, &f.block);
                    fn_variants.insert(f.sig.ident.to_string(), created);
                }
            }
        }
    }
    let mut out = Vec::new();
    for rel in specs {
        if let Ok(raw) = std::fs::read_to_string(root.join(&rel))
            && let Ok(spec) = mermaid_spec::parse_mermaid_spec(&rel, &raw)
        {
            out.extend(mermaid_spec::check_mermaid_code_diff(
                &spec,
                &module_edges,
                &enum_variants,
                &fn_variants,
            ));
        }
    }
    out
}

pub(super) fn collect_slm_candidates_and_context(
    paths: &WorkspacePaths,
    cfg: &RattleGateConfig,
    graph: &WorkspaceGraph,
    target_files: &BTreeSet<String>,
) -> (
    Vec<SlmSliceCandidate>,
    Vec<ResolvedSignature>,
    Vec<BusinessLogicUnit>,
) {
    let mut sig_lookup: BTreeMap<String, ResolvedSignature> = BTreeMap::new();
    for (rel, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if let Ok(src) = std::fs::read_to_string(paths.root.join(rel))
            && let Ok(ast) = syn::parse_file(&src)
        {
            for item in &ast.items {
                match item {
                    syn::Item::Fn(f) => {
                        let name = f.sig.ident.to_string();
                        sig_lookup.insert(
                            name.clone(),
                            ResolvedSignature {
                                symbol_path: format!("{}::{name}", rel.replace('/', "::")),
                                defined_at: rel.clone(),
                                rendered_signature: render_fn_sig_from_ast(&f.sig),
                            },
                        );
                    }
                    syn::Item::Impl(imp) => {
                        for ii in &imp.items {
                            if let syn::ImplItem::Fn(f) = ii {
                                let name = f.sig.ident.to_string();
                                sig_lookup.insert(
                                    name.clone(),
                                    ResolvedSignature {
                                        symbol_path: format!("{}::{name}", rel.replace('/', "::")),
                                        defined_at: rel.clone(),
                                        rendered_signature: render_fn_sig_from_ast(&f.sig),
                                    },
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut all_candidates = Vec::new();
    let mut biz_units = Vec::new();
    let mut seq = 0usize;
    for rel in target_files {
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) else {
            continue;
        };
        let mut cands =
            extract_slm_candidates(rel, &src, "domain", cfg.slm_sidecar().max_slice_lines, seq);
        seq += cands.len();
        for cand in &mut cands {
            let mut enriched = Vec::new();
            for callee in &cand.referenced_callees {
                let short = callee.rsplit("::").next().unwrap_or(callee.as_str());
                if let Some(sig) = sig_lookup.get(short) {
                    enriched.push(sig.rendered_signature.clone());
                }
            }
            if !enriched.is_empty() {
                cand.static_facts.callee_signatures = enriched;
            }
        }
        all_candidates.extend(cands);
        let snippet = src.lines().take(40).collect::<Vec<_>>().join("\n");
        if !snippet.trim().is_empty() {
            biz_units.push(BusinessLogicUnit {
                symbol_path: rel.clone(),
                file_range: format!("{rel}:1-40"),
                unified_diff_or_slice: snippet,
                paired_test_assertions: Vec::new(),
            });
        }
    }
    all_candidates.sort_by_key(|c| (c.task_kind.priority(), c.target_line));
    let resolved_sigs = sig_lookup.into_values().take(40).collect();
    (all_candidates, resolved_sigs, biz_units)
}

fn render_fn_sig_from_ast(sig: &syn::Signature) -> String {
    let inputs: Vec<String> = sig
        .inputs
        .iter()
        .map(|arg| match arg {
            syn::FnArg::Receiver(r) => {
                if r.mutability.is_some() {
                    "&mut self".to_owned()
                } else {
                    "&self".to_owned()
                }
            }
            syn::FnArg::Typed(pt) => syn_type_compact(pt.ty.as_ref()),
        })
        .collect();
    let ret = match &sig.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, ty) => format!(" -> {}", syn_type_compact(ty)),
    };
    format!("fn {}({}){ret}", sig.ident, inputs.join(", "))
}

fn syn_type_compact(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Reference(r) => {
            if r.mutability.is_some() {
                format!("&mut {}", syn_type_compact(&r.elem))
            } else {
                format!("&{}", syn_type_compact(&r.elem))
            }
        }
        syn::Type::Path(p) => p
            .path
            .segments
            .iter()
            .map(|s| match &s.arguments {
                syn::PathArguments::AngleBracketed(ab) => {
                    let args = ab
                        .args
                        .iter()
                        .filter_map(|a| match a {
                            syn::GenericArgument::Type(t) => Some(syn_type_compact(t)),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    if args.is_empty() {
                        s.ident.to_string()
                    } else {
                        format!("{}<{args}>", s.ident)
                    }
                }
                _ => s.ident.to_string(),
            })
            .collect::<Vec<_>>()
            .join("::"),
        syn::Type::Slice(s) => format!("[{}]", syn_type_compact(&s.elem)),
        _ => "T".to_owned(),
    }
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

pub(super) fn evaluate_diff_mutants_summary(paths: &WorkspacePaths) -> MutationSummary {
    let outcomes_path = paths.root.join("mutants.out").join("outcomes.json");
    let Ok(raw) = std::fs::read_to_string(outcomes_path) else {
        return MutationSummary {
            total_mutants: 0,
            caught: 0,
            excepted: 0,
            survived: 0,
            redundant_new_tests: 0,
        };
    };
    let parsed = parse_mutants_outcomes_json(&raw).unwrap_or_default();
    let total = parsed.len();
    let caught = parsed
        .iter()
        .filter(|o| o.status == MutantStatus::Caught)
        .count();
    let survived = parsed
        .iter()
        .filter(|o| matches!(o.status, MutantStatus::Missed | MutantStatus::Timeout))
        .count();
    MutationSummary {
        total_mutants: total,
        caught,
        excepted: 0,
        survived,
        redundant_new_tests: 0,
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
