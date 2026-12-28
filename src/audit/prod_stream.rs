use std::collections::{BTreeMap, BTreeSet};

use crate::audit::{
    expr_signals, hygiene, match_cqs_signals, mod_index, rm_signals, signals, survivability_signals,
};
use crate::cohesion;
use crate::graph::WorkspaceGraph;
use crate::policy::FileRole;
use crate::scip::{self, ScipIndex};
use crate::workspace::WorkspacePaths;

pub(in crate::audit) type StreamedProd = (
    cohesion::CohesionReport,
    BTreeMap<String, String>,
    Vec<signals::SignalFinding>,
    BTreeSet<String>,
);

pub(in crate::audit) fn stream_prod_files(
    paths: &WorkspacePaths,
    graph: &WorkspaceGraph,
    mod_idx: &mod_index::WorkspaceModIndex<'_>,
    scope_files: Option<&BTreeSet<String>>,
    scip_ctx: Option<(&ScipIndex, &scip::ScipSymbolLookup<'_>)>,
) -> StreamedProd {
    let scip_index = scip_ctx.map(|(idx, _)| idx);
    let scip_lookup = scip_ctx.map(|(_, lk)| lk);
    let mut cohesion_stream = cohesion::CohesionStream::new(graph, scip_index, scope_files);
    let mut restricted_mods = BTreeMap::new();
    let mut signals = Vec::new();
    let mut extra_skipped = BTreeSet::new();
    let ret_table = mod_index::WorkspaceReturnTable::new(graph, mod_idx);
    let result_table = match_cqs_signals::WorkspaceResultTable::new(graph, mod_idx);
    let char_boundary_fns = rm_signals::WorkspaceCharBoundaryTable::new(graph, mod_idx);

    for (rel_path, analyzed) in &graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        let in_scope = scope_files.is_none_or(|s| s.contains(rel_path));
        let is_lib = rel_path == "src/lib.rs" || rel_path.ends_with("/lib.rs");
        let Ok(src) = std::fs::read_to_string(paths.root.join(rel_path)) else {
            continue;
        };
        let Ok(ast) = syn::parse_file(&src) else {
            continue;
        };
        cohesion_stream.visit_prod_file(rel_path, &ast);
        if is_lib {
            hygiene::collect_lib_restricted_mods(rel_path, &ast, graph, &mut restricted_mods);
        }
        if in_scope {
            if analyzed.summary.short_duration_consts.is_empty() {
                signals::inspect_file_signals(rel_path, &ast, &mut signals);
            } else {
                signals::inspect_file_signals_with_consts(
                    rel_path,
                    &ast,
                    &analyzed.summary.short_duration_consts,
                    &mut signals,
                );
            }
            rm_signals::inspect_rm_signals(rel_path, &ast, &char_boundary_fns, &mut signals);
            survivability_signals::inspect_survivability_signals(rel_path, &ast, &mut signals);
            match_cqs_signals::inspect_file_match_and_err_signals(
                rel_path,
                &ast,
                &result_table,
                &mut signals,
            );
            expr_signals::inspect_file_expr_signals(
                rel_path,
                &ast,
                &ret_table,
                scip_lookup,
                &mut signals,
                &mut extra_skipped,
            );
        }
    }

    (
        cohesion_stream.finish(),
        restricted_mods,
        signals,
        extra_skipped,
    )
}
