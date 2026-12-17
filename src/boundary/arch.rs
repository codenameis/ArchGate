use std::collections::BTreeSet;

use cargo_metadata::{DependencyKind, Metadata};

use crate::graph::{AnalyzedFile, UseGlobKind, WorkspaceGraph};
use crate::policy::{
    self, BoundariesPolicy, Diagnostic, FileRole, Severity, ZoneConfig, ZoneProfile,
};
use crate::workspace::WorkspaceDepIndex;

use super::cycles::{check_crate_cycles, find_scoped_module_sccs_by_pkg};
use super::layout::{
    FileNodeInfo, ModuleGraphEdge, PkgInfo, build_pkg_infos, collect_mod_edges, is_ancestor_mod,
    map_files_to_packages, resolve_same_crate_mod, resolve_zone,
};

pub(super) struct ArchCheckInput<'a> {
    pub(super) root: &'a std::path::Path,
    pub(super) metadata: &'a Metadata,
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
}

pub(super) fn check_arch_and_ddd(input: &ArchCheckInput<'_>) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut pkgs = build_pkg_infos(input.root, input.metadata);
    let file_map = map_files_to_packages(&mut pkgs, input.graph);

    check_workspace_crate_deps(input.metadata, input.policy, &mut diagnostics);
    diagnostics.extend(check_crate_cycles(input.metadata));

    let mut module_edges = Vec::new();
    for (rel_path, analyzed) in &input.graph.files {
        let in_scope = input
            .scope_files
            .is_none_or(|dirty| dirty.contains(rel_path));

        if in_scope {
            check_file_hygiene(rel_path, analyzed, input.policy, &mut diagnostics);
        }

        let Some(finfo) = file_map.get(rel_path) else {
            continue;
        };
        let Some(pkg) = pkgs.get(finfo.pkg_idx) else {
            continue;
        };

        if finfo.is_src_file {
            collect_mod_edges(
                finfo,
                &analyzed.summary.mod_decls,
                rel_path,
                &pkg.known_mods,
                &mut module_edges,
            );
        }

        let src_zone = resolve_zone(input.policy, &pkg.name, &finfo.top_component);
        if in_scope
            && analyzed.role == FileRole::Prod
            && src_zone.is_some_and(|z| z.profile == ZoneProfile::DomainModel)
        {
            check_domain_model_pub_fields(rel_path, analyzed, &mut diagnostics);
        }

        if analyzed.role == FileRole::Prod && finfo.is_src_file {
            let mut ctx = UseCheckCtx {
                rel_path,
                analyzed,
                finfo,
                pkg,
                all_pkgs: &pkgs,
                src_zone,
                policy: input.policy,
                in_scope,
                module_edges: &mut module_edges,
                diagnostics: &mut diagnostics,
            };
            inspect_file_use_edges(&mut ctx);
        }
    }

    diagnostics.extend(find_scoped_module_sccs_by_pkg(
        &module_edges,
        input.scope_files,
    ));
    super::unsafe_gate::check_unsafe_isolation(
        &super::unsafe_gate::UnsafeGateInput {
            root: input.root,
            policy: input.policy,
            graph: input.graph,
            pkgs: &pkgs,
            file_map: &file_map,
            scope_files: input.scope_files,
        },
        &mut diagnostics,
    );
    diagnostics
}

fn check_domain_model_pub_fields(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for pub_field in &analyzed.summary.pub_struct_pub_fields {
        diagnostics.push(Diagnostic {
            rule_id: "DDD-001".to_owned(),
            severity: Severity::Error,
            file: rel_path.to_owned(),
            line: pub_field.line,
            message: format!(
                "domain_model pub struct `{}` exposes pub field `{}`",
                pub_field.struct_name, pub_field.field_name
            ),
            baseline_key: Some(policy::boundary_key(
                "DDD-001",
                &format!(
                    "pub_field:{}.{}",
                    pub_field.struct_name, pub_field.field_name
                ),
                rel_path,
            )),
        });
    }
}

fn push_arch_diag(
    rel_path: &str,
    line: usize,
    subkind: &str,
    message: String,
    diagnostics: &mut Vec<Diagnostic>,
) {
    diagnostics.push(Diagnostic {
        rule_id: "ARCH-001".to_owned(),
        severity: Severity::Error,
        file: rel_path.to_owned(),
        line,
        message,
        baseline_key: Some(policy::boundary_key("ARCH-001", subkind, rel_path)),
    });
}

fn check_file_hygiene(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    policy: &BoundariesPolicy,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if policy::is_banned_filename_for_policy(rel_path, policy.allow_mod_rs) {
        push_arch_diag(
            rel_path,
            1,
            "banned_filename",
            format!("banned horizontal filename or mod.rs: `{rel_path}`"),
            diagnostics,
        );
    }
    if analyzed.role == FileRole::Unlinked {
        push_arch_diag(
            rel_path,
            1,
            "unlinked",
            format!("ghost unlinked Rust file `{rel_path}` is not reachable from any Cargo target"),
            diagnostics,
        );
    }
    if analyzed.role == FileRole::Prod && analyzed.summary.has_path_mod {
        let line = analyzed
            .summary
            .path_mod_lines
            .first()
            .copied()
            .unwrap_or(1);
        push_arch_diag(
            rel_path,
            line,
            "path_mod",
            "#[path = \"...\"] mod override in production code is forbidden".to_owned(),
            diagnostics,
        );
    }
    check_use_globs_and_ironclad(rel_path, analyzed, policy, diagnostics);
}

fn check_use_globs_and_ironclad(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    policy: &BoundariesPolicy,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if analyzed.role == FileRole::Prod {
        for edge in &analyzed.summary.use_edges {
            if edge.in_test_context {
                continue;
            }
            let forbidden_glob = match edge.glob_kind {
                UseGlobKind::None => false,
                UseGlobKind::Prelude => !policy.allow_prelude_glob,
                UseGlobKind::NonPrelude => true,
            };
            if forbidden_glob {
                let segs = edge.segments.join("::");
                push_arch_diag(
                    rel_path,
                    edge.line.max(1),
                    &format!("wildcard_glob:{segs}"),
                    format!("wildcard glob import `{segs}::*` in production code is forbidden"),
                    diagnostics,
                );
            }
        }
    }
    for v in &analyzed.summary.rule_violations {
        if !v.rule_id.starts_with("IRONCLAD-")
            || analyzed
                .summary
                .is_standalone_allowed_unsafe_expect(policy.policy_mode, v)
        {
            continue;
        }
        let sub = if v.subkind.is_empty() {
            &v.rule_id
        } else {
            &v.subkind
        };
        push_arch_diag(rel_path, v.line, sub, v.message.clone(), diagnostics);
    }
}

struct UseCheckCtx<'a> {
    rel_path: &'a str,
    analyzed: &'a AnalyzedFile,
    finfo: &'a FileNodeInfo,
    pkg: &'a PkgInfo,
    all_pkgs: &'a [PkgInfo],
    src_zone: Option<&'a ZoneConfig>,
    policy: &'a BoundariesPolicy,
    in_scope: bool,
    module_edges: &'a mut Vec<ModuleGraphEdge>,
    diagnostics: &'a mut Vec<Diagnostic>,
}

fn inspect_file_use_edges(ctx: &mut UseCheckCtx<'_>) {
    let direct_mods: BTreeSet<&str> = ctx
        .analyzed
        .summary
        .mod_decls
        .iter()
        .filter(|d| !d.is_cfg_test)
        .map(|d| d.name.as_str())
        .collect();

    for edge in &ctx.analyzed.summary.use_edges {
        if edge.in_test_context || edge.segments.is_empty() {
            continue;
        }
        let line = edge.line.max(1);
        if let Some(target_mod) =
            resolve_same_crate_mod(ctx.finfo, ctx.pkg, &direct_mods, &edge.segments)
        {
            if target_mod != ctx.finfo.mod_path
                && !is_ancestor_mod(&target_mod, &ctx.finfo.mod_path)
            {
                ctx.module_edges.push(ModuleGraphEdge {
                    pkg_idx: ctx.finfo.pkg_idx,
                    from_mod: ctx.finfo.mod_path.clone(),
                    to_mod: target_mod.clone(),
                    weight: 1,
                    from_file: ctx.rel_path.to_owned(),
                    line,
                });
            }
            if !ctx.in_scope || ctx.finfo.top_component == "lib" {
                continue;
            }
            let target_comp = target_mod.split("::").next().unwrap_or(&target_mod);
            if let Some(sz) = ctx.src_zone
                && let Some(dz) = resolve_zone(ctx.policy, &ctx.pkg.name, target_comp)
            {
                check_zone_transition(
                    &ZoneTransitionLoc {
                        file: ctx.rel_path,
                        line,
                        src_comp: &ctx.finfo.top_component,
                        dst_comp: target_comp,
                    },
                    sz,
                    dz,
                    ctx.diagnostics,
                );
            }
            continue;
        }

        if ctx.in_scope {
            check_external_use_edge(ctx, edge.root_segment.as_str(), line);
        }
    }
}

fn check_external_use_edge(ctx: &mut UseCheckCtx<'_>, root: &str, line: usize) {
    let Some(sz) = ctx.src_zone else {
        return;
    };
    let root_dashed = root.replace('_', "-");
    if sz
        .forbid_crates
        .iter()
        .any(|c| c == root || c == &root_dashed)
    {
        ctx.diagnostics.push(Diagnostic {
            rule_id: "ARCH-001".to_owned(),
            severity: Severity::Error,
            file: ctx.rel_path.to_owned(),
            line,
            message: format!("zone `{}` forbids crate `{root}`", sz.name),
            baseline_key: Some(policy::boundary_key(
                "ARCH-001",
                &format!("forbid_crate:{root}"),
                ctx.rel_path,
            )),
        });
        return;
    }
    if let Some(other_pkg) = ctx.all_pkgs.iter().find(|p| p.crate_ident == root)
        && other_pkg.name != ctx.pkg.name
        && let Some(dz) = resolve_zone(ctx.policy, &other_pkg.name, "lib")
    {
        check_zone_transition(
            &ZoneTransitionLoc {
                file: ctx.rel_path,
                line,
                src_comp: &ctx.pkg.name,
                dst_comp: &other_pkg.name,
            },
            sz,
            dz,
            ctx.diagnostics,
        );
    }
}

struct ZoneTransitionLoc<'a> {
    file: &'a str,
    line: usize,
    src_comp: &'a str,
    dst_comp: &'a str,
}

fn check_zone_transition(
    loc: &ZoneTransitionLoc<'_>,
    src_zone: &ZoneConfig,
    dst_zone: &ZoneConfig,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if src_zone.name == dst_zone.name {
        if !src_zone.allow_intra_zone && loc.src_comp != loc.dst_comp {
            diagnostics.push(Diagnostic {
                rule_id: "ARCH-001".to_owned(),
                severity: Severity::Error,
                file: loc.file.to_owned(),
                line: loc.line,
                message: format!(
                    "intra-zone dependency `{} -> {}` forbidden in `{}` (`allow_intra_zone = false`)",
                    loc.src_comp, loc.dst_comp, src_zone.name
                ),
                baseline_key: Some(policy::boundary_key(
                    "ARCH-001",
                    &format!("intra_zone:{}->{}", loc.src_comp, loc.dst_comp),
                    loc.file,
                )),
            });
        }
        return;
    }

    if !src_zone
        .allow_depends_on
        .iter()
        .any(|z| z == &dst_zone.name)
    {
        diagnostics.push(Diagnostic {
            rule_id: "ARCH-001".to_owned(),
            severity: Severity::Error,
            file: loc.file.to_owned(),
            line: loc.line,
            message: format!(
                "zone `{}` (`{}`) cannot depend on zone `{}` (`{}`)",
                src_zone.name, loc.src_comp, dst_zone.name, loc.dst_comp
            ),
            baseline_key: Some(policy::boundary_key(
                "ARCH-001",
                &format!("zone_dep:{}->{}", loc.src_comp, loc.dst_comp),
                loc.file,
            )),
        });
    }
}

fn check_workspace_crate_deps(
    metadata: &Metadata,
    policy: &BoundariesPolicy,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let dep_index = WorkspaceDepIndex::new(metadata);
    for &pkg in dep_index.packages() {
        let pkg_name = pkg.name.as_str();
        let Some(src_zone) = resolve_zone(policy, pkg_name, pkg_name) else {
            continue;
        };
        let file = format!("{pkg_name}/Cargo.toml");
        for dep in &pkg.dependencies {
            if matches!(dep.kind, DependencyKind::Development) {
                continue;
            }
            if src_zone.forbid_crates.iter().any(|f| f == &dep.name) {
                diagnostics.push(Diagnostic {
                    rule_id: "ARCH-001".to_owned(),
                    severity: Severity::Error,
                    file: file.clone(),
                    line: 1,
                    message: format!("zone `{}` forbids dependency `{}`", src_zone.name, dep.name),
                    baseline_key: Some(policy::boundary_key(
                        "ARCH-001",
                        &format!("forbid_crate:{}", dep.name),
                        &file,
                    )),
                });
            }
            if let Some(target_pkg) = dep_index.resolve(dep)
                && let Some(dst_zone) = resolve_zone(policy, &target_pkg.name, &target_pkg.name)
            {
                check_zone_transition(
                    &ZoneTransitionLoc {
                        file: &file,
                        line: 1,
                        src_comp: pkg_name,
                        dst_comp: &target_pkg.name,
                    },
                    src_zone,
                    dst_zone,
                    diagnostics,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ZoneTransitionLoc, check_zone_transition};
    use crate::policy::{ZoneConfig, ZoneProfile};

    #[test]
    fn zone_transition_respects_intra_zone_flag_and_allow_depends_on() {
        let l2 = ZoneConfig {
            name: "L2".to_owned(),
            profile: ZoneProfile::Application,
            modules: vec!["guard".to_owned(), "boundary".to_owned()],
            crates: Vec::new(),
            allow_depends_on: vec!["L0".to_owned()],
            forbid_crates: Vec::new(),
            allow_intra_zone: false,
            allow_unsafe: false,
        };
        let mut diags = Vec::new();
        check_zone_transition(
            &ZoneTransitionLoc {
                file: "src/guard.rs",
                line: 1,
                src_comp: "guard",
                dst_comp: "guard",
            },
            &l2,
            &l2,
            &mut diags,
        );
        assert_eq!(diags.len(), 0);

        check_zone_transition(
            &ZoneTransitionLoc {
                file: "src/guard.rs",
                line: 2,
                src_comp: "guard",
                dst_comp: "boundary",
            },
            &l2,
            &l2,
            &mut diags,
        );
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "ARCH-001");
    }
}
