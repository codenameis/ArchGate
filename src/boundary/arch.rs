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
    super::feat_dag::check_feature_sliced_deps(
        input.root,
        input.metadata,
        input.scope_files,
        &mut diagnostics,
    );
    diagnostics.extend(check_crate_cycles(input.metadata));

    let mut module_edges = Vec::new();
    for (rel_path, analyzed) in &input.graph.files {
        let in_scope = input.scope_files.is_none_or(|d| d.contains(rel_path));
        let finfo = file_map.get(rel_path);
        let pkg = finfo.and_then(|f| pkgs.get(f.pkg_idx));
        let src_zone = finfo
            .zip(pkg)
            .and_then(|(f, p)| resolve_zone(input.policy, &p.name, &f.top_component));
        if in_scope {
            check_file_hygiene(rel_path, analyzed, src_zone, input.policy, &mut diagnostics);
        }
        let (Some(finfo), Some(pkg)) = (finfo, pkg) else {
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
    super::api_boundary::check_pub_api_leaks(
        &super::api_boundary::ApiLeakInput {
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

pub(super) fn is_hollow_submodule(rel_path: &str) -> bool {
    !matches!(
        std::path::Path::new(rel_path)
            .file_name()
            .and_then(|n| n.to_str()),
        Some("lib.rs" | "main.rs" | "build.rs")
    )
}

struct ArchDiag<'a> {
    rule_id: &'a str,
    rel_path: &'a str,
    line: usize,
    subkind: &'a str,
    message: String,
}

fn push_diag(spec: ArchDiag<'_>, diagnostics: &mut Vec<Diagnostic>) {
    diagnostics.push(Diagnostic {
        rule_id: spec.rule_id.to_owned(),
        severity: Severity::Error,
        file: spec.rel_path.to_owned(),
        line: spec.line,
        message: spec.message,
        baseline_key: Some(policy::boundary_key(
            spec.rule_id,
            spec.subkind,
            spec.rel_path,
        )),
    });
}

fn push_arch_diag(
    rel_path: &str,
    line: usize,
    subkind: &str,
    message: String,
    diagnostics: &mut Vec<Diagnostic>,
) {
    push_diag(
        ArchDiag {
            rule_id: "ARCH-001",
            rel_path,
            line,
            subkind,
            message,
        },
        diagnostics,
    );
}

fn check_file_hygiene(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    src_zone: Option<&ZoneConfig>,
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
    if analyzed.role == FileRole::Prod {
        if is_hollow_submodule(rel_path)
            && analyzed.summary.content_kind == crate::graph::FileContentKind::EmptyOrTestOnly
        {
            push_arch_diag(
                rel_path,
                1,
                "hollow_module",
                format!(
                    "empty/hollow module `{rel_path}` contains zero production items; delete the file and remove its parent `mod` declaration"
                ),
                diagnostics,
            );
        }
        if analyzed.summary.has_path_mod {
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
        if let Some(z) = src_zone {
            if policy.is_zone_sans_io(&z.name) {
                for hit in &analyzed.summary.sans_io_calls {
                    push_arch_diag(
                        rel_path,
                        hit.line,
                        &format!("sans_io:{}", hit.target),
                        format!(
                            "sans_io zone `{}` forbids OS I/O or ambient global `{}`",
                            z.name, hit.target
                        ),
                        diagnostics,
                    );
                }
            }
            if z.profile == ZoneProfile::DomainModel {
                check_domain_model_pub_fields(rel_path, analyzed, diagnostics);
            }
        }
    }
    check_use_globs_and_ironclad(rel_path, analyzed, policy, diagnostics);
}

fn check_domain_model_pub_fields(
    rel_path: &str,
    analyzed: &AnalyzedFile,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for f in &analyzed.summary.pub_struct_pub_fields {
        push_diag(
            ArchDiag {
                rule_id: "DDD-001",
                rel_path,
                line: f.line,
                subkind: &format!("pub_field:{}.{}", f.struct_name, f.field_name),
                message: format!(
                    "domain_model pub struct `{}` exposes pub field `{}`",
                    f.struct_name, f.field_name
                ),
            },
            diagnostics,
        );
    }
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
    let sum = &analyzed.summary;
    for v in &sum.rule_violations {
        let allow = sum.is_standalone_allowed_unsafe_expect(policy.policy_mode, v)
            || (v.subkind == "cheat_unreachable" && analyzed.role != FileRole::Prod);
        if v.rule_id.starts_with("IRONCLAD-") && !allow {
            let sub = if v.subkind.is_empty() {
                &v.rule_id
            } else {
                &v.subkind
            };
            push_arch_diag(rel_path, v.line, sub, v.message.clone(), diagnostics);
        }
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

    let mut reported = BTreeSet::new();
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
                && reported.insert((line, target_comp.to_owned()))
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
        if ctx.in_scope && reported.insert((line, edge.root_segment.clone())) {
            check_external_use_edge(ctx, edge.root_segment.as_str(), line);
        }
    }
}

fn check_external_use_edge(ctx: &mut UseCheckCtx<'_>, root: &str, line: usize) {
    let Some(sz) = ctx.src_zone else { return };
    let root_dashed = root.replace('_', "-");
    if sz
        .forbid_crates
        .iter()
        .any(|c| c == root || c == &root_dashed)
    {
        push_arch_diag(
            ctx.rel_path,
            line,
            &format!("forbid_crate:{root}"),
            format!("zone `{}` forbids crate `{root}`", sz.name),
            ctx.diagnostics,
        );
        return;
    }
    if let Some(other_pkg) = ctx.all_pkgs.iter().find(|p| p.crate_ident == root)
        && other_pkg.name != ctx.pkg.name
        && let Some(dz) = resolve_zone(ctx.policy, &other_pkg.name, "lib")
    {
        let loc = ZoneTransitionLoc {
            file: ctx.rel_path,
            line,
            src_comp: &ctx.pkg.name,
            dst_comp: &other_pkg.name,
        };
        check_zone_transition(&loc, sz, dz, ctx.diagnostics);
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
            push_arch_diag(
                loc.file,
                loc.line,
                &format!("intra_zone:{}->{}", loc.src_comp, loc.dst_comp),
                format!(
                    "intra-zone dependency `{} -> {}` forbidden in `{}` (`allow_intra_zone = false`)",
                    loc.src_comp, loc.dst_comp, src_zone.name
                ),
                diagnostics,
            );
        }
        return;
    }
    if !src_zone.allow_depends_on.contains(&dst_zone.name) {
        push_arch_diag(
            loc.file,
            loc.line,
            &format!("zone_dep:{}->{}", loc.src_comp, loc.dst_comp),
            format!(
                "zone `{}` (`{}`) cannot depend on zone `{}` (`{}`)",
                src_zone.name, loc.src_comp, dst_zone.name, loc.dst_comp
            ),
            diagnostics,
        );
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
                push_arch_diag(
                    &file,
                    1,
                    &format!("forbid_crate:{}", dep.name),
                    format!("zone `{}` forbids dependency `{}`", src_zone.name, dep.name),
                    diagnostics,
                );
            }
            if let Some(target_pkg) = dep_index.resolve(dep)
                && let Some(dst_zone) = resolve_zone(policy, &target_pkg.name, &target_pkg.name)
            {
                let loc = ZoneTransitionLoc {
                    file: &file,
                    line: 1,
                    src_comp: pkg_name,
                    dst_comp: &target_pkg.name,
                };
                check_zone_transition(&loc, src_zone, dst_zone, diagnostics);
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

    fn test_zone(name: &str, profile: ZoneProfile, allow: &[&str]) -> ZoneConfig {
        ZoneConfig {
            name: name.to_owned(),
            profile,
            modules: vec![name.to_owned()],
            crates: Vec::new(),
            allow_depends_on: allow.iter().map(|s| (*s).to_owned()).collect(),
            forbid_crates: Vec::new(),
            allow_intra_zone: true,
            allow_unsafe: false,
        }
    }

    #[test]
    fn inline_full_path_in_pattern_triggers_zone_violation_once() {
        use super::{ArchCheckInput, check_arch_and_ddd};
        use crate::graph::{AnalyzedFile, WorkspaceGraph, parse_local_ast_summary};
        use crate::policy::{BoundariesPolicy, FileRole};
        use std::collections::BTreeMap;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"inl\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        let domain_src = "pub fn check_state(val: i32) -> bool {\n    let _ = val;\n    if let crate::infra::State::Ready = crate::infra::current() { return true; }\n    false\n}\npub fn match_pat<T>(v: T) -> bool {\n    if let crate::infra::Payload { .. } = v { return true; }\n    false\n}\n#[cfg(test)]\nmod tests { #[test] fn t() { let _ = crate::infra::current(); } }\n";
        let sources = [
            ("src/lib.rs", "pub mod domain;\npub mod infra;\n"),
            ("src/domain.rs", domain_src),
            (
                "src/infra.rs",
                "pub enum State { Ready }\npub struct Payload { pub n: i32 }\npub fn current() -> State { State::Ready }\n",
            ),
        ];
        let files: BTreeMap<_, _> = sources
            .into_iter()
            .map(|(rel, src)| {
                std::fs::write(tmp.path().join(rel), src).unwrap();
                let af = AnalyzedFile {
                    rel_path: rel.to_owned(),
                    sha256: String::new(),
                    role: FileRole::Prod,
                    summary: parse_local_ast_summary(src).unwrap(),
                };
                (rel.to_owned(), af)
            })
            .collect();
        let graph = WorkspaceGraph {
            files,
            cache_hits: 0,
            cache_misses: 0,
        };
        let metadata = cargo_metadata::MetadataCommand::new()
            .manifest_path(tmp.path().join("Cargo.toml"))
            .no_deps()
            .exec()
            .unwrap();
        let policy = BoundariesPolicy {
            policy_mode: crate::policy::PolicyMode::default(),
            allow_prelude_glob: true,
            allow_mod_rs: false,
            receipt_extra_globs: Vec::new(),
            zones: vec![
                test_zone("domain", ZoneProfile::DomainModel, &[]),
                test_zone("infra", ZoneProfile::Application, &["domain"]),
            ],
            decisions: Vec::new(),
            waivers: Vec::new(),
            zone_governance: BTreeMap::new(),
        };
        let diags = check_arch_and_ddd(&ArchCheckInput {
            root: tmp.path(),
            metadata: &metadata,
            policy: &policy,
            graph: &graph,
            scope_files: None,
        });
        let hits: Vec<_> = diags
            .iter()
            .filter(|d| {
                d.rule_id == "ARCH-001" && d.message.contains("cannot depend on zone `infra`")
            })
            .collect();
        assert_eq!(hits.len(), 2, "{diags:?}");
    }
}
