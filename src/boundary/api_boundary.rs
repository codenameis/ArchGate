use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::graph::{BoundaryWrapperKind, PubApiTypeRef, WorkspaceGraph};
use crate::policy::{self, BoundariesPolicy, Diagnostic, FileRole, Severity, ZoneConfig};

use super::layout::{FileNodeInfo, PkgInfo, resolve_same_crate_mod, resolve_zone};

pub(super) struct ApiLeakInput<'a> {
    pub(super) policy: &'a BoundariesPolicy,
    pub(super) graph: &'a WorkspaceGraph,
    pub(super) pkgs: &'a [PkgInfo],
    pub(super) file_map: &'a BTreeMap<String, FileNodeInfo>,
    pub(super) scope_files: Option<&'a BTreeSet<String>>,
}

pub(crate) struct ArchWarningInput<'a> {
    pub root: &'a Path,
    pub policy: &'a BoundariesPolicy,
    pub graph: &'a WorkspaceGraph,
    pub scope_files: Option<&'a BTreeSet<String>>,
    pub dirty_files: Option<&'a BTreeSet<String>>,
}

#[derive(Debug, Default)]
pub(crate) struct ArchWarningReport {
    pub warnings: Vec<Diagnostic>,
    pub expired_waivers: Vec<Diagnostic>,
}

pub(super) fn check_pub_api_leaks(input: &ApiLeakInput<'_>, diagnostics: &mut Vec<Diagnostic>) {
    let mut emitted = BTreeSet::new();
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if !input.scope_files.is_none_or(|s| s.contains(rel_path)) {
            continue;
        }
        let Some(finfo) = input.file_map.get(rel_path) else {
            continue;
        };
        let Some(pkg) = input.pkgs.get(finfo.pkg_idx) else {
            continue;
        };
        let Some(src_zone) = resolve_zone(input.policy, &pkg.name, &finfo.top_component) else {
            continue;
        };
        let direct_mods: BTreeSet<&str> = analyzed
            .summary
            .mod_decls
            .iter()
            .filter(|d| !d.is_cfg_test)
            .map(|d| d.name.as_str())
            .collect();
        let file_ctx = FileLeakCtx {
            rel_path,
            finfo,
            pkg,
            all_pkgs: input.pkgs,
            src_zone,
            policy: input.policy,
            direct_mods: &direct_mods,
        };
        for tref in &analyzed.summary.pub_api_type_refs {
            inspect_type_leak(&file_ctx, tref, &mut emitted, diagnostics);
        }
    }
}

struct FileLeakCtx<'a> {
    rel_path: &'a str,
    finfo: &'a FileNodeInfo,
    pkg: &'a PkgInfo,
    all_pkgs: &'a [PkgInfo],
    src_zone: &'a ZoneConfig,
    policy: &'a BoundariesPolicy,
    direct_mods: &'a BTreeSet<&'a str>,
}

fn inspect_type_leak(
    ctx: &FileLeakCtx<'_>,
    tref: &PubApiTypeRef,
    emitted: &mut BTreeSet<(String, usize, String, String)>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    // [Domain Why]: Module-scoped `use` aliases are resolved once inside `boundary_facts`
    // so parent bindings cannot bleed into inline `pub mod` child scopes.
    let resolved = tref.type_segments.as_slice();
    if resolved.len() < 2 {
        return;
    }
    let Some(root) = resolved.first() else {
        return;
    };
    if matches!(root.as_str(), "std" | "core" | "alloc" | "Self") {
        return;
    }
    let root_norm = root.replace('-', "_");
    if ctx
        .src_zone
        .forbid_crates
        .iter()
        .any(|c| c.replace('-', "_") == root_norm)
    {
        let sub = format!("forbid_type:{root}:{}", tref.item_name);
        push_leak_diag(
            ctx.rel_path,
            tref,
            &sub,
            format!(
                "{} exposes forbidden crate type `{}` (zone `{}` forbids `{root}`)",
                format_item_subject(tref),
                resolved.join("::"),
                ctx.src_zone.name
            ),
            emitted,
            diagnostics,
        );
        return;
    }
    check_zone_or_crate_type_leak(ctx, tref, resolved, &root_norm, emitted, diagnostics);
}

fn check_zone_or_crate_type_leak(
    ctx: &FileLeakCtx<'_>,
    tref: &PubApiTypeRef,
    resolved: &[String],
    root_norm: &str,
    emitted: &mut BTreeSet<(String, usize, String, String)>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if ctx.finfo.top_component != "lib"
        && let Some(target_mod) =
            resolve_same_crate_mod(ctx.finfo, ctx.pkg, ctx.direct_mods, resolved)
    {
        let target_comp = target_mod.split("::").next().unwrap_or(&target_mod);
        if let Some(dz) = resolve_zone(ctx.policy, &ctx.pkg.name, target_comp)
            && is_zone_leak(ctx.src_zone, dz, &ctx.finfo.top_component, target_comp)
        {
            let sub = format!("zone_type:{target_comp}:{}", tref.item_name);
            push_leak_diag(
                ctx.rel_path,
                tref,
                &sub,
                format!(
                    "{} exposes type `{}` from disallowed zone `{}` (`{target_comp}`)",
                    format_item_subject(tref),
                    resolved.join("::"),
                    dz.name
                ),
                emitted,
                diagnostics,
            );
        }
        return;
    }
    if let Some(other_pkg) = ctx.all_pkgs.iter().find(|p| p.crate_ident == root_norm)
        && other_pkg.name != ctx.pkg.name
        && let Some(dz) = resolve_zone(ctx.policy, &other_pkg.name, "lib")
        && is_zone_leak(ctx.src_zone, dz, &ctx.pkg.name, &other_pkg.name)
    {
        let sub = format!("crate_type:{}:{}", other_pkg.name, tref.item_name);
        push_leak_diag(
            ctx.rel_path,
            tref,
            &sub,
            format!(
                "{} exposes type `{}` from disallowed crate zone `{}` (`{}`)",
                format_item_subject(tref),
                resolved.join("::"),
                dz.name,
                other_pkg.name
            ),
            emitted,
            diagnostics,
        );
    }
}

fn is_zone_leak(
    src_zone: &ZoneConfig,
    dst_zone: &ZoneConfig,
    src_comp: &str,
    dst_comp: &str,
) -> bool {
    if src_zone.name == dst_zone.name {
        !src_zone.allow_intra_zone && src_comp != dst_comp
    } else {
        !src_zone.allow_depends_on.contains(&dst_zone.name)
    }
}

fn format_item_subject(tref: &PubApiTypeRef) -> String {
    if tref.item_kind == "error_enum_variant" {
        format!("public error enum variant `{}`", tref.item_name)
    } else {
        format!("public API `{}` ({})", tref.item_name, tref.item_kind)
    }
}

fn push_leak_diag(
    rel_path: &str,
    tref: &PubApiTypeRef,
    subkind: &str,
    message: String,
    emitted: &mut BTreeSet<(String, usize, String, String)>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let key = (
        rel_path.to_owned(),
        tref.line.max(1),
        tref.item_name.clone(),
        subkind.to_owned(),
    );
    if !emitted.insert(key) {
        return;
    }
    diagnostics.push(Diagnostic {
        rule_id: "ARCH-LEAK-001".to_owned(),
        severity: Severity::Error,
        file: rel_path.to_owned(),
        line: tref.line.max(1),
        message,
        baseline_key: Some(policy::boundary_key("ARCH-LEAK-001", subkind, rel_path)),
    });
}

#[must_use]
pub(crate) fn collect_architecture_warnings(input: &ArchWarningInput<'_>) -> ArchWarningReport {
    let mut warnings = Vec::new();
    for (rel_path, analyzed) in &input.graph.files {
        if analyzed.role != FileRole::Prod {
            continue;
        }
        if !input.scope_files.is_none_or(|s| s.contains(rel_path)) {
            continue;
        }
        collect_file_arch_warnings(rel_path, &analyzed.summary, &mut warnings);
    }
    let check_deny = input.dirty_files.is_none_or(|s| {
        s.iter().any(|f| {
            matches!(
                f.as_str(),
                "deny.toml" | "boundaries.toml" | "rattle-gate.toml" | "Cargo.toml"
            ) || f.ends_with("/Cargo.toml")
        })
    });
    if check_deny {
        warnings.extend(super::deny_sync::check_deny_toml_sync(
            input.root,
            input.policy,
        ));
    }
    apply_arch_warn_waivers(input.policy, warnings)
}

fn collect_file_arch_warnings(
    rel_path: &str,
    summary: &crate::graph::LocalAstSummary,
    warnings: &mut Vec<Diagnostic>,
) {
    for pt in &summary.pub_pass_throughs {
        let label = match &pt.owner_type {
            Some(owner) => format!("{owner}::{}", pt.fn_name),
            None => pt.fn_name.clone(),
        };
        warnings.push(Diagnostic {
            rule_id: "ARCH-WARN-PASSTHROUGH".to_owned(),
            severity: Severity::Warning,
            file: rel_path.to_owned(),
            line: pt.line.max(1),
            message: format!(
                "shallow pass-through `pub fn {label}` forwards {} param(s) directly to `{}` without transformation",
                pt.param_count, pt.callee
            ),
            baseline_key: Some(policy::boundary_key(
                "ARCH-WARN-PASSTHROUGH",
                &label,
                rel_path,
            )),
        });
    }
    for wrapper in &summary.pub_boundary_wrappers {
        let (rule_id, reason) = match wrapper.kind {
            BoundaryWrapperKind::ArcMutex | BoundaryWrapperKind::ArcRwLock => (
                "ARCH-WARN-BOUNDARY-SYNC",
                "exposes shared lock wrapper at public boundary; prefer ownership split or message passing",
            ),
            BoundaryWrapperKind::BoxDynTrait => (
                "ARCH-WARN-BOUNDARY-DYN",
                "exposes heap trait object at public boundary; verify dynamic dispatch is required",
            ),
        };
        warnings.push(Diagnostic {
            rule_id: rule_id.to_owned(),
            severity: Severity::Warning,
            file: rel_path.to_owned(),
            line: wrapper.line.max(1),
            message: format!(
                "`{}` uses `{}` ({reason})",
                wrapper.item_name, wrapper.detail
            ),
            baseline_key: Some(policy::boundary_key(rule_id, &wrapper.item_name, rel_path)),
        });
    }
    for chain in &summary.pub_temporal_chains {
        warnings.push(Diagnostic {
            rule_id: "ARCH-WARN-TEMPORAL-CHAIN".to_owned(),
            severity: Severity::Warning,
            file: rel_path.to_owned(),
            line: chain.line.max(1),
            message: format!(
                "possible temporal decomposition on `{}` across public stages `{}` — consider merging into one deep operation or enforcing order with typestate",
                chain.carrier_type,
                chain.stage_fns.join(" -> ")
            ),
            baseline_key: Some(policy::boundary_key(
                "ARCH-WARN-TEMPORAL-CHAIN",
                &chain.carrier_type,
                rel_path,
            )),
        });
    }
    for facade in &summary.accessor_facades {
        warnings.push(Diagnostic {
            rule_id: "ARCH-WARN-ACCESSOR-FACADE".to_owned(),
            severity: Severity::Warning,
            file: rel_path.to_owned(),
            line: facade.line.max(1),
            message: format!(
                "struct `{}` exposes {}/{} trivial 1-line field accessor methods (possible RG-COH-003 facade bloat); prefer pub(super) fields for disjoint borrows or cohesive domain methods",
                facade.struct_name, facade.trivial_accessor_count, facade.total_inherent_methods
            ),
            baseline_key: Some(policy::boundary_key(
                "ARCH-WARN-ACCESSOR-FACADE",
                &facade.struct_name,
                rel_path,
            )),
        });
    }
    for query in &summary.mut_query_methods {
        let label = format!("{}::{}", query.owner_type, query.fn_name);
        warnings.push(Diagnostic {
            rule_id: "ARCH-WARN-CQS-MUT-QUERY".to_owned(),
            severity: Severity::Warning,
            file: rel_path.to_owned(),
            line: query.line.max(1),
            message: format!(
                "query method `{label}` requires `&mut self` without mutating state; prefer `&self`"
            ),
            baseline_key: Some(policy::boundary_key(
                "ARCH-WARN-CQS-MUT-QUERY",
                &label,
                rel_path,
            )),
        });
    }
}

fn apply_arch_warn_waivers(
    policy: &BoundariesPolicy,
    warnings: Vec<Diagnostic>,
) -> ArchWarningReport {
    let today = policy::today_ymd_utc();
    let warn_waivers: Vec<_> = policy
        .waivers
        .iter()
        .filter(|w| w.rule.starts_with("ARCH-WARN-") || w.rule.starts_with("ARCH-DENY-SYNC"))
        .cloned()
        .collect();
    let applied = policy::apply_policy_waivers(&warn_waivers, warnings, today);
    let mut report = ArchWarningReport::default();
    for diag in applied {
        if diag.severity == Severity::Error {
            report.expired_waivers.push(diag);
        } else {
            report.warnings.push(diag);
        }
    }
    // Also surface any expired non-warning waiver so it is never silently dropped.
    for waiver in &policy.waivers {
        if waiver.rule.starts_with("ARCH-WARN-")
            || waiver.rule.starts_with("ARCH-DENY-SYNC")
            || !policy::is_waiver_expired(waiver, today)
        {
            continue;
        }
        let exp = waiver.expires.as_deref().unwrap_or("unknown");
        report.expired_waivers.push(Diagnostic {
            rule_id: "WAIVER-EXPIRED".to_owned(),
            severity: Severity::Error,
            file: "boundaries.toml".to_owned(),
            line: 1,
            message: format!(
                "waiver `{}` for `{}` (`{}`) expired on {exp} (reason: {})",
                waiver.id, waiver.rule, waiver.scope, waiver.reason
            ),
            baseline_key: None,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::{
        ApiLeakInput, ArchWarningInput, check_pub_api_leaks, collect_architecture_warnings,
    };
    use crate::boundary::layout::{build_pkg_infos, map_files_to_packages};
    use crate::graph::{AnalyzedFile, WorkspaceGraph, parse_local_ast_summary};
    use crate::policy::{BoundariesPolicy, FileRole, WaiverConfig, ZoneConfig, ZoneProfile};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn sample_policy(waivers: Vec<WaiverConfig>) -> BoundariesPolicy {
        BoundariesPolicy {
            policy_mode: crate::policy::PolicyMode::default(),
            allow_prelude_glob: true,
            allow_mod_rs: false,
            receipt_extra_globs: Vec::new(),
            zones: vec![
                ZoneConfig {
                    name: "domain".to_owned(),
                    profile: ZoneProfile::DomainModel,
                    modules: vec!["domain".to_owned()],
                    crates: Vec::new(),
                    allow_depends_on: Vec::new(),
                    forbid_crates: vec!["sqlx".to_owned(), "bad-crate".to_owned()],
                    allow_intra_zone: true,
                    allow_unsafe: false,
                },
                ZoneConfig {
                    name: "infra".to_owned(),
                    profile: ZoneProfile::Application,
                    modules: vec!["infra".to_owned()],
                    crates: Vec::new(),
                    allow_depends_on: vec!["domain".to_owned()],
                    forbid_crates: Vec::new(),
                    allow_intra_zone: true,
                    allow_unsafe: false,
                },
            ],
            decisions: Vec::new(),
            waivers,
            zone_governance: BTreeMap::new(),
        }
    }

    fn make_graph(files: &[(&str, &str)]) -> WorkspaceGraph {
        let map = files
            .iter()
            .map(|(rel, src)| {
                (
                    (*rel).to_owned(),
                    AnalyzedFile {
                        rel_path: (*rel).to_owned(),
                        sha256: String::new(),
                        role: FileRole::Prod,
                        summary: parse_local_ast_summary(src).unwrap(),
                    },
                )
            })
            .collect();
        WorkspaceGraph {
            files: map,
            cache_hits: 0,
            cache_misses: 0,
        }
    }

    #[test]
    fn blocks_alias_and_module_import_leaks_without_poisoning_shadowed_names() {
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        let domain_src = r"
use sqlx as db;
use crate::infra::State as InfraState;
pub struct State;
pub enum OrderError { Db(db::Error), Invalid }
pub fn fetch(c: crate::infra::DbConn) -> Result<State, OrderError> { let _ = (c, InfraState::Ok); Err(OrderError::Invalid) }
pub fn bad_mod() -> bad_crate::Client { loop {} }
pub mod sub {
    use sqlx::Error;
    pub fn leak(e: Error) -> Error { e }
}
pub mod shadowed {
    pub struct InfraState;
    pub fn ok(s: InfraState) -> InfraState { s }
}
";
        let infra_src = "pub struct DbConn;\npub enum State { Ok }\n";
        let lib_src = "pub mod domain;\npub mod infra;\n";
        std::fs::write(tmp.path().join("src/lib.rs"), lib_src).unwrap();
        std::fs::write(tmp.path().join("src/domain.rs"), domain_src).unwrap();
        std::fs::write(tmp.path().join("src/infra.rs"), infra_src).unwrap();
        let metadata = cargo_metadata::MetadataCommand::new()
            .manifest_path(tmp.path().join("Cargo.toml"))
            .no_deps()
            .exec()
            .unwrap();
        let graph = make_graph(&[
            ("src/lib.rs", lib_src),
            ("src/domain.rs", domain_src),
            ("src/infra.rs", infra_src),
        ]);
        let mut pkgs = build_pkg_infos(tmp.path(), &metadata);
        let file_map = map_files_to_packages(&mut pkgs, &graph);
        let pol = sample_policy(Vec::new());
        let mut diags = Vec::new();
        check_pub_api_leaks(
            &ApiLeakInput {
                policy: &pol,
                graph: &graph,
                pkgs: &pkgs,
                file_map: &file_map,
                scope_files: None,
            },
            &mut diags,
        );
        assert_eq!(diags.len(), 4, "{diags:?}");
        assert!(diags.iter().any(|d| d.message.contains("sqlx::Error")));
        assert!(diags.iter().any(|d| d.message.contains("DbConn")));
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("bad_crate::Client"))
        );
        assert!(diags.iter().any(|d| d.message.contains("`leak`")));
        assert!(!diags.iter().any(|d| d.message.contains("`State`")));
        assert!(!diags.iter().any(|d| d.message.contains("`ok`")));
    }

    #[test]
    fn separates_warnings_active_waivers_and_expired_waiver_errors() {
        let tmp = TempDir::new().unwrap();
        let src = r"
use std::sync::{Arc, Mutex};
pub fn forward(x: i32) -> i32 { inner::forward(x) }
pub fn shared(s: Arc<Mutex<i32>>) -> Box<dyn Send> { let h = s; Box::new(h) }
";
        let graph = make_graph(&[("src/domain.rs", src)]);
        let rep = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(Vec::new()),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert_eq!(rep.warnings.len(), 3, "{rep:?}");
        assert_eq!(rep.expired_waivers, Vec::new());

        let exp_rep = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(vec![WaiverConfig {
                id: "w-old".to_owned(),
                rule: "ARCH-WARN-PASSTHROUGH".to_owned(),
                scope: "src/domain.rs".to_owned(),
                reason: "old facade".to_owned(),
                expires: Some("2020-01-01".to_owned()),
            }]),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert_eq!(exp_rep.expired_waivers.len(), 1, "{exp_rep:?}");
        assert_eq!(exp_rep.expired_waivers[0].rule_id, "WAIVER-EXPIRED");
        assert!(
            !exp_rep
                .warnings
                .iter()
                .any(|w| w.rule_id == "WAIVER-EXPIRED")
        );
    }

    #[test]
    fn emits_temporal_chain_warning_skips_typestate_and_honors_waiver() {
        let tmp = TempDir::new().unwrap();
        let src = r"
pub struct Tx;
pub fn init_tx() -> Tx { Tx }
pub fn validate_tx(tx: &mut Tx) -> bool { let _ = tx; true }
pub fn commit_tx(tx: Tx) { let _ = tx; }

pub struct DraftOrder;
pub struct ValidOrder;
pub fn init_order() -> DraftOrder { DraftOrder }
pub fn validate_order(o: DraftOrder) -> ValidOrder { let _ = o; ValidOrder }
pub fn commit_order(o: ValidOrder) { let _ = o; }
";
        let graph = make_graph(&[("src/domain.rs", src)]);
        let rep = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(Vec::new()),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert_eq!(rep.warnings.len(), 1, "{rep:?}");
        assert_eq!(rep.warnings[0].rule_id, "ARCH-WARN-TEMPORAL-CHAIN");
        assert!(rep.warnings[0].message.contains("`Tx`"));
        assert!(!rep.warnings[0].message.contains("DraftOrder"));

        let waived = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(vec![WaiverConfig {
                id: "w-tc".to_owned(),
                rule: "ARCH-WARN-TEMPORAL-CHAIN".to_owned(),
                scope: "src/domain.rs".to_owned(),
                reason: "staged wire protocol".to_owned(),
                expires: Some("2099-12-31".to_owned()),
            }]),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert!(waived.warnings.is_empty(), "{waived:?}");
        assert!(waived.expired_waivers.is_empty(), "{waived:?}");
    }

    #[test]
    fn emits_accessor_facade_and_cqs_mut_query_warnings_and_honors_waivers() {
        let tmp = TempDir::new().unwrap();
        let src = r"
pub struct Host { a: i32, b: i32, c: i32, d: i32, e: i32, f: i32 }
impl Host {
    pub(crate) fn a(&self) -> i32 { self.a }
    pub(crate) fn set_a(&mut self, v: i32) { self.a = v; }
    pub(crate) fn b(&self) -> i32 { self.b }
    pub(crate) fn set_b(&mut self, v: i32) { self.b = v; }
    pub(crate) fn c(&self) -> i32 { self.c }
    pub(crate) fn set_c(&mut self, v: i32) { self.c = v; }
    pub(crate) fn d(&self) -> i32 { self.d }
    pub(crate) fn set_d(&mut self, v: i32) { self.d = v; }
    pub(crate) fn e(&self) -> i32 { self.e }
    pub(crate) fn set_e(&mut self, v: i32) { self.e = v; }
    pub(crate) fn f(&self) -> i32 { self.f }
    pub(crate) fn set_f(&mut self, v: i32) { self.f = v; }
    pub(crate) fn has_active(&mut self) -> bool { self.a > 0 }
}
";
        let graph = make_graph(&[("src/host.rs", src)]);
        let rep = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(Vec::new()),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.rule_id == "ARCH-WARN-ACCESSOR-FACADE")
        );
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.rule_id == "ARCH-WARN-CQS-MUT-QUERY")
        );

        let waived = collect_architecture_warnings(&ArchWarningInput {
            root: tmp.path(),
            policy: &sample_policy(vec![
                WaiverConfig {
                    id: "w-fac".to_owned(),
                    rule: "ARCH-WARN-ACCESSOR-FACADE".to_owned(),
                    scope: "src/host.rs".to_owned(),
                    reason: "legacy FFI facade".to_owned(),
                    expires: Some("2099-12-31".to_owned()),
                },
                WaiverConfig {
                    id: "w-cqs".to_owned(),
                    rule: "ARCH-WARN-CQS-MUT-QUERY".to_owned(),
                    scope: "src/host.rs".to_owned(),
                    reason: "trait signature bound".to_owned(),
                    expires: Some("2099-12-31".to_owned()),
                },
            ]),
            graph: &graph,
            scope_files: None,
            dirty_files: None,
        });
        assert!(waived.warnings.is_empty(), "{waived:?}");
        assert!(waived.expired_waivers.is_empty(), "{waived:?}");
    }
}
