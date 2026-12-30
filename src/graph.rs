mod boundary_facts;
mod char_boundary_flow;
mod evasion_facts;
mod extract;
mod fn_facts;
mod fn_mutation;
mod lexer_facts;
mod module_facts;
mod normalize;
pub mod rattle_rules;
pub mod rules;
mod shattering;
pub mod slice_facts;
mod summary;
mod test_assertions;
mod test_checks;
mod test_evasion;
mod unsafe_facts;
mod v04_facts;
mod walk;

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use cargo_metadata::{Metadata, Package, TargetKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::spanned::Spanned;
use syn::{Attribute, File, Item};
use thiserror::Error;
use walkdir::WalkDir;

use crate::policy::{FileRole, NetworkMode};
use crate::workspace::{
    self, WorkspaceError, WorkspacePaths, encode_hex, load_workspace_metadata,
    path_to_slash_string, strip_windows_verbatim_prefix, workspace_packages,
};

pub use extract::parse_local_ast_summary;
pub use summary::{
    AccessorFacadeFact, BoundaryWrapperKind, CharBoundaryFnFact, DeadSilencerFact, DirectCallFact,
    FileContentKind, FnEffectsFact, FnMutProfile, FnSpan, FsWriteCallFact, HelperShatteringMetric,
    LocalAstSummary, ModDecl, MutQueryFact, MutationEventFact, ProdFnFact, ProdItemKindFact,
    PubApiTypeRef, PubBoundaryWrapperFact, PubPassThroughFact, PubStructField,
    PubTemporalChainFact, ReexportEntry, RestrictedPubSymbol, ReturnTypeKind, RuleViolation,
    SansIoFact, SelfReceiverKind, StructuralExpectFact, TestAstLockFact, TestOnlyImportFact,
    TupleSmuggleFact, TypeMutSummary, UnderscoreUseFact, UnsafeDocStatus, UnsafeSurfaceFact,
    UnsafeUsageFact, UnusedParamFact, UseEdge, UseGlobKind,
};

#[derive(Debug, Error)]
pub enum GraphError {
    #[error("graph I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Workspace(#[from] WorkspaceError),
    #[error("cargo metadata failed: {0}")]
    Metadata(#[from] cargo_metadata::Error),
    #[error("failed to parse Rust file {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: syn::Error,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedAstEntry {
    pub sha256: String,
    pub summary: LocalAstSummary,
}

pub const AST_CACHE_SCHEMA_VERSION: u32 = 15;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstDiskCache {
    #[serde(default)]
    pub schema_version: u32,
    pub entries: BTreeMap<String, CachedAstEntry>,
}

impl Default for AstDiskCache {
    fn default() -> Self {
        Self {
            schema_version: AST_CACHE_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalyzedFile {
    pub rel_path: String,
    pub sha256: String,
    pub role: FileRole,
    pub summary: LocalAstSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WorkspaceGraph {
    pub files: BTreeMap<String, AnalyzedFile>,
    pub cache_hits: usize,
    pub cache_misses: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModuleOrigin {
    CrateRoot,
    Submodule,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TraversalContext {
    Prod,
    Test,
}

struct GraphWalkState {
    disk_cache: AstDiskCache,
    parsed_files: BTreeMap<String, (String, LocalAstSummary)>,
    reached_prod: BTreeSet<String>,
    reached_test: BTreeSet<String>,
    visited: BTreeSet<(String, bool)>,
    cache_hits: usize,
    cache_misses: usize,
}

pub fn analyze_workspace(paths: &WorkspacePaths) -> Result<WorkspaceGraph, GraphError> {
    let metadata = load_workspace_metadata(&paths.root, NetworkMode::Online)?;
    analyze_workspace_with_metadata(paths, &metadata)
}

pub(crate) fn analyze_workspace_with_metadata(
    paths: &WorkspacePaths,
    metadata: &Metadata,
) -> Result<WorkspaceGraph, GraphError> {
    let persist_cache = paths.should_write_ast_cache();
    let mut state = GraphWalkState {
        disk_cache: if persist_cache {
            load_ast_cache(&paths.ast_cache)?
        } else {
            AstDiskCache::default()
        },
        parsed_files: BTreeMap::new(),
        reached_prod: BTreeSet::new(),
        reached_test: BTreeSet::new(),
        visited: BTreeSet::new(),
        cache_hits: 0,
        cache_misses: 0,
    };

    let ws_pkgs = workspace_packages(metadata);

    traverse_workspace_targets(paths, &ws_pkgs, &mut state)?;
    let discovered = discover_package_rs_files(paths, &ws_pkgs)?;
    for rel in discovered {
        if !state.parsed_files.contains_key(&rel) {
            drop(load_or_parse_file(paths, &rel, &mut state)?);
        }
    }

    let files = assemble_analyzed_files(&state);
    if persist_cache {
        state.disk_cache.schema_version = AST_CACHE_SCHEMA_VERSION;
        state
            .disk_cache
            .entries
            .retain(|rel, _| state.parsed_files.contains_key(rel));
        workspace::write_json_atomic(&paths.ast_cache, &state.disk_cache)?;
    }
    Ok(WorkspaceGraph {
        files,
        cache_hits: state.cache_hits,
        cache_misses: state.cache_misses,
    })
}

fn traverse_workspace_targets(
    paths: &WorkspacePaths,
    ws_pkgs: &[&Package],
    state: &mut GraphWalkState,
) -> Result<(), GraphError> {
    for pkg in ws_pkgs {
        for target in &pkg.targets {
            let is_code_target = target.kind.iter().any(|k| {
                matches!(
                    k,
                    TargetKind::Lib
                        | TargetKind::ProcMacro
                        | TargetKind::CDyLib
                        | TargetKind::DyLib
                        | TargetKind::RLib
                        | TargetKind::StaticLib
                        | TargetKind::Bin
                        | TargetKind::Test
                )
            });
            if !is_code_target {
                continue;
            }
            let src_abs =
                strip_windows_verbatim_prefix(target.src_path.as_std_path().to_path_buf());
            if !src_abs.is_file() {
                continue;
            }
            let rel = paths.resolve_jailed_path(&src_abs)?;
            let ctx = if target.kind.iter().any(|k| matches!(k, TargetKind::Test)) {
                TraversalContext::Test
            } else {
                TraversalContext::Prod
            };
            traverse_module_file(paths, &rel, ModuleOrigin::CrateRoot, ctx, state)?;
        }
    }
    Ok(())
}

fn assemble_analyzed_files(state: &GraphWalkState) -> BTreeMap<String, AnalyzedFile> {
    let mut files = BTreeMap::new();
    for (rel_path, (sha256, summary)) in &state.parsed_files {
        let role = if state.reached_prod.contains(rel_path) {
            FileRole::Prod
        } else if state.reached_test.contains(rel_path) {
            FileRole::Test
        } else {
            FileRole::Unlinked
        };
        files.insert(
            rel_path.clone(),
            AnalyzedFile {
                rel_path: rel_path.clone(),
                sha256: sha256.clone(),
                role,
                summary: summary.clone(),
            },
        );
    }
    files
}

fn load_ast_cache(path: &Path) -> Result<AstDiskCache, GraphError> {
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            let Ok(cache) = serde_json::from_str::<AstDiskCache>(&raw) else {
                return Ok(AstDiskCache::default());
            };
            if cache.schema_version != AST_CACHE_SCHEMA_VERSION {
                return Ok(AstDiskCache::default());
            }
            Ok(cache)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(AstDiskCache::default()),
        Err(source) => Err(GraphError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn traverse_module_file(
    paths: &WorkspacePaths,
    rel_path: &str,
    origin: ModuleOrigin,
    ctx: TraversalContext,
    state: &mut GraphWalkState,
) -> Result<(), GraphError> {
    let in_test = ctx == TraversalContext::Test;
    if !state.visited.insert((rel_path.to_owned(), in_test)) {
        return Ok(());
    }
    if in_test {
        state.reached_test.insert(rel_path.to_owned());
    } else {
        state.reached_prod.insert(rel_path.to_owned());
    }

    let summary = load_or_parse_file(paths, rel_path, state)?;
    let abs_file = paths.root.join(rel_path);
    let parent_dir = abs_file.parent().unwrap_or(&paths.root);
    let file_name = abs_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let search_dir = if origin == ModuleOrigin::CrateRoot || file_name == "mod.rs" {
        parent_dir.to_path_buf()
    } else {
        let stem = abs_file
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        parent_dir.join(stem)
    };

    for decl in &summary.mod_decls {
        traverse_mod_decl(
            paths,
            &ModWalkDirs {
                default_search_dir: &search_dir,
                path_attr_base_dir: parent_dir,
            },
            decl,
            ctx,
            state,
        )?;
    }
    Ok(())
}

struct ModWalkDirs<'a> {
    default_search_dir: &'a Path,
    path_attr_base_dir: &'a Path,
}

fn traverse_mod_decl(
    paths: &WorkspacePaths,
    dirs: &ModWalkDirs<'_>,
    decl: &ModDecl,
    parent_ctx: TraversalContext,
    state: &mut GraphWalkState,
) -> Result<(), GraphError> {
    let child_ctx = if parent_ctx == TraversalContext::Test || decl.is_cfg_test {
        TraversalContext::Test
    } else {
        TraversalContext::Prod
    };
    if decl.is_inline {
        let child_dir = decl.path_attr.as_ref().map_or_else(
            || dirs.default_search_dir.join(&decl.name),
            |p| dirs.path_attr_base_dir.join(p),
        );
        let child_dirs = ModWalkDirs {
            default_search_dir: &child_dir,
            path_attr_base_dir: &child_dir,
        };
        for child in &decl.children {
            traverse_mod_decl(paths, &child_dirs, child, child_ctx, state)?;
        }
        return Ok(());
    }

    let candidate =
        resolve_external_mod_file(dirs.default_search_dir, dirs.path_attr_base_dir, decl);
    let Some(abs_child) = candidate else {
        return Ok(());
    };
    let Ok(child_rel) = paths.resolve_jailed_path(&abs_child) else {
        return Ok(());
    };
    traverse_module_file(paths, &child_rel, ModuleOrigin::Submodule, child_ctx, state)
}

fn resolve_external_mod_file(
    default_search_dir: &Path,
    path_attr_base_dir: &Path,
    decl: &ModDecl,
) -> Option<PathBuf> {
    if let Some(path_attr) = &decl.path_attr {
        let explicit = path_attr_base_dir.join(path_attr);
        return explicit.is_file().then_some(explicit);
    }
    let flat = default_search_dir.join(format!("{}.rs", decl.name));
    if flat.is_file() {
        return Some(flat);
    }
    let mod_rs = default_search_dir.join(&decl.name).join("mod.rs");
    mod_rs.is_file().then_some(mod_rs)
}

fn load_or_parse_file(
    paths: &WorkspacePaths,
    rel_path: &str,
    state: &mut GraphWalkState,
) -> Result<LocalAstSummary, GraphError> {
    if let Some((_, existing)) = state.parsed_files.get(rel_path) {
        return Ok(existing.clone());
    }

    let abs_path = paths.root.join(rel_path);
    let bytes = std::fs::read(&abs_path).map_err(|source| GraphError::Io {
        path: abs_path,
        source,
    })?;
    let sha256 = encode_hex(&Sha256::digest(&bytes));

    if let Some(cached) = state.disk_cache.entries.get(rel_path)
        && cached.sha256 == sha256
    {
        state.cache_hits += 1;
        state
            .parsed_files
            .insert(rel_path.to_owned(), (sha256, cached.summary.clone()));
        return Ok(cached.summary.clone());
    }

    state.cache_misses += 1;
    let src = String::from_utf8_lossy(&bytes);
    let summary = parse_local_ast_summary(&src).map_err(|source| GraphError::Parse {
        path: rel_path.to_owned(),
        source,
    })?;
    state.disk_cache.entries.insert(
        rel_path.to_owned(),
        CachedAstEntry {
            sha256: sha256.clone(),
            summary: summary.clone(),
        },
    );
    state
        .parsed_files
        .insert(rel_path.to_owned(), (sha256, summary.clone()));
    Ok(summary)
}

fn discover_package_rs_files(
    paths: &WorkspacePaths,
    ws_pkgs: &[&Package],
) -> Result<BTreeSet<String>, GraphError> {
    let mut found = BTreeSet::new();
    for pkg in ws_pkgs {
        let pkg_dir = strip_windows_verbatim_prefix(
            pkg.manifest_path
                .parent()
                .map_or_else(|| paths.root.clone(), |p| p.as_std_path().to_path_buf()),
        );
        for sub in ["src", "tests"] {
            let root_dir = pkg_dir.join(sub);
            if !root_dir.is_dir() {
                continue;
            }
            let walker = WalkDir::new(&root_dir).into_iter().filter_entry(|entry| {
                let name = entry.file_name();
                !(entry.file_type().is_dir()
                    && (name == "templates"
                        || name == "target"
                        || name == ".archgate"
                        || name == ".agents"
                        || name == ".git"))
            });
            for entry_res in walker {
                let entry = entry_res.map_err(|err| {
                    let p = err.path().unwrap_or(&root_dir).to_path_buf();
                    let source = err
                        .into_io_error()
                        .unwrap_or_else(|| std::io::Error::other("walkdir error"));
                    GraphError::Io { path: p, source }
                })?;
                if entry.file_type().is_file()
                    && entry.path().extension().is_some_and(|ext| ext == "rs")
                    && let Ok(rel) = entry.path().strip_prefix(&paths.root)
                {
                    found.insert(path_to_slash_string(rel)?);
                }
            }
        }
    }
    Ok(found)
}

pub(crate) fn compute_dual_loc(file: &File, src: &str) -> (usize, usize) {
    let total_lines = src.lines().count();
    if total_lines == 0 {
        return (0, 0);
    }
    if normalize::attrs_have_cfg_test(&file.attrs) {
        return (0, total_lines);
    }

    let mut spans = Vec::new();
    collect_cfg_test_spans(&file.items, total_lines, &mut spans);
    spans.sort_unstable();

    let mut excluded_lines = 0_usize;
    let mut cur: Option<(usize, usize)> = None;
    for (start, end) in spans {
        match cur {
            Some((cs, ce)) if start <= ce.saturating_add(1) => {
                cur = Some((cs, ce.max(end)));
            }
            Some((cs, ce)) => {
                excluded_lines += ce - cs + 1;
                cur = Some((start, end));
            }
            None => cur = Some((start, end)),
        }
    }
    if let Some((cs, ce)) = cur {
        excluded_lines += ce - cs + 1;
    }
    (total_lines.saturating_sub(excluded_lines), total_lines)
}

fn collect_cfg_test_spans(items: &[Item], total_lines: usize, spans: &mut Vec<(usize, usize)>) {
    for item in items {
        let attrs = walk::item_attrs(item).unwrap_or(&[]);
        if normalize::attrs_have_cfg_test(attrs) {
            push_span_with_attrs(item.span(), attrs, total_lines, spans);
            continue;
        }
        match item {
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_cfg_test_spans(inner, total_lines, spans);
                }
            }
            Item::Impl(imp) => {
                for ii in &imp.items {
                    let ii_attrs = walk::impl_item_attrs(ii).unwrap_or(&[]);
                    if normalize::attrs_have_cfg_test(ii_attrs) {
                        push_span_with_attrs(ii.span(), ii_attrs, total_lines, spans);
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    let ti_attrs = walk::trait_item_attrs(ti).unwrap_or(&[]);
                    if normalize::attrs_have_cfg_test(ti_attrs) {
                        push_span_with_attrs(ti.span(), ti_attrs, total_lines, spans);
                    }
                }
            }
            _ => {}
        }
    }
}

fn push_span_with_attrs(
    item_span: proc_macro2::Span,
    attrs: &[Attribute],
    total_lines: usize,
    spans: &mut Vec<(usize, usize)>,
) {
    let mut start = item_span.start().line;
    let mut end = item_span.end().line;
    for attr in attrs {
        start = start.min(attr.span().start().line);
        end = end.max(attr.span().end().line);
    }
    let clamped_start = start.max(1).min(total_lines);
    let clamped_end = end.max(clamped_start).min(total_lines);
    spans.push((clamped_start, clamped_end));
}

#[cfg(test)]
mod tests {
    #[test]
    fn ast_cache_invalidates_stale_schema_and_prunes_deleted_files() {
        use super::{AST_CACHE_SCHEMA_VERSION, AstDiskCache, analyze_workspace};
        use crate::workspace::WorkspacePaths;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname=\"cache_demo\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("src/lib.rs"),
            "pub mod keep;\npub mod gone;\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("src/keep.rs"), "pub fn k() -> i32 { 1 }\n").unwrap();
        std::fs::write(tmp.path().join("src/gone.rs"), "pub fn g() -> i32 { 2 }\n").unwrap();

        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let g1 = analyze_workspace(&paths).unwrap();
        assert_eq!(g1.files.len(), 3);

        let mut stale: AstDiskCache =
            serde_json::from_str(&std::fs::read_to_string(&paths.ast_cache).unwrap()).unwrap();
        assert_eq!(stale.schema_version, AST_CACHE_SCHEMA_VERSION);
        stale.schema_version = 1;
        std::fs::write(&paths.ast_cache, serde_json::to_vec(&stale).unwrap()).unwrap();

        let g2 = analyze_workspace(&paths).unwrap();
        assert_eq!(g2.cache_hits, 0);
        assert!(g2.cache_misses >= 3);

        std::fs::write(tmp.path().join("src/lib.rs"), "pub mod keep;\n").unwrap();
        std::fs::remove_file(tmp.path().join("src/gone.rs")).unwrap();
        let _g3 = analyze_workspace(&paths).unwrap();
        let saved: AstDiskCache =
            serde_json::from_str(&std::fs::read_to_string(&paths.ast_cache).unwrap()).unwrap();
        assert!(!saved.entries.contains_key("src/gone.rs"));
    }
}
