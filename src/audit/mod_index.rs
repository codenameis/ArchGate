use std::collections::BTreeMap;

use cargo_metadata::Metadata;

use crate::graph::{AnalyzedFile, ReturnTypeKind, WorkspaceGraph};
use crate::policy::{FileRole, normalize_rel_path};
use crate::workspace::{WorkspacePaths, strip_windows_verbatim_prefix, workspace_packages};

pub(super) type ModKey = (String, String);
type FnSigKey = (ModKey, Option<String>, String);

pub(super) enum ResolvedTarget {
    Item {
        mod_key: ModKey,
        item: String,
    },
    Assoc {
        mod_key: ModKey,
        owner: String,
        item: String,
    },
    Module,
}

pub(super) struct WorkspaceModIndex<'a> {
    pub(super) file_mod: BTreeMap<String, ModKey>,
    mod_files: BTreeMap<ModKey, &'a AnalyzedFile>,
    pkg_roots: BTreeMap<String, String>,
    reexports: BTreeMap<(ModKey, String), Vec<String>>,
    use_aliases: BTreeMap<(String, String), Vec<String>>,
}

struct ModQuery<'a> {
    pkg: &'a str,
    cur_mod: &'a str,
    segs: &'a [String],
    allow_relative: bool,
    depth: usize,
}

impl<'a> WorkspaceModIndex<'a> {
    pub(super) fn new(
        paths: &WorkspacePaths,
        graph: &'a WorkspaceGraph,
        metadata: &Metadata,
    ) -> Self {
        let pkgs: Vec<(String, String)> = workspace_packages(metadata)
            .into_iter()
            .filter_map(|pkg| {
                let dir = strip_windows_verbatim_prefix(
                    pkg.manifest_path.parent()?.as_std_path().to_path_buf(),
                );
                let rel = dir.strip_prefix(&paths.root).ok()?;
                Some((
                    normalize_rel_path(&rel.to_string_lossy()),
                    pkg.name.replace('-', "_"),
                ))
            })
            .collect();

        let mut idx = Self {
            file_mod: BTreeMap::new(),
            mod_files: BTreeMap::new(),
            pkg_roots: BTreeMap::new(),
            reexports: BTreeMap::new(),
            use_aliases: BTreeMap::new(),
        };
        for (rel_path, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Some((_, pkg)) = pkgs
                .iter()
                .filter(|(dir, _)| {
                    dir.is_empty()
                        || rel_path
                            .strip_prefix(dir.as_str())
                            .is_some_and(|r| r.starts_with('/'))
                })
                .max_by_key(|(dir, _)| dir.len())
            else {
                continue;
            };
            let Some(src_rel) = rel_path
                .split_once("/src/")
                .map(|(_, t)| t)
                .or_else(|| rel_path.strip_prefix("src/"))
            else {
                continue;
            };
            let trimmed = src_rel.strip_suffix(".rs").unwrap_or(src_rel);
            let mod_path = trimmed
                .strip_suffix("/mod")
                .unwrap_or(trimmed)
                .replace('/', "::");
            let mod_key = (pkg.clone(), mod_path.clone());
            idx.file_mod.insert(rel_path.clone(), mod_key.clone());
            idx.mod_files.insert(mod_key.clone(), analyzed);
            if mod_path == "lib" || (mod_path == "main" && !idx.pkg_roots.contains_key(pkg)) {
                idx.pkg_roots.insert(pkg.clone(), mod_path);
            }
            for re in &analyzed.summary.reexport_edges {
                idx.reexports
                    .insert((mod_key.clone(), re.alias.clone()), re.segments.clone());
            }
            for binding in &analyzed.summary.local_use_bindings {
                idx.use_aliases.insert(
                    (rel_path.clone(), binding.alias.clone()),
                    binding.segments.clone(),
                );
            }
        }
        idx
    }

    pub(super) fn resolve_path(
        &self,
        from_file: &str,
        segs: &[String],
        use_local_aliases: bool,
    ) -> Option<ResolvedTarget> {
        let (pkg, cur_mod) = self.file_mod.get(from_file)?;
        if use_local_aliases && segs.len() == 1 {
            let leaf = segs.first()?;
            if let Some(imp) = self.use_aliases.get(&(from_file.to_owned(), leaf.clone())) {
                return self.resolve_from_mod(&ModQuery {
                    pkg,
                    cur_mod,
                    segs: imp,
                    allow_relative: true,
                    depth: 0,
                });
            }
            return Some(ResolvedTarget::Item {
                mod_key: (pkg.clone(), cur_mod.clone()),
                item: leaf.clone(),
            });
        }
        if use_local_aliases
            && let Some(first) = segs.first()
            && let Some(imp) = self.use_aliases.get(&(from_file.to_owned(), first.clone()))
        {
            let mut combined = imp.clone();
            combined.extend(segs.get(1..).unwrap_or(&[]).iter().cloned());
            if let Some(res) = self.resolve_from_mod(&ModQuery {
                pkg,
                cur_mod,
                segs: &combined,
                allow_relative: false,
                depth: 0,
            }) {
                return Some(res);
            }
        }
        self.resolve_from_mod(&ModQuery {
            pkg,
            cur_mod,
            segs,
            allow_relative: use_local_aliases,
            depth: 0,
        })
    }

    fn resolve_root<'s>(
        &self,
        pkg: &str,
        cur_mod: &str,
        segs: &'s [String],
        allow_relative: bool,
    ) -> Option<(String, String, &'s [String])> {
        let first = segs.first()?.as_str();
        let rest = segs.get(1..).unwrap_or(&[]);
        match first {
            "crate" => Some((pkg.to_owned(), self.root_of(pkg), rest)),
            "self" => Some((pkg.to_owned(), cur_mod.to_owned(), rest)),
            "super" => {
                let sup = segs.iter().take_while(|s| s.as_str() == "super").count();
                Some((
                    pkg.to_owned(),
                    self.pop_super(pkg, cur_mod, sup),
                    segs.get(sup..).unwrap_or(&[]),
                ))
            }
            other if self.pkg_roots.contains_key(other) => {
                Some((other.to_owned(), self.root_of(other), rest))
            }
            _ if allow_relative => Some((pkg.to_owned(), cur_mod.to_owned(), segs)),
            _ => None,
        }
    }

    fn resolve_from_mod(&self, q: &ModQuery<'_>) -> Option<ResolvedTarget> {
        let ModQuery {
            pkg,
            cur_mod,
            segs,
            allow_relative,
            depth,
        } = *q;
        if depth > 4 || segs.is_empty() {
            return None;
        }
        let (target_pkg, mut target_mod, rest) =
            self.resolve_root(pkg, cur_mod, segs, allow_relative)?;
        if rest.is_empty() {
            return Some(ResolvedTarget::Module);
        }
        let mut idx = 0_usize;
        while idx + 1 < rest.len() {
            let seg = rest.get(idx)?;
            if let Some(re) = self
                .reexports
                .get(&((target_pkg.clone(), target_mod.clone()), seg.clone()))
            {
                let mut combined = re.clone();
                combined.extend(rest.get(idx + 1..).unwrap_or(&[]).iter().cloned());
                return self.resolve_from_mod(&ModQuery {
                    pkg: &target_pkg,
                    cur_mod: &target_mod,
                    segs: &combined,
                    allow_relative: true,
                    depth: depth + 1,
                });
            }
            let next_mod = child_mod_path(&target_mod, seg);
            if self
                .mod_files
                .contains_key(&(target_pkg.clone(), next_mod.clone()))
            {
                target_mod = next_mod;
                idx += 1;
                continue;
            }
            if idx + 2 == rest.len()
                && let Some(item) = rest.get(idx + 1)
            {
                return Some(ResolvedTarget::Assoc {
                    mod_key: (target_pkg, target_mod),
                    owner: seg.clone(),
                    item: item.clone(),
                });
            }
            return None;
        }
        let leaf = rest.get(idx)?;
        if let Some(re) = self
            .reexports
            .get(&((target_pkg.clone(), target_mod.clone()), leaf.clone()))
        {
            return self.resolve_from_mod(&ModQuery {
                pkg: &target_pkg,
                cur_mod: &target_mod,
                segs: re,
                allow_relative: true,
                depth: depth + 1,
            });
        }
        let sub_key = (target_pkg.clone(), child_mod_path(&target_mod, leaf));
        if self.mod_files.contains_key(&sub_key) {
            return Some(ResolvedTarget::Module);
        }
        Some(ResolvedTarget::Item {
            mod_key: (target_pkg, target_mod),
            item: leaf.clone(),
        })
    }

    fn root_of(&self, pkg: &str) -> String {
        self.pkg_roots
            .get(pkg)
            .cloned()
            .unwrap_or_else(|| "lib".to_owned())
    }

    fn pop_super(&self, pkg: &str, cur_mod: &str, sup: usize) -> String {
        let mut parts: Vec<&str> = if cur_mod == "lib" || cur_mod == "main" {
            Vec::new()
        } else {
            cur_mod.split("::").collect()
        };
        for _ in 0..sup {
            let _ = parts.pop();
        }
        if parts.is_empty() {
            self.root_of(pkg)
        } else {
            parts.join("::")
        }
    }

    pub(super) fn classify_internal_is_trait(
        &self,
        from_file: &str,
        segs: &[String],
    ) -> Option<bool> {
        match self.resolve_path(from_file, segs, false)? {
            ResolvedTarget::Module => Some(false),
            ResolvedTarget::Assoc { .. } => None,
            ResolvedTarget::Item { mod_key, item } => self
                .mod_files
                .get(&mod_key)?
                .summary
                .prod_item_kinds
                .iter()
                .find(|k| k.name == item)
                .map(|k| k.is_trait),
        }
    }
}

pub(super) struct WorkspaceReturnTable<'a> {
    mod_idx: &'a WorkspaceModIndex<'a>,
    fn_returns: BTreeMap<FnSigKey, ReturnTypeKind>,
}

impl<'a> WorkspaceReturnTable<'a> {
    pub(super) fn new(graph: &WorkspaceGraph, mod_idx: &'a WorkspaceModIndex<'a>) -> Self {
        let mut fn_returns = BTreeMap::new();
        for (rel_path, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Some(mod_key) = mod_idx.file_mod.get(rel_path).cloned() else {
                continue;
            };
            for f in &analyzed.summary.prod_fns {
                fn_returns.insert(
                    (mod_key.clone(), f.owner_type.clone(), f.name.clone()),
                    f.return_kind,
                );
            }
        }
        Self {
            mod_idx,
            fn_returns,
        }
    }

    pub(super) fn resolve_call(&self, from_file: &str, segs: &[String]) -> Option<ReturnTypeKind> {
        match self.mod_idx.resolve_path(from_file, segs, true)? {
            ResolvedTarget::Item { mod_key, item } => {
                self.fn_returns.get(&(mod_key, None, item)).copied()
            }
            ResolvedTarget::Assoc {
                mod_key,
                owner,
                item,
            } => self.fn_returns.get(&(mod_key, Some(owner), item)).copied(),
            ResolvedTarget::Module => None,
        }
    }
}

fn child_mod_path(cur: &str, child: &str) -> String {
    if cur == "lib" || cur == "main" {
        child.to_owned()
    } else {
        format!("{cur}::{child}")
    }
}
