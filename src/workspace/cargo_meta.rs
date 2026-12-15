#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceDepIndex<'a> {
    packages: Vec<&'a cargo_metadata::Package>,
    manifest_to_pkg: std::collections::BTreeMap<String, &'a cargo_metadata::Package>,
    by_name: std::collections::BTreeMap<&'a str, &'a cargo_metadata::Package>,
}

impl<'a> WorkspaceDepIndex<'a> {
    pub(crate) fn new(metadata: &'a cargo_metadata::Metadata) -> Self {
        let packages = workspace_packages(metadata);
        let mut manifest_to_pkg = std::collections::BTreeMap::new();
        let mut by_name = std::collections::BTreeMap::new();
        for &pkg in &packages {
            by_name.insert(pkg.name.as_str(), pkg);
            if let Some(dir) = pkg.manifest_path.parent() {
                let clean = super::strip_windows_verbatim_prefix(dir.as_std_path().to_path_buf());
                let key = crate::policy::normalize_rel_path(&clean.to_string_lossy());
                manifest_to_pkg.insert(key, pkg);
            }
        }
        Self {
            packages,
            manifest_to_pkg,
            by_name,
        }
    }

    pub(crate) fn packages(&self) -> &[&'a cargo_metadata::Package] {
        &self.packages
    }

    pub(crate) fn resolve(
        &self,
        dep: &cargo_metadata::Dependency,
    ) -> Option<&'a cargo_metadata::Package> {
        if let Some(path) = &dep.path {
            let clean = super::strip_windows_verbatim_prefix(path.as_std_path().to_path_buf());
            let key = crate::policy::normalize_rel_path(&clean.to_string_lossy());
            if let Some(&pkg) = self.manifest_to_pkg.get(&key) {
                return Some(pkg);
            }
        }
        if dep.source.is_none() {
            return self.by_name.get(dep.name.as_str()).copied();
        }
        None
    }
}

pub fn load_workspace_metadata(
    root: &std::path::Path,
    network: crate::policy::NetworkMode,
) -> Result<cargo_metadata::Metadata, cargo_metadata::Error> {
    let mut cmd = cargo_metadata::MetadataCommand::new();
    cmd.no_deps().current_dir(root);
    if network == crate::policy::NetworkMode::Offline {
        cmd.other_options(["--offline".to_owned()]);
    }
    cmd.exec()
}

#[must_use]
pub fn workspace_packages(metadata: &cargo_metadata::Metadata) -> Vec<&cargo_metadata::Package> {
    let ws_ids: std::collections::BTreeSet<&cargo_metadata::PackageId> =
        metadata.workspace_members.iter().collect();
    metadata
        .packages
        .iter()
        .filter(|pkg| ws_ids.contains(&pkg.id))
        .collect()
}

#[must_use]
pub fn summarize_packages(
    metadata: &cargo_metadata::Metadata,
) -> Vec<crate::policy::PackageTargetSummary> {
    workspace_packages(metadata)
        .into_iter()
        .map(|pkg| {
            let has_lib_or_proc_macro = pkg.targets.iter().any(|t| {
                t.kind.iter().any(|k| {
                    matches!(
                        k,
                        cargo_metadata::TargetKind::Lib | cargo_metadata::TargetKind::ProcMacro
                    )
                })
            });
            crate::policy::PackageTargetSummary {
                name: pkg.name.as_str().to_owned(),
                has_lib_or_proc_macro,
            }
        })
        .collect()
}

#[must_use]
pub fn is_same_component_pair(a: &str, b: &str) -> bool {
    let norm_a = crate::policy::normalize_rel_path(a);
    let norm_b = crate::policy::normalize_rel_path(b);
    let (pa, ca) = path_component_key(&norm_a);
    let (pb, cb) = path_component_key(&norm_b);
    pa == pb && !ca.is_empty() && ca != "lib" && ca != "main" && ca == cb
}

#[must_use]
pub fn is_child_super_target(def_file: &str, consumer_file: &str) -> bool {
    let norm_def = crate::policy::normalize_rel_path(def_file);
    let norm_cons = crate::policy::normalize_rel_path(consumer_file);
    let (def_pkg, def_after_src) = split_src_rel(&norm_def);
    let (cons_pkg, cons_after_src) = split_src_rel(&norm_cons);
    if def_pkg != cons_pkg || def_after_src.is_empty() || cons_after_src.is_empty() {
        return false;
    }
    let Some((parent_dir, def_name)) = def_after_src.rsplit_once('/') else {
        return false;
    };
    if def_name == "mod.rs" {
        return false;
    }
    if cons_after_src == format!("{parent_dir}.rs")
        || cons_after_src == format!("{parent_dir}/mod.rs")
    {
        return true;
    }
    cons_after_src
        .rsplit_once('/')
        .is_some_and(|(cons_dir, cons_name)| cons_dir == parent_dir && cons_name != "mod.rs")
}

#[must_use]
pub fn is_dedicated_test_file(rel_path: &str) -> bool {
    let norm = crate::policy::normalize_rel_path(rel_path);
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.ends_with("_tests.rs")
        || norm.ends_with("_test.rs")
}

fn split_src_rel(rel_path: &str) -> (&str, &str) {
    if let Some((prefix, rest)) = rel_path.split_once("/src/") {
        return (prefix, rest);
    }
    if let Some(rest) = rel_path.strip_prefix("src/") {
        return ("", rest);
    }
    ("", "")
}

fn path_component_key(rel_path: &str) -> (&str, &str) {
    let Some((prefix, after_src)) = rel_path.split_once("/src/") else {
        if let Some(after_root_src) = rel_path.strip_prefix("src/") {
            let first = after_root_src.split('/').next().unwrap_or("");
            return ("", first.strip_suffix(".rs").unwrap_or(first));
        }
        return ("", "");
    };
    let first = after_src.split('/').next().unwrap_or("");
    (prefix, first.strip_suffix(".rs").unwrap_or(first))
}

#[cfg(test)]
mod tests {
    #[test]
    fn w2_is_child_super_target_only_exempts_child_to_parent_or_sibling() {
        use super::is_child_super_target;

        assert!(is_child_super_target(
            "src/paint/overlay.rs",
            "src/paint.rs"
        ));
        assert!(is_child_super_target(
            "src/comp/part_a.rs",
            "src/comp/part_b.rs"
        ));
        assert!(is_child_super_target(
            "crates/a/src/p/c.rs",
            "crates/a/src/p.rs"
        ));
        assert!(!is_child_super_target(
            "src/paint.rs",
            "src/paint/overlay.rs"
        ));
        assert!(!is_child_super_target(
            "src/paint/mod.rs",
            "src/paint/overlay.rs"
        ));
        assert!(!is_child_super_target(
            "src/paint/overlay.rs",
            "src/paint/sub/deep.rs"
        ));
        assert!(!is_child_super_target(
            "crates/a/src/p/c.rs",
            "crates/b/src/p.rs"
        ));
    }
}
