use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use cargo_metadata::{Dependency, DependencyKind, Metadata, Package};

use crate::policy::{self, Diagnostic, Severity};
use crate::workspace::{WorkspaceDepIndex, path_to_slash_string, strip_windows_verbatim_prefix};

const NATIVE_ONLY_CRATES: [&str; 11] = [
    "taffy",
    "cosmic-text",
    "swash",
    "accesskit",
    "winit",
    "wgpu",
    "tokio",
    "arboard",
    "ureq",
    "nix",
    "drm",
];

pub(crate) fn check_feature_sliced_deps(
    root: &Path,
    metadata: &Metadata,
    scope_files: Option<&BTreeSet<String>>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let dep_index = WorkspaceDepIndex::new(metadata);
    let has_root_pkg = dep_index
        .packages()
        .iter()
        .any(|&pkg| rel_manifest_path(root, pkg) == "Cargo.toml");
    let root_manifest_dirty = (!has_root_pkg || dep_index.packages().len() > 1)
        && scope_files.is_some_and(|s| s.contains("Cargo.toml"));
    let dirty_pkgs: Option<BTreeSet<&str>> = if root_manifest_dirty {
        None
    } else {
        scope_files.map(|scope| {
            dep_index
                .packages()
                .iter()
                .filter(|&&pkg| pkg_is_directly_touched(root, pkg, scope))
                .map(|&pkg| pkg.name.as_str())
                .collect()
        })
    };
    for &pkg in dep_index.packages() {
        let rel_manifest = rel_manifest_path(root, pkg);
        if let Some(dirty) = &dirty_pkgs
            && (dirty.is_empty() || !pkg_or_dep_closure_intersects(&dep_index, pkg, dirty))
        {
            continue;
        }
        let web_features: Vec<&str> = pkg
            .features
            .keys()
            .map(String::as_str)
            .filter(|f| is_web_feature_name(f))
            .collect();
        if web_features.is_empty() {
            continue;
        }
        for feat in web_features {
            let leaks = find_native_leaks_for_feature(&dep_index, pkg, feat);
            for (bad_crate, chain) in leaks {
                diagnostics.push(Diagnostic {
                    rule_id: "ARCH-FEAT-DAG-003".to_owned(),
                    severity: Severity::Error,
                    file: rel_manifest.clone(),
                    line: 1,
                    message: format!(
                        "feature `{feat}` (--no-default-features) transitively pulls native-only crate `{bad_crate}` via {chain}"
                    ),
                    baseline_key: Some(policy::boundary_key(
                        "ARCH-FEAT-DAG-003",
                        &format!("{feat}:{bad_crate}"),
                        &rel_manifest,
                    )),
                });
            }
        }
    }
}

fn is_web_feature_name(name: &str) -> bool {
    name == "web-dom"
        || name == "wasm"
        || name == "web"
        || name.starts_with("web-")
        || name.starts_with("wasm-")
}

fn pkg_is_directly_touched(root: &Path, pkg: &Package, scope: &BTreeSet<String>) -> bool {
    let rel_manifest = rel_manifest_path(root, pkg);
    let pkg_dir = rel_manifest.strip_suffix("/Cargo.toml").unwrap_or("");
    scope.contains(&rel_manifest)
        || scope.iter().any(|f| {
            if pkg_dir.is_empty() {
                f.starts_with("src/") || f == "Cargo.toml"
            } else {
                f.strip_prefix(pkg_dir)
                    .is_some_and(|rest| rest.starts_with('/'))
            }
        })
}

fn pkg_or_dep_closure_intersects(
    dep_index: &WorkspaceDepIndex<'_>,
    root_pkg: &Package,
    dirty: &BTreeSet<&str>,
) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from([root_pkg]);
    while let Some(pkg) = queue.pop_front() {
        if !visited.insert(pkg.name.as_str()) {
            continue;
        }
        if dirty.contains(pkg.name.as_str()) {
            return true;
        }
        for dep in &pkg.dependencies {
            if matches!(dep.kind, DependencyKind::Development) {
                continue;
            }
            if let Some(child) = dep_index.resolve(dep) {
                queue.push_back(child);
            }
        }
    }
    false
}

fn rel_manifest_path(root: &Path, pkg: &Package) -> String {
    let clean = strip_windows_verbatim_prefix(pkg.manifest_path.as_std_path().to_path_buf());
    clean
        .strip_prefix(root)
        .ok()
        .and_then(|p| path_to_slash_string(p).ok())
        .unwrap_or_else(|| format!("{}/Cargo.toml", pkg.name))
}

#[derive(Default)]
struct FeatureActivation {
    enabled_deps: BTreeSet<String>,
    dep_features: BTreeMap<String, BTreeSet<String>>,
}

fn expand_pkg_features(pkg: &Package, seed_features: &[String]) -> FeatureActivation {
    let mut visited = BTreeSet::new();
    let mut queue: VecDeque<String> = seed_features.iter().cloned().collect();
    let mut out = FeatureActivation::default();

    while let Some(feat) = queue.pop_front() {
        if !visited.insert(feat.clone()) {
            continue;
        }
        let Some(entries) = pkg.features.get(&feat) else {
            // In Cargo, a feature name can implicitly activate an optional dep of the same name.
            if pkg
                .dependencies
                .iter()
                .any(|d| d.optional && dep_key(d) == feat)
            {
                out.enabled_deps.insert(feat);
            }
            continue;
        };
        for entry in entries {
            if let Some(dep_name) = entry.strip_prefix("dep:") {
                out.enabled_deps.insert(dep_name.to_owned());
            } else if let Some((dep_raw, sub_feat)) = entry.split_once('/') {
                let (dep_name, weak) = dep_raw
                    .strip_suffix('?')
                    .map_or((dep_raw, false), |n| (n, true));
                if !weak {
                    out.enabled_deps.insert(dep_name.to_owned());
                }
                out.dep_features
                    .entry(dep_name.to_owned())
                    .or_default()
                    .insert(sub_feat.to_owned());
            } else if pkg.features.contains_key(entry) {
                queue.push_back(entry.clone());
            } else if pkg
                .dependencies
                .iter()
                .any(|d| d.optional && dep_key(d) == entry)
            {
                out.enabled_deps.insert(entry.clone());
            }
        }
    }
    out
}

fn dep_key(dep: &Dependency) -> &str {
    dep.rename.as_deref().unwrap_or(dep.name.as_str())
}

fn skip_for_web_target(dep: &Dependency) -> bool {
    if matches!(
        dep.kind,
        DependencyKind::Development | DependencyKind::Build
    ) {
        return true;
    }
    let Some(target) = &dep.target else {
        return false;
    };
    let raw = target.to_string();
    let Some(inner) = raw
        .trim()
        .strip_prefix("cfg(")
        .and_then(|s| s.strip_suffix(')'))
    else {
        return !raw.contains("wasm32");
    };
    let mut parser = CfgParser::new(inner);
    matches!(parser.parse_expr(), Some(false)) && parser.at_end()
}

struct CfgParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> CfgParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn rest(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn skip_ws(&mut self) {
        let n = self
            .rest()
            .bytes()
            .take_while(u8::is_ascii_whitespace)
            .count();
        self.pos += n;
    }

    fn at_end(&mut self) -> bool {
        self.skip_ws();
        self.rest().is_empty()
    }

    fn eat(&mut self, lit: &str) -> bool {
        self.skip_ws();
        if self.rest().starts_with(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_ident(&mut self) -> Option<&'a str> {
        self.skip_ws();
        let rest = self.rest();
        let len = rest
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if len == 0 {
            return None;
        }
        let s = rest.get(..len)?;
        self.pos += len;
        Some(s)
    }

    fn parse_str_lit(&mut self) -> Option<&'a str> {
        if !self.eat("\"") {
            return None;
        }
        let rest = self.rest();
        let len = rest.bytes().take_while(|b| *b != b'"').count();
        let s = rest.get(..len)?;
        self.pos += len;
        self.eat("\"").then_some(s)
    }

    fn parse_expr(&mut self) -> Option<bool> {
        let ident = self.parse_ident()?;
        if self.eat("(") {
            let mut args = Vec::new();
            loop {
                self.skip_ws();
                if self.eat(")") {
                    break;
                }
                args.push(self.parse_expr()?);
                if !self.eat(",") {
                    if !self.eat(")") {
                        return None;
                    }
                    break;
                }
            }
            return match ident {
                "all" => Some(args.into_iter().all(|v| v)),
                "any" => Some(args.into_iter().any(|v| v)),
                "not" if args.len() == 1 => args.first().map(|v| !v),
                _ => None,
            };
        }
        if self.eat("=") {
            let val = self.parse_str_lit()?;
            return Some(eval_wasm_kv(ident, val));
        }
        Some(eval_wasm_flag(ident))
    }
}

fn eval_wasm_kv(key: &str, val: &str) -> bool {
    match key {
        "target_arch" => val == "wasm32",
        "target_os" | "target_vendor" => val == "unknown",
        "target_family" => val == "wasm",
        "target_env" => val.is_empty(),
        "target_pointer_width" => val == "32",
        "target_endian" => val == "little",
        _ => true,
    }
}

fn eval_wasm_flag(flag: &str) -> bool {
    !matches!(flag, "unix" | "windows")
}

fn find_native_leaks_for_feature<'a>(
    dep_index: &'a WorkspaceDepIndex<'a>,
    root_pkg: &'a Package,
    root_feat: &str,
) -> BTreeMap<&'static str, String> {
    let mut visited: BTreeMap<&'a str, BTreeSet<String>> = BTreeMap::new();
    let mut queue: VecDeque<(&'a Package, Vec<String>, String)> = VecDeque::new();
    let seed = vec![root_feat.to_owned()];
    queue.push_back((root_pkg, seed, format!("{}[{}]", root_pkg.name, root_feat)));
    let mut leaks: BTreeMap<&'static str, String> = BTreeMap::new();

    while let Some((pkg, feats, chain)) = queue.pop_front() {
        let pkg_key = pkg.name.as_str();
        let entry = visited.entry(pkg_key).or_default();
        let new_feats: Vec<String> = feats
            .into_iter()
            .filter(|f| entry.insert(f.clone()))
            .collect();
        if new_feats.is_empty()
            && !entry.is_empty()
            && chain != format!("{}[{}]", root_pkg.name, root_feat)
        {
            continue;
        }
        let active_all: Vec<String> = entry.iter().cloned().collect();
        let act = expand_pkg_features(pkg, &active_all);
        for dep in &pkg.dependencies {
            if skip_for_web_target(dep) {
                continue;
            }
            let key = dep_key(dep);
            if dep.optional && !act.enabled_deps.contains(key) {
                continue;
            }
            let next_chain = format!("{chain} -> {}", dep.name);
            if let Some(&bad) = NATIVE_ONLY_CRATES.iter().find(|&&c| c == dep.name.as_str()) {
                leaks.entry(bad).or_insert(next_chain);
                continue;
            }
            if let Some(target_pkg) = dep_index.resolve(dep) {
                let mut child_feats: Vec<String> = dep.features.clone();
                if dep.uses_default_features && target_pkg.features.contains_key("default") {
                    child_feats.push("default".to_owned());
                }
                if let Some(extra) = act.dep_features.get(key) {
                    child_feats.extend(extra.iter().cloned());
                }
                let already_visited = visited.contains_key(target_pkg.name.as_str());
                let has_unseen = child_feats.iter().any(|f| {
                    visited
                        .get(target_pkg.name.as_str())
                        .is_none_or(|s| !s.contains(f))
                });
                if !already_visited || has_unseen {
                    queue.push_back((target_pkg, child_feats, next_chain));
                }
            }
        }
    }
    leaks
}
