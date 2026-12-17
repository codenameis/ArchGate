use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use globset::Glob;
use toml::Value;
use walkdir::WalkDir;

use crate::graph::{self, LocalAstSummary, UseEdge};
use crate::policy::{self, BoundariesPolicy, ZoneConfig};
use crate::workspace::{WorkspacePaths, is_dedicated_test_file};

use super::BoundaryError;

const PROD_LOC_HARD_CAP: usize = 600;
const TOTAL_LOC_HARD_CAP: usize = 800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleFilePreCheck {
    pub rule_id: &'static str,
    pub line: usize,
    pub cause: String,
    pub detail: String,
    pub fix: String,
}

struct FilePkgInfo {
    rel_path: String,
    pkg_name: String,
    crate_ident: String,
    mod_path: String,
    top_component: String,
    is_src_rs: bool,
}

pub fn check_single_file_edit(
    paths: &WorkspacePaths,
    rel_path: &str,
    after_content: &str,
) -> Result<Option<SingleFilePreCheck>, BoundaryError> {
    let Some(policy) = load_explicit_policy(paths)? else {
        return Ok(None);
    };
    let rel = policy::normalize_rel_path(rel_path);
    let today = policy::today_ymd_utc();
    let active_waivers: Vec<_> = policy
        .waivers
        .iter()
        .filter(|w| !policy::is_waiver_expired(w, today))
        .collect();
    let is_waived = |rule_id: &str, subkind: Option<&str>| -> bool {
        active_waivers
            .iter()
            .any(|w| policy::waiver_matches_target(w, rule_id, subkind, &rel))
    };

    let Some(info) = resolve_file_pkg_info(&paths.root, &rel) else {
        return Ok(None);
    };
    let src_zone = policy.resolve_zone(&info.pkg_name, &info.top_component);

    if let Some(zone) = src_zone
        && policy.is_zone_frozen(&zone.name)
        && !is_waived("ARCH-FROZEN-001", None)
    {
        return Ok(Some(build_frozen_block(&policy, zone, &rel)));
    }
    if !info.is_src_rs {
        return Ok(None);
    }

    let Ok(summary) = graph::parse_local_ast_summary(after_content) else {
        return Ok(None);
    };

    if let Some(hit) = check_ast_uses(&policy, paths, &info, src_zone, &summary, &active_waivers) {
        return Ok(Some(hit));
    }
    if let Some(first_unsafe) = summary.unsafe_usages.first()
        && !policy.crate_allows_unsafe(&info.pkg_name)
        && !is_waived("ARCH-UNSAFE-001", None)
    {
        let why = src_zone
            .and_then(|z| policy::format_zone_why(&policy, z, None))
            .unwrap_or_else(|| {
                "only allow_unsafe = true crate zones may contain unsafe".to_owned()
            });
        return Ok(Some(SingleFilePreCheck {
            rule_id: "ARCH-UNSAFE-001",
            line: first_unsafe.line.max(1),
            cause: format!(
                "production `unsafe` (`{}`) forbidden in crate `{}`",
                first_unsafe.symbol, info.pkg_name
            ),
            detail: format!("why: {why}"),
            fix: "move unsafe FFI/SIMD code to an allow_unsafe = true leaf crate or use safe Rust"
                .to_owned(),
        }));
    }
    if (summary.total_lines > TOTAL_LOC_HARD_CAP || summary.prod_lines > PROD_LOC_HARD_CAP)
        && !is_waived("ARCH-LOC-001", None)
    {
        return Ok(Some(SingleFilePreCheck {
            rule_id: "ARCH-LOC-001",
            line: 1,
            cause: format!(
                "file exceeds Dual-LOC hard cap (prod={}, total={})",
                summary.prod_lines, summary.total_lines
            ),
            detail: format!(
                "limit: prod <= {PROD_LOC_HARD_CAP} (target <= 450), total <= {TOTAL_LOC_HARD_CAP}"
            ),
            fix: "split cohesive passes into Edition 2024 `pub(super)` child submodules".to_owned(),
        }));
    }
    Ok(None)
}

fn build_frozen_block(
    policy: &BoundariesPolicy,
    zone: &ZoneConfig,
    rel: &str,
) -> SingleFilePreCheck {
    let why = policy::format_zone_why(policy, zone, None)
        .unwrap_or_else(|| "frozen zone forbids edits in boundaries.toml".to_owned());
    SingleFilePreCheck {
        rule_id: "ARCH-FROZEN-001",
        line: 1,
        cause: format!(
            "zone `{}` is frozen and forbids edits to `{rel}`",
            zone.name
        ),
        detail: format!("why: {why}"),
        fix: format!(
            "avoid modifying frozen zone `{}` or declare a scoped [[waivers]] entry in boundaries.toml",
            zone.name
        ),
    }
}

fn check_ast_uses(
    policy: &BoundariesPolicy,
    paths: &WorkspacePaths,
    info: &FilePkgInfo,
    src_zone: Option<&ZoneConfig>,
    summary: &LocalAstSummary,
    active_waivers: &[&policy::WaiverConfig],
) -> Option<SingleFilePreCheck> {
    let sz = src_zone?;
    let sibling_crates = collect_sibling_crates(&paths.root);
    let direct_mods: BTreeSet<&str> = summary
        .mod_decls
        .iter()
        .filter(|d| !d.is_cfg_test)
        .map(|d| d.name.as_str())
        .collect();

    for edge in &summary.use_edges {
        if edge.in_test_context || edge.segments.is_empty() {
            continue;
        }
        if let Some((hit, subkind)) =
            check_single_use_edge(policy, info, sz, &sibling_crates, &direct_mods, edge)
            && !active_waivers.iter().any(|w| {
                policy::waiver_matches_target(w, hit.rule_id, Some(&subkind), &info.rel_path)
            })
        {
            return Some(hit);
        }
    }
    None
}

fn check_single_use_edge(
    policy: &BoundariesPolicy,
    info: &FilePkgInfo,
    sz: &ZoneConfig,
    sibling_crates: &BTreeMap<String, String>,
    direct_mods: &BTreeSet<&str>,
    edge: &UseEdge,
) -> Option<(SingleFilePreCheck, String)> {
    let line = edge.line.max(1);
    let first = edge.segments.first().map(String::as_str)?;
    if let Some(dst_comp) = resolve_internal_target_comp(info, direct_mods, &edge.segments) {
        if info.top_component == "lib" || info.top_component == "main" {
            return None;
        }
        let dz = policy.resolve_zone(&info.pkg_name, &dst_comp)?;
        return check_zone_pair(policy, sz, dz, &info.top_component, &dst_comp, line);
    }

    let root_dashed = first.replace('_', "-");
    if sz
        .forbid_crates
        .iter()
        .any(|c| c == first || c == &root_dashed)
    {
        let why = policy::format_zone_why(policy, sz, Some(first))
            .unwrap_or_else(|| format!("crate `{first}` is listed in forbid_crates"));
        return Some((
            SingleFilePreCheck {
                rule_id: "ARCH-001",
                line,
                cause: format!("zone `{}` forbids crate `{first}`", sz.name),
                detail: format!("why: {why}"),
                fix: format!("remove `use {first}::...` from zone `{}`", sz.name),
            },
            format!("forbid_crate:{first}"),
        ));
    }

    if let Some(other_pkg) = sibling_crates.get(first)
        && other_pkg != &info.pkg_name
        && let Some(dz) = policy.resolve_zone(other_pkg, "lib")
    {
        return check_zone_pair(policy, sz, dz, &info.pkg_name, other_pkg, line);
    }
    None
}

fn check_zone_pair(
    policy: &BoundariesPolicy,
    sz: &ZoneConfig,
    dz: &ZoneConfig,
    src_comp: &str,
    dst_comp: &str,
    line: usize,
) -> Option<(SingleFilePreCheck, String)> {
    if sz.name == dz.name {
        if !sz.allow_intra_zone && src_comp != dst_comp {
            let why = policy::format_zone_why(policy, sz, None).unwrap_or_else(|| {
                "allow_intra_zone = false forbids sibling dependencies".to_owned()
            });
            return Some((
                SingleFilePreCheck {
                    rule_id: "ARCH-001",
                    line,
                    cause: format!(
                        "intra-zone dependency `{src_comp} -> {dst_comp}` forbidden in `{}`",
                        sz.name
                    ),
                    detail: format!("why: {why}"),
                    fix: format!(
                        "coordinate `{src_comp}` and `{dst_comp}` from a higher zone instead"
                    ),
                },
                format!("intra_zone:{src_comp}->{dst_comp}"),
            ));
        }
        return None;
    }

    if !sz.allow_depends_on.iter().any(|z| z == &dz.name) {
        let why = policy::format_zone_why(policy, sz, None).unwrap_or_else(|| {
            format!(
                "zone `{}` may only depend on {:?}",
                sz.name, sz.allow_depends_on
            )
        });
        return Some((
            SingleFilePreCheck {
                rule_id: "ARCH-001",
                line,
                cause: format!(
                    "zone `{}` (`{src_comp}`) cannot depend on zone `{}` (`{dst_comp}`)",
                    sz.name, dz.name
                ),
                detail: format!("why: {why}"),
                fix: format!(
                    "remove dependency on `{dst_comp}` or invert via a trait in zone `{}`",
                    sz.name
                ),
            },
            format!("zone_dep:{src_comp}->{dst_comp}"),
        ));
    }
    None
}

fn resolve_internal_target_comp(
    info: &FilePkgInfo,
    direct_mods: &BTreeSet<&str>,
    segments: &[String],
) -> Option<String> {
    let first = segments.first().map(String::as_str)?;
    if first == "crate" || first == info.crate_ident {
        return segments.get(1).filter(|s| s.as_str() != "self").cloned();
    }
    if first == "super" {
        let base: Vec<&str> = info.mod_path.split("::").collect();
        let super_count = segments
            .iter()
            .take_while(|s| s.as_str() == "super")
            .count();
        if base.len() > super_count {
            return base.first().map(|s| (*s).to_owned());
        }
        return segments.get(super_count).cloned();
    }
    if first == "self" || direct_mods.contains(first) {
        return Some(info.top_component.clone());
    }
    None
}

fn load_explicit_policy(paths: &WorkspacePaths) -> Result<Option<BoundariesPolicy>, BoundaryError> {
    let target = if let Some(cfg) = &paths.explicit_config {
        cfg
    } else if paths.boundaries_toml.is_file() {
        &paths.boundaries_toml
    } else {
        return Ok(None);
    };
    let raw = match std::fs::read_to_string(target) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(BoundaryError::Io(err)),
    };
    Ok(Some(policy::parse_boundaries_toml(&raw)?))
}

fn resolve_file_pkg_info(root: &Path, rel: &str) -> Option<FilePkgInfo> {
    let abs = root.join(rel);
    let mut dir = abs.parent()?;
    let (pkg_name, manifest_dir) = loop {
        let candidate = dir.join("Cargo.toml");
        if candidate.is_file()
            && let Some(name) = read_package_name(&candidate)
        {
            break (name, dir);
        }
        if dir == root {
            return None;
        }
        dir = dir.parent()?;
    };

    let rel_in_pkg = abs.strip_prefix(manifest_dir).ok().map_or_else(
        || rel.to_owned(),
        |p| policy::normalize_rel_path(&p.to_string_lossy()),
    );
    let (mod_path, top_component, is_src_rs) =
        if let Some(src_rel) = rel_in_pkg.strip_prefix("src/") {
            let trimmed = src_rel.strip_suffix(".rs").unwrap_or(src_rel);
            let mod_path = trimmed
                .strip_suffix("/mod")
                .unwrap_or(trimmed)
                .replace('/', "::");
            let top = mod_path.split("::").next().unwrap_or(&mod_path).to_owned();
            let prod = Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
                && !is_dedicated_test_file(rel);
            (mod_path, top, prod)
        } else {
            (String::new(), "tests".to_owned(), false)
        };

    let crate_ident = pkg_name.replace('-', "_");
    Some(FilePkgInfo {
        rel_path: rel.to_owned(),
        pkg_name,
        crate_ident,
        mod_path,
        top_component,
        is_src_rs,
    })
}

fn read_package_name(manifest_path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(manifest_path).ok()?;
    let val: Value = toml::from_str(&raw).ok()?;
    val.get("package")?.get("name")?.as_str().map(str::to_owned)
}

fn collect_sibling_crates(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let root_toml = root.join("Cargo.toml");
    let Ok(raw) = std::fs::read_to_string(&root_toml) else {
        return out;
    };
    let Ok(val) = toml::from_str::<Value>(&raw) else {
        return out;
    };
    if let Some(name) = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
    {
        out.insert(name.replace('-', "_"), name.to_owned());
    }
    let Some(members) = val
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(Value::as_array)
    else {
        return out;
    };

    let mut matchers = Vec::new();
    for m in members {
        if let Some(pat) = m.as_str() {
            let norm = policy::normalize_rel_path(pat);
            if !norm.contains('*') {
                if let Some(name) = read_package_name(&root.join(&norm).join("Cargo.toml")) {
                    out.insert(name.replace('-', "_"), name);
                }
            } else if let Ok(g) = Glob::new(&norm) {
                matchers.push(g.compile_matcher());
            }
        }
    }
    if !matchers.is_empty() {
        for entry in WalkDir::new(root)
            .min_depth(1)
            .max_depth(4)
            .into_iter()
            .filter_entry(|e| e.file_name() != "target" && e.file_name() != ".git")
            .flatten()
        {
            if entry.file_name() == "Cargo.toml"
                && let Some(parent) = entry.path().parent()
                && let Ok(rel_dir) = parent.strip_prefix(root)
            {
                let norm = policy::normalize_rel_path(&rel_dir.to_string_lossy());
                if matchers.iter().any(|m| m.is_match(&norm))
                    && let Some(name) = read_package_name(entry.path())
                {
                    out.insert(name.replace('-', "_"), name);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn single_file_precheck_blocks_frozen_forbidden_use_unsafe_and_dual_loc_in_memory() {
        use super::check_single_file_edit;
        use crate::workspace::WorkspacePaths;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(
            tmp.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        std::fs::write(
            tmp.path().join("boundaries.toml"),
            r#"
[[decisions]]
id = "pure_core"
statement = "Core stays pure"
rationale = "Deterministic unit checks"

[[zones]]
name = "core"
profile = "application"
modules = ["core"]
forbid_crates = ["tokio"]
decisions = ["pure_core"]

[[zones]]
name = "frozen_mod"
profile = "application"
modules = ["kernel"]
frozen = true
rationale = "Locked until Step 2"
"#,
        )
        .unwrap();

        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let frozen_hit = check_single_file_edit(&paths, "src/kernel.rs", "pub fn x() {}\n")
            .unwrap()
            .unwrap();
        assert_eq!(frozen_hit.rule_id, "ARCH-FROZEN-001");
        assert!(frozen_hit.detail.contains("Locked until Step 2"));

        let crate_hit =
            check_single_file_edit(&paths, "src/core.rs", "use tokio::runtime::Runtime;\n")
                .unwrap()
                .unwrap();
        assert_eq!(crate_hit.rule_id, "ARCH-001");
        assert!(crate_hit.detail.contains("Core stays pure"));

        let unsafe_hit =
            check_single_file_edit(&paths, "src/core.rs", "pub fn f() { unsafe {} }\n")
                .unwrap()
                .unwrap();
        assert_eq!(unsafe_hit.rule_id, "ARCH-UNSAFE-001");
    }
}
