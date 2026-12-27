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

const PROD_LOC_HARD_CAP: usize = 800;
const TOTAL_LOC_HARD_CAP: usize = 1100;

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
    let active: Vec<_> = policy
        .waivers
        .iter()
        .filter(|w| !policy::is_waiver_expired(w, policy::today_ymd_utc()))
        .collect();
    let Some(info) = resolve_file_pkg_info(&paths.root, &rel) else {
        return Ok(None);
    };
    let zone = policy.resolve_zone(&info.pkg_name, &info.top_component);
    let frozen_waived = active
        .iter()
        .any(|w| policy::waiver_matches_target(w, "ARCH-FROZEN-001", None, &rel));
    if let Some(z) = zone
        && policy.is_zone_frozen(&z.name)
        && !frozen_waived
    {
        let why = policy::format_zone_why(&policy, z, None).unwrap_or_else(|| "frozen".to_owned());
        let cause = format!("zone `{}` is frozen; cannot edit `{rel}`", z.name);
        let fix = format!("avoid `{}` or add a [[waivers]] entry", z.name);
        return Ok(Some(precheck(
            "ARCH-FROZEN-001",
            1,
            cause,
            format!("why: {why}"),
            fix,
        )));
    }
    if !info.is_src_rs {
        return Ok(None);
    }
    let Ok(summary) = graph::parse_local_ast_summary(after_content) else {
        return Ok(None);
    };
    Ok(
        check_file_guards(&policy, &info, zone, &summary, &active).or_else(|| {
            SingleFileUseCtx {
                policy: &policy,
                paths,
                info: &info,
                src_zone: zone,
                summary: &summary,
                active_waivers: &active,
            }
            .check()
        }),
    )
}

fn precheck(
    rule_id: &'static str,
    line: usize,
    cause: String,
    detail: impl Into<String>,
    fix: impl Into<String>,
) -> SingleFilePreCheck {
    SingleFilePreCheck {
        rule_id,
        line,
        cause,
        detail: detail.into(),
        fix: fix.into(),
    }
}

fn check_file_guards(
    policy: &BoundariesPolicy,
    info: &FilePkgInfo,
    src_zone: Option<&ZoneConfig>,
    summary: &LocalAstSummary,
    active_waivers: &[&policy::WaiverConfig],
) -> Option<SingleFilePreCheck> {
    let rel = info.rel_path.as_str();
    let waived = |r: &str, s: Option<&str>| {
        active_waivers
            .iter()
            .any(|w| policy::waiver_matches_target(w, r, s, rel))
    };
    if super::arch::is_hollow_submodule(rel)
        && summary.content_kind == graph::FileContentKind::EmptyOrTestOnly
        && !waived("ARCH-001", Some("hollow_module"))
    {
        let cause = format!("empty/hollow module `{rel}` has zero prod items");
        return Some(precheck("ARCH-001", 1, cause, "dead", "delete file/mod"));
    }
    if let Some(z) = src_zone
        && policy.is_zone_sans_io(&z.name)
        && let Some(hit) = summary.sans_io_calls.first()
        && !waived("ARCH-001", Some(&format!("sans_io:{}", hit.target)))
    {
        let cause = format!("sans_io zone `{}` forbids `{}`", z.name, hit.target);
        return Some(precheck(
            "ARCH-001",
            hit.line.max(1),
            cause,
            "pure",
            "inject I/O",
        ));
    }
    if let Some(u) = summary.unsafe_usages.first()
        && !policy.crate_allows_unsafe(&info.pkg_name)
        && !waived("ARCH-UNSAFE-001", None)
    {
        let why = src_zone
            .and_then(|z| policy::format_zone_why(policy, z, None))
            .unwrap_or_else(|| "allow_unsafe only".to_owned());
        let cause = format!("unsafe `{}` forbidden in `{}`", u.symbol, info.pkg_name);
        let detail = format!("why: {why}");
        return Some(precheck(
            "ARCH-UNSAFE-001",
            u.line.max(1),
            cause,
            detail,
            "leaf crate",
        ));
    }
    let over = summary.total_lines > TOTAL_LOC_HARD_CAP || summary.prod_lines > PROD_LOC_HARD_CAP;
    (over && !waived("ARCH-LOC-001", None)).then(|| {
        let cause = format!(
            "Dual-LOC exceeded ({}/{})",
            summary.prod_lines, summary.total_lines
        );
        let detail = format!("max {PROD_LOC_HARD_CAP}/{TOTAL_LOC_HARD_CAP}");
        precheck("ARCH-LOC-001", 1, cause, detail, "split submodules")
    })
}

struct SingleFileUseCtx<'a> {
    policy: &'a BoundariesPolicy,
    paths: &'a WorkspacePaths,
    info: &'a FilePkgInfo,
    src_zone: Option<&'a ZoneConfig>,
    summary: &'a LocalAstSummary,
    active_waivers: &'a [&'a policy::WaiverConfig],
}

impl SingleFileUseCtx<'_> {
    fn check(&self) -> Option<SingleFilePreCheck> {
        let sz = self.src_zone?;
        let sibling_crates = collect_sibling_crates(&self.paths.root);
        let direct_mods: BTreeSet<&str> = self
            .summary
            .mod_decls
            .iter()
            .filter(|d| !d.is_cfg_test)
            .map(|d| d.name.as_str())
            .collect();

        for edge in &self.summary.use_edges {
            if edge.in_test_context || edge.segments.is_empty() {
                continue;
            }
            if let Some((hit, subkind)) =
                self.check_single_use_edge(sz, &sibling_crates, &direct_mods, edge)
                && !self.active_waivers.iter().any(|w| {
                    policy::waiver_matches_target(
                        w,
                        hit.rule_id,
                        Some(&subkind),
                        &self.info.rel_path,
                    )
                })
            {
                return Some(hit);
            }
        }
        None
    }

    fn check_single_use_edge(
        &self,
        sz: &ZoneConfig,
        sibling_crates: &BTreeMap<String, String>,
        direct_mods: &BTreeSet<&str>,
        edge: &UseEdge,
    ) -> Option<(SingleFilePreCheck, String)> {
        let line = edge.line.max(1);
        let first = edge.segments.first().map(String::as_str)?;
        if let Some(dst_comp) = resolve_internal_target_comp(self.info, direct_mods, &edge.segments)
        {
            if self.info.top_component == "lib" || self.info.top_component == "main" {
                return None;
            }
            let dz = self.policy.resolve_zone(&self.info.pkg_name, &dst_comp)?;
            return self.check_zone_pair(sz, dz, &self.info.top_component, &dst_comp, line);
        }

        let root_dashed = first.replace('_', "-");
        if sz
            .forbid_crates
            .iter()
            .any(|c| c == first || c == &root_dashed)
        {
            let why = policy::format_zone_why(self.policy, sz, Some(first))
                .unwrap_or_else(|| format!("crate `{first}` is listed in forbid_crates"));
            return Some((
                precheck(
                    "ARCH-001",
                    line,
                    format!("zone `{}` forbids crate `{first}`", sz.name),
                    format!("why: {why}"),
                    format!("remove `use {first}::...` from zone `{}`", sz.name),
                ),
                format!("forbid_crate:{first}"),
            ));
        }

        if let Some(other_pkg) = sibling_crates.get(first)
            && other_pkg != &self.info.pkg_name
            && let Some(dz) = self.policy.resolve_zone(other_pkg, "lib")
        {
            return self.check_zone_pair(sz, dz, &self.info.pkg_name, other_pkg, line);
        }
        None
    }

    fn check_zone_pair(
        &self,
        sz: &ZoneConfig,
        dz: &ZoneConfig,
        src_comp: &str,
        dst_comp: &str,
        line: usize,
    ) -> Option<(SingleFilePreCheck, String)> {
        if sz.name == dz.name {
            if !sz.allow_intra_zone && src_comp != dst_comp {
                let why = policy::format_zone_why(self.policy, sz, None).unwrap_or_else(|| {
                    "allow_intra_zone = false forbids sibling dependencies".to_owned()
                });
                return Some((
                    precheck(
                        "ARCH-001",
                        line,
                        format!(
                            "intra-zone dependency `{src_comp} -> {dst_comp}` forbidden in `{}`",
                            sz.name
                        ),
                        format!("why: {why}"),
                        format!(
                            "coordinate `{src_comp}` and `{dst_comp}` from a higher zone instead"
                        ),
                    ),
                    format!("intra_zone:{src_comp}->{dst_comp}"),
                ));
            }
            return None;
        }
        if !sz.allow_depends_on.iter().any(|z| z == &dz.name) {
            let why = policy::format_zone_why(self.policy, sz, None).unwrap_or_else(|| {
                format!(
                    "zone `{}` may only depend on {:?}",
                    sz.name, sz.allow_depends_on
                )
            });
            return Some((
                precheck(
                    "ARCH-001",
                    line,
                    format!(
                        "zone `{}` (`{src_comp}`) cannot depend on zone `{}` (`{dst_comp}`)",
                        sz.name, dz.name
                    ),
                    format!("why: {why}"),
                    format!(
                        "remove dependency on `{dst_comp}` or invert via a trait in zone `{}`",
                        sz.name
                    ),
                ),
                format!("zone_dep:{src_comp}->{dst_comp}"),
            ));
        }
        None
    }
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
        let super_count = segments
            .iter()
            .take_while(|s| s.as_str() == "super")
            .count();
        return if info.mod_path.split("::").count() > super_count {
            info.mod_path.split("::").next().map(str::to_owned)
        } else {
            segments.get(super_count).cloned()
        };
    }
    (first == "self" || direct_mods.contains(first)).then(|| info.top_component.clone())
}

fn load_explicit_policy(paths: &WorkspacePaths) -> Result<Option<BoundariesPolicy>, BoundaryError> {
    let target = paths.explicit_config.as_ref().or_else(|| {
        paths
            .boundaries_toml
            .is_file()
            .then_some(&paths.boundaries_toml)
    });
    let Some(target) = target else {
        return Ok(None);
    };
    match std::fs::read_to_string(target) {
        Ok(text) => Ok(Some(policy::parse_boundaries_toml(&text)?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(BoundaryError::Io(err)),
    }
}

fn resolve_file_pkg_info(root: &Path, rel: &str) -> Option<FilePkgInfo> {
    let abs = root.join(rel);
    let mut dir = abs.parent()?;
    let (pkg_name, manifest_dir) = loop {
        if let Some(name) = read_package_name(&dir.join("Cargo.toml")) {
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
            let mp = trimmed
                .strip_suffix("/mod")
                .unwrap_or(trimmed)
                .replace('/', "::");
            let top = mp.split("::").next().unwrap_or(&mp).to_owned();
            let prod = Path::new(rel)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
                && !is_dedicated_test_file(rel);
            (mp, top, prod)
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
    let mut add = |name: String| {
        out.insert(name.replace('-', "_"), name);
    };
    let Some(val) = std::fs::read_to_string(root.join("Cargo.toml"))
        .ok()
        .and_then(|r| toml::from_str::<Value>(&r).ok())
    else {
        return out;
    };
    if let Some(name) = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
    {
        add(name.to_owned());
    }
    let Some(members) = val
        .get("workspace")
        .and_then(|w| w.get("members"))
        .and_then(Value::as_array)
    else {
        return out;
    };
    let mut matchers = Vec::new();
    for norm in members
        .iter()
        .filter_map(Value::as_str)
        .map(policy::normalize_rel_path)
    {
        if !norm.contains('*') {
            if let Some(name) = read_package_name(&root.join(&norm).join("Cargo.toml")) {
                add(name);
            }
        } else if let Ok(g) = Glob::new(&norm) {
            matchers.push(g.compile_matcher());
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
                && let Some(dir) = entry
                    .path()
                    .parent()
                    .and_then(|p| p.strip_prefix(root).ok())
                && matchers
                    .iter()
                    .any(|m| m.is_match(policy::normalize_rel_path(&dir.to_string_lossy())))
                && let Some(name) = read_package_name(entry.path())
            {
                add(name);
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
