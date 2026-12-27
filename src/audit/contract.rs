use std::collections::BTreeSet;
use std::path::Path;

use serde::Serialize;

use crate::git_history::{self, GitHistoryOptions};
use crate::graph::{self, WorkspaceGraph};
use crate::policy::{
    self, BoundariesPolicy, DecisionConfig, FileRole, NetworkMode, PolicyMode, ZoneConfig,
    ZoneLockMode, ZoneProfile,
};
use crate::vcs::{self, GitMode, WorkspaceContext};
use crate::workspace::{WorkspacePaths, summarize_packages};

use super::AuditError;
use super::infer::{InferGranularity, extract_src_top_component, extract_unit_graph};

const MAX_PUB_SYMBOLS: usize = 12;
const MAX_COCHANGE_PARTNERS: usize = 3;
const PROD_TARGET_CAP: usize = 800;
const TOTAL_TARGET_CAP: usize = 1100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapZoneEntry {
    pub name: String,
    pub profile: ZoneProfile,
    pub members: Vec<String>,
    pub allow_depends_on: Vec<String>,
    pub forbid_crates: Vec<String>,
    pub allow_intra_zone: bool,
    pub allow_unsafe: bool,
    #[serde(rename = "frozen")]
    pub lock_mode: ZoneLockMode,
    pub rationale: Option<String>,
    pub decisions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkspaceMap {
    pub policy_mode: PolicyMode,
    pub zones: Vec<MapZoneEntry>,
    pub decisions: Vec<DecisionConfig>,
    pub unowned: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractOptions {
    pub window_days: u32,
    pub git_mode: GitMode,
    pub network: NetworkMode,
}

impl Default for ContractOptions {
    fn default() -> Self {
        Self {
            window_days: 90,
            git_mode: GitMode::Auto,
            network: NetworkMode::Offline,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileZoneContract {
    pub name: String,
    pub profile: ZoneProfile,
    pub allow_intra_zone: bool,
    pub allow_unsafe: bool,
    #[serde(rename = "frozen")]
    pub lock_mode: ZoneLockMode,
    pub allow_depends_on: Vec<String>,
    pub forbid_zones: Vec<String>,
    pub forbid_crates: Vec<String>,
    pub rationale: Option<String>,
    pub decisions: Vec<DecisionConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileContract {
    pub file: String,
    pub exists: bool,
    pub policy_mode: PolicyMode,
    pub zone: Option<FileZoneContract>,
    pub prod_lines: usize,
    pub total_lines: usize,
    pub prod_limit: usize,
    pub total_limit: usize,
    pub pub_symbols: Vec<String>,
    pub downstream_zones: Vec<String>,
    pub cochange_partners: Vec<(String, usize)>,
}

fn load_workspace_policy(
    paths: &WorkspacePaths,
    git_mode: GitMode,
    network: NetworkMode,
) -> Result<(WorkspaceContext, WorkspaceGraph, BoundariesPolicy), AuditError> {
    let ctx = vcs::build_workspace_context(paths, git_mode, network)?;
    let graph = graph::analyze_workspace_with_metadata(paths, &ctx.metadata)?;
    let pkg_summaries = summarize_packages(&ctx.metadata);
    let policy = policy::load_or_synthesize_policy(
        paths.explicit_config.as_deref(),
        &paths.boundaries_toml,
        &pkg_summaries,
    )?;
    Ok((ctx, graph, policy))
}

pub fn build_workspace_map(
    paths: &WorkspacePaths,
    git_mode: GitMode,
    network: NetworkMode,
) -> Result<WorkspaceMap, AuditError> {
    let (ctx, graph, policy) = load_workspace_policy(paths, git_mode, network)?;
    let ug = extract_unit_graph(&paths.root, &ctx, &graph, InferGranularity::Auto);
    let unowned: Vec<String> = if policy.policy_mode == PolicyMode::Explicit {
        ug.unit_names
            .iter()
            .filter(|u| match ug.granularity {
                InferGranularity::Crate => policy.resolve_zone(u, "lib").is_none(),
                InferGranularity::Module | InferGranularity::Auto => {
                    policy.resolve_zone(&ug.root_pkg_name, u).is_none()
                }
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let zones = policy
        .zones
        .iter()
        .map(|z| {
            let members = if z.crates.is_empty() {
                z.modules.clone()
            } else {
                z.crates.clone()
            };
            let gov = policy.zone_governance(&z.name);
            MapZoneEntry {
                name: z.name.clone(),
                profile: z.profile,
                members,
                allow_depends_on: z.allow_depends_on.clone(),
                forbid_crates: z.forbid_crates.clone(),
                allow_intra_zone: z.allow_intra_zone,
                allow_unsafe: z.allow_unsafe,
                lock_mode: gov.map_or(ZoneLockMode::Mutable, |g| g.lock_mode),
                rationale: gov.and_then(|g| g.rationale.clone()),
                decisions: gov.map_or_else(Vec::new, |g| g.decisions.clone()),
            }
        })
        .collect();
    Ok(WorkspaceMap {
        policy_mode: policy.policy_mode,
        zones,
        decisions: policy.decisions,
        unowned,
    })
}

#[must_use]
pub fn render_map_text(map: &WorkspaceMap) -> String {
    let mode = match map.policy_mode {
        PolicyMode::Explicit => "explicit",
        PolicyMode::ZeroConfig => "zero_config",
    };
    let mut lines = vec![format!(
        "archgate map: mode={mode} zones={} unowned={}",
        map.zones.len(),
        map.unowned.len()
    )];
    for z in &map.zones {
        let flags: Vec<&str> = [
            z.lock_mode.is_frozen().then_some("frozen"),
            z.allow_unsafe.then_some("unsafe"),
            (!z.allow_intra_zone).then_some("intra=off"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let flag_str = if flags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", flags.join(", "))
        };
        let (mems, deps) = (z.members.join(", "), z.allow_depends_on.join(", "));
        lines.push(format!(
            "- {}{flag_str} members=[{mems}] allow=[{deps}]",
            z.name
        ));
        if !z.forbid_crates.is_empty() {
            lines.push(format!("  forbid_crates=[{}]", z.forbid_crates.join(", ")));
        }
        if let Some(rat) = z.rationale.as_deref().filter(|s| !s.trim().is_empty()) {
            lines.push(format!("  why: {rat}"));
        }
    }
    if !map.unowned.is_empty() {
        lines.push(format!("unowned: {}", map.unowned.join(", ")));
    }
    format!("{}\n", lines.join("\n"))
}

#[must_use]
pub fn render_map_mermaid(map: &WorkspaceMap) -> String {
    let mut lines = vec!["flowchart TD".to_owned()];
    for z in &map.zones {
        let tags: Vec<&str> = [
            z.lock_mode.is_frozen().then_some("FROZEN"),
            z.allow_unsafe.then_some("UNSAFE"),
        ]
        .into_iter()
        .flatten()
        .collect();
        let badge = if tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", tags.join(","))
        };
        lines.push(format!(
            "    {}[\"{}{badge}\"]",
            sanitize_mermaid_id(&z.name),
            z.name
        ));
    }
    for z in &map.zones {
        let src_id = sanitize_mermaid_id(&z.name);
        for dst in &z.allow_depends_on {
            lines.push(format!("    {src_id} --> {}", sanitize_mermaid_id(dst)));
        }
    }
    format!("{}\n", lines.join("\n"))
}

pub fn build_file_contract(
    paths: &WorkspacePaths,
    target_file: &str,
    opts: &ContractOptions,
) -> Result<FileContract, AuditError> {
    let raw_p = Path::new(target_file);
    let rel = if raw_p.is_absolute()
        && let Ok(stripped) = raw_p.strip_prefix(&paths.root)
    {
        policy::normalize_rel_path(&stripped.to_string_lossy())
    } else {
        policy::normalize_rel_path(target_file)
    };
    let (ctx, graph, policy) = load_workspace_policy(paths, opts.git_mode, opts.network)?;
    let pkg_dirs = super::infer::collect_pkg_rel_dirs(&paths.root, &ctx.metadata);
    let owner_pkg = super::infer::match_pkg_for_file(&pkg_dirs, &rel)
        .or_else(|| pkg_dirs.first().map(|(_, n)| n.clone()))
        .unwrap_or_default();
    let owner_comp = extract_src_top_component(&rel).unwrap_or_else(|| "lib".to_owned());
    let owner_zone = policy.resolve_zone(&owner_pkg, &owner_comp);
    let zone_contract = owner_zone.map(|z| build_zone_contract(&policy, z));
    let analyzed = graph.files.get(&rel);
    let exists = analyzed.is_some() || paths.root.join(&rel).is_file();
    let (prod_lines, total_lines, pub_symbols) = analyzed.map_or((0, 0, Vec::new()), |a| {
        let syms = a
            .summary
            .prod_fns
            .iter()
            .filter(|f| f.is_pub)
            .map(|f| match &f.owner_type {
                Some(owner) => format!("{owner}::{}", f.name),
                None => f.name.clone(),
            })
            .take(MAX_PUB_SYMBOLS)
            .collect();
        (a.summary.prod_lines, a.summary.total_lines, syms)
    });
    let downstream_zones = collect_downstream_zones(&DownstreamQuery {
        policy: &policy,
        graph: &graph,
        pkg_dirs: &pkg_dirs,
        owner_pkg: &owner_pkg,
        owner_comp: &owner_comp,
        owner_zone_name: owner_zone.map(|z| z.name.as_str()),
    });
    let hist_opts = GitHistoryOptions {
        window_days: opts.window_days,
        git_mode: opts.git_mode,
        ..GitHistoryOptions::default()
    };
    let hist = git_history::collect_git_history_with_vcs(paths, &ctx.vcs, &hist_opts)?;
    let mut pairs: Vec<(String, usize)> = hist
        .co_changes
        .into_iter()
        .filter_map(|p| {
            (p.file_a == rel)
                .then_some((p.file_b.clone(), p.co_change_count))
                .or_else(|| (p.file_b == rel).then_some((p.file_a, p.co_change_count)))
        })
        .collect();
    pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let partners: Vec<(String, usize)> = pairs.into_iter().take(MAX_COCHANGE_PARTNERS).collect();
    Ok(FileContract {
        file: rel,
        exists,
        policy_mode: policy.policy_mode,
        zone: zone_contract,
        prod_lines,
        total_lines,
        prod_limit: PROD_TARGET_CAP,
        total_limit: TOTAL_TARGET_CAP,
        pub_symbols,
        downstream_zones,
        cochange_partners: partners,
    })
}

fn build_zone_contract(policy: &BoundariesPolicy, z: &ZoneConfig) -> FileZoneContract {
    let forbid_zones: Vec<String> = policy
        .zones
        .iter()
        .filter(|other| other.name != z.name && !z.allow_depends_on.contains(&other.name))
        .map(|other| other.name.clone())
        .collect();
    let gov = policy.zone_governance(&z.name);
    let decisions: Vec<DecisionConfig> = gov
        .map_or(&[][..], |g| g.decisions.as_slice())
        .iter()
        .filter_map(|id| policy.decisions.iter().find(|d| d.id == *id).cloned())
        .collect();
    FileZoneContract {
        name: z.name.clone(),
        profile: z.profile,
        allow_intra_zone: z.allow_intra_zone,
        allow_unsafe: z.allow_unsafe,
        lock_mode: gov.map_or(ZoneLockMode::Mutable, |g| g.lock_mode),
        allow_depends_on: z.allow_depends_on.clone(),
        forbid_zones,
        forbid_crates: z.forbid_crates.clone(),
        rationale: gov.and_then(|g| g.rationale.clone()),
        decisions,
    }
}

struct DownstreamQuery<'a> {
    policy: &'a BoundariesPolicy,
    graph: &'a WorkspaceGraph,
    pkg_dirs: &'a [(String, String)],
    owner_pkg: &'a str,
    owner_comp: &'a str,
    owner_zone_name: Option<&'a str>,
}

fn collect_downstream_zones(q: &DownstreamQuery<'_>) -> Vec<String> {
    let DownstreamQuery {
        policy,
        graph,
        pkg_dirs,
        owner_pkg,
        owner_comp,
        owner_zone_name,
    } = *q;
    let owner_ident = owner_pkg.replace('-', "_");
    let mut zones = BTreeSet::new();
    for (rel, analyzed) in graph.files.iter().filter(|(_, a)| a.role == FileRole::Prod) {
        let caller_pkg =
            super::infer::match_pkg_for_file(pkg_dirs, rel).unwrap_or_else(|| owner_pkg.to_owned());
        let caller_comp = extract_src_top_component(rel).unwrap_or_else(|| "lib".to_owned());
        if caller_pkg == owner_pkg && caller_comp == owner_comp {
            continue;
        }
        let refs_owner = analyzed.summary.use_edges.iter().any(|edge| {
            !edge.in_test_context
                && (edge.root_segment == owner_ident && caller_pkg != owner_pkg
                    || (caller_pkg == owner_pkg
                        && (edge.root_segment == "crate" || edge.root_segment == owner_ident)
                        && edge.segments.get(1).map(String::as_str) == Some(owner_comp)))
        });
        if refs_owner
            && let Some(cz) = policy.resolve_zone(&caller_pkg, &caller_comp)
            && Some(cz.name.as_str()) != owner_zone_name
        {
            zones.insert(cz.name.clone());
        }
    }
    zones.into_iter().collect()
}

#[must_use]
pub fn render_contract_text(contract: &FileContract) -> String {
    let status = if contract.exists { "exists" } else { "new" };
    let mut lines = vec![format!("# contract: {} ({status})", contract.file)];
    if let Some(z) = &contract.zone {
        let (frz, unsf, intra) = (z.lock_mode.is_frozen(), z.allow_unsafe, z.allow_intra_zone);
        lines.push(format!(
            "zone={} frozen={frz} allow_unsafe={unsf} intra={intra}",
            z.name
        ));
        lines.push(format!(
            "allow_depends_on: [{}]",
            z.allow_depends_on.join(", ")
        ));
        if !z.forbid_zones.is_empty() {
            lines.push(format!("forbid_zones: [{}]", z.forbid_zones.join(", ")));
        }
        if !z.forbid_crates.is_empty() {
            lines.push(format!("forbid_crates: [{}]", z.forbid_crates.join(", ")));
        }
        if let Some(rat) = z.rationale.as_deref().filter(|s| !s.trim().is_empty()) {
            lines.push(format!("why: {rat}"));
        }
        lines.extend(
            z.decisions
                .iter()
                .map(|d| format!("decision.{}: {}", d.id, d.statement)),
        );
    } else {
        lines.push("zone=unmapped".to_owned());
    }
    let (pl, plim, tl, tlim) = (
        contract.prod_lines,
        contract.prod_limit,
        contract.total_lines,
        contract.total_limit,
    );
    lines.push(format!("loc: prod={pl}/{plim} total={tl}/{tlim}"));
    if !contract.pub_symbols.is_empty() {
        lines.push(format!("pub_symbols: {}", contract.pub_symbols.join(", ")));
    }
    if !contract.downstream_zones.is_empty() {
        lines.push(format!(
            "downstream_zones: {}",
            contract.downstream_zones.join(", ")
        ));
    }
    if !contract.cochange_partners.is_empty() {
        let pairs: Vec<String> = contract
            .cochange_partners
            .iter()
            .map(|(f, c)| format!("{f}({c})"))
            .collect();
        lines.push(format!("cochange_top3: {}", pairs.join(", ")));
    }
    format!("{}\n", lines.join("\n"))
}

fn sanitize_mermaid_id(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn contract_and_map_render_zone_decisions_mermaid_and_downstream_consumers() {
        use super::{
            ContractOptions, build_file_contract, build_workspace_map, render_contract_text,
            render_map_mermaid, render_map_text,
        };
        use crate::policy::NetworkMode;
        use crate::vcs::GitMode;
        use crate::workspace::WorkspacePaths;
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let write = |rel: &str, body: &str| {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write(
            "Cargo.toml",
            "[package]\nname = \"c_demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        );
        write("src/lib.rs", "pub mod core;\npub mod api;\n");
        write("src/core.rs", "pub fn core_api() -> i32 { 42 }\n");
        write(
            "src/api.rs",
            "use crate::core::core_api;\npub fn run() -> i32 { core_api() }\n",
        );
        write(
            "boundaries.toml",
            r#"
[[decisions]]
id = "pure_core"
statement = "Core stays pure"

[[zones]]
name = "core"
profile = "application"
modules = ["core"]
frozen = true
allow_intra_zone = false
decisions = ["pure_core"]

[[zones]]
name = "api"
profile = "application"
modules = ["api"]
allow_depends_on = ["core"]
"#,
        );

        let paths = WorkspacePaths::new(tmp.path(), None).unwrap();
        let map = build_workspace_map(&paths, GitMode::Off, NetworkMode::Offline).unwrap();
        let map_txt = render_map_text(&map);
        let mermaid = render_map_mermaid(&map);
        assert!(map_txt.contains("core [frozen, intra=off]"));
        assert!(mermaid.contains("flowchart TD"));
        assert!(mermaid.contains("api --> core"));

        let contract = build_file_contract(
            &paths,
            "src/core.rs",
            &ContractOptions {
                git_mode: GitMode::Off,
                ..ContractOptions::default()
            },
        )
        .unwrap();
        let rendered = render_contract_text(&contract);
        assert!(rendered.contains("zone=core frozen=true"));
        assert!(rendered.contains("forbid_zones: [api]"));
        assert!(rendered.contains("decision.pure_core: Core stays pure"));
        assert!(rendered.contains("pub_symbols: core_api"));
        assert!(rendered.contains("downstream_zones: api"));
    }
}
