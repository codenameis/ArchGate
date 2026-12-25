mod graph_checks;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::policy::{RattleDiagnostic, RattleGateConfig, normalize_rel_path};

use super::trust_lock::{load_trust_lock, save_trust_lock, sha256_file};
pub use graph_checks::check_mermaid_code_diff;
use graph_checks::{mmd_diag, validate_pre_lock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MermaidKind {
    Flowchart,
    StateDiagramV2,
}

#[derive(Debug, Clone, Default)]
pub struct MermaidSpec {
    pub rel_path: String,
    pub kind: Option<MermaidKind>,
    pub layer_map: BTreeMap<String, String>,
    pub mod_map: BTreeMap<String, String>,
    pub trait_map: BTreeMap<String, String>,
    pub enum_map: BTreeMap<String, String>,
    pub state_map: BTreeMap<String, String>,
    pub fn_map: BTreeMap<(String, String), String>,
    pub terminals: BTreeSet<String>,
    pub nodes: BTreeSet<String>,
    pub node_subgraphs: BTreeMap<String, String>,
    pub edges: Vec<(String, String, usize)>,
}

pub fn parse_mermaid_spec(rel_path: &str, raw: &str) -> Result<MermaidSpec, RattleDiagnostic> {
    let mut spec = MermaidSpec {
        rel_path: rel_path.to_owned(),
        ..MermaidSpec::default()
    };
    let mut started = false;
    let mut subgraph_stack: Vec<String> = Vec::new();
    for (idx, line_raw) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if !started {
            started = parse_mermaid_header(rel_path, line, line_no, &mut spec)?;
            continue;
        }
        parse_mermaid_body_line(line, line_no, &mut subgraph_stack, &mut spec)?;
    }
    if spec.kind.is_none() {
        return Err(mmd_diag(
            "RG-MMD-001",
            rel_path,
            1,
            "empty Mermaid specification".to_owned(),
            "declare flowchart TD|LR or stateDiagram-v2",
        ));
    }
    Ok(spec)
}

fn parse_mermaid_header(
    rel_path: &str,
    line: &str,
    line_no: usize,
    spec: &mut MermaidSpec,
) -> Result<bool, RattleDiagnostic> {
    if line.starts_with("flowchart TD") || line.starts_with("flowchart LR") {
        spec.kind = Some(MermaidKind::Flowchart);
        return Ok(true);
    }
    if line.starts_with("stateDiagram-v2") {
        spec.kind = Some(MermaidKind::StateDiagramV2);
        return Ok(true);
    }
    Err(mmd_diag(
        "RG-MMD-001",
        rel_path,
        line_no,
        format!("unsupported Mermaid header '{line}'"),
        "use 'flowchart TD', 'flowchart LR', or 'stateDiagram-v2'",
    ))
}

fn parse_mermaid_body_line(
    line: &str,
    line_no: usize,
    subgraph_stack: &mut Vec<String>,
    spec: &mut MermaidSpec,
) -> Result<(), RattleDiagnostic> {
    if let Some(comment) = line.strip_prefix("%%") {
        return parse_directive(comment.trim(), line_no, spec);
    }
    if let Some(rest) = line.strip_prefix("subgraph ") {
        let sg_id = rest
            .trim()
            .split(['[', '(', '{', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !sg_id.is_empty() {
            subgraph_stack.push(sg_id.to_owned());
        }
        return Ok(());
    }
    if line == "end" {
        subgraph_stack.pop();
        return Ok(());
    }
    if line.starts_with("classDef ") {
        return Ok(());
    }
    if let Some((src, dst)) = split_mermaid_edge(line) {
        let cur_sg = subgraph_stack.last().cloned();
        for node in [&src, &dst] {
            if node != "[*]" {
                spec.nodes.insert(node.clone());
                if let Some(sg) = &cur_sg {
                    spec.node_subgraphs
                        .entry(node.clone())
                        .or_insert_with(|| sg.clone());
                }
            }
        }
        spec.edges.push((src, dst, line_no));
    } else if let Some(sg) = subgraph_stack.last() {
        let bare = line.split(['[', '(', '{', ' ']).next().unwrap_or("").trim();
        if !bare.is_empty()
            && bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && spec.nodes.contains(bare)
        {
            spec.node_subgraphs
                .entry(bare.to_owned())
                .or_insert_with(|| sg.clone());
        }
    }
    Ok(())
}

pub fn verify_and_lock_specs(
    root: &Path,
    cfg: &RattleGateConfig,
    spec_paths: &[String],
    baseline_specs: &BTreeMap<String, MermaidSpec>,
) -> Result<Vec<RattleDiagnostic>, Vec<RattleDiagnostic>> {
    let mut diags = Vec::new();
    let mut hashes = BTreeMap::new();
    for rel in spec_paths {
        let abs = root.join(rel);
        let Ok(raw) = std::fs::read_to_string(&abs) else {
            diags.push(mmd_diag(
                "RG-MMD-001",
                rel,
                1,
                "Mermaid spec file missing or unreadable".to_owned(),
                "provide a valid UTF-8 .mmd file",
            ));
            continue;
        };
        let spec = match parse_mermaid_spec(rel, &raw) {
            Ok(s) => s,
            Err(d) => {
                diags.push(d);
                continue;
            }
        };
        validate_pre_lock(&spec, cfg, baseline_specs.get(rel), &mut diags);
        match sha256_file(&abs) {
            Ok(hash) => {
                hashes.insert(normalize_rel_path(rel), hash);
            }
            Err(err) => {
                diags.push(mmd_diag(
                    "RG-MMD-001",
                    rel,
                    1,
                    format!("failed to hash Mermaid spec: {err}"),
                    "ensure spec file is readable before spec-lock",
                ));
            }
        }
    }
    if !diags.is_empty() {
        return Err(diags);
    }
    let mut lock = match load_trust_lock(root, cfg) {
        Ok(Some(existing)) => existing,
        Ok(None) => super::trust_lock::TrustLockDoc::default(),
        Err(msg) => {
            return Err(vec![mmd_diag(
                "RG-MMD-001",
                &cfg.workspace().lock_file,
                1,
                msg,
                "fix corrupt trust.lock before spec-lock",
            )]);
        }
    };
    let mut rollback = ReadonlyRollbackGuard::new();
    if let Err(diag) = lock_spec_files_readonly(root, spec_paths, &mut rollback) {
        return Err(vec![diag]);
    }
    lock.locked_specs.extend(hashes);
    if let Err(msg) = save_trust_lock(root, cfg, &lock) {
        return Err(vec![mmd_diag(
            "RG-MMD-001",
            &cfg.workspace().lock_file,
            1,
            msg,
            "ensure .rattle-gate directory is writable",
        )]);
    }
    rollback.commit();
    Ok(Vec::new())
}

fn lock_spec_files_readonly(
    root: &Path,
    spec_paths: &[String],
    rollback: &mut ReadonlyRollbackGuard,
) -> Result<(), RattleDiagnostic> {
    for rel in spec_paths {
        let abs = root.join(rel);
        let meta = std::fs::metadata(&abs).map_err(|err| {
            mmd_diag(
                "RG-MMD-001",
                rel,
                1,
                format!("failed to stat spec file: {err}"),
                "ensure spec file exists and is accessible",
            )
        })?;
        let orig_perms = meta.permissions();
        let mut ro_perms = orig_perms.clone();
        ro_perms.set_readonly(true);
        std::fs::set_permissions(&abs, ro_perms).map_err(|err| {
            mmd_diag(
                "RG-MMD-001",
                rel,
                1,
                format!("failed to mark spec read-only: {err}"),
                "check filesystem permissions on spec file",
            )
        })?;
        rollback.record(abs, orig_perms);
    }
    Ok(())
}

struct ReadonlyRollbackGuard {
    entries: Vec<(std::path::PathBuf, std::fs::Permissions)>,
    committed: bool,
}

impl ReadonlyRollbackGuard {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            committed: false,
        }
    }

    fn record(&mut self, path: std::path::PathBuf, orig: std::fs::Permissions) {
        self.entries.push((path, orig));
    }

    const fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for ReadonlyRollbackGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for (path, perms) in &self.entries {
            drop(std::fs::set_permissions(path, perms.clone()));
        }
    }
}

fn parse_directive(
    comment: &str,
    line: usize,
    spec: &mut MermaidSpec,
) -> Result<(), RattleDiagnostic> {
    let Some((key, rest)) = comment.split_once(':') else {
        return Ok(());
    };
    let val = rest.trim();
    match key.trim() {
        "rust_layer" => {
            if let Some((id, target)) = val.split_once('=') {
                spec.layer_map
                    .insert(id.trim().to_owned(), target.trim().to_owned());
            }
        }
        "rust_mod" => {
            if let Some((id, target)) = val.split_once('=') {
                spec.mod_map
                    .insert(id.trim().to_owned(), target.trim().to_owned());
                spec.nodes.insert(id.trim().to_owned());
            }
        }
        "rust_trait" => {
            if let Some((id, target)) = val.split_once('=') {
                spec.trait_map
                    .insert(id.trim().to_owned(), target.trim().to_owned());
                spec.nodes.insert(id.trim().to_owned());
            }
        }
        "rust_enum" => {
            if let Some((id, target)) = val.split_once('=') {
                spec.enum_map
                    .insert(id.trim().to_owned(), target.trim().to_owned());
            }
        }
        "rust_state" => {
            if let Some((id, target)) = val.split_once('=') {
                spec.state_map
                    .insert(id.trim().to_owned(), target.trim().to_owned());
                spec.nodes.insert(id.trim().to_owned());
            }
        }
        "rust_terminal" => {
            spec.terminals.insert(val.to_owned());
        }
        "rust_fn" => {
            let Some((edge_part, target)) = val.split_once('=') else {
                return Err(mmd_diag(
                    "RG-MMD-001",
                    &spec.rel_path,
                    line,
                    "malformed rust_fn directive".to_owned(),
                    "use '%% rust_fn: Src --> Dst = crate::mod::fn_name'",
                ));
            };
            let Some((src, dst)) = split_mermaid_edge(edge_part.trim()) else {
                return Err(mmd_diag(
                    "RG-MMD-001",
                    &spec.rel_path,
                    line,
                    "malformed edge in rust_fn directive".to_owned(),
                    "use 'Src --> Dst'",
                ));
            };
            spec.fn_map.insert((src, dst), target.trim().to_owned());
        }
        _ => {}
    }
    Ok(())
}

fn split_mermaid_edge(line: &str) -> Option<(String, String)> {
    let (lhs_raw, rhs_raw) = if let Some((l, r)) = line.split_once("-->") {
        let lhs = l.split_once("--").map_or(l, |(a, _)| a);
        (lhs, r)
    } else if let Some((l, r)) = line.split_once("==>") {
        (l, r)
    } else if let Some((l, r)) = line.split_once("-.->") {
        (l, r)
    } else {
        return None;
    };
    let raw_src = lhs_raw.trim();
    let raw_dst = rhs_raw.trim().split(':').next()?.trim();
    let strip_shape = |s: &str| {
        if s == "[*]" {
            "[*]".to_owned()
        } else {
            s.trim_start_matches('|')
                .split(['[', '(', '{'])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned()
        }
    };
    let src = strip_shape(raw_src);
    let dst = strip_shape(raw_dst);
    (!src.is_empty() && !dst.is_empty()).then_some((src, dst))
}

#[cfg(test)]
mod tests {
    #[test]
    fn detects_dead_end_state_and_missing_transition_variant() {
        use super::{check_mermaid_code_diff, parse_mermaid_spec, validate_pre_lock};
        use crate::policy::RattleGateConfig;
        use std::collections::{BTreeMap, BTreeSet};
        let mmd = concat!(
            "stateDiagram-v2\n",
            "%% rust_enum: f = core::OrderState\n",
            "%% rust_state: A = OrderState::Draft\n",
            "%% rust_state: B = OrderState::Trap\n",
            "%% rust_fn: A --> B = core::to_trap\n",
            "[*] --> A\n",
            "A --> B\n",
        );
        let spec = parse_mermaid_spec("specs/order.mmd", mmd).unwrap();
        let mut pre = Vec::new();
        validate_pre_lock(&spec, &RattleGateConfig::default(), None, &mut pre);
        assert!(pre.iter().any(|d| d.rule_id == "RG-MMD-003"));

        let mut variants = BTreeMap::new();
        variants.insert(
            "OrderState".to_owned(),
            BTreeSet::from(["Draft".to_owned()]),
        );
        let diff = check_mermaid_code_diff(&spec, &BTreeSet::new(), &variants, &BTreeMap::new());
        assert!(
            diff.iter()
                .any(|d| d.rule_id == "RG-MMD-005" && d.message.contains("Trap"))
        );
    }
}
