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
    pub edges: Vec<(String, String, usize)>,
}

pub fn parse_mermaid_spec(rel_path: &str, raw: &str) -> Result<MermaidSpec, RattleDiagnostic> {
    let mut spec = MermaidSpec {
        rel_path: rel_path.to_owned(),
        ..MermaidSpec::default()
    };
    let mut started = false;
    for (idx, line_raw) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if !started {
            if line.starts_with("flowchart TD") || line.starts_with("flowchart LR") {
                spec.kind = Some(MermaidKind::Flowchart);
                started = true;
                continue;
            }
            if line.starts_with("stateDiagram-v2") {
                spec.kind = Some(MermaidKind::StateDiagramV2);
                started = true;
                continue;
            }
            return Err(mmd_diag(
                "RG-MMD-001",
                rel_path,
                line_no,
                format!("unsupported Mermaid header '{line}'"),
                "use 'flowchart TD', 'flowchart LR', or 'stateDiagram-v2'",
            ));
        }
        if let Some(comment) = line.strip_prefix("%%") {
            parse_directive(comment.trim(), line_no, &mut spec)?;
            continue;
        }
        if line.starts_with("subgraph ") || line == "end" || line.starts_with("classDef ") {
            continue;
        }
        if let Some((src, dst)) = split_mermaid_edge(line) {
            if src != "[*]" {
                spec.nodes.insert(src.clone());
            }
            if dst != "[*]" {
                spec.nodes.insert(dst.clone());
            }
            spec.edges.push((src, dst, line_no));
        }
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
        if let Ok(hash) = sha256_file(&abs) {
            hashes.insert(normalize_rel_path(rel), hash);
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
    for rel in spec_paths {
        let abs = root.join(rel);
        if let Ok(meta) = std::fs::metadata(&abs) {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            if let Err(err) = std::fs::set_permissions(&abs, perms) {
                return Err(vec![mmd_diag(
                    "RG-MMD-001",
                    rel,
                    1,
                    format!("failed to mark spec read-only: {err}"),
                    "check filesystem permissions on spec file",
                )]);
            }
        }
    }
    Ok(Vec::new())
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
    let sep = if line.contains("-->") {
        "-->"
    } else if line.contains("-.->") {
        "-.->"
    } else {
        return None;
    };
    let (lhs, rhs) = line.split_once(sep)?;
    let raw_src = lhs.trim();
    let raw_dst = rhs.trim().split(':').next()?.trim();
    let src = if raw_src == "[*]" {
        "[*]".to_owned()
    } else {
        raw_src.split('[').next()?.trim().to_owned()
    };
    let dst = if raw_dst == "[*]" {
        "[*]".to_owned()
    } else {
        raw_dst.split('[').next()?.trim().to_owned()
    };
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
