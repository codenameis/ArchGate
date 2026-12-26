mod code_diff;
mod edge_lexer;
mod graph_checks;
mod parser;
mod state_diff;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::policy::{RattleDiagnostic, RattleGateConfig, normalize_rel_path};

use super::trust_lock::{load_trust_lock, save_trust_lock, sha256_file_checked};
pub use code_diff::{check_mermaid_code_diff, check_mermaid_code_diff_full};
use graph_checks::{mmd_diag, validate_pre_lock};
pub use parser::parse_mermaid_spec_entry as parse_mermaid_spec;
pub use state_diff::{FnStateTransitions, MermaidCodeFacts};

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
        match sha256_file_checked(root, &abs) {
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

    #[test]
    fn mermaid_extended_syntax_and_trait_diff() {
        use super::{MermaidCodeFacts, check_mermaid_code_diff_full, parse_mermaid_spec};

        let flow_mmd = concat!(
            "flowchart TD\n",
            "%% rust_layer: L0 = domain\n",
            "%% rust_mod: A = c::a\n",
            "%% rust_mod: B = c::b\n",
            "%% rust_trait: R = c::Repo\n",
            "subgraph L0[\"Core\"]\n",
            "  A[Alpha]\n",
            "  B[Beta]\n",
            "end\n",
            "A & B -->|\"uses\"| R\n",
            "A --> B\n",
        );
        let flow = parse_mermaid_spec("specs/flow.mmd", flow_mmd).unwrap();
        assert_eq!(flow.node_subgraphs.get("A").map(String::as_str), Some("L0"));
        assert_eq!(flow.node_subgraphs.get("B").map(String::as_str), Some("L0"));
        assert!(flow.edges.iter().any(|(s, d, _)| s == "A" && d == "R"));
        assert!(flow.edges.iter().any(|(s, d, _)| s == "B" && d == "R"));
        let mut facts = MermaidCodeFacts::default();
        facts
            .module_edges
            .insert(("c::a".to_owned(), "c::b".to_owned()));
        facts
            .trait_impl_edges
            .insert(("c::a".to_owned(), "c::Repo".to_owned()));
        facts
            .trait_impl_edges
            .insert(("c::b".to_owned(), "c::Repo".to_owned()));
        let missing = check_mermaid_code_diff_full(&flow, &facts);
        assert!(
            missing
                .iter()
                .any(|d| d.rule_id == "RG-MMD-005" && d.message.contains("Repo"))
        );
        let extra = parse_mermaid_spec(
            "specs/extra.mmd",
            "flowchart TD\n%% rust_mod: A = c::a\n%% rust_trait: R = c::Repo\nA[Alpha]\n",
        )
        .unwrap();
        facts.defined_traits.insert("c::Repo".to_owned());
        let extra_diags = check_mermaid_code_diff_full(&extra, &facts);
        assert!(
            extra_diags
                .iter()
                .any(|d| d.rule_id == "RG-MMD-006" && d.message.contains("Repo"))
        );
    }

    #[test]
    fn mermaid_state_diagram_code_minus_spec_and_source_guard() {
        use super::{
            FnStateTransitions, MermaidCodeFacts, check_mermaid_code_diff_full, parse_mermaid_spec,
        };
        use std::collections::BTreeSet;

        let state_mmd = concat!(
            "stateDiagram-v2\n",
            "%% rust_enum: st = c::OrderState\n",
            "%% rust_state: Draft = OrderState::Draft\n",
            "%% rust_state: Paid = OrderState::Paid\n",
            "%% rust_fn: Draft --> Paid = c::pay\n",
            "state \"Draft Order\" as Draft\n",
            "[*] --> Draft\n",
            "Draft --> Paid\n",
            "Paid --> [*]\n",
        );
        let spec = parse_mermaid_spec("specs/state.mmd", state_mmd).unwrap();
        let mut facts = MermaidCodeFacts::default();
        facts.enum_variants.insert(
            "OrderState".to_owned(),
            BTreeSet::from(["Draft".to_owned(), "Paid".to_owned(), "Ghost".to_owned()]),
        );
        let mut pay_tr = FnStateTransitions::default();
        pay_tr
            .matched_source_variants
            .insert(("OrderState".to_owned(), "Paid".to_owned()));
        pay_tr
            .constructed_variants
            .insert(("OrderState".to_owned(), "Paid".to_owned()));
        facts.fn_transitions.insert("c::pay".to_owned(), pay_tr);
        let mut revert_tr = FnStateTransitions::default();
        revert_tr
            .matched_source_variants
            .insert(("OrderState".to_owned(), "Paid".to_owned()));
        revert_tr
            .constructed_variants
            .insert(("OrderState".to_owned(), "Draft".to_owned()));
        facts
            .fn_transitions
            .insert("c::sneak_revert".to_owned(), revert_tr);
        let diags = check_mermaid_code_diff_full(&spec, &facts);
        assert!(
            diags
                .iter()
                .any(|d| d.rule_id == "RG-MMD-006" && d.message.contains("Ghost"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.rule_id == "RG-MMD-006" && d.message.contains("Paid -> Draft"))
        );
        assert!(
            diags
                .iter()
                .any(|d| d.rule_id == "RG-MMD-005" && d.message.contains("source state 'Draft'"))
        );
    }
}
