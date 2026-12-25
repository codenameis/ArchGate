use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::graph::slice_facts::{NumberedCodeSlice, StaticFacts};
use crate::policy::RATTLE_SCHEMA_VERSION;
use crate::workspace;

use super::slm_sidecar::SlmTriageRecord;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceMeta {
    pub base_oid: String,
    pub head_oid: String,
    pub trust_lock_sha256: String,
    pub touched_files: Vec<String>,
    pub estimated_tokens: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationSummary {
    pub total_mutants: usize,
    pub caught: usize,
    pub excepted: usize,
    pub survived: usize,
    pub redundant_new_tests: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateAttestation {
    pub tier0_trust: String,
    pub tier1_clippy_forbid: String,
    pub tier2_static: String,
    pub slm_status: String,
    pub mutation_summary: MutationSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchitectureSummary {
    pub layer_edges_added: Vec<String>,
    pub mermaid_specs_checked: Vec<String>,
    pub spec_minus_code: Vec<String>,
    pub code_minus_spec: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSignature {
    pub symbol_path: String,
    pub defined_at: String,
    pub rendered_signature: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EscalatedSlice {
    pub request_id: String,
    pub task_kind: String,
    pub slm_verdict: String,
    pub slm_confidence: f64,
    pub slm_rationale: String,
    pub cited_lines: Vec<usize>,
    pub static_facts: StaticFacts,
    pub code_slice: NumberedCodeSlice,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessLogicUnit {
    pub symbol_path: String,
    pub file_range: String,
    pub unified_diff_or_slice: String,
    pub paired_test_assertions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrontierReviewPacket {
    pub schema_version: String,
    workspace_meta: WorkspaceMeta,
    gate_attestation: GateAttestation,
    architecture_and_mermaid_summary: ArchitectureSummary,
    pub resolved_signatures: Vec<ResolvedSignature>,
    pub escalated_suspicious_slices: Vec<EscalatedSlice>,
    pub business_logic_review_units: Vec<BusinessLogicUnit>,
    pub explicit_review_questions: Vec<String>,
}

impl FrontierReviewPacket {
    #[must_use]
    pub fn slm_status(&self) -> &str {
        &self.gate_attestation.slm_status
    }

    #[must_use]
    pub const fn estimated_tokens(&self) -> usize {
        self.workspace_meta.estimated_tokens
    }
}

pub struct PacketBuildInput {
    pub base_oid: String,
    pub head_oid: String,
    pub trust_lock_sha256: String,
    pub touched_files: Vec<String>,
    pub slm_status: String,
    pub mutation_summary: MutationSummary,
    pub mermaid_specs_checked: Vec<String>,
    pub resolved_signatures: Vec<ResolvedSignature>,
    pub slm_records: Vec<SlmTriageRecord>,
    pub business_logic_review_units: Vec<BusinessLogicUnit>,
}

#[must_use]
pub fn build_frontier_packet(input: PacketBuildInput) -> FrontierReviewPacket {
    build_frontier_packet_with_budget(
        input,
        12_000,
        ArchitectureSummary {
            layer_edges_added: Vec::new(),
            mermaid_specs_checked: Vec::new(),
            spec_minus_code: Vec::new(),
            code_minus_spec: Vec::new(),
        },
        ("PASSED", "PASSED", "PASSED"),
    )
}

#[must_use]
pub fn build_frontier_packet_with_budget(
    input: PacketBuildInput,
    max_tokens: usize,
    mut arch: ArchitectureSummary,
    tier_statuses: (&str, &str, &str),
) -> FrontierReviewPacket {
    let escalated_suspicious_slices: Vec<EscalatedSlice> = input
        .slm_records
        .into_iter()
        .filter(|r| r.escalated)
        .map(|r| EscalatedSlice {
            request_id: r.candidate.request_id,
            task_kind: r.candidate.task_kind.as_str().to_owned(),
            slm_verdict: r.response.verdict.as_str().to_owned(),
            slm_confidence: r.response.confidence,
            slm_rationale: r.response.rationale,
            cited_lines: r.response.cited_lines,
            static_facts: r.candidate.static_facts,
            code_slice: r.candidate.code_slice,
        })
        .collect();

    let explicit_review_questions = vec![
        "Verify domain formula correctness and sign conventions against business requirements (outside static/SLM scope).".to_owned(),
        "Verify loop/recursion termination and distributed liveness outside finite Mermaid state machines.".to_owned(),
        "Confirm any escalated unsafe/FFI or error-fallback slice satisfies caller invariants.".to_owned(),
    ];
    if arch.mermaid_specs_checked.is_empty() {
        arch.mermaid_specs_checked = input.mermaid_specs_checked;
    }

    let mut packet = FrontierReviewPacket {
        schema_version: RATTLE_SCHEMA_VERSION.to_owned(),
        workspace_meta: WorkspaceMeta {
            base_oid: input.base_oid,
            head_oid: input.head_oid,
            trust_lock_sha256: input.trust_lock_sha256,
            touched_files: input.touched_files,
            estimated_tokens: 0,
        },
        gate_attestation: GateAttestation {
            tier0_trust: tier_statuses.0.to_owned(),
            tier1_clippy_forbid: tier_statuses.1.to_owned(),
            tier2_static: tier_statuses.2.to_owned(),
            slm_status: input.slm_status,
            mutation_summary: input.mutation_summary,
        },
        architecture_and_mermaid_summary: arch,
        resolved_signatures: input.resolved_signatures,
        escalated_suspicious_slices,
        business_logic_review_units: input.business_logic_review_units,
        explicit_review_questions,
    };

    enforce_token_budget(&mut packet, max_tokens.max(512));
    packet
}

fn enforce_token_budget(packet: &mut FrontierReviewPacket, max_tokens: usize) {
    let measure =
        |p: &FrontierReviewPacket| serde_json::to_string(p).map_or(0, |s| s.len()).div_ceil(4);
    while measure(packet) > max_tokens && !packet.business_logic_review_units.is_empty() {
        packet.business_logic_review_units.pop();
    }
    while measure(packet) > max_tokens && !packet.resolved_signatures.is_empty() {
        packet.resolved_signatures.pop();
    }
    while measure(packet) > max_tokens && packet.workspace_meta.touched_files.len() > 20 {
        packet.workspace_meta.touched_files.pop();
    }
    packet.workspace_meta.estimated_tokens = measure(packet);
}

#[must_use]
pub fn render_packet_markdown(packet: &FrontierReviewPacket) -> String {
    let mut md = String::new();
    push_ln(&mut md, "# Gate Attestation & Workspace Meta");
    push_ln(
        &mut md,
        &format!(
            "- base_oid: `{}` | head_oid: `{}` | trust_lock: `{}` | est_tokens: `{}`",
            packet.workspace_meta.base_oid,
            packet.workspace_meta.head_oid,
            packet.workspace_meta.trust_lock_sha256,
            packet.workspace_meta.estimated_tokens
        ),
    );
    let m = &packet.gate_attestation.mutation_summary;
    push_ln(
        &mut md,
        &format!(
            "- tier0: `{}` | tier1: `{}` | tier2: `{}` | slm: `{}` | mutants: `{}/{}` (survived `{}`)",
            packet.gate_attestation.tier0_trust,
            packet.gate_attestation.tier1_clippy_forbid,
            packet.gate_attestation.tier2_static,
            packet.gate_attestation.slm_status,
            m.caught,
            m.total_mutants,
            m.survived
        ),
    );
    push_ln(&mut md, "\n# Architecture & Mermaid Graph Diff Proof");
    push_ln(
        &mut md,
        &format!(
            "- specs_checked: `{}` | spec_minus_code: `{}` | code_minus_spec: `{}`",
            packet
                .architecture_and_mermaid_summary
                .mermaid_specs_checked
                .join(", "),
            packet
                .architecture_and_mermaid_summary
                .spec_minus_code
                .len(),
            packet
                .architecture_and_mermaid_summary
                .code_minus_spec
                .len()
        ),
    );
    push_ln(&mut md, "\n# Resolved External Signatures");
    for sig in &packet.resolved_signatures {
        push_ln(
            &mut md,
            &format!(
                "- `{}` ({}): `{}`",
                sig.symbol_path, sig.defined_at, sig.rendered_signature
            ),
        );
    }
    append_md_slices_and_questions(&mut md, packet);
    md
}

fn append_md_slices_and_questions(md: &mut String, packet: &FrontierReviewPacket) {
    push_ln(md, "\n# Escalated Suspicious Slices (Tier 3)");
    if packet.escalated_suspicious_slices.is_empty() {
        push_ln(md, "- None");
    }
    for esc in &packet.escalated_suspicious_slices {
        push_ln(
            md,
            &format!(
                "\n## {} — `{}` ({}, conf={:.2})\n- rationale: {}\n- cited_lines: `{:?}`\n```rust\n{}\n```",
                esc.request_id,
                esc.task_kind,
                esc.slm_verdict,
                esc.slm_confidence,
                esc.slm_rationale,
                esc.cited_lines,
                esc.code_slice.numbered_code
            ),
        );
    }
    push_ln(md, "\n# Business Logic Review Units");
    for unit in &packet.business_logic_review_units {
        push_ln(
            md,
            &format!(
                "\n## `{}` ({})\n```rust\n{}\n```",
                unit.symbol_path, unit.file_range, unit.unified_diff_or_slice
            ),
        );
    }
    push_ln(md, "\n# Explicit Frontier Review Questions");
    for q in &packet.explicit_review_questions {
        push_ln(md, &format!("- {q}"));
    }
}

fn push_ln(buf: &mut String, line: &str) {
    buf.push_str(line);
    buf.push('\n');
}

pub fn write_packet_bundle(out_dir: &Path, packet: &FrontierReviewPacket) -> Result<(), String> {
    let json_path = out_dir.join("frontier_packet.json");
    let md_path = out_dir.join("frontier_packet.md");
    workspace::write_json_atomic(&json_path, packet).map_err(|err| err.to_string())?;
    let md = render_packet_markdown(packet);
    workspace::write_bytes_atomic(&md_path, md.as_bytes()).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn builds_self_contained_frontier_packet_and_markdown() {
        use super::{
            MutationSummary, PacketBuildInput, build_frontier_packet, render_packet_markdown,
        };
        let packet = build_frontier_packet(PacketBuildInput {
            base_oid: "abc".to_owned(),
            head_oid: "def".to_owned(),
            trust_lock_sha256: "0000".to_owned(),
            touched_files: vec!["src/core.rs".to_owned()],
            slm_status: "PASSED".to_owned(),
            mutation_summary: MutationSummary {
                total_mutants: 4,
                caught: 4,
                excepted: 0,
                survived: 0,
                redundant_new_tests: 0,
            },
            mermaid_specs_checked: vec!["specs/core.mmd".to_owned()],
            resolved_signatures: Vec::new(),
            slm_records: Vec::new(),
            business_logic_review_units: Vec::new(),
        });
        assert!(packet.workspace_meta.estimated_tokens > 0);
        let md = render_packet_markdown(&packet);
        assert!(md.contains("# Gate Attestation & Workspace Meta"));
        assert!(md.contains("# Explicit Frontier Review Questions"));
    }
}
