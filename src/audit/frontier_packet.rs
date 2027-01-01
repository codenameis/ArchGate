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
pub struct ArchitectureWarning {
    pub rule_id: String,
    pub category: String,
    pub file: String,
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedGovernanceNote {
    pub kind: String,
    pub id: String,
    pub scope: String,
    pub summary: String,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_context_refs: Vec<String>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessLogicReviewUnit {
    pub symbol_path: String,
    pub file_range: String,
    pub static_facts: StaticFacts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub focus_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_context_refs: Vec<String>,
    pub unified_diff_or_slice: String,
    pub paired_test_assertions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrontierReviewPacket {
    pub schema_version: String,
    workspace_meta: WorkspaceMeta,
    gate_attestation: GateAttestation,
    architecture_and_mermaid_summary: ArchitectureSummary,
    #[serde(default)]
    pub architecture_warnings: Vec<ArchitectureWarning>,
    #[serde(default)]
    pub approved_governance: Vec<ApprovedGovernanceNote>,
    pub resolved_signatures: Vec<ResolvedSignature>,
    pub escalated_suspicious_slices: Vec<EscalatedSlice>,
    pub business_logic_review_units: Vec<BusinessLogicReviewUnit>,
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

    pub fn apply_governance_and_rebudget(
        &mut self,
        warnings: Vec<ArchitectureWarning>,
        governance: Vec<ApprovedGovernanceNote>,
        max_tokens: usize,
    ) {
        self.architecture_warnings = warnings;
        self.approved_governance = governance;
        enforce_token_budget(self, max_tokens.max(512));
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
    arch: ArchitectureSummary,
    tier_statuses: (&str, &str, &str),
) -> FrontierReviewPacket {
    build_frontier_packet_with_facts(input, Vec::new(), max_tokens, arch, tier_statuses)
}

#[must_use]
pub fn build_frontier_packet_with_facts(
    input: PacketBuildInput,
    biz_facts: Vec<StaticFacts>,
    max_tokens: usize,
    arch: ArchitectureSummary,
    tier_statuses: (&str, &str, &str),
) -> FrontierReviewPacket {
    let biz_meta = biz_facts.into_iter().map(|f| (f, Vec::new())).collect();
    build_frontier_packet_for_review(input, biz_meta, max_tokens, arch, tier_statuses)
}

#[must_use]
pub(crate) fn build_frontier_packet_for_review(
    input: PacketBuildInput,
    biz_meta: Vec<(StaticFacts, Vec<String>)>,
    max_tokens: usize,
    mut arch: ArchitectureSummary,
    tier_statuses: (&str, &str, &str),
) -> FrontierReviewPacket {
    let escalated_suspicious_slices: Vec<EscalatedSlice> = input
        .slm_records
        .into_iter()
        .filter(|r| r.escalated)
        .map(|r| {
            let linked_context_refs = format_linked_context_refs(&r.candidate.static_facts);
            EscalatedSlice {
                request_id: r.candidate.request_id,
                task_kind: r.candidate.task_kind.as_str().to_owned(),
                slm_verdict: r.response.verdict.as_str().to_owned(),
                slm_confidence: r.response.confidence,
                slm_rationale: r.response.rationale,
                cited_lines: r.response.cited_lines,
                linked_context_refs,
                static_facts: r.candidate.static_facts,
                code_slice: r.candidate.code_slice,
            }
        })
        .collect();
    let mut meta_iter = biz_meta.into_iter();
    let business_logic_review_units = input
        .business_logic_review_units
        .into_iter()
        .map(|u| {
            let (static_facts, focus_reasons) = meta_iter.next().unwrap_or_default();
            let linked_context_refs = format_linked_context_refs(&static_facts);
            BusinessLogicReviewUnit {
                symbol_path: u.symbol_path,
                file_range: u.file_range,
                static_facts,
                focus_reasons,
                linked_context_refs,
                unified_diff_or_slice: u.unified_diff_or_slice,
                paired_test_assertions: u.paired_test_assertions,
            }
        })
        .collect();

    let explicit_review_questions = vec![
        "Verify domain formula correctness and sign conventions against business requirements (outside static/SLM scope).".to_owned(),
        "Verify loop/recursion termination and distributed liveness outside finite Mermaid state machines.".to_owned(),
        "Confirm any escalated unsafe/FFI or error-fallback slice satisfies caller invariants.".to_owned(),
        "Verify any escalated TOCTOU/lock-boundary, state-transition, or borrow-evasion suspect by inspecting the named callee body before fixing.".to_owned(),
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
        architecture_warnings: Vec::new(),
        approved_governance: Vec::new(),
        resolved_signatures: input.resolved_signatures,
        escalated_suspicious_slices,
        business_logic_review_units,
        explicit_review_questions,
    };

    enforce_token_budget(&mut packet, max_tokens.max(512));
    packet
}

fn format_linked_context_refs(sf: &StaticFacts) -> Vec<String> {
    sf.linked_context
        .iter()
        .map(|s| {
            format!(
                "{} {} ({}:{}..{})",
                s.relation, s.symbol, s.file, s.start_line, s.end_line
            )
        })
        .collect()
}

fn enforce_token_budget(packet: &mut FrontierReviewPacket, max_tokens: usize) {
    packet
        .business_logic_review_units
        .sort_by_key(|u| u.focus_reasons.is_empty());
    let measure =
        |p: &FrontierReviewPacket| serde_json::to_string(p).map_or(0, |s| s.len()).div_ceil(4);
    while measure(packet) > max_tokens {
        if let Some(u) = packet
            .business_logic_review_units
            .iter_mut()
            .rev()
            .find(|u| !u.static_facts.linked_context.is_empty())
        {
            u.static_facts.linked_context.clear();
            continue;
        }
        break;
    }
    while measure(packet) > max_tokens
        && packet
            .business_logic_review_units
            .last()
            .is_some_and(|u| u.focus_reasons.is_empty())
    {
        packet.business_logic_review_units.pop();
    }
    while measure(packet) > max_tokens && !packet.resolved_signatures.is_empty() {
        packet.resolved_signatures.pop();
    }
    while measure(packet) > max_tokens && packet.workspace_meta.touched_files.len() > 20 {
        packet.workspace_meta.touched_files.pop();
    }
    while measure(packet) > max_tokens && !packet.business_logic_review_units.is_empty() {
        packet.business_logic_review_units.pop();
    }
    packet.workspace_meta.estimated_tokens = measure(packet);
}

#[must_use]
pub fn render_packet_markdown(packet: &FrontierReviewPacket) -> String {
    let mut out = Vec::new();
    let wm = &packet.workspace_meta;
    let ga = &packet.gate_attestation;
    let m = &ga.mutation_summary;
    let arch = &packet.architecture_and_mermaid_summary;
    let edges = if arch.layer_edges_added.is_empty() {
        "none".to_owned()
    } else {
        arch.layer_edges_added.join(", ")
    };
    out.push(format!(
        "# Gate Attestation & Workspace Meta\n\
         - base_oid: `{}` | head_oid: `{}` | trust_lock: `{}` | est_tokens: `{}`\n\
         - tier0: `{}` | tier1: `{}` | tier2: `{}` | slm: `{}` | mutants: `{}/{}` (survived `{}`)\n\
         \n# Architecture & Mermaid Graph Diff Proof\n\
         - layer_edges_added: `{edges}` | specs_checked: `{}` | spec_minus_code: `{}` | code_minus_spec: `{}`",
        wm.base_oid, wm.head_oid, wm.trust_lock_sha256, wm.estimated_tokens,
        ga.tier0_trust, ga.tier1_clippy_forbid, ga.tier2_static, ga.slm_status,
        m.caught, m.total_mutants, m.survived,
        arch.mermaid_specs_checked.join(", "), arch.spec_minus_code.len(), arch.code_minus_spec.len()
    ));
    append_md_governance_sections(&mut out, packet);
    out.push("\n# Resolved External Signatures".to_owned());
    for s in &packet.resolved_signatures {
        out.push(format!(
            "- `{}` ({}): `{}`",
            s.symbol_path, s.defined_at, s.rendered_signature
        ));
    }
    append_md_slices_and_questions(&mut out, packet);
    out.join("\n") + "\n"
}

fn append_md_governance_sections(out: &mut Vec<String>, packet: &FrontierReviewPacket) {
    out.push(
        "\n# Architecture & Boundary Warnings (Action Required: Fix or Human-Approved Waiver)"
            .to_owned(),
    );
    if packet.architecture_warnings.is_empty() {
        out.push("- None".to_owned());
    }
    for w in &packet.architecture_warnings {
        out.push(format!(
            "- [{}] `{}` `{}:{}` — {}",
            w.category, w.rule_id, w.file, w.line, w.message
        ));
    }
    out.push("\n# Approved Governance Decisions & Active Waivers (Do Not Re-Flag)".to_owned());
    if packet.approved_governance.is_empty() {
        out.push("- None".to_owned());
    }
    for g in &packet.approved_governance {
        out.push(format!(
            "- [{}] `{}` ({}) — {}",
            g.kind, g.id, g.scope, g.summary
        ));
    }
}

fn append_md_slices_and_questions(out: &mut Vec<String>, packet: &FrontierReviewPacket) {
    out.push("\n# Escalated Suspicious Slices (Tier 3)".to_owned());
    if packet.escalated_suspicious_slices.is_empty() {
        out.push("- None".to_owned());
    }
    for e in &packet.escalated_suspicious_slices {
        let linked_line = if e.linked_context_refs.is_empty() {
            String::new()
        } else {
            format!(
                "\n- linked_context: `{}`",
                e.linked_context_refs.join("`, `")
            )
        };
        out.push(format!(
            "\n## {} — `{}` ({}, conf={:.2})\n- rationale: {}\n- cited_lines: `{:?}`{linked_line}\n```rust\n{}\n```",
            e.request_id, e.task_kind, e.slm_verdict, e.slm_confidence,
            e.slm_rationale, e.cited_lines, e.code_slice.numbered_code
        ));
    }
    out.push("\n# Business Logic Review Units".to_owned());
    for u in &packet.business_logic_review_units {
        let sf = &u.static_facts;
        let tag = if u.focus_reasons.is_empty() {
            ""
        } else {
            " [PRIORITY FORMULA/BOUNDARY]"
        };
        out.push(format!("\n## `{}` ({}){tag}", u.symbol_path, u.file_range));
        if !u.focus_reasons.is_empty() {
            out.push(format!("- focus_reasons: `{}`", u.focus_reasons.join(", ")));
        }
        if !u.linked_context_refs.is_empty() {
            out.push(format!(
                "- linked_context: `{}`",
                u.linked_context_refs.join("`, `")
            ));
        }
        out.push(format!(
            "- signature: `{}` | early_returns: `{:?}` | mutated: `{:?}` | param_to_return: `{}`",
            sf.fn_signature, sf.early_return_lines, sf.mutated_places, sf.param_to_return_connected
        ));
        if !u.paired_test_assertions.is_empty() {
            out.push("- paired_test_assertions:".to_owned());
            for a in &u.paired_test_assertions {
                out.push(format!("  - `{a}`"));
            }
        }
        out.push(format!("```rust\n{}\n```", u.unified_diff_or_slice));
    }
    out.push("\n# Explicit Frontier Review Questions".to_owned());
    for q in &packet.explicit_review_questions {
        out.push(format!("- {q}"));
    }
}

pub fn write_packet_bundle(out_dir: &Path, packet: &FrontierReviewPacket) -> Result<(), String> {
    let default_formats = ["json".to_owned(), "markdown".to_owned()];
    write_packet_bundle_with_formats(out_dir, packet, &default_formats)
}

pub fn write_packet_bundle_with_formats(
    out_dir: &Path,
    packet: &FrontierReviewPacket,
    formats: &[String],
) -> Result<(), String> {
    let want_json = formats.iter().any(|f| f.eq_ignore_ascii_case("json"));
    let want_md = formats
        .iter()
        .any(|f| f.eq_ignore_ascii_case("markdown") || f.eq_ignore_ascii_case("md"));
    if want_json {
        let json_path = out_dir.join("frontier_packet.json");
        workspace::write_json_atomic(&json_path, packet).map_err(|err| err.to_string())?;
    }
    if want_md {
        let md_path = out_dir.join("frontier_packet.md");
        let md = render_packet_markdown(packet);
        workspace::write_bytes_atomic(&md_path, md.as_bytes()).map_err(|err| err.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn builds_self_contained_frontier_packet_and_markdown() {
        use super::{
            MutationSummary, PacketBuildInput, build_frontier_packet, render_packet_markdown,
        };
        let mut packet = build_frontier_packet(PacketBuildInput {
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
        packet.apply_governance_and_rebudget(
            vec![super::ArchitectureWarning {
                rule_id: "ARCH-WARN-PASSTHROUGH".to_owned(),
                category: "Shallow Pass-Through".to_owned(),
                file: "src/core.rs".to_owned(),
                line: 10,
                message: "direct forward".to_owned(),
            }],
            vec![super::ApprovedGovernanceNote {
                kind: "decision".to_owned(),
                id: "D1".to_owned(),
                scope: "workspace".to_owned(),
                summary: "keep facade".to_owned(),
            }],
            12_000,
        );
        assert!(packet.workspace_meta.estimated_tokens > 0);
        let md = render_packet_markdown(&packet);
        assert!(md.contains("# Gate Attestation & Workspace Meta"));
        assert!(md.contains("# Architecture & Boundary Warnings"));
        assert!(md.contains("ARCH-WARN-PASSTHROUGH"));
        assert!(md.contains("# Approved Governance Decisions & Active Waivers"));
        assert!(md.contains("keep facade"));
        assert!(md.contains("# Explicit Frontier Review Questions"));
    }

    #[test]
    fn budget_preserves_formula_focus_units_over_noise_and_renders_assertions() {
        use super::{
            ArchitectureSummary, BusinessLogicUnit, MutationSummary, PacketBuildInput,
            ResolvedSignature, build_frontier_packet_for_review, render_packet_markdown,
        };
        use crate::graph::slice_facts::StaticFacts;
        let units = vec![
            BusinessLogicUnit {
                symbol_path: "src/domain.rs::plain".to_owned(),
                file_range: "src/domain.rs:1-40".to_owned(),
                unified_diff_or_slice: "x".repeat(3_000),
                paired_test_assertions: Vec::new(),
            },
            BusinessLogicUnit {
                symbol_path: "src/domain.rs::discounted_price".to_owned(),
                file_range: "src/domain.rs:50-55".to_owned(),
                unified_diff_or_slice: "price.saturating_add(discount)".to_owned(),
                paired_test_assertions: vec!["assert_eq!(got, 1200);".to_owned()],
            },
        ];
        let meta = vec![
            (StaticFacts::default(), Vec::new()),
            (
                StaticFacts::default(),
                vec!["formula:checked_math(saturating_add)".to_owned()],
            ),
        ];
        let sigs: Vec<ResolvedSignature> = (0..12)
            .map(|i| ResolvedSignature {
                symbol_path: format!("m::s{i}"),
                defined_at: "src/m.rs".to_owned(),
                rendered_signature: "y".repeat(200),
            })
            .collect();
        let pkt = build_frontier_packet_for_review(
            PacketBuildInput {
                base_oid: "a".to_owned(),
                head_oid: "b".to_owned(),
                trust_lock_sha256: "c".to_owned(),
                touched_files: vec!["src/domain.rs".to_owned()],
                slm_status: "DISABLED".to_owned(),
                mutation_summary: MutationSummary {
                    total_mutants: 0,
                    caught: 0,
                    excepted: 0,
                    survived: 0,
                    redundant_new_tests: 0,
                },
                mermaid_specs_checked: Vec::new(),
                resolved_signatures: sigs,
                slm_records: Vec::new(),
                business_logic_review_units: units,
            },
            meta,
            900,
            ArchitectureSummary {
                layer_edges_added: Vec::new(),
                mermaid_specs_checked: Vec::new(),
                spec_minus_code: Vec::new(),
                code_minus_spec: Vec::new(),
            },
            ("PASSED", "PASSED", "PASSED"),
        );
        assert!(
            pkt.estimated_tokens() <= 900,
            "est={}",
            pkt.estimated_tokens()
        );
        assert_eq!(pkt.business_logic_review_units.len(), 1);
        assert_eq!(
            pkt.business_logic_review_units[0].symbol_path,
            "src/domain.rs::discounted_price"
        );
        let md = render_packet_markdown(&pkt);
        assert!(md.contains("[PRIORITY FORMULA/BOUNDARY]"), "{md}");
        assert!(
            md.contains("focus_reasons: `formula:checked_math(saturating_add)`"),
            "{md}"
        );
        assert!(md.contains("assert_eq!(got, 1200);"), "{md}");
    }

    #[test]
    fn business_logic_unit_preserves_linked_context_refs_without_escalation() {
        use super::{
            ArchitectureSummary, BusinessLogicUnit, MutationSummary, PacketBuildInput,
            build_frontier_packet_for_review, render_packet_markdown,
        };
        use crate::graph::slice_facts::{LinkedContextSnippet, StaticFacts};

        let sf = StaticFacts {
            enclosing_fn: "collect_stylesheets_only".to_owned(),
            linked_context: vec![LinkedContextSnippet {
                relation: "sibling_parity".to_owned(),
                symbol: "mounter::compile_and_mount".to_owned(),
                file: "crates/preview/src/mounter.rs".to_owned(),
                start_line: 9,
                end_line: 43,
                code: "x".repeat(4_000),
            }],
            ..StaticFacts::default()
        };
        let pkt = build_frontier_packet_for_review(
            PacketBuildInput {
                base_oid: "a".to_owned(),
                head_oid: "b".to_owned(),
                trust_lock_sha256: "c".to_owned(),
                touched_files: vec!["crates/preview/src/mounter/styles.rs".to_owned()],
                slm_status: "PASSED".to_owned(),
                mutation_summary: MutationSummary {
                    total_mutants: 0,
                    caught: 0,
                    excepted: 0,
                    survived: 0,
                    redundant_new_tests: 0,
                },
                mermaid_specs_checked: Vec::new(),
                resolved_signatures: Vec::new(),
                slm_records: Vec::new(),
                business_logic_review_units: vec![BusinessLogicUnit {
                    symbol_path: "styles::collect_stylesheets_only".to_owned(),
                    file_range: "crates/preview/src/mounter/styles.rs:15..69".to_owned(),
                    unified_diff_or_slice: "15+ | pub fn collect_stylesheets_only() {}".to_owned(),
                    paired_test_assertions: Vec::new(),
                }],
            },
            vec![(sf, vec!["io:path_or_fs_policy".to_owned()])],
            700,
            ArchitectureSummary {
                layer_edges_added: Vec::new(),
                mermaid_specs_checked: Vec::new(),
                spec_minus_code: Vec::new(),
                code_minus_spec: Vec::new(),
            },
            ("PASSED", "PASSED", "PASSED"),
        );
        assert_eq!(pkt.escalated_suspicious_slices.len(), 0);
        assert_eq!(pkt.business_logic_review_units.len(), 1);
        let unit = &pkt.business_logic_review_units[0];
        assert_eq!(unit.static_facts.linked_context.len(), 0);
        assert_eq!(
            unit.linked_context_refs,
            vec!["sibling_parity mounter::compile_and_mount (crates/preview/src/mounter.rs:9..43)"]
        );
        let md = render_packet_markdown(&pkt);
        assert!(
            md.contains("linked_context: `sibling_parity mounter::compile_and_mount"),
            "{md}"
        );
    }
}
