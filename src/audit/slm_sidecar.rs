mod diff_coherence;
mod http_loopback;
mod model_assets;
mod prompt_rubric;
mod server_guard;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::slice_facts::{SlmSliceCandidate, SlmTaskKind};
use crate::policy::SlmSidecarCfg;

pub use diff_coherence::{
    CROSS_FILE_RULE_ID, CrossFileAuditResult, CrossFileDiffPacket, CrossFileFinding,
    audit_cross_file_diff,
};
pub use http_loopback::LoopbackEndpoint;
pub use server_guard::SidecarSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlmVerdict {
    Violation,
    Benign,
    Uncertain,
}

impl SlmVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Violation => "VIOLATION",
            Self::Benign => "BENIGN",
            Self::Uncertain => "UNCERTAIN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlmTriageResponse {
    pub request_id: String,
    pub task_kind: SlmTaskKind,
    pub cited_lines: Vec<usize>,
    pub rationale: String,
    pub verdict: SlmVerdict,
    pub confidence: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SlmTriageRecord {
    pub candidate: SlmSliceCandidate,
    pub response: SlmTriageResponse,
    pub escalated: bool,
}

#[derive(Debug, Error)]
pub enum SlmClientError {
    #[error("non-loopback SLM endpoint rejected: {0}")]
    NonLoopbackEndpoint(String),
    #[error("invalid SLM endpoint URL: {0}")]
    InvalidEndpoint(String),
    #[error("SLM server unreachable: {0}")]
    Unreachable(String),
    #[error("SLM HTTP error ({status}): {body}")]
    HttpStatus { status: u16, body: String },
    #[error("SLM response protocol error: {0}")]
    Protocol(String),
    #[error("model integrity check failed: {0}")]
    Integrity(String),
}

#[must_use]
pub fn should_escalate(
    task_kind: SlmTaskKind,
    response: &SlmTriageResponse,
    cfg: &SlmSidecarCfg,
) -> bool {
    match task_kind {
        SlmTaskKind::UnsafeSafetyCommentAlignment => {
            response.verdict != SlmVerdict::Benign
                || response.confidence < cfg.tcb_soundness_confidence_min
        }
        SlmTaskKind::ErrSwallowVsFallback
        | SlmTaskKind::BorrowEvasionCloneOrParseViolation
        | SlmTaskKind::SemanticHollowStub => {
            response.verdict == SlmVerdict::Violation
                && response.confidence >= cfg.escalation_confidence_threshold
        }
        SlmTaskKind::DiffLogicAndInvariantScout | SlmTaskKind::TestOracleQuality => {
            (response.verdict == SlmVerdict::Violation
                && response.confidence >= cfg.diff_scout_confidence_threshold)
                || (response.verdict == SlmVerdict::Uncertain
                    && response.confidence
                        >= (cfg.diff_scout_confidence_threshold + 0.05).min(0.95))
        }
    }
}

pub fn triage_candidates(
    root: &Path,
    cfg: &SlmSidecarCfg,
    candidates: &[SlmSliceCandidate],
    autostart: bool,
) -> Result<Vec<SlmTriageRecord>, SlmClientError> {
    triage_candidates_with_log(
        root,
        cfg,
        candidates,
        autostart,
        ".rattle-gate/slm_audit.jsonl",
    )
}

pub fn triage_candidates_with_log(
    root: &Path,
    cfg: &SlmSidecarCfg,
    candidates: &[SlmSliceCandidate],
    autostart: bool,
    audit_log_rel: &str,
) -> Result<Vec<SlmTriageRecord>, SlmClientError> {
    triage_candidates_optional_log(root, cfg, candidates, autostart, Some(audit_log_rel))
}

pub fn triage_candidates_optional_log(
    root: &Path,
    cfg: &SlmSidecarCfg,
    candidates: &[SlmSliceCandidate],
    autostart: bool,
    audit_log_rel: Option<&str>,
) -> Result<Vec<SlmTriageRecord>, SlmClientError> {
    let endpoint = LoopbackEndpoint::parse(&cfg.endpoint)?;
    let session = server_guard::ensure_sidecar_session(root, &endpoint, cfg, autostart)?;
    let records = triage_with_session(&endpoint, &session, cfg, candidates)?;
    if let Some(rel) = audit_log_rel {
        append_slm_audit_log(root, rel, &records)?;
    }
    Ok(records)
}

pub fn triage_and_audit_diff(
    root: &Path,
    cfg: &SlmSidecarCfg,
    candidates: &[SlmSliceCandidate],
    diff_packet: Option<&CrossFileDiffPacket>,
    autostart: bool,
    audit_log_rel: Option<&str>,
) -> Result<(Vec<SlmTriageRecord>, Option<CrossFileAuditResult>), SlmClientError> {
    let endpoint = LoopbackEndpoint::parse(&cfg.endpoint)?;
    let session = server_guard::ensure_sidecar_session(root, &endpoint, cfg, autostart)?;
    let records = if candidates.is_empty() {
        Vec::new()
    } else {
        triage_with_session(&endpoint, &session, cfg, candidates)?
    };
    if let Some(rel) = audit_log_rel {
        append_slm_audit_log(root, rel, &records)?;
    }
    let cross = if let Some(pkt) = diff_packet {
        let mut enriched = pkt.clone();
        for rec in records.iter().filter(|r| r.escalated) {
            enriched.stage3a_summary.push(format!(
                "{}:{} [{}] {}",
                rec.candidate.code_slice.file,
                rec.candidate.target_line,
                rec.candidate.candidate_rule_id,
                rec.response.rationale
            ));
        }
        Some(diff_coherence::audit_cross_file_diff_with_endpoint(
            &endpoint,
            session.is_gpt_oss_harmony(),
            cfg,
            &enriched,
        )?)
    } else {
        None
    };
    Ok((records, cross))
}

fn triage_with_session(
    endpoint: &LoopbackEndpoint,
    session: &SidecarSession,
    cfg: &SlmSidecarCfg,
    candidates: &[SlmSliceCandidate],
) -> Result<Vec<SlmTriageRecord>, SlmClientError> {
    let cap = cfg
        .max_slices_per_audit
        .saturating_add(cfg.max_diff_scout_slices)
        .saturating_add(cfg.max_test_scout_slices)
        .min(candidates.len());
    let slice = candidates.get(..cap).unwrap_or(&[]);
    // Group by task_kind for llama-server KV-cache system-prompt prefix reuse.
    let mut order: Vec<usize> = (0..slice.len()).collect();
    order.sort_by_key(|&i| (slice.get(i).map_or(u8::MAX, |c| c.task_kind.priority()), i));
    let mut slots: Vec<Option<SlmTriageRecord>> = vec![None; slice.len()];
    for idx in order {
        let Some(cand) = slice.get(idx) else {
            continue;
        };
        let is_tcb = cand.task_kind == SlmTaskKind::UnsafeSafetyCommentAlignment;
        let timeout = Duration::from_millis(if is_tcb {
            cfg.tcb_timeout_ms
        } else {
            cfg.timeout_ms
        });
        let mut response = call_single(endpoint, cfg, cand, timeout, session.is_gpt_oss_harmony())?;
        let mut escalated = should_escalate(cand.task_kind, &response, cfg);
        if !escalated
            && let Some(reason) = high_risk_side_effect_override(cand, response.confidence)
        {
            escalated = true;
            response.rationale = format!(
                "[HARNESS FAIL-CLOSED: {reason}] (SLM={}, conf={:.2}: {})",
                response.verdict.as_str(),
                response.confidence,
                response.rationale
            );
        }
        if let Some(slot) = slots.get_mut(idx) {
            *slot = Some(SlmTriageRecord {
                candidate: cand.clone(),
                response,
                escalated,
            });
        }
    }
    Ok(slots.into_iter().flatten().collect())
}

fn high_risk_side_effect_override(
    cand: &SlmSliceCandidate,
    confidence: f64,
) -> Option<&'static str> {
    if cand.task_kind != SlmTaskKind::DiffLogicAndInvariantScout {
        return None;
    }
    let primary = cand.code_slice.numbered_code.as_str();
    let linked = &cand.static_facts.linked_context;
    for snip in linked.iter().filter(|s| s.relation == "sibling_parity") {
        let map_asym = ["BTreeMap", "HashMap", "HashSet"]
            .iter()
            .any(|tok| primary.contains(tok) != snip.code.contains(tok));
        let policy_asym = [
            ".extension(",
            ".to_ascii_lowercase(",
            "eq_ignore_ascii_case",
        ]
        .iter()
        .any(|tok| primary.contains(tok) && !snip.code.contains(tok));
        if map_asym || policy_asym {
            return Some("dual-path sibling_parity ordering/filter/case asymmetry");
        }
    }
    let has_owner = linked.iter().any(|s| s.relation == "owner_state");
    let has_caller = linked.iter().any(|s| s.relation == "caller_site");
    let fallible = !cand.static_facts.early_return_lines.is_empty()
        || primary.contains('?')
        || primary.contains("Err(");
    if has_owner
        && has_caller
        && !cand.static_facts.mutated_places.is_empty()
        && fallible
        && confidence < 0.85
    {
        return Some(
            "mutated owner_state with early-return/fallible path and external caller_site",
        );
    }
    None
}

fn call_single(
    endpoint: &LoopbackEndpoint,
    cfg: &SlmSidecarCfg,
    cand: &SlmSliceCandidate,
    timeout: Duration,
    is_gpt_oss_harmony: bool,
) -> Result<SlmTriageResponse, SlmClientError> {
    let body = if is_gpt_oss_harmony {
        prompt_rubric::build_chat_request_json_with_mode(
            cfg,
            cand,
            prompt_rubric::ReasoningFlavor::GptOssHarmony,
            prompt_rubric::ResponseFormatMode::JsonSchema,
        )?
    } else {
        prompt_rubric::build_chat_request_json(cfg, cand)?
    };
    let first = endpoint
        .post_chat_completions(&body, timeout)
        .and_then(|raw| prompt_rubric::parse_chat_completion_response(&raw, cand));
    match first {
        Ok(parsed) => Ok(parsed),
        Err(SlmClientError::HttpStatus { status: 500, .. } | SlmClientError::Protocol(_))
            if is_gpt_oss_harmony =>
        {
            let fallback_body = prompt_rubric::build_chat_request_json_with_mode(
                cfg,
                cand,
                prompt_rubric::ReasoningFlavor::GptOssHarmony,
                prompt_rubric::ResponseFormatMode::JsonObject,
            )?;
            let raw_http = endpoint.post_chat_completions(&fallback_body, timeout)?;
            prompt_rubric::parse_chat_completion_response(&raw_http, cand)
        }
        Err(err) => Err(err),
    }
}

fn append_slm_audit_log(
    root: &Path,
    audit_log_rel: &str,
    records: &[SlmTriageRecord],
) -> Result<(), SlmClientError> {
    if records.is_empty() {
        return Ok(());
    }
    let log_path = root.join(audit_log_rel);
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| {
            SlmClientError::Protocol(format!("slm audit log mkdir failed: {err}"))
        })?;
    }
    let mut buf = String::new();
    for rec in records {
        let line = serde_json::to_string(rec).map_err(|err| {
            SlmClientError::Protocol(format!("slm audit serialize failed: {err}"))
        })?;
        buf.push_str(&line);
        buf.push('\n');
    }
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|err| SlmClientError::Protocol(format!("slm audit log open failed: {err}")))?;
    file.write_all(buf.as_bytes())
        .map_err(|err| SlmClientError::Protocol(format!("slm audit log write failed: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_non_loopback_endpoint() {
        use super::{LoopbackEndpoint, SlmClientError};
        let err =
            LoopbackEndpoint::parse("https://api.example.com/v1/chat/completions").unwrap_err();
        assert!(matches!(err, SlmClientError::NonLoopbackEndpoint(_)));
        let err_ip =
            LoopbackEndpoint::parse("http://8.8.8.8:8091/v1/chat/completions").unwrap_err();
        assert!(matches!(err_ip, SlmClientError::NonLoopbackEndpoint(_)));
    }

    #[test]
    fn fail_closed_threshold_escalates_low_confidence_tcb_benign() {
        use super::{SlmTriageResponse, SlmVerdict, should_escalate};
        use crate::graph::slice_facts::SlmTaskKind;
        use crate::policy::SlmSidecarCfg;
        assert!(should_escalate(
            SlmTaskKind::UnsafeSafetyCommentAlignment,
            &SlmTriageResponse {
                request_id: "x".to_owned(),
                task_kind: SlmTaskKind::UnsafeSafetyCommentAlignment,
                cited_lines: vec![1],
                rationale: "uncertain".to_owned(),
                verdict: SlmVerdict::Benign,
                confidence: 0.60,
            },
            &SlmSidecarCfg::default()
        ));
    }

    #[test]
    fn diff_scout_escalation_thresholds_match_policy() {
        use super::{SlmTriageResponse, SlmVerdict, should_escalate};
        use crate::graph::slice_facts::SlmTaskKind;
        use crate::policy::SlmSidecarCfg;

        let cfg = SlmSidecarCfg::default();
        let make = |verdict, confidence| SlmTriageResponse {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            cited_lines: vec![1],
            rationale: "check callee lock scope".to_owned(),
            verdict,
            confidence,
        };
        assert!(should_escalate(
            SlmTaskKind::DiffLogicAndInvariantScout,
            &make(SlmVerdict::Violation, 0.70),
            &cfg
        ));
        assert!(!should_escalate(
            SlmTaskKind::DiffLogicAndInvariantScout,
            &make(SlmVerdict::Violation, 0.69),
            &cfg
        ));
        assert!(should_escalate(
            SlmTaskKind::DiffLogicAndInvariantScout,
            &make(SlmVerdict::Uncertain, 0.75),
            &cfg
        ));
        assert!(!should_escalate(
            SlmTaskKind::DiffLogicAndInvariantScout,
            &make(SlmVerdict::Uncertain, 0.74),
            &cfg
        ));
        assert!(!should_escalate(
            SlmTaskKind::DiffLogicAndInvariantScout,
            &make(SlmVerdict::Benign, 0.99),
            &cfg
        ));
    }

    #[test]
    fn triage_cap_preserves_diff_scout_budget_alongside_base_slices() {
        use super::triage_candidates;
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::policy::SlmSidecarCfg;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tempfile::TempDir;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut replies = [
                ("triage-0001", "ERR_SWALLOW_VS_FALLBACK"),
                ("scout-0001", "DIFF_LOGIC_AND_INVARIANT_SCOUT"),
            ]
            .into_iter();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 8192];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("GET /health") {
                    r#"{"status":"ok"}"#.to_owned()
                } else {
                    let (req_id, kind) = replies.next().unwrap();
                    let content = serde_json::json!({
                        "request_id": req_id,
                        "task_kind": kind,
                        "cited_lines": [1],
                        "rationale": "ok",
                        "verdict": "BENIGN",
                        "confidence": 0.9
                    })
                    .to_string();
                    serde_json::json!({
                        "choices": [{ "message": { "content": content } }]
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let make_cand = |id: &str, kind: SlmTaskKind, rule: &str| SlmSliceCandidate {
            request_id: id.to_owned(),
            task_kind: kind,
            candidate_rule_id: rule.to_owned(),
            target_line: 1,
            static_facts: StaticFacts::default(),
            code_slice: NumberedCodeSlice {
                file: "src/a.rs".to_owned(),
                start_line: 1,
                end_line: 1,
                line_count: 1,
                numbered_code: "1+ | fn a() {}".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let cands = vec![
            make_cand(
                "triage-0001",
                SlmTaskKind::ErrSwallowVsFallback,
                "RG-SLM-001",
            ),
            make_cand(
                "scout-0001",
                SlmTaskKind::DiffLogicAndInvariantScout,
                "RG-SLM-005",
            ),
        ];
        let cfg = SlmSidecarCfg {
            endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
            max_slices_per_audit: 1,
            max_diff_scout_slices: 1,
            ..SlmSidecarCfg::default()
        };
        let tmp = TempDir::new().unwrap();
        let records = triage_candidates(tmp.path(), &cfg, &cands, false).unwrap();
        handle.join().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].candidate.request_id, "triage-0001");
        assert_eq!(records[1].candidate.request_id, "scout-0001");
    }

    #[test]
    fn triages_via_mock_loopback_server_and_applies_fail_closed_threshold() {
        use super::{SlmVerdict, triage_candidates};
        use crate::graph::slice_facts::extract_slm_candidates;
        use crate::policy::SlmSidecarCfg;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use tempfile::TempDir;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 8192];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /health") {
                    let body = r#"{"status":"ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let content = serde_json::json!({
                        "request_id": "triage-0001",
                        "task_kind": "UNSAFE_SAFETY_COMMENT_ALIGNMENT",
                        "cited_lines": [2, 5, 7],
                        "rationale": "Guard checks idx < buf.len() but u16 read needs idx + 2 <= buf.len().",
                        "verdict": "VIOLATION",
                        "confidence": 0.93
                    })
                    .to_string();
                    let body = serde_json::json!({
                        "choices": [{ "message": { "content": content } }]
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
        });

        let tmp = TempDir::new().unwrap();
        let src = concat!(
            "pub fn load_pair(buf: &[u8], idx: usize) -> Option<u16> {\n",
            "    if idx >= buf.len() { return None; }\n",
            "    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();\n",
            "    // SAFETY: idx checked above\n",
            "    Some(unsafe { core::ptr::read_unaligned(ptr) })\n",
            "}\n",
        );
        let cands = extract_slm_candidates("src/simd.rs", src, "app_shell", 80, 0);
        let cfg = SlmSidecarCfg {
            endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
            tcb_enable_thinking: false,
            ..SlmSidecarCfg::default()
        };
        let records = triage_candidates(tmp.path(), &cfg, &cands, false).unwrap();
        handle.join().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].response.verdict, SlmVerdict::Violation);
        assert!(records[0].escalated);
    }

    #[test]
    fn test_oracle_escalation_and_cap_accounting() {
        use super::{SlmTriageResponse, SlmVerdict, should_escalate, triage_candidates};
        use crate::graph::slice_facts::{
            NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::policy::SlmSidecarCfg;
        use std::io::{Read, Write};
        let cfg = SlmSidecarCfg::default();
        let resp = |v, c| SlmTriageResponse {
            request_id: "test-scout-0001".to_owned(),
            task_kind: SlmTaskKind::TestOracleQuality,
            cited_lines: vec![1],
            rationale: "r".to_owned(),
            verdict: v,
            confidence: c,
        };
        assert!(should_escalate(
            SlmTaskKind::TestOracleQuality,
            &resp(SlmVerdict::Violation, 0.70),
            &cfg
        ));
        assert!(!should_escalate(
            SlmTaskKind::TestOracleQuality,
            &resp(SlmVerdict::Uncertain, 0.74),
            &cfg
        ));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut replies = [
                ("triage-0001", "ERR_SWALLOW_VS_FALLBACK"),
                ("scout-0001", "DIFF_LOGIC_AND_INVARIANT_SCOUT"),
                ("test-scout-0001", "TEST_ORACLE_QUALITY"),
            ]
            .into_iter();
            for _ in 0..4 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 8192];
                let n = s.read(&mut buf).unwrap();
                let body = if String::from_utf8_lossy(&buf[..n]).starts_with("GET /health") {
                    r#"{"status":"ok"}"#.to_owned()
                } else {
                    let (id, kind) = replies.next().unwrap();
                    let inner = serde_json::json!({"request_id": id, "task_kind": kind, "cited_lines": [1], "rationale": "ok", "verdict": "BENIGN", "confidence": 0.9}).to_string();
                    serde_json::json!({ "choices": [{ "message": { "content": inner } }] })
                        .to_string()
                };
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            }
        });
        let mk = |id: &str, k: SlmTaskKind, r: &str| SlmSliceCandidate {
            request_id: id.to_owned(),
            task_kind: k,
            candidate_rule_id: r.to_owned(),
            target_line: 1,
            static_facts: StaticFacts::default(),
            code_slice: NumberedCodeSlice {
                file: "tests/a.rs".to_owned(),
                start_line: 1,
                end_line: 1,
                line_count: 1,
                numbered_code: "1+ | assert!(true);".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let cands = vec![
            mk(
                "triage-0001",
                SlmTaskKind::ErrSwallowVsFallback,
                "RG-SLM-001",
            ),
            mk(
                "scout-0001",
                SlmTaskKind::DiffLogicAndInvariantScout,
                "RG-SLM-005",
            ),
            mk(
                "test-scout-0001",
                SlmTaskKind::TestOracleQuality,
                "RG-SLM-006",
            ),
        ];
        let tmp = tempfile::TempDir::new().unwrap();
        let records = triage_candidates(
            tmp.path(),
            &SlmSidecarCfg {
                endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
                max_slices_per_audit: 1,
                max_diff_scout_slices: 1,
                max_test_scout_slices: 1,
                ..SlmSidecarCfg::default()
            },
            &cands,
            false,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[2].candidate.request_id, "test-scout-0001");
    }

    #[test]
    fn side_effect_fail_closed_escalates_parity_asymmetry_but_keeps_pure_fn_benign() {
        use super::{SlmVerdict, triage_candidates};
        use crate::graph::slice_facts::{
            LinkedContextSnippet, NumberedCodeSlice, SlmSliceCandidate, SlmTaskKind, StaticFacts,
        };
        use crate::policy::SlmSidecarCfg;
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let mut ids = ["scout-0001", "scout-0002"].into_iter();
            for _ in 0..3 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 8192];
                let n = s.read(&mut buf).unwrap();
                let body = if String::from_utf8_lossy(&buf[..n]).starts_with("GET /health") {
                    r#"{"status":"ok"}"#.to_owned()
                } else {
                    let id = ids.next().unwrap();
                    let inner = serde_json::json!({
                        "request_id": id,
                        "task_kind": "DIFF_LOGIC_AND_INVARIANT_SCOUT",
                        "cited_lines": [1],
                        "rationale": "looks fine",
                        "verdict": "BENIGN",
                        "confidence": 0.99
                    })
                    .to_string();
                    serde_json::json!({ "choices": [{ "message": { "content": inner } }] })
                        .to_string()
                };
                s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            }
        });
        let parity_cand = SlmSliceCandidate {
            request_id: "scout-0001".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 1,
            static_facts: StaticFacts {
                linked_context: vec![LinkedContextSnippet {
                    relation: "sibling_parity".to_owned(),
                    symbol: "mount".to_owned(),
                    file: "src/mounter.rs".to_owned(),
                    start_line: 1,
                    end_line: 5,
                    code: "let mut scoped: Vec<String> = Vec::new();".to_owned(),
                }],
                ..StaticFacts::default()
            },
            code_slice: NumberedCodeSlice {
                file: "src/styles.rs".to_owned(),
                start_line: 1,
                end_line: 1,
                line_count: 1,
                numbered_code: "1+ | let mut map = BTreeMap::new();".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let pure_cand = SlmSliceCandidate {
            request_id: "scout-0002".to_owned(),
            task_kind: SlmTaskKind::DiffLogicAndInvariantScout,
            candidate_rule_id: "RG-SLM-005".to_owned(),
            target_line: 1,
            static_facts: StaticFacts::default(),
            code_slice: NumberedCodeSlice {
                file: "src/math.rs".to_owned(),
                start_line: 1,
                end_line: 1,
                line_count: 1,
                numbered_code: "1+ | a.checked_add(b)".to_owned(),
            },
            referenced_callees: Vec::new(),
            in_diff: true,
        };
        let tmp = tempfile::TempDir::new().unwrap();
        let records = triage_candidates(
            tmp.path(),
            &SlmSidecarCfg {
                endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
                ..SlmSidecarCfg::default()
            },
            &[parity_cand, pure_cand],
            false,
        )
        .unwrap();
        handle.join().unwrap();
        assert_eq!(records[0].response.verdict, SlmVerdict::Benign);
        assert!(records[0].escalated);
        assert!(
            records[0]
                .response
                .rationale
                .starts_with("[HARNESS FAIL-CLOSED:")
        );
        assert_eq!(records[1].response.verdict, SlmVerdict::Benign);
        assert!(!records[1].escalated);
    }
}
