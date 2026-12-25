mod http_loopback;
mod prompt_rubric;
mod server_guard;

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::graph::slice_facts::{SlmSliceCandidate, SlmTaskKind};
use crate::policy::SlmSidecarCfg;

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
    let endpoint = LoopbackEndpoint::parse(&cfg.endpoint)?;
    let _session = server_guard::ensure_sidecar_session(root, &endpoint, cfg, autostart)?;
    let cap = cfg.max_slices_per_audit.min(candidates.len());
    let mut records = Vec::with_capacity(cap);
    for cand in candidates.get(..cap).unwrap_or(&[]) {
        let is_tcb = cand.task_kind == SlmTaskKind::UnsafeSafetyCommentAlignment;
        let timeout = Duration::from_millis(if is_tcb {
            cfg.tcb_timeout_ms
        } else {
            cfg.timeout_ms
        });
        let primary_think = if is_tcb {
            cfg.tcb_enable_thinking
        } else {
            cfg.enable_thinking
        };
        let response = match call_single(&endpoint, cfg, cand, primary_think, timeout) {
            Ok(resp) => resp,
            Err(SlmClientError::Protocol(_)) if primary_think => {
                // Fallback when GBNF strict JSON collides with <think> generation.
                call_single(&endpoint, cfg, cand, false, timeout)?
            }
            Err(err) => return Err(err),
        };
        let escalated = should_escalate(cand.task_kind, &response, cfg);
        records.push(SlmTriageRecord {
            candidate: cand.clone(),
            response,
            escalated,
        });
    }
    append_slm_audit_log(root, audit_log_rel, &records)?;
    Ok(records)
}

fn call_single(
    endpoint: &LoopbackEndpoint,
    cfg: &SlmSidecarCfg,
    cand: &SlmSliceCandidate,
    enable_thinking: bool,
    timeout: Duration,
) -> Result<SlmTriageResponse, SlmClientError> {
    let body = prompt_rubric::build_chat_request_json(cfg, cand, enable_thinking)?;
    let raw_http = endpoint.post_chat_completions(&body, timeout)?;
    prompt_rubric::parse_chat_completion_response(&raw_http, cand)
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
}
