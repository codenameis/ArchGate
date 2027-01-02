//! Stage 3B cross-file unified diff auditor (`RG-SLM-007`) backed by the local loopback SLM.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::policy::{REQUIRED_REASONING_EFFORT, SlmSidecarCfg, normalize_rel_path};

use super::prompt_rubric::{ReasoningFlavor, ResponseFormatMode, strip_thinking_prefix};
use super::{LoopbackEndpoint, SlmClientError, server_guard};

pub const CROSS_FILE_RULE_ID: &str = "RG-SLM-007";
const MAX_CROSS_FILE_FINDINGS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFileDiffPacket {
    pub manifest: Vec<String>,
    pub diff_hunks: String,
    pub stage3a_summary: Vec<String>,
    pub diff_files: BTreeSet<String>,
}

impl CrossFileDiffPacket {
    pub fn push_obligation(&mut self, ob: &crate::graph::slice_facts::ProofObligation) {
        self.stage3a_summary.push(format!(
            "- [{}][{}] {} | witnesses=[{}] | falsify: {}",
            ob.id,
            ob.axis,
            ob.claim,
            ob.witness_sites.join(", "),
            ob.falsify_prompt
        ));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFileFinding {
    pub file: String,
    pub line: usize,
    pub severity: String,
    pub bug_class: String,
    pub rationale: String,
    pub fix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossFileAuditResult {
    pub rule_id: String,
    pub summary: String,
    pub findings: Vec<CrossFileFinding>,
}

pub fn audit_cross_file_diff(
    root: &std::path::Path,
    cfg: &SlmSidecarCfg,
    packet: &CrossFileDiffPacket,
    autostart: bool,
) -> Result<CrossFileAuditResult, SlmClientError> {
    let endpoint = LoopbackEndpoint::parse(&cfg.endpoint)?;
    let session = server_guard::ensure_sidecar_session(root, &endpoint, cfg, autostart)?;
    audit_cross_file_diff_with_endpoint(&endpoint, session.is_gpt_oss_harmony(), cfg, packet)
}

pub(super) fn audit_cross_file_diff_with_endpoint(
    endpoint: &LoopbackEndpoint,
    is_gpt_oss_harmony: bool,
    cfg: &SlmSidecarCfg,
    packet: &CrossFileDiffPacket,
) -> Result<CrossFileAuditResult, SlmClientError> {
    if packet.diff_files.is_empty() || packet.diff_hunks.trim().is_empty() {
        return Ok(CrossFileAuditResult {
            rule_id: CROSS_FILE_RULE_ID.to_owned(),
            summary: "no rust or manifest diff hunks".to_owned(),
            findings: Vec::new(),
        });
    }
    let timeout = Duration::from_millis(cfg.tcb_timeout_ms.max(cfg.timeout_ms));
    let flavor = if is_gpt_oss_harmony {
        ReasoningFlavor::GptOssHarmony
    } else {
        ReasoningFlavor::LegacyXhigh
    };
    let body = build_cross_file_request_json(cfg, packet, flavor, ResponseFormatMode::JsonSchema)?;
    let first = endpoint
        .post_chat_completions(&body, timeout)
        .and_then(|raw| parse_cross_file_response(&raw, &packet.diff_files));
    match first {
        Ok(parsed) => Ok(parsed),
        Err(SlmClientError::HttpStatus { status: 500, .. } | SlmClientError::Protocol(_))
            if is_gpt_oss_harmony =>
        {
            let fallback = build_cross_file_request_json(
                cfg,
                packet,
                ReasoningFlavor::GptOssHarmony,
                ResponseFormatMode::JsonObject,
            )?;
            let raw_http = endpoint.post_chat_completions(&fallback, timeout)?;
            parse_cross_file_response(&raw_http, &packet.diff_files)
        }
        Err(err) => Err(err),
    }
}

fn system_rubric() -> &'static str {
    "You are a principal Rust reviewer auditing a cross-file unified diff for coherence defects \
that single-function checks miss. Only .rs and Cargo.toml files appear in [DIFF_MANIFEST] and [UNIFIED_DIFF]. \
Audit these 3 defect classes: \
(1) Rename, Prefix, Path & Stale-Identifier Audit: whenever a crate, directory, or module rename appears in [DIFF_MANIFEST] or [UNIFIED_DIFF], extract the exact [package] name = '<crate_ident>' (and use <crate_ident>::...) from the diff and run 3 concrete checks: \
(a) Crate-name vs segment execution test: mentally execute changed position/contains/find/starts_with matchers on ['<crate_ident>', 'mod', 'Item'] and ['crate', '<dir_name>', 'Local']. If s == '<dir_name>' fails to match '<crate_ident>' (e.g. foo_bar != bar) or falsely matches an internal crate::<dir_name>::... segment, report MAJOR (rename_collision). If unanchored contains('/<dir_name>/src/') lacks workspace root anchoring such as '/crates/<dir_name>/src/', report MINOR or MAJOR. \
(b) Anchored fix anti-FP rule: if the diff replaces unanchored matching with an anchored slice/prefix pattern matching ['<crate_ident>', ..] or '/crates/<dir_name>/src/', do NOT flag it (it is clean). \
(c) Stale old-name audit: inspect unchanged context lines in [UNIFIED_DIFF] (struct fields, variables, constants) for leftover old renamed identifiers (e.g. <old>_root next to the renamed use import) and report MINOR (stale_identifier). \
(2) Cross-File Contract & Manifest Drift: caller/callee signature, module path, feature flag, or Cargo.toml \
dependency drift across files in the diff. \
(3) Cross-File State, Security & Invariant Asymmetry: one file validates a boundary path, cancels a handle, \
or preserves state atomicity while a sibling file or caller in the diff omits the matching guard. Never flag pure bool predicates (is_*/has_*) as filesystem path-traversal vulnerabilities unless they perform actual filesystem I/O. \
(4) Cross-File Formal Proof-Obligation Falsification: when [CROSS_FILE_OBLIGATIONS] is present, test EVERY obligation as a concrete falsification check against [UNIFIED_DIFF]. Report a finding ONLY when a concrete failure trace is visibly evidenced in the diff; ignore any obligation refuted by visible guards, bounds, or invariants. \
Anti-hallucination rules: report ONLY concrete defects visibly evidenced in [DIFF_MANIFEST] and [UNIFIED_DIFF]. \
Every finding.file MUST exactly match a path in [DIFF_MANIFEST]. Skip issues already listed in [STAGE_3A_ESCALATED]. \
This code uses Rust Edition 2024; never flag valid syntax such as let-chains, #[unsafe(...)], or + use<..>. \
If the diff is clean and properly anchored, return findings: []. \
Keep summary to 1-2 concise sentences (<= 260 chars). NEVER use double-quote characters inside summary, rationale, or fix (use single quotes or backticks). Output ONLY strict JSON."
}

fn build_cross_file_request_json(
    cfg: &SlmSidecarCfg,
    packet: &CrossFileDiffPacket,
    flavor: ReasoningFlavor,
    format_mode: ResponseFormatMode,
) -> Result<String, SlmClientError> {
    let mut sys = system_rubric().to_owned();
    if matches!(format_mode, ResponseFormatMode::JsonObject) {
        sys.push_str(
            " Return strictly ONE JSON object with keys: summary (1-2 concise sentences <= 260 chars), findings (0..5 objects with file, line, bug_class, rationale, fix, severity in ['BLOCKER','MAJOR','MINOR']).",
        );
    }
    let user = fit_cross_file_prompt(&sys, packet, cfg.max_input_tokens);
    let schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["summary", "findings"],
        "properties": {
            "summary": { "type": "string", "maxLength": 800 },
            "findings": {
                "type": "array",
                "maxItems": MAX_CROSS_FILE_FINDINGS,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["file", "line", "bug_class", "rationale", "fix", "severity"],
                    "properties": {
                        "file": { "type": "string" },
                        "line": { "type": "integer", "minimum": 1 },
                        "bug_class": { "type": "string", "maxLength": 64 },
                        "rationale": { "type": "string", "maxLength": 640 },
                        "fix": { "type": "string", "maxLength": 400 },
                        "severity": { "type": "string", "enum": ["BLOCKER", "MAJOR", "MINOR"] }
                    }
                }
            }
        }
    });
    let response_format = match format_mode {
        ResponseFormatMode::JsonSchema => json!({
            "type": "json_schema",
            "json_schema": {
                "name": "CrossFileAuditResult",
                "strict": true,
                "schema": schema
            }
        }),
        ResponseFormatMode::JsonObject => json!({ "type": "json_object" }),
    };
    let chat_template_kwargs = match flavor {
        ReasoningFlavor::GptOssHarmony => {
            json!({ "reasoning_effort": server_guard::harmony_reasoning_effort(&cfg.reasoning_effort) })
        }
        ReasoningFlavor::LegacyXhigh => json!({
            "enable_thinking": true,
            "reasoning_effort": REQUIRED_REASONING_EFFORT
        }),
    };
    let payload = json!({
        "model": cfg.model,
        "temperature": cfg.temperature,
        "top_p": cfg.top_p,
        "repeat_penalty": cfg.repeat_penalty,
        "seed": cfg.seed,
        "max_tokens": cfg.max_completion_tokens.max(4_096),
        "chat_template_kwargs": chat_template_kwargs,
        "response_format": response_format,
        "messages": [
            { "role": "system", "content": sys },
            { "role": "user", "content": user }
        ]
    });
    serde_json::to_string(&payload).map_err(|err| SlmClientError::Protocol(err.to_string()))
}

fn fit_cross_file_prompt(
    sys: &str,
    packet: &CrossFileDiffPacket,
    max_input_tokens: usize,
) -> String {
    let manifest_block = if packet.manifest.is_empty() {
        "(none)".to_owned()
    } else {
        packet.manifest.join("\n")
    };
    let mut escalations = Vec::new();
    let mut obligations = Vec::new();
    for entry in &packet.stage3a_summary {
        if entry.starts_with("- [PO-") {
            if obligations.len() < 8 {
                obligations.push(entry.as_str());
            }
        } else {
            escalations.push(entry.as_str());
        }
    }
    let esc_block = if escalations.is_empty() {
        "(none)".to_owned()
    } else {
        escalations.join("\n")
    };
    let ob_block = if obligations.is_empty() {
        String::new()
    } else {
        format!("\n\n[CROSS_FILE_OBLIGATIONS]\n{}", obligations.join("\n"))
    };
    let header = format!(
        "[DIFF_MANIFEST]\n{manifest_block}\n\n[STAGE_3A_ESCALATED]\n{esc_block}{ob_block}\n\n[UNIFIED_DIFF]\n"
    );
    let max_bytes = max_input_tokens
        .saturating_mul(4)
        .saturating_sub(sys.len())
        .saturating_sub(header.len());
    let mut hunks = String::new();
    for line in packet.diff_hunks.lines() {
        let extra = line.len().saturating_add(1);
        if hunks.len().saturating_add(extra) > max_bytes {
            break;
        }
        hunks.push_str(line);
        hunks.push('\n');
    }
    format!("{header}{hunks}")
}

fn parse_cross_file_response(
    raw_http_body: &str,
    allowed_files: &BTreeSet<String>,
) -> Result<CrossFileAuditResult, SlmClientError> {
    let root: Value = serde_json::from_str(raw_http_body)
        .map_err(|err| SlmClientError::Protocol(format!("invalid completion JSON: {err}")))?;
    let content = root
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or_else(|| SlmClientError::Protocol("missing choices[0].message.content".to_owned()))?;
    let trimmed = strip_thinking_prefix(content.trim());
    let obj: Value = serde_json::from_str(trimmed).map_err(|err| {
        SlmClientError::Protocol(format!("invalid cross-file model JSON '{trimmed}': {err}"))
    })?;
    let summary = obj
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let arr = obj
        .get("findings")
        .and_then(Value::as_array)
        .ok_or_else(|| SlmClientError::Protocol("missing findings array".to_owned()))?;
    let mut findings = Vec::new();
    for item in arr.iter().take(MAX_CROSS_FILE_FINDINGS) {
        if let Some(f) = parse_single_finding(item, allowed_files) {
            findings.push(f);
        }
    }
    findings.sort_by_key(|f| (severity_rank(&f.severity), f.file.clone(), f.line));
    Ok(CrossFileAuditResult {
        rule_id: CROSS_FILE_RULE_ID.to_owned(),
        summary,
        findings,
    })
}

fn parse_single_finding(
    item: &Value,
    allowed_files: &BTreeSet<String>,
) -> Option<CrossFileFinding> {
    let raw_file = item.get("file").and_then(Value::as_str)?.trim();
    let stripped = raw_file
        .strip_prefix("b/")
        .or_else(|| raw_file.strip_prefix("a/"))
        .unwrap_or(raw_file);
    let file = normalize_rel_path(stripped);
    if !allowed_files.contains(&file) {
        return None;
    }
    let line_raw = item.get("line").and_then(Value::as_u64)?;
    let line = usize::try_from(line_raw).ok()?.max(1);
    let sev_upper = item
        .get("severity")
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_uppercase();
    if !matches!(sev_upper.as_str(), "BLOCKER" | "MAJOR" | "MINOR") {
        return None;
    }
    let bug_class = item
        .get("bug_class")
        .and_then(Value::as_str)
        .unwrap_or("coherence")
        .to_owned();
    let rationale = item
        .get("rationale")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let fix = item
        .get("fix")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(CrossFileFinding {
        file,
        line,
        severity: sev_upper,
        bug_class,
        rationale,
        fix,
    })
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "BLOCKER" => 0,
        "MAJOR" => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_cross_file_findings_and_drops_hallucinated_paths() {
        use super::{CrossFileDiffPacket, audit_cross_file_diff_with_endpoint};
        use crate::audit::slm_sidecar::LoopbackEndpoint;
        use crate::policy::SlmSidecarCfg;
        use std::collections::BTreeSet;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0_u8; 16384];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("[DIFF_MANIFEST]"));
            assert!(req.contains("crates/beta/src/index.rs"));
            let inner = serde_json::json!({
                "summary": "found unanchored segment match",
                "findings": [
                    {
                        "file": "crates/ghost/src/missing.rs",
                        "line": 10,
                        "bug_class": "hallucinated",
                        "rationale": "not in diff",
                        "fix": "ignore",
                        "severity": "BLOCKER"
                    },
                    {
                        "file": "crates/beta/src/index.rs",
                        "line": 12,
                        "bug_class": "rename_collision",
                        "rationale": "position matches internal segment",
                        "fix": "anchor prefix",
                        "severity": "MAJOR"
                    }
                ]
            })
            .to_string();
            let body =
                serde_json::json!({ "choices": [{ "message": { "content": inner } }] }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        let ep = LoopbackEndpoint::parse(&format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .unwrap();
        let pkt = CrossFileDiffPacket {
            manifest: vec!["M crates/beta/src/index.rs".to_owned()],
            diff_hunks: "+ segs.iter().position(|s| *s == \"beta\")\n".to_owned(),
            stage3a_summary: Vec::new(),
            diff_files: BTreeSet::from(["crates/beta/src/index.rs".to_owned()]),
        };
        let res = audit_cross_file_diff_with_endpoint(&ep, false, &SlmSidecarCfg::default(), &pkt)
            .unwrap();
        handle.join().unwrap();
        assert_eq!(res.rule_id, "RG-SLM-007");
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].file, "crates/beta/src/index.rs");
        assert_eq!(res.findings[0].severity, "MAJOR");
    }

    #[test]
    fn fit_cross_file_prompt_renders_cross_file_obligations() {
        use super::{CrossFileDiffPacket, fit_cross_file_prompt};
        use crate::graph::slice_facts::ProofObligation;
        use std::collections::BTreeSet;
        let mut pkt = CrossFileDiffPacket {
            manifest: vec!["M src/a.rs".to_owned(), "M src/a/sub.rs".to_owned()],
            diff_hunks: "+ self.sub_step();\n".to_owned(),
            stage3a_summary: vec!["- src/a.rs:10 [RG-SLM-005] normal escalation".to_owned()],
            diff_files: BTreeSet::from(["src/a.rs".to_owned(), "src/a/sub.rs".to_owned()]),
        };
        pkt.push_obligation(&ProofObligation {
            id: "PO-COUPLE-001".to_owned(),
            axis: "COUPLE".to_owned(),
            claim: "split impl S must avoid mutual call cycle".to_owned(),
            witness_sites: vec!["src/a.rs:10".to_owned(), "src/a/sub.rs:20".to_owned()],
            falsify_prompt: "trace self call cycle across files".to_owned(),
        });
        let prompt = fit_cross_file_prompt("sys", &pkt, 4_096);
        assert!(prompt.contains("[STAGE_3A_ESCALATED]\n- src/a.rs:10 [RG-SLM-005]"));
        assert!(prompt.contains("[CROSS_FILE_OBLIGATIONS]"));
        assert!(prompt.contains("[PO-COUPLE-001][COUPLE]"));
        assert!(prompt.contains("src/a.rs:10, src/a/sub.rs:20"));
    }
}
