use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};
use thiserror::Error;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowQuery {
    pub schema_version: String,
    pub workspace_root: String,
    pub crate_name: String,
    pub target_functions: Vec<String>,
    pub budget_ms: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamFlowFact {
    pub fn_path: String,
    pub param_name: String,
    pub reaches_return: bool,
    pub reaches_state_mutation: bool,
    pub pure_passthrough_callees: Vec<String>,
    pub aliasing_escapes: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowFacts {
    pub schema_version: String,
    pub provider_id: String,
    pub param_flows: Vec<ParamFlowFact>,
    pub unresolved_symbols: Vec<String>,
}
#[derive(Debug, Error)]
pub enum FlowError {
    #[error("deep flow provider timeout after {0} ms")]
    Timeout(u64),
    #[error("deep flow protocol error: {0}")]
    Protocol(String),
    #[error("deep flow provider exited with status {0}")]
    ProcessFailure(i32),
}
pub trait DeepFlowAnalyzer: Send + Sync {
    fn provider_id(&self) -> &str;
    fn analyze_crate(&self, query: &FlowQuery) -> Result<FlowFacts, FlowError>;
}
pub struct StdioDeepFlowProvider {
    id: String,
    executable: String,
}
impl StdioDeepFlowProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, executable: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            executable: executable.into(),
        }
    }
}
impl DeepFlowAnalyzer for StdioDeepFlowProvider {
    fn provider_id(&self) -> &str {
        &self.id
    }
    fn analyze_crate(&self, query: &FlowQuery) -> Result<FlowFacts, FlowError> {
        let mut child = std::process::Command::new(&self.executable)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| FlowError::Protocol(format!("spawn failed: {e}")))?;
        let line = serde_json::to_string(query).map_err(|e| FlowError::Protocol(e.to_string()))?;
        if let Some(mut stdin) = child.stdin.take() {
            writeln!(stdin, "{line}").map_err(|e| FlowError::Protocol(e.to_string()))?;
        }
        let mut response = String::new();
        if let Some(stdout) = child.stdout.take() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let mut buf = String::new();
                let res = std::io::BufReader::new(stdout)
                    .read_line(&mut buf)
                    .map(|_| buf);
                let _sent = tx.try_send(res);
            });
            match rx.recv_timeout(std::time::Duration::from_millis(query.budget_ms.max(1))) {
                Ok(Ok(out)) => response = out,
                Ok(Err(e)) => return Err(FlowError::Protocol(e.to_string())),
                Err(_) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(FlowError::Timeout(query.budget_ms));
                }
            }
        }
        let status = child
            .wait()
            .map_err(|e| FlowError::Protocol(e.to_string()))?;
        if !status.success() {
            return Err(FlowError::ProcessFailure(status.code().unwrap_or(1)));
        }
        serde_json::from_str(&response).map_err(|e| FlowError::Protocol(e.to_string()))
    }
}
