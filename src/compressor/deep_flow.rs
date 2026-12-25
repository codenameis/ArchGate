use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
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
        let mut child = Command::new(&self.executable)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| FlowError::Protocol(format!("spawn failed: {err}")))?;
        let mut line =
            serde_json::to_string(query).map_err(|err| FlowError::Protocol(err.to_string()))?;
        line.push('\n');
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(line.as_bytes())
                .map_err(|err| FlowError::Protocol(err.to_string()))?;
        }
        let mut response = String::new();
        if let Some(stdout) = child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let _bytes = reader
                .read_line(&mut response)
                .map_err(|err| FlowError::Protocol(err.to_string()))?;
        }
        let status = child
            .wait()
            .map_err(|err| FlowError::Protocol(err.to_string()))?;
        if !status.success() {
            return Err(FlowError::ProcessFailure(status.code().unwrap_or(1)));
        }
        serde_json::from_str(&response).map_err(|err| FlowError::Protocol(err.to_string()))
    }
}
