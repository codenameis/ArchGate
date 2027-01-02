use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use super::SlmClientError;

const MAX_HTTP_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    addr: SocketAddr,
    host_header: String,
    chat_path: String,
}

impl LoopbackEndpoint {
    pub fn parse(raw_url: &str) -> Result<Self, SlmClientError> {
        let Some(without_scheme) = raw_url.strip_prefix("http://") else {
            return Err(SlmClientError::NonLoopbackEndpoint(raw_url.to_owned()));
        };
        let (authority, path_rest) = match without_scheme.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (without_scheme, "/v1/chat/completions".to_owned()),
        };
        let (host_str, port_str) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (ip6, rest) = bracketed
                .split_once(']')
                .ok_or_else(|| SlmClientError::InvalidEndpoint(raw_url.to_owned()))?;
            let port = rest
                .strip_prefix(':')
                .ok_or_else(|| SlmClientError::InvalidEndpoint(raw_url.to_owned()))?;
            (ip6, port)
        } else {
            authority
                .split_once(':')
                .ok_or_else(|| SlmClientError::InvalidEndpoint(raw_url.to_owned()))?
        };
        let port: u16 = port_str
            .parse()
            .map_err(|err| SlmClientError::InvalidEndpoint(format!("{raw_url}: {err}")))?;
        let ip = if host_str.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            host_str
                .parse::<IpAddr>()
                .map_err(|err| SlmClientError::NonLoopbackEndpoint(format!("{raw_url}: {err}")))?
        };
        if !ip.is_loopback() {
            return Err(SlmClientError::NonLoopbackEndpoint(raw_url.to_owned()));
        }
        Ok(Self {
            addr: SocketAddr::new(ip, port),
            host_header: format!("{ip}:{port}"),
            chat_path: path_rest,
        })
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.addr.port()
    }

    #[must_use]
    pub fn host_ip_str(&self) -> String {
        self.addr.ip().to_string()
    }

    pub fn get_health(&self, timeout: Duration) -> Result<u16, SlmClientError> {
        self.get_health_with_server_hint(timeout).map(|(s, _)| s)
    }

    pub fn get_health_with_server_hint(
        &self,
        timeout: Duration,
    ) -> Result<(u16, bool), SlmClientError> {
        let req = format!(
            "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host_header
        );
        let (status, is_llama_cpp, _) = self.exchange_parts(&req, timeout)?;
        Ok((status, is_llama_cpp))
    }

    #[must_use]
    pub fn get_first_model_id(&self, timeout: Duration) -> Option<String> {
        let req = format!(
            "GET /v1/models HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host_header
        );
        let (status, _, body) = self.exchange_parts(&req, timeout).ok()?;
        if !(200..300).contains(&status) {
            return None;
        }
        let val: serde_json::Value = serde_json::from_str(&body).ok()?;
        val.get("data")?
            .as_array()?
            .first()?
            .get("id")?
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    }

    pub fn post_chat_completions(
        &self,
        body_json: &str,
        timeout: Duration,
    ) -> Result<String, SlmClientError> {
        let req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.chat_path,
            self.host_header,
            body_json.len(),
            body_json
        );
        let (status, _, body) = self.exchange_parts(&req, timeout)?;
        if !(200..300).contains(&status) {
            return Err(SlmClientError::HttpStatus { status, body });
        }
        Ok(body)
    }

    fn exchange_parts(
        &self,
        raw_request: &str,
        timeout: Duration,
    ) -> Result<(u16, bool, String), SlmClientError> {
        let mut stream = TcpStream::connect_timeout(&self.addr, timeout)
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        stream
            .write_all(raw_request.as_bytes())
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        stream
            .flush()
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        let mut raw_bytes = Vec::new();
        stream
            .take(MAX_HTTP_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw_bytes)
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        if u64::try_from(raw_bytes.len()).is_ok_and(|n| n > MAX_HTTP_RESPONSE_BYTES) {
            return Err(SlmClientError::Protocol(format!(
                "SLM HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
            )));
        }
        parse_http_response(&raw_bytes)
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, bool, String), SlmClientError> {
    let (head_bytes, body_bytes) = split_header_body(raw)
        .ok_or_else(|| SlmClientError::Protocol("missing HTTP header terminator".to_owned()))?;
    let head = String::from_utf8_lossy(head_bytes);
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| SlmClientError::Protocol("empty HTTP response".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| SlmClientError::Protocol(format!("invalid status line: {status_line}")))?;
    let is_llama_cpp = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("server:") && lower.contains("llama.cpp")
    });
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let decoded = if is_chunked {
        decode_chunked_bytes(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok((
        status,
        is_llama_cpp,
        String::from_utf8_lossy(&decoded).into_owned(),
    ))
}

fn split_header_body(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((raw.get(..pos)?, raw.get(pos + 4..)?));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((raw.get(..pos)?, raw.get(pos + 2..)?));
    }
    None
}

fn decode_chunked_bytes(mut rest: &[u8]) -> Result<Vec<u8>, SlmClientError> {
    let mut out = Vec::new();
    loop {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| SlmClientError::Protocol("malformed chunk size".to_owned()))?;
        let size_bytes = rest
            .get(..crlf)
            .ok_or_else(|| SlmClientError::Protocol("malformed chunk size".to_owned()))?;
        let size_line = String::from_utf8_lossy(size_bytes);
        let hex = size_line.split(';').next().unwrap_or(&size_line).trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|err| SlmClientError::Protocol(format!("bad chunk len '{hex}': {err}")))?;
        let after_size = rest
            .get(crlf + 2..)
            .ok_or_else(|| SlmClientError::Protocol("truncated chunk header".to_owned()))?;
        if len == 0 {
            break;
        }
        let chunk = after_size
            .get(..len)
            .ok_or_else(|| SlmClientError::Protocol("truncated chunk body".to_owned()))?;
        out.extend_from_slice(chunk);
        rest = after_size
            .get(len..)
            .and_then(|s| s.strip_prefix(b"\r\n"))
            .ok_or_else(|| SlmClientError::Protocol("missing chunk CRLF".to_owned()))?;
    }
    Ok(out)
}
