use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use super::SlmClientError;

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

    pub fn get_health(&self, timeout: Duration) -> Result<u16, SlmClientError> {
        let req = format!(
            "GET /health HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.host_header
        );
        let (status, _) = self.exchange(&req, timeout)?;
        Ok(status)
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
        let (status, body) = self.exchange(&req, timeout)?;
        if !(200..300).contains(&status) {
            return Err(SlmClientError::HttpStatus { status, body });
        }
        Ok(body)
    }

    fn exchange(
        &self,
        raw_request: &str,
        timeout: Duration,
    ) -> Result<(u16, String), SlmClientError> {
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
            .read_to_end(&mut raw_bytes)
            .map_err(|err| SlmClientError::Unreachable(err.to_string()))?;
        parse_http_response(&raw_bytes)
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, String), SlmClientError> {
    let text = String::from_utf8_lossy(raw);
    let (head, body_raw) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| SlmClientError::Protocol("missing HTTP header terminator".to_owned()))?;
    let status_line = head
        .lines()
        .next()
        .ok_or_else(|| SlmClientError::Protocol("empty HTTP response".to_owned()))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| SlmClientError::Protocol(format!("invalid status line: {status_line}")))?;
    let is_chunked = head.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let body = if is_chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_owned()
    };
    Ok((status, body))
}

fn decode_chunked(mut rest: &str) -> Result<String, SlmClientError> {
    let mut out = String::new();
    loop {
        let (size_line, after_size) = rest
            .split_once("\r\n")
            .ok_or_else(|| SlmClientError::Protocol("malformed chunk size".to_owned()))?;
        let hex = size_line.split(';').next().unwrap_or(size_line).trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|err| SlmClientError::Protocol(format!("bad chunk len '{hex}': {err}")))?;
        if len == 0 {
            break;
        }
        let chunk = after_size
            .get(..len)
            .ok_or_else(|| SlmClientError::Protocol("truncated chunk body".to_owned()))?;
        out.push_str(chunk);
        rest = after_size
            .get(len..)
            .and_then(|s| s.strip_prefix("\r\n"))
            .ok_or_else(|| SlmClientError::Protocol("missing chunk CRLF".to_owned()))?;
    }
    Ok(out)
}
