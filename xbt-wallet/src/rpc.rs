//! A minimal blocking JSON-RPC client for an XBT (Bitcoin Blake2b) node.
//!
//! Deliberately dependency-light: it speaks plain HTTP/1.1 over a `TcpStream`
//! with basic auth, which is enough for `bitcoind`'s JSON-RPC. This is the
//! starting point for the XBT wallet's chain backend (node RPC rather than
//! Electrum, because 164-byte headers break stock Electrum clients).

use std::io::{Read, Write};
use std::net::TcpStream;

use anyhow::{Context, Result, bail};
use serde_json::Value;

/// A connection to a node's JSON-RPC interface.
pub struct Rpc {
    host: String,
    port: u16,
    authorization: String,
    id: u64,
}

impl Rpc {
    pub fn new(host: impl Into<String>, port: u16, user: &str, password: &str) -> Self {
        Self {
            host: host.into(),
            port,
            authorization: format!("Basic {}", base64(format!("{user}:{password}").as_bytes())),
            id: 0,
        }
    }

    /// Call a JSON-RPC method with an array of params.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id += 1;
        let body = serde_json::json!({
            "jsonrpc": "1.0",
            "id": self.id,
            "method": method,
            "params": params,
        })
        .to_string();

        let request = format!(
            "POST / HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Authorization: {authorization}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {len}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            host = self.host,
            port = self.port,
            authorization = self.authorization,
            len = body.len(),
            body = body,
        );

        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .with_context(|| format!("connecting to {}:{}", self.host, self.port))?;
        stream.write_all(request.as_bytes())?;
        let mut response = String::new();
        stream.read_to_string(&mut response)?;

        let (_, response_body) = response
            .split_once("\r\n\r\n")
            .context("malformed HTTP response from node")?;
        let value: Value = serde_json::from_str(response_body)
            .with_context(|| format!("parsing {method} response: {response_body}"))?;

        if let Some(error) = value.get("error") {
            if !error.is_null() {
                bail!("rpc {method} failed: {error}");
            }
        }
        Ok(value.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Standard base64 (RFC 4648) without padding tables from a crate.
fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18 & 63) as usize] as char);
        out.push(TABLE[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::base64;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"r:r"), "cjpy");
    }
}
