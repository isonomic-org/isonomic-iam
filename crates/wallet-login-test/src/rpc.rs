// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! JSON-RPC to a node on this computer, with the standard library.

use crate::ChainError;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(20);
/// What a node's error says when a contract refused the call.
const REVERTED: i64 = 3;
/// The longest answer read.
const MAX_ANSWER: u64 = 16 * 1024 * 1024;

pub struct Rpc {
    port: u16,
}

impl Rpc {
    pub fn new(port: u16) -> Self {
        Rpc { port }
    }

    pub fn address(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The answer to a call, or what the node said against it.
    pub fn ask(&self, method: &str, params: &Value) -> Result<Value, ChainError> {
        let ask = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let answer = self
            .post(&ask.to_string())
            .map_err(|_| ChainError::NoNode)?;
        let mut answer: Value =
            serde_json::from_slice(&answer).map_err(|_| ChainError::BadAnswer)?;
        if let Some(error) = answer.get("error") {
            let message = error["message"].as_str().unwrap_or_default().to_string();
            return Err(match error["code"].as_i64() {
                Some(REVERTED) => ChainError::Refused(message),
                _ => ChainError::Failed(message),
            });
        }
        answer
            .get_mut("result")
            .map(Value::take)
            .ok_or(ChainError::BadAnswer)
    }

    /// One request over HTTP 1.0, so that the answer ends with the
    /// connection and never comes in chunks.
    fn post(&self, body: &str) -> std::io::Result<Vec<u8>> {
        let node = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let mut stream = TcpStream::connect_timeout(&node, TIMEOUT)?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let head = format!(
            "POST / HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            self.port,
            body.len()
        );
        stream.write_all(head.as_bytes())?;
        stream.write_all(body.as_bytes())?;
        let mut answer = Vec::new();
        stream.take(MAX_ANSWER).read_to_end(&mut answer)?;
        let end = answer.windows(4).position(|w| w == b"\r\n\r\n");
        let end = end.ok_or(std::io::ErrorKind::InvalidData)?;
        Ok(answer.split_off(end + 4))
    }
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::from("0x"), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

pub fn unhex(value: &Value) -> Result<Vec<u8>, ChainError> {
    let text = value.as_str().and_then(|s| s.strip_prefix("0x"));
    let digits: Option<Vec<u8>> = text.and_then(|text| {
        let digit = |c: char| c.to_digit(16).and_then(|d| u8::try_from(d).ok());
        text.chars().map(digit).collect()
    });
    match digits {
        Some(digits) if digits.len() % 2 == 0 => {
            Ok(digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
        }
        _ => Err(ChainError::BadAnswer),
    }
}

pub fn quantity(value: &Value) -> Result<u64, ChainError> {
    let text = value.as_str().and_then(|s| s.strip_prefix("0x"));
    text.and_then(|s| u64::from_str_radix(s, 16).ok())
        .ok_or(ChainError::BadAnswer)
}

pub fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], ChainError> {
    unhex(value)?.try_into().map_err(|_| ChainError::BadAnswer)
}
