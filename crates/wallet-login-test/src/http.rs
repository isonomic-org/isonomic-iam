// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! As much of HTTP 1.1 as one page on this computer needs.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(10);
/// The longest request line with its headers, and the longest body.
const MAX_HEAD: u64 = 32 * 1024;
const MAX_BODY: u64 = 64 * 1024;

pub struct Request {
    pub method: String,
    pub path: String,
    pub host: String,
    pub origin: Option<String>,
    pub body: Vec<u8>,
}

/// A request has to be here in time as a whole, not only each part of it.
struct InTime<'a> {
    stream: &'a TcpStream,
    until: Instant,
}

impl Read for InTime<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// Reads one request, or `None` for anything that is none.
pub fn read(stream: &TcpStream) -> Option<Request> {
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    let mut reader = BufReader::new(InTime {
        stream,
        until: Instant::now() + TIMEOUT,
    });
    let mut head = reader.by_ref().take(MAX_HEAD);
    let mut line = || {
        let mut line = String::new();
        head.read_line(&mut line).ok()?;
        line.strip_suffix("\r\n").map(String::from)
    };
    let first = line()?;
    let mut words = first.split(' ');
    let (method, path) = (words.next()?.to_string(), words.next()?.to_string());
    let (mut host, mut origin, mut length) = (None, None, 0);
    loop {
        let header = line()?;
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "host" => host = Some(value.to_string()),
            "origin" => origin = Some(value.to_string()),
            "content-length" => length = value.parse().ok()?,
            "transfer-encoding" => return None,
            _ => {}
        }
    }
    if length > MAX_BODY {
        return None;
    }
    let mut body = Vec::new();
    let read = reader.take(length).read_to_end(&mut body).ok()?;
    (read as u64 == length).then_some(())?;
    Some(Request {
        method,
        path,
        host: host?,
        origin,
        body,
    })
}

/// Answers and closes. Nothing is kept by the browser, and no other page may
/// hold this one in a frame. Some wallets put a script of their own into the
/// page, which one browser holds to the page's policy, so scripts in the page
/// are allowed. The page never makes markup from what it is told.
pub fn answer(mut stream: &TcpStream, status: &str, kind: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; \
         script-src 'self' 'unsafe-inline'; style-src 'self'; connect-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n",
        body.len()
    );
    // A browser that went away needs no answer.
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}
