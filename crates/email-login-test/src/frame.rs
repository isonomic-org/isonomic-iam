// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Messages on the connection: four bytes with the length, most
//! significant first, then the message.

use iam_email_login::MAX_BYTES;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// How long one message may take, in either direction.
pub(crate) const PATIENCE: Duration = Duration::from_secs(5);

fn read_all(from: &mut TcpStream, mut into: &mut [u8], until: Instant) -> io::Result<()> {
    while !into.is_empty() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        from.set_read_timeout(Some(left))?;
        match from.read(into) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => into = &mut into[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads one message. A length no message has, such as the first bytes of
/// a web request, is refused before anything more is read.
pub(crate) fn read(from: &mut TcpStream) -> io::Result<Vec<u8>> {
    let until = Instant::now() + PATIENCE;
    let mut len = [0u8; 4];
    read_all(from, &mut len, until)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut message = vec![0u8; len];
    read_all(from, &mut message, until)?;
    Ok(message)
}

/// Writes one message.
pub(crate) fn write(to: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    if message.is_empty() || message.len() > MAX_BYTES {
        return Err(ErrorKind::InvalidInput.into());
    }
    let len = u32::try_from(message.len()).map_err(|_| ErrorKind::InvalidInput)?;
    to.set_write_timeout(Some(PATIENCE))?;
    to.write_all(&[&len.to_be_bytes()[..], message].concat())
}
