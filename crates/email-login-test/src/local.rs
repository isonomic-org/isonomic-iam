// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The app's side of the connection.

use crate::frame;
use iam_email_login::{Service, Unreachable};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};

/// Carries requests to the test program on this computer. Each request
/// opens a connection of its own, so the program may be started again
/// between two of them.
///
/// A call waits for the answer, a few seconds at most.
#[derive(Clone, Copy, Debug)]
pub struct LocalService {
    port: u16,
}

impl LocalService {
    /// The test program at `port` on this computer ([`crate::PORT`] unless
    /// it was started with another).
    #[must_use]
    pub fn new(port: u16) -> Self {
        LocalService { port }
    }

    fn ask(self, request: &[u8]) -> io::Result<Vec<u8>> {
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, self.port));
        let mut stream = TcpStream::connect_timeout(&to, frame::PATIENCE)?;
        frame::write(&mut stream, request)?;
        frame::read(&mut stream)
    }
}

impl Service for LocalService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.ask(request).map_err(|_| Unreachable)
    }
}
