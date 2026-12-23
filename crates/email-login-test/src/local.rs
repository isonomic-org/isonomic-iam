// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The app's side of the connection.

use crate::frame;
use crate::wallets::{read, Ask, Told, WalletLogError};
use iam_email_login::{Service, Unreachable};
use id_core::from_cbor;
use id_core::log::Log;
use id_eth::Address;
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

    fn wallet(self, ask: &Ask) -> Result<Told, WalletLogError> {
        let request = ask.encode().map_err(|_| WalletLogError::BadLog)?;
        let answer = self
            .ask(&request)
            .map_err(|_| WalletLogError::Unreachable)?;
        match from_cbor(&answer).map_err(|_| WalletLogError::Malformed)? {
            Told::Refused(why) => Err(why),
            told => Ok(told),
        }
    }

    /// Leaves a wallet account's key log with the test program: once its
    /// wallet is bound as the owner, and again after every new entry, the
    /// one that signs this computer out included. The same log may be sent
    /// again.
    ///
    /// # Errors
    ///
    /// [`WalletLogError`], with nothing kept.
    pub fn keep_wallet_log(&mut self, log: &Log) -> Result<(), WalletLogError> {
        match self.wallet(&Ask::Keep(log.entries().to_vec()))? {
            Told::Kept => Ok(()),
            _ => Err(WalletLogError::Malformed),
        }
    }

    /// The key log of the account `wallet` owns, verified here, or `None`
    /// when the wallet has none. A new computer adds itself to it with
    /// [`iam_account::Account::join_by_wallet`], for the chain
    /// [`crate::TEST_CHAIN`], and leaves the longer log with
    /// [`LocalService::keep_wallet_log`]. Only then is it signed in.
    ///
    /// # Errors
    ///
    /// [`WalletLogError`].
    pub fn wallet_log(&mut self, wallet: &Address) -> Result<Option<Log>, WalletLogError> {
        match self.wallet(&Ask::Read(*wallet))? {
            Told::Log(entries) => entries.map(|e| read(e, wallet)).transpose(),
            _ => Err(WalletLogError::Malformed),
        }
    }
}

impl Service for LocalService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.ask(request).map_err(|_| Unreachable)
    }
}
