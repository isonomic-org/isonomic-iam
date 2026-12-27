// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A log as a computer stores it, and read back.

use super::KeyLog;
use id_core::{from_cbor, to_cbor};
use id_eth::log::{Account, Entry, Genesis, LogError};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The version of [`KeyLog::save`]'s bytes.
pub const SAVED_VERSION: u64 = 1;

#[derive(Serialize, Deserialize)]
struct Saved {
    v: u64,
    genesis: Genesis,
    account: Account,
    entries: Vec<Entry>,
}

/// Why saved bytes are no log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// They do not decode, or are too large.
    Malformed,
    /// They are of another version.
    Version(u64),
    /// They decode, but the log is refused.
    Log(LogError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Malformed => f.write_str("the saved log does not decode"),
            LoadError::Version(v) => write!(f, "the saved log is of version {v}"),
            LoadError::Log(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LoadError {}

impl KeyLog {
    /// The log as bytes to store.
    ///
    /// # Errors
    ///
    /// When the log is too large to encode.
    pub fn save(&self) -> Result<Vec<u8>, id_core::Error> {
        to_cbor(&Saved {
            v: SAVED_VERSION,
            genesis: self.genesis.clone(),
            account: self.account,
            entries: self.entries.clone(),
        })
    }

    /// The log `bytes` hold, checked whole as [`KeyLog::new`] checks it.
    ///
    /// # Errors
    ///
    /// When they are no log of this version, or the log is refused.
    pub fn load(bytes: &[u8]) -> Result<Self, LoadError> {
        let saved: Saved = from_cbor(bytes).map_err(|_| LoadError::Malformed)?;
        if saved.v != SAVED_VERSION {
            return Err(LoadError::Version(saved.v));
        }
        KeyLog::new(saved.genesis, saved.account, saved.entries).map_err(LoadError::Log)
    }
}
