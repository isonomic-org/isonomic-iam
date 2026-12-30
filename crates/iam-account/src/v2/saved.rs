// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A log as a computer stores it, and read back.

use super::KeyLog;
use id_core::{from_cbor_within, to_cbor_within};
use id_eth::keys::ChangeError;
use id_eth::log::{Account, Entry, EntryError, Genesis, LogError};
use serde::{Deserialize, Serialize};

type Id = [u8; 32];
use std::fmt;

/// The version of [`KeyLog::save`]'s bytes.
pub const SAVED_VERSION: u64 = 1;

/// The most bytes a saved log takes. A log only grows, so this is far
/// above what an account writes in its life.
pub const MAX_SAVED_BYTES: usize = 16 * 1024 * 1024;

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
    /// They hold the log of another account.
    OtherAccount,
    /// They decode, but the log is refused.
    Log(LogError),
}

impl LoadError {
    /// Verification stopped at an unsupported version or a recovery upgrade.
    /// Keep the input read-only. This does not authenticate its origin or
    /// establish that the remaining entries are valid.
    #[must_use]
    pub fn unverifiable_history(&self) -> bool {
        matches!(
            self,
            Self::Version(_)
                | Self::Log(LogError::Entry(
                    _,
                    EntryError::Change(ChangeError::NotUpgradeable)
                ))
        )
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.unverifiable_history() {
            f.write_str("unverifiable history, keep the original bytes read-only: ")?;
        }
        match self {
            LoadError::Malformed => f.write_str("the saved log does not decode"),
            LoadError::Version(v) => write!(f, "the saved log is of version {v}"),
            LoadError::OtherAccount => f.write_str("the saved log is of another account"),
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
        let saved = Saved {
            v: SAVED_VERSION,
            genesis: self.genesis.clone(),
            account: self.account,
            entries: self.entries.clone(),
        };
        to_cbor_within(&saved, MAX_SAVED_BYTES)
    }

    /// The log of `account` from the genesis `genesis` ([`KeyLog::id`])
    /// that `bytes` hold, checked whole as [`KeyLog::new`] checks it.
    ///
    /// Whoever can write where the bytes are kept can put any log there,
    /// so the caller names the account it expects, from what it knows
    /// apart from the bytes, and a log of any other is refused.
    ///
    /// The saved version describes only the encoding. It cannot establish
    /// which implementation governed an entry. Keep the original bytes
    /// read-only if replay refuses an upgrade. Never retry with weaker rules.
    ///
    /// # Errors
    ///
    /// When they are no log of this version, the log is of another
    /// account, or it is refused.
    pub fn load(bytes: &[u8], (account, genesis): (&Account, &Id)) -> Result<Self, LoadError> {
        let saved: Saved =
            from_cbor_within(bytes, MAX_SAVED_BYTES).map_err(|_| LoadError::Malformed)?;
        if saved.v != SAVED_VERSION {
            return Err(LoadError::Version(saved.v));
        }
        if saved.account != *account {
            return Err(LoadError::OtherAccount);
        }
        // Check identity before an unsupported entry can mask a mismatch.
        let at = account.at_wallet.then_some(&account.contract.address);
        let id = saved
            .genesis
            .record
            .genesis(at)
            .map_err(|e| LoadError::Log(LogError::Genesis(Some(e))))?;
        if id != *genesis {
            return Err(LoadError::OtherAccount);
        }
        KeyLog::new(saved.genesis, saved.account, saved.entries).map_err(LoadError::Log)
    }
}
