// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Why a key log was refused.

use super::MAX_ENTRIES;
use std::fmt;

/// Why a log was refused. Numbers are entry positions, from zero.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogError {
    Empty,
    TooLong,
    /// The entry does not decode, has the wrong version or position, adds a
    /// key whose length does not match its scheme, or is too large to be
    /// encoded.
    Malformed(u64),
    BadSignature(u64),
    /// The entry does not follow the one before it.
    BrokenChain(u64),
    /// The first entry is not signed by a key it adds.
    GenesisSigner,
    /// The signer was not committed to by the previous entry.
    NotCommitted(u64),
    /// The entry carries an outside account's word that does not let its
    /// signer in, or that it has no use for.
    NotVouched(u64),
    /// The entry commits again to the rotation key that signed it.
    Reused(u64),
    /// A device rotation key tried to change the recovery commitments.
    RecoveryChanged(u64),
    /// A device rotation key signed one of the log's last entries, which are
    /// kept for recovery keys.
    KeptForRecovery(u64),
    /// A binding has no checker, its proof does not verify, or it is in the
    /// first entry.
    Binding(u64),
    /// The key store refused to sign.
    Signing,
    /// The log shown is not a continuation of the one accepted before. It
    /// parts ways at entry `at`; `by_recovery` says whether the competing
    /// entry was signed by a recovery key. A person decides what to do.
    Fork {
        at: u64,
        by_recovery: bool,
    },
}

impl LogError {
    /// A short name for the kind of refusal that never changes, for callers
    /// that tell refusals apart or send them over the wire. It leaves out
    /// the entry position. The words of [`fmt::Display`] are for people and
    /// may be improved; this is not.
    pub fn code(&self) -> &'static str {
        match self {
            LogError::Empty => "log_empty",
            LogError::TooLong => "log_too_long",
            LogError::Malformed(_) => "log_malformed",
            LogError::BadSignature(_) => "log_bad_signature",
            LogError::BrokenChain(_) => "log_broken_chain",
            LogError::GenesisSigner => "log_genesis_signer",
            LogError::NotCommitted(_) => "log_not_committed",
            LogError::NotVouched(_) => "log_not_vouched",
            LogError::Reused(_) => "log_key_reused",
            LogError::RecoveryChanged(_) => "log_recovery_changed",
            LogError::KeptForRecovery(_) => "log_kept_for_recovery",
            LogError::Binding(_) => "log_bad_binding",
            LogError::Signing => "log_signing_failed",
            LogError::Fork { .. } => "log_fork",
        }
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Empty => write!(f, "the log has no entries"),
            LogError::TooLong => write!(f, "the log has more than {MAX_ENTRIES} entries"),
            LogError::Malformed(n) => write!(
                f,
                "entry {n} is malformed: it does not decode, has the wrong version or \
                 position, adds a key of the wrong length, or is too large"
            ),
            LogError::BadSignature(n) => write!(f, "the signature of entry {n} does not verify"),
            LogError::BrokenChain(n) => {
                write!(f, "entry {n} does not follow the entry before it")
            }
            LogError::GenesisSigner => {
                write!(f, "the first entry is not signed by a key it adds")
            }
            LogError::NotCommitted(n) => write!(
                f,
                "entry {n} is signed by a key the entry before it did not commit to"
            ),
            LogError::NotVouched(n) => write!(
                f,
                "entry {n} carries an outside account's word that does not let its signer in"
            ),
            LogError::Reused(n) => write!(
                f,
                "entry {n} commits again to the rotation key that signed it"
            ),
            LogError::RecoveryChanged(n) => write!(
                f,
                "entry {n} changes the recovery keys but is signed by a device key"
            ),
            LogError::KeptForRecovery(n) => write!(
                f,
                "entry {n} is kept for the recovery keys but is signed by a device key"
            ),
            LogError::Binding(n) => write!(
                f,
                "entry {n} has a binding that has no checker, does not verify, or is in the \
                 first entry"
            ),
            LogError::Signing => write!(f, "the key store refused to sign the entry"),
            LogError::Fork { at, by_recovery } => {
                let role = if *by_recovery { "recovery" } else { "device" };
                write!(
                    f,
                    "the log parts ways with the one accepted before at entry {at}, \
                     with an entry signed by a {role} key"
                )
            }
        }
    }
}

impl std::error::Error for LogError {}
