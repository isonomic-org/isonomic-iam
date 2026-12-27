// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer already in use joins an account that exists.
//!
//! A computer that ran on its own has a local identity: its own key log,
//! its own keys and everything made under its ID. When the person then
//! joins an account that already exists, under another ID, the computer
//! gets in the ordinary way ([`crate::JoinWay`]) with a new device key, and
//! keeps the local identity beside the account, as it was. Nothing is
//! merged: the local key log, its keys and its data stay under the local
//! ID, and moving that data into the account is the apps' to do.
//!
//! The two identities share no key. Were the computer's key in both, one
//! signature would speak for either, and the account would learn which
//! local identity the computer had. So every key either log has ever
//! named, signing, rotation or encryption, and every outside account it
//! bound, such as a wallet, is checked against the other's.
//!
//! A local identity that is to *become* the account, with its own ID,
//! signs in instead ([`crate::Account::sign_in_with_email`],
//! [`crate::Account::connect_wallet`]).

use crate::{AccountError, AccountState};
use id_core::log::{Entry, Log, LogError, Op};
use id_core::{from_cbor, Digest, PublicKey};
use std::collections::BTreeSet;

/// What a computer holds once it joined an account from its local
/// identity: the account, and the local identity kept beside it.
#[derive(Clone, Debug)]
pub struct JoinedFromLocal {
    /// The account the computer is now in.
    pub account: AccountState,
    /// The local identity, unchanged, with its key log and settings.
    pub kept: AccountState,
}

impl AccountState {
    /// The computer that holds this local identity is in `account`, by
    /// `device_key`: the new key it joined with, which the account's key
    /// log lists. Gives the two states the computer keeps from now on.
    /// Neither is changed.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotLocal`] when this is not a local identity,
    /// [`AccountError::NotSignedIn`] when `account` is not an account,
    /// [`AccountError::OtherIdentity`] when either state's key log is
    /// another identity's, [`AccountError::SameIdentity`] when the account
    /// is this identity, [`AccountError::NotADevice`] when the account's
    /// log does not list `device_key`, and
    /// [`AccountError::SharedWithLocal`] when the two have a key in common.
    pub fn join_from_local(
        self,
        account: AccountState,
        device_key: &PublicKey,
    ) -> Result<JoinedFromLocal, AccountError> {
        if self.account.kind().is_account() {
            return Err(AccountError::NotLocal);
        }
        check(&self, &account, device_key)?;
        Ok(JoinedFromLocal {
            account,
            kept: self,
        })
    }
}

fn check(
    local: &AccountState,
    account: &AccountState,
    device_key: &PublicKey,
) -> Result<(), AccountError> {
    if !account.account.kind().is_account() {
        return Err(AccountError::NotSignedIn);
    }
    local.account.same_identity(local.log.state())?;
    account.account.same_identity(account.log.state())?;
    if account.account.id() == local.account.id() {
        return Err(AccountError::SameIdentity);
    }
    if !account.log.state().keys.contains_key(device_key) {
        return Err(AccountError::NotADevice);
    }
    if !ever(&local.log)?.is_disjoint(&ever(&account.log)?) {
        return Err(AccountError::SharedWithLocal);
    }
    Ok(())
}

/// A key a log has ever named.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// A signing or rotation key, by fingerprint.
    Key(Digest),
    /// An encryption key, as written.
    Encryption(Vec<u8>),
    /// An outside account, such as a wallet, by scheme and as the scheme
    /// writes it: one the log binds, or the chain account a vouch names.
    Outside(String, Vec<u8>),
}

/// Every key `log` has named in any entry: the keys that signed, those
/// added or removed with their encryption keys, the rotation keys
/// committed to, and the outside accounts bound or vouching. One long gone
/// from one log still links the two.
fn ever(log: &Log) -> Result<BTreeSet<Named>, AccountError> {
    let mut named = BTreeSet::new();
    for (n, signed) in (0u64..).zip(log.entries()) {
        let entry: Entry =
            from_cbor(signed.payload()).map_err(|_| AccountError::Log(LogError::Malformed(n)))?;
        named.insert(Named::Key(signed.signer().fingerprint()));
        named.extend(entry.next.iter().map(|c| Named::Key(c.key)));
        named.extend(entry.vouch.map(|v| Named::Outside(v.scheme, v.account)));
        for op in entry.ops {
            match op {
                Op::AddKey { key, enc } => {
                    named.insert(Named::Key(key.fingerprint()));
                    let enc = enc.filter(|e| !e.is_empty());
                    named.extend(enc.map(|e| Named::Encryption(e.into_vec())));
                }
                Op::RemoveKey(key) => {
                    named.insert(Named::Key(key.fingerprint()));
                }
                Op::Bind(binding) => {
                    named.insert(Named::Outside(binding.scheme, binding.subject));
                }
                _ => {}
            }
        }
    }
    Ok(named)
}
