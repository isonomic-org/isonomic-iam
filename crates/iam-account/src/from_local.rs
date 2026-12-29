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

use crate::{anchor_status, AccountError, AccountState, Anchor, AnchorStatus};
use id_core::log::{Entry, Log, LogError, Op};
use id_core::{from_cbor, Digest, KeyAlg, PublicKey};
use p256::ecdsa::VerifyingKey;
use std::collections::BTreeSet;

/// What a computer holds once it joined an account from its local
/// identity: the account, and the local identity kept beside it. Each
/// newer state of either goes through [`JoinedFromLocal::with_account`]
/// or [`JoinedFromLocal::with_kept`], so that the two never come to share
/// a key later either.
#[derive(Clone, Debug)]
pub struct JoinedFromLocal {
    account: AccountState,
    kept: AccountState,
}

impl JoinedFromLocal {
    /// The account the computer is now in.
    #[must_use]
    pub fn account(&self) -> &AccountState {
        &self.account
    }

    /// The local identity, with its key log and settings.
    #[must_use]
    pub fn kept(&self) -> &AccountState {
        &self.kept
    }

    /// The account, then the local identity.
    #[must_use]
    pub fn into_parts(self) -> (AccountState, AccountState) {
        (self.account, self.kept)
    }

    /// Takes a newer state of the account, such as after an entry.
    ///
    /// # Errors
    ///
    /// As for [`AccountState::join_from_local`], except the device check.
    /// A different ID gives [`AccountError::OtherIdentity`], and a log
    /// missing or changing any held entry gives [`AccountError::BadEntry`].
    pub fn with_account(self, account: AccountState) -> Result<Self, AccountError> {
        pair(&self.kept, &account)?;
        continuation(&self.account, &account)?;
        Ok(JoinedFromLocal { account, ..self })
    }

    /// Takes a newer state of the local identity, such as after an entry.
    ///
    /// # Errors
    ///
    /// As for [`AccountState::join_from_local`], except the device check.
    /// A different ID gives [`AccountError::OtherIdentity`], and a log
    /// missing or changing any held entry gives [`AccountError::BadEntry`].
    pub fn with_kept(self, kept: AccountState) -> Result<Self, AccountError> {
        pair(&kept, &self.account)?;
        continuation(&self.kept, &kept)?;
        Ok(JoinedFromLocal { kept, ..self })
    }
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
        pair(&self, &account)?;
        if !account.log.state().keys.contains_key(device_key) {
            return Err(AccountError::NotADevice);
        }
        Ok(JoinedFromLocal {
            account,
            kept: self,
        })
    }
}

/// Each verified entry commits to its predecessor, so the held head at
/// its original position proves the whole prefix, even on a longer log.
fn continuation(held: &AccountState, new: &AccountState) -> Result<(), AccountError> {
    let state = held.log.state();
    new.account.same_identity(state)?;
    let anchor = Anchor {
        position: state.seq,
        head: state.head,
    };
    match anchor_status(&new.log, Some(anchor)) {
        AnchorStatus::Anchored | AnchorStatus::Pending { .. } => Ok(()),
        _ => Err(AccountError::BadEntry),
    }
}

/// Whether `local` and `account` may be held side by side.
fn pair(local: &AccountState, account: &AccountState) -> Result<(), AccountError> {
    if local.account.kind().is_account() {
        return Err(AccountError::NotLocal);
    }
    if !account.account.kind().is_account() {
        return Err(AccountError::NotSignedIn);
    }
    local.account.same_identity(local.log.state())?;
    account.account.same_identity(account.log.state())?;
    if account.account.id() == local.account.id() {
        return Err(AccountError::SameIdentity);
    }
    if !ever(&local.log)?.is_disjoint(&ever(&account.log)?) {
        return Err(AccountError::SharedWithLocal);
    }
    Ok(())
}

/// A key a log has ever named.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// A signing, rotation or P-256 encryption key, by fingerprint.
    Key(Digest),
    /// Any other encryption key, as written.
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
                    named.extend(enc.map(|e| encryption_key(&e)));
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

/// The scheme byte of a P-256 encryption key, before its point.
const P256_ENCRYPTION: u8 = 0x02;

/// Use the signing key fingerprint for either encoding of a P-256 point
/// so that a rotation commitment alone also reveals reuse across roles.
fn encryption_key(enc: &[u8]) -> Named {
    if let Some((&P256_ENCRYPTION, point)) = enc.split_first() {
        if let Ok(key) = VerifyingKey::from_sec1_bytes(point) {
            let public = PublicKey {
                alg: KeyAlg::P256,
                bytes: key.to_encoded_point(false).as_bytes().to_vec(),
            };
            return Named::Key(public.fingerprint());
        }
    }
    Named::Encryption(enc.to_vec())
}
