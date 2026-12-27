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
//! local identity the computer had. So the account's keys, the rotation
//! keys it commits to and its encryption keys are all checked against the
//! local identity's.
//!
//! A local identity that is to *become* the account, with its own ID,
//! signs in instead ([`Account::sign_in_with_email`],
//! [`Account::connect_wallet`]).

use crate::{Account, AccountError, AccountState};
use id_core::log::State;
use id_core::{Digest, PublicKey};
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
        let (local, joined) = (self.log.state(), account.log.state());
        check(&self.account, local, &account.account, joined, device_key)?;
        Ok(JoinedFromLocal {
            account,
            kept: self,
        })
    }
}

fn check(
    local: &Account,
    local_log: &State,
    account: &Account,
    log: &State,
    device_key: &PublicKey,
) -> Result<(), AccountError> {
    if !account.kind().is_account() {
        return Err(AccountError::NotSignedIn);
    }
    local.same_identity(local_log)?;
    account.same_identity(log)?;
    if account.id() == local.id() {
        return Err(AccountError::SameIdentity);
    }
    if !log.keys.contains_key(device_key) {
        return Err(AccountError::NotADevice);
    }
    let shared = !fingerprints(local_log).is_disjoint(&fingerprints(log))
        || !encryption_keys(local_log).is_disjoint(&encryption_keys(log));
    if shared {
        return Err(AccountError::SharedWithLocal);
    }
    Ok(())
}

/// The fingerprints of a log's signing keys and of the rotation keys it
/// commits to.
fn fingerprints(state: &State) -> BTreeSet<Digest> {
    let keys = state.keys.keys().map(PublicKey::fingerprint);
    keys.chain(state.next.iter().map(|c| c.key)).collect()
}

fn encryption_keys(state: &State) -> BTreeSet<&[u8]> {
    state.keys.values().flatten().map(Vec::as_slice).collect()
}
