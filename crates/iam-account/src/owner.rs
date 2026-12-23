// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An owner wallet that is not the account's: how every computer finds
//! it, and the changes that end it.
//!
//! Any computer in an account can bind a wallet as the owner, and the
//! wallet stays bound after that computer is removed. The log does not say
//! which computer bound it, so it is judged by the account instead: a
//! wallet account has one rightful owner, the wallet it lives at, and an
//! email account has none.

use crate::{Account, AccountError, AccountKind};
use id_core::log::{BindingCheck, Entry, Log, Op, Role, State};
use id_core::{from_cbor, PublicKey};
use id_eth::{Address, EthBinding};

/// What every computer in the account shows while [`Account::wrong_owner`]
/// gives a wallet.
pub const WRONG_OWNER_NOTICE: &str = "A wallet that is not this account's can add computers";

impl Account {
    /// The wallet that could add computers to this account and should not:
    /// the log's owner wallet, where it is not the wallet a wallet account
    /// lives at, or where this is an email account, a wallet linked or not.
    ///
    /// A computer asks this each time it has read new entries, and after an
    /// import, and shows [`WRONG_OWNER_NOTICE`] while there is one, so a
    /// wallet bound by one computer is seen by all the others.
    /// [`Account::end_wrong_owner`] gives the change that ends it. A local
    /// identity has no account yet, so nothing is wrong for it.
    ///
    /// # Errors
    ///
    /// [`AccountError::OtherIdentity`] when `log` is another identity's.
    pub fn wrong_owner(&self, log: &State) -> Result<Option<Address>, AccountError> {
        self.same_identity(log)?;
        let owner = id_eth::owner_address(log);
        Ok(owner.filter(|_| self.kind().is_account() && owner != self.wallet_address()))
    }

    /// The change that ends a [`Account::wrong_owner`], for an entry any
    /// computer or the recovery kit can sign; `None` when there is none.
    ///
    /// Where the log holds an earlier binding of the account's own wallet
    /// that fits, that one is bound again, with no new signature from the
    /// wallet: for a wallet account the owner's, unless the recovery kit or
    /// an unbinding had ended it, and for an email account the linked
    /// wallet's, which lets nobody in. Otherwise the wallet is unbound.
    ///
    /// # Errors
    ///
    /// [`AccountError::OtherIdentity`] when `log` is another identity's.
    pub fn end_wrong_owner(&self, log: &Log) -> Result<Option<Op>, AccountError> {
        if self.wrong_owner(log.state())?.is_none() {
            return Ok(None);
        }
        let own = self.methods().wallet;
        let as_owner = self.kind() == AccountKind::Wallet;
        let mut kept = None;
        let mut recovery = Vec::new();
        for signed in log.entries() {
            // The log was verified when it was opened, so every entry decodes.
            let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
                continue;
            };
            if as_owner && recovery.contains(&signed.signer().fingerprint()) {
                kept = None;
            }
            for op in entry.ops {
                match op {
                    Op::Bind(b) if own.is_some_and(|w| b.subject == w) => {
                        let owns = EthBinding.owns(self.id(), &b);
                        // The last word on the account's own wallet counts,
                        // but a linked one keeps its earlier plain binding.
                        if owns == as_owner {
                            kept = Some(b);
                        } else if as_owner {
                            kept = None;
                        }
                    }
                    Op::Unbind(scheme) if as_owner && scheme == id_eth::SCHEME => kept = None,
                    _ => {}
                }
            }
            let next = entry.next.iter().filter(|c| c.role == Role::Recovery);
            recovery = next.map(|c| c.key).collect();
        }
        Ok(Some(kept.map_or_else(
            || Op::Unbind(id_eth::SCHEME.to_string()),
            Op::Bind,
        )))
    }

    /// The wallets other than this wallet account's that its log has had as
    /// the owner at any time, in the order they were first bound. Empty for
    /// an email account and a local identity.
    ///
    /// The log does not say which of its owners the account lives at: an
    /// export file says so, and a file can be wrong. So after an import, a
    /// computer that finds one here shows the person the account's address
    /// ([`Account::wallet_address`]) and asks whether it is theirs, before
    /// it relies on [`Account::wrong_owner`].
    ///
    /// # Errors
    ///
    /// [`AccountError::OtherIdentity`] when `log` is another identity's.
    pub fn other_owners(&self, log: &Log) -> Result<Vec<Address>, AccountError> {
        self.same_identity(log.state())?;
        let Some(own) = self.wallet_address() else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (wallet, owns) in bound_ever(log) {
            if owns && wallet != own && !out.contains(&wallet) {
                out.push(wallet);
            }
        }
        Ok(out)
    }

    /// The changes that remove the computer with the device key `key`, for
    /// one entry: its key goes, and with it an owner wallet that is not the
    /// account's ([`Account::end_wrong_owner`]), which that computer may
    /// have bound to come back with. The recovery kit's entry ends every
    /// owner by itself; an entry signed by another computer does not.
    ///
    /// These changes take out the device key only. The entry's `next` must
    /// also leave out the removed computer's rotation key: while that stays
    /// committed, the computer can still sign entries. The log does not say
    /// which commitment is whose, so this cannot check it.
    ///
    /// # Errors
    ///
    /// [`AccountError::OtherIdentity`] when `log` is another identity's, and
    /// [`AccountError::NotADevice`] when `key` is not in the account.
    pub fn remove_computer(&self, log: &Log, key: &PublicKey) -> Result<Vec<Op>, AccountError> {
        let end = self.end_wrong_owner(log)?;
        if !log.state().keys.contains_key(key) {
            return Err(AccountError::NotADevice);
        }
        let mut ops = vec![Op::RemoveKey(key.clone())];
        ops.extend(end);
        Ok(ops)
    }
}

/// Every wallet `log` has bound, in order, and whether it was as the owner.
/// Each was proved from both sides when the log was verified.
pub(crate) fn bound_ever(log: &Log) -> Vec<(Address, bool)> {
    let mut out = Vec::new();
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            continue;
        };
        for op in &entry.ops {
            let Op::Bind(b) = op else { continue };
            if b.scheme != id_eth::SCHEME {
                continue;
            }
            if let Ok(wallet) = Address::try_from(b.subject.as_slice()) {
                out.push((wallet, EthBinding.owns(log.id(), b)));
            }
        }
    }
    out
}
