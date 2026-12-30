// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The rules every new set of keys follows, and the limits of a computer's
//! and of a login's change, in the account contract's order.

use super::{ChangeError, Id, KeySets};
use crate::admission::{is_p256, Commit, Key, MAX_COMMITS};
use crate::change::KeyChange;
use std::collections::BTreeSet;

/// The two sets a change leaves, checked.
pub(super) struct After {
    ids: Vec<Id>,
    next: Vec<Commit>,
}

impl After {
    pub(super) fn has(&self, id: &Id) -> bool {
        self.ids.contains(id)
    }
}

/// `next` with each key once. One listed for a computer and as a recovery
/// key is a recovery key alone.
pub(super) fn settle(next: &[Commit]) -> Result<Vec<Commit>, ChangeError> {
    let mut out: Vec<Commit> = Vec::new();
    for commit in next {
        let f = commit.fingerprint();
        let recovery = Commit::Recovery(f);
        let is_device = matches!(commit, Commit::Device { .. });
        let commit = if is_device && next.contains(&recovery) {
            recovery
        } else {
            *commit
        };
        for other in &out {
            let same = other.fingerprint() == f;
            match (other, commit) {
                (Commit::Login(_), Commit::Login(_)) => return Err(ChangeError::BadLogin),
                (Commit::Device { device: a, .. }, Commit::Device { device: b, .. }) => {
                    if same || *a == b {
                        return Err(ChangeError::DeviceTwice);
                    }
                }
                (Commit::Recovery(_), Commit::Recovery(_)) => {}
                _ if same => return Err(ChangeError::BadLogin),
                _ => {}
            }
        }
        if !out.contains(&commit) {
            out.push(commit);
        }
    }
    Ok(out)
}

fn is_computer(key: &Key) -> bool {
    matches!(key, Key::Public(_))
}

impl KeySets {
    /// The ID of the account's own address as a key. It signs for a wallet's
    /// own account and is never listed.
    pub(super) fn own_id(&self) -> Id {
        Key::Wallet(self.account.address).id()
    }

    /// Whether the signing key `id` is listed now.
    pub(super) fn has(&self, id: &Id) -> bool {
        self.signers.iter().any(|key| key.id() == *id)
    }

    pub(super) fn has_computer(&self) -> bool {
        self.signers.iter().any(is_computer)
    }

    pub(super) fn login(&self) -> Option<Id> {
        self.next.iter().find_map(|commit| match commit {
            Commit::Login(f) => Some(*f),
            _ => None,
        })
    }

    /// Checks the sets of `change`. `spent` is the key that signs it, which
    /// counts as used.
    pub(super) fn check_sets(
        &self,
        change: &KeyChange,
        spent: Option<Id>,
    ) -> Result<After, ChangeError> {
        let (keys, next) = (&change.signers_after, &change.next_after);
        if keys.len() > MAX_COMMITS || next.len() > MAX_COMMITS {
            return Err(ChangeError::TooMany);
        }
        let own = self.own_id();
        let is_used = |id: &Id| spent == Some(*id) || self.used.contains(id);
        let mut ids = Vec::with_capacity(keys.len());
        for key in keys {
            let good = match key {
                Key::Public(key) => is_p256(key),
                Key::Wallet(wallet) => *wallet != [0; 20],
            };
            if !good {
                return Err(ChangeError::BadKey);
            }
            let id = key.id();
            if is_used(&id) {
                return Err(ChangeError::KeyUsed);
            }
            if id == own || ids.contains(&id) {
                return Err(ChangeError::KeyTwice);
            }
            if self.left.contains(&id) {
                return Err(ChangeError::KeyLeft);
            }
            ids.push(id);
        }
        for commit in next {
            let f = commit.fingerprint();
            let nowhere = matches!(commit, Commit::Device { device, .. } if *device == [0; 32]);
            if f == [0; 32] || nowhere {
                return Err(ChangeError::BadCommit);
            }
            if is_used(&f) {
                return Err(ChangeError::KeyUsed);
            }
            if ids.contains(&f) {
                return Err(ChangeError::SignerCommitted);
            }
        }
        let next = settle(next)?;
        for commit in &next {
            match commit {
                Commit::Login(f) if *f == own && !self.at_wallet => {
                    return Err(ChangeError::BadLogin);
                }
                Commit::Device { device, .. } if !ids.contains(device) && *device != own => {
                    return Err(ChangeError::OtherDevice);
                }
                _ => {}
            }
        }
        Ok(After { ids, next })
    }

    fn check_next(&self, change: &KeyChange) -> Result<(), ChangeError> {
        if self.position.checked_add(1) == Some(change.position) {
            Ok(())
        } else {
            Err(ChangeError::NotNext)
        }
    }

    /// A recovery key may also set the log back, to any position but the
    /// genesis record's: it then replaces the entries from there on.
    pub(super) fn check_back(&self, change: &KeyChange) -> Result<(), ChangeError> {
        let next = self.position.checked_add(1);
        if change.position == 0 || next.is_some_and(|next| change.position > next) {
            return Err(ChangeError::NotNext);
        }
        // Only a recovery statement could have named code under older rules.
        // Its signature cannot establish which implementation governed it.
        if change.changes_code() {
            return Err(ChangeError::NotUpgradeable);
        }
        Ok(())
    }

    /// The signing keys of `change` that are new.
    fn added<'a>(&self, change: &'a KeyChange) -> Vec<&'a Key> {
        let keys = change.signers_after.iter();
        keys.filter(|key| !self.has(&key.id())).collect()
    }

    /// The limits of a change by `signer`, the rotation key of the computer
    /// `own`: that computer, and one it adds.
    pub(super) fn check_device(
        &self,
        change: &KeyChange,
        after: &After,
        signer: Id,
        own: Id,
    ) -> Result<(), ChangeError> {
        self.check_next(change)?;
        let keeps = |is_kind: fn(&Commit) -> bool| {
            let mut kind = self.next.iter().filter(|c| is_kind(c));
            kind.all(|c| c.fingerprint() == signer || after.next.contains(c))
        };
        if !keeps(|c| matches!(c, Commit::Recovery(_))) {
            return Err(ChangeError::RecoveryOnly);
        }
        let mut others = self.signers.iter().map(Key::id).filter(|id| *id != own);
        let added = self.added(change);
        let only_one = match added.as_slice() {
            [] => true,
            [key] => is_computer(key),
            _ => false,
        };
        if change.changes_code()
            || !others.all(|id| after.has(&id))
            || !keeps(|c| !matches!(c, Commit::Recovery(_)))
            || !only_one
        {
            return Err(ChangeError::DeviceLimit);
        }
        let new = added.first().map(|key| key.id());
        for commit in after.next.iter().filter(|c| !self.next.contains(c)) {
            match commit {
                Commit::Recovery(_) => return Err(ChangeError::RecoveryOnly),
                Commit::Device { device, .. } if *device == own || Some(*device) == new => {}
                _ => return Err(ChangeError::DeviceLimit),
            }
        }
        // Without any key nothing could change a factory's account again.
        if after.ids.is_empty() && after.next.is_empty() && !self.at_wallet {
            return Err(ChangeError::DeviceLimit);
        }
        Ok(())
    }

    /// The limits of a login's change: one computer added with its rotation
    /// key, computers removed with theirs, or both. An email login's key
    /// commits the next one in its place. Gives the IDs that leave, in
    /// ascending order, and the one that joins.
    pub(super) fn check_login(
        &self,
        change: &KeyChange,
        after: &After,
        is_email: bool,
    ) -> Result<(Vec<Id>, Option<Id>), ChangeError> {
        self.check_next(change)?;
        let limit = Err(ChangeError::LoginLimit);
        let added = match self.added(change).as_slice() {
            [] => None,
            [key] if is_computer(key) => Some(key.id()),
            _ => return limit,
        };
        let ids = self.signers.iter().map(Key::id);
        let removed: BTreeSet<Id> = ids.filter(|id| !after.has(id)).collect();
        if change.changes_code()
            || (added.is_none() && removed.is_empty())
            || (after.ids.is_empty() && !self.at_wallet)
        {
            return limit;
        }
        let may_go = |commit: &Commit| match commit {
            Commit::Login(_) => is_email,
            Commit::Device { device, .. } => removed.contains(device),
            Commit::Recovery(_) => false,
        };
        let mut before = self.next.iter();
        if !before.all(|c| may_go(c) || after.next.contains(c)) {
            return limit;
        }
        let (mut logins, mut devices) = (0, 0);
        for commit in after.next.iter().filter(|c| !self.next.contains(c)) {
            match commit {
                Commit::Login(_) => logins += 1,
                Commit::Device { device, .. } if Some(*device) == added => devices += 1,
                _ => return limit,
            }
        }
        if devices != usize::from(added.is_some()) || logins != usize::from(is_email) {
            return limit;
        }
        Ok((removed.into_iter().collect(), added))
    }

    /// Puts the checked sets of `change` in place of the present ones.
    pub(super) fn with(&self, change: &KeyChange, after: After) -> Self {
        let mut keys = self.clone();
        let ids = self.signers.iter().map(Key::id);
        keys.left.extend(ids.filter(|id| !after.has(id)));
        keys.signers.clone_from(&change.signers_after);
        keys.next = after.next;
        keys.position = change.position;
        keys.head = change.head;
        keys
    }
}
