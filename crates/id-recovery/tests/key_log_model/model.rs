// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The model: numbers in, the rules of the specification, a verdict out.

use id_core::log::{LogError, Role};
use std::collections::{BTreeMap, BTreeSet};

/// A rotation key, by name only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Rot {
    /// A device's rotation key, by number.
    Device(u64),
    /// A recovery kit, by its place in the vectors, and a key of it, by index.
    Kit(usize, u32),
}

pub(crate) type Next = Vec<(Rot, Role)>;

/// One change an entry asks for. Signing keys, wallets and owners are
/// numbers.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Change {
    /// Adds a signing key, with an encryption key or without.
    Add(u64, Option<u8>),
    /// Adds a signing key that is one byte short.
    AddBroken(u64),
    Remove(u64),
    /// Binds a wallet; `proved` says whether the wallet signed this ID.
    Bind {
        wallet: u64,
        proved: bool,
    },
    Unbind,
    Owner(u64),
}

/// One attempted entry.
#[derive(Clone, Debug)]
pub(crate) struct Step {
    pub(crate) signer: Rot,
    pub(crate) changes: Vec<Change>,
    pub(crate) next: Next,
    pub(crate) at: u64,
}

/// Why the model refuses a step: the first rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Refused {
    Backwards,
    NotCommitted,
    Reused,
    RecoveryChanged,
    BrokenKey,
    Binding,
}

impl Refused {
    pub(crate) fn as_error(self, entry: u64) -> LogError {
        match self {
            Refused::Backwards => LogError::BrokenChain(entry),
            Refused::NotCommitted => LogError::NotCommitted(entry),
            Refused::Reused => LogError::Reused(entry),
            Refused::RecoveryChanged => LogError::RecoveryChanged(entry),
            Refused::BrokenKey => LogError::Malformed(entry),
            Refused::Binding => LogError::Binding(entry),
        }
    }
}

/// What the model says about an identity.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Model {
    pub(crate) signing: BTreeMap<u64, Option<u8>>,
    pub(crate) next: Next,
    pub(crate) wallet: Option<u64>,
    pub(crate) owner: Option<u64>,
    pub(crate) seq: u64,
    pub(crate) at: u64,
}

/// The keys a list commits to as recovery keys.
pub(crate) fn kit_side(next: &[(Rot, Role)]) -> BTreeSet<Rot> {
    let recovery = next.iter().filter(|(_, role)| *role == Role::Recovery);
    recovery.map(|(key, _)| *key).collect()
}

impl Model {
    /// The role `key` would sign the next entry under. Recovery wins when a
    /// key is committed under both.
    fn role(&self, key: Rot) -> Option<Role> {
        let roles: Vec<Role> = self
            .next
            .iter()
            .filter(|c| c.0 == key)
            .map(|c| c.1)
            .collect();
        if roles.is_empty() {
            None
        } else if roles.contains(&Role::Recovery) {
            Some(Role::Recovery)
        } else {
            Some(Role::Device)
        }
    }

    /// The keys that would sign under `role`, each once.
    pub(crate) fn acting(&self, role: Role) -> Vec<Rot> {
        let keys: BTreeSet<Rot> = self.next.iter().map(|c| c.0).collect();
        let acting = keys.into_iter().filter(|k| self.role(*k) == Some(role));
        acting.collect()
    }

    /// Which of a kit's keys is due: the lowest one committed as a recovery
    /// key.
    pub(crate) fn kit_turn(&self, kit: usize) -> Option<u32> {
        let due = kit_side(&self.next)
            .into_iter()
            .filter_map(|key| match key {
                Rot::Kit(k, index) if k == kit => Some(index),
                _ => None,
            });
        due.min()
    }

    /// Judges a step. A refused step changes nothing.
    pub(crate) fn apply(&mut self, step: &Step) -> Result<Role, Refused> {
        if step.at < self.at {
            return Err(Refused::Backwards);
        }
        let role = self.role(step.signer).ok_or(Refused::NotCommitted)?;
        if step.next.iter().any(|c| c.0 == step.signer) {
            return Err(Refused::Reused);
        }
        if role == Role::Device && kit_side(&step.next) != kit_side(&self.next) {
            return Err(Refused::RecoveryChanged);
        }
        let mut after = self.clone();
        for change in &step.changes {
            match change {
                Change::Add(key, enc) => {
                    after.signing.insert(*key, *enc);
                }
                Change::AddBroken(_) => return Err(Refused::BrokenKey),
                Change::Remove(key) => {
                    after.signing.remove(key);
                }
                Change::Bind { proved: false, .. } => return Err(Refused::Binding),
                Change::Bind { wallet, .. } => after.wallet = Some(*wallet),
                Change::Unbind => after.wallet = None,
                Change::Owner(owner) => after.owner = Some(*owner),
            }
        }
        after.next = step.next.clone();
        after.seq += 1;
        after.at = step.at;
        *self = after;
        Ok(role)
    }
}
