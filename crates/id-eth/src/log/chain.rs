// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the chain says of an account's version 2 log.

use super::{Entry, Id, LogError};
use std::collections::{BTreeMap, BTreeSet};

/// What the chain says of an entry it took: the account's next admission
/// and request numbers when it took it, before the entry, and, for one
/// that waited, whether it carried it out. A removal or a recovery ends the admissions before it, and a
/// request a computer objected to uses its number with no entry in the log.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Seen {
    pub admissions_from: Option<u64>,
    pub requests_from: Option<u64>,
    pub carried_out: bool,
    /// For one that waited, whether the chain closed it unapplied, as a
    /// computer objected or it lapsed.
    pub closed: bool,
}

/// What the chain says of the account.
pub trait OnChain {
    /// The position and the head the account holds now, or `None` where it
    /// is not known.
    fn head(&self) -> Option<(u64, Id)>;
    /// What the chain says of the entry with `head`, or `None` where it did
    /// not take it. An entry is known by its head, as a recovery that sets
    /// the log back puts two entries at one position.
    fn seen(&self, head: &Id) -> Option<Seen>;
    /// The request the chain holds open, by its number and the digest of
    /// the change it asks for, or `None` where none is or it is not known.
    /// Only it may be objected to.
    fn open_request(&self) -> Option<(u64, Id)>;
}

/// The log read offline: the chain took nothing that is known. A request
/// number may then be skipped, an admission that a removal ended is not
/// seen, and no entry the chain must vouch for is trusted.
impl OnChain for () {
    fn head(&self) -> Option<(u64, Id)> {
        None
    }

    fn seen(&self, _: &Id) -> Option<Seen> {
        None
    }

    fn open_request(&self) -> Option<(u64, Id)> {
        None
    }
}

/// What a reader of the account contract gathered: the head it holds now,
/// what it said of each entry it took, by head, also of entries a recovery
/// has since set back, and its open request (`openRequest()`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainView {
    pub head: (u64, Id),
    pub seen: BTreeMap<Id, Seen>,
    pub open: Option<(u64, Id)>,
}

impl OnChain for ChainView {
    fn head(&self) -> Option<(u64, Id)> {
        Some(self.head)
    }

    fn seen(&self, head: &Id) -> Option<Seen> {
        self.seen.get(head).copied()
    }

    fn open_request(&self) -> Option<(u64, Id)> {
        self.open
    }
}

/// The heads of the entries on the chain's branch: the one the account
/// holds now, `chain`, and those before it, which the log must hold. What
/// the chain once said of an entry on another branch, one a recovery set
/// back, does not count; the log may go on past the chain's head, also by
/// a recovery that the chain has yet to take. `None` where the chain's head
/// is not known, so that what it says of each entry counts as given.
pub(super) fn branch(
    genesis: Id,
    (entries, heads): (&[Entry], &[Id]),
    chain: Option<(u64, Id)>,
) -> Result<Option<BTreeSet<Id>>, LogError> {
    let Some((_, mut head)) = chain else {
        return Ok(None);
    };
    let prev: BTreeMap<Id, Id> = heads
        .iter()
        .zip(entries)
        .map(|(head, entry)| (*head, entry.body.prev))
        .collect();
    let mut branch = BTreeSet::new();
    while head != genesis {
        let before = *prev.get(&head).ok_or(LogError::NotOnChain)?;
        if !branch.insert(head) {
            return Err(LogError::NotOnChain);
        }
        head = before;
    }
    Ok(Some(branch))
}
