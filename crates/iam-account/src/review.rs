// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading entries this computer did not write.
//!
//! The key log lets any rotation key committed under the role `device`
//! sign an entry that does more than the account's own steps do: the
//! email login's key and every computer's are equals there, and only the
//! recovery kit outranks them. The steps in this crate each write a narrow
//! entry (one computer in, one computer out, a managed key committed or
//! handed on). So when a computer reads entries written elsewhere, it
//! checks them against those shapes and tells the person about any that
//! goes further, and about every computer taken out, with the recovery kit
//! as the way to undo it.
//!
//! Nothing here refuses a log; the log's own rules decide that. A concern
//! is something to show.

use crate::managed::{decoded, role_in, taken_out_before};
use id_core::log::{Log, Op, Role, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::{PublicKey, Timestamp};
use std::collections::BTreeSet;

/// How far ahead of this computer's clock an entry's time may be before it
/// is a concern, in seconds.
pub const CLOCK_SLACK: Timestamp = 24 * 60 * 60;

/// When this few entries are left before the ones kept for the recovery
/// kit, the account says so.
pub const ROOM_WARNING: usize = 64;

/// Something in an entry, or in the log as a whole, that none of the
/// account's own steps would write. Positions are entry positions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Concern {
    /// A device-role key dropped a rotation key commitment other than its
    /// own: a computer or the email login can no longer sign.
    CommitmentDropped {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key committed more than two new rotation keys.
    CommitmentsAdded {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key removed another computer. A computer signing
    /// itself out looks the same: the log does not say whose rotation key
    /// signed, so the person is told of both.
    ComputerRemoved {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key removed more than one device key.
    KeysRemoved {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key added more than one device key.
    KeysAdded {
        /// The entry's position.
        at: u64,
    },
    /// This computer's own device key was removed by an entry it did not
    /// write.
    ThisComputerRemoved {
        /// The entry's position.
        at: u64,
    },
    /// A device key taken out earlier was added again. A computer that
    /// signed itself out comes back with a new key, so no step does this.
    KeyBack {
        /// The entry's position.
        at: u64,
    },
    /// A recovery key signed the entry: the kit was used.
    KitUsed {
        /// The entry's position.
        at: u64,
    },
    /// The entry's time is ahead of this computer's clock by more than
    /// [`CLOCK_SLACK`]. Every later entry has to carry at least that time.
    FromTheFuture {
        /// The entry's position.
        at: u64,
    },
    /// The log is close to its longest length; `left` more entries fit
    /// before the last ones, which only a recovery key signs.
    NearlyFull {
        /// How many more entries fit before the ones kept for the kit.
        left: usize,
    },
}

impl Concern {
    /// The words the account page shows.
    pub fn label(&self) -> &'static str {
        match self {
            Concern::CommitmentDropped { .. }
            | Concern::ComputerRemoved { .. }
            | Concern::ThisComputerRemoved { .. } => "A computer was taken out of your account",
            Concern::CommitmentsAdded { .. }
            | Concern::KeysAdded { .. }
            | Concern::KeyBack { .. } => "Your account's keys changed in an unusual way",
            Concern::KeysRemoved { .. } => "Computers were taken out of your account",
            Concern::KitUsed { .. } => "Your recovery kit was used",
            Concern::FromTheFuture { .. } => "A change to your account has a date in the future",
            Concern::NearlyFull { .. } => "Your account's key history is nearly full",
        }
    }
}

/// Reviews the entries of `log` from position `from` on: the ones this
/// computer fetched rather than wrote. `from` is how many entries it held
/// before. `own` is this computer's device key, if it is in the account;
/// `now` is its clock. Concerns come in entry order, then the log's length.
///
/// A [`Log`] is always verified, so every entry decodes and was signed by a
/// key the entry before it committed. Every position, `from` included, is
/// compared with an entry's own `seq`, never with where it sits in the list.
pub fn review(log: &Log, from: usize, own: Option<&PublicKey>, now: Timestamp) -> Vec<Concern> {
    let entries = decoded(log);
    let mut out = Vec::new();
    for pair in entries.windows(2) {
        let (prev, (entry, signed)) = (&pair[0].0, &pair[1]);
        let at = entry.seq;
        if at < from as u64 || prev.seq + 1 != at {
            continue;
        }
        let signer = signed.signer().fingerprint();
        let removed: Vec<&PublicKey> = entry
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::RemoveKey(k) => Some(k),
                _ => None,
            })
            .collect();
        let added: Vec<&PublicKey> = entry
            .ops
            .iter()
            .filter_map(|op| match op {
                Op::AddKey { key, .. } => Some(key),
                _ => None,
            })
            .collect();
        match role_in(&prev.next, &signer) {
            Some(Role::Device) => {
                let after: BTreeSet<_> = entry.next.iter().map(|c| c.key).collect();
                let before: BTreeSet<_> = prev.next.iter().map(|c| c.key).collect();
                let dropped = prev
                    .next
                    .iter()
                    .any(|c| c.key != signer && !after.contains(&c.key));
                if dropped {
                    out.push(Concern::CommitmentDropped { at });
                }
                if after.difference(&before).count() > 2 {
                    out.push(Concern::CommitmentsAdded { at });
                }
                match removed.as_slice() {
                    [] => {}
                    [one] if own == Some(*one) => {}
                    [_] => out.push(Concern::ComputerRemoved { at }),
                    _ => out.push(Concern::KeysRemoved { at }),
                }
                if added.len() > 1 {
                    out.push(Concern::KeysAdded { at });
                }
            }
            Some(Role::Recovery) => out.push(Concern::KitUsed { at }),
            None => {}
        }
        if own.is_some_and(|k| removed.contains(&k)) {
            out.push(Concern::ThisComputerRemoved { at });
        }
        if added.iter().any(|k| taken_out_before(&entries, k, at)) {
            out.push(Concern::KeyBack { at });
        }
        if entry.at > now.saturating_add(CLOCK_SLACK) {
            out.push(Concern::FromTheFuture { at });
        }
    }
    let left = (MAX_ENTRIES - RECOVERY_ENTRIES).saturating_sub(log.entries().len());
    if left <= ROOM_WARNING {
        out.push(Concern::NearlyFull { left });
    }
    out
}
