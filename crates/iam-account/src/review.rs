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

use crate::managed::{decoded, role_in};
use id_core::log::{Commitment, Entry, Log, Op, Role, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::{Digest, PublicKey, Timestamp};
use std::collections::{BTreeMap, BTreeSet};

/// How far ahead of this computer's clock an entry's time may be before it
/// is a concern, in seconds.
pub const CLOCK_SLACK: Timestamp = 24 * 60 * 60;

/// When this few entries are left before the ones kept for the recovery
/// kit, the account says so.
pub const ROOM_WARNING: usize = 64;

/// Something in an entry, or in the log as a whole, that goes further than
/// the account's own steps, or that the person should see whoever wrote it. Positions are entry positions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Concern {
    /// A device-role key dropped a rotation key commitment other than its
    /// own: a computer or the email login can no longer sign.
    CommitmentDropped {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key committed more new rotation keys than a step does:
    /// one in place of its own, and one more only with a computer it adds
    /// or when the account first signs in with email. Also a key already
    /// committed that it committed again under another role.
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
    /// A device-role key changed the encryption key of a computer already
    /// in the account. No step does this: what is sealed for that computer
    /// would open for whoever holds the new key.
    EncryptionKeyChanged {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key bound or unbound a wallet. Linking one on another
    /// computer looks the same, so the person is told of both.
    WalletChanged {
        /// The entry's position.
        at: u64,
    },
    /// A device-role key moved the identity to another owner.
    ControllerChanged {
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
            | Concern::EncryptionKeyChanged { .. }
            | Concern::KeyBack { .. } => "Your account's keys changed in an unusual way",
            Concern::KeysRemoved { .. } => "Computers were taken out of your account",
            Concern::WalletChanged { .. } => "A wallet was linked to your account or taken off it",
            Concern::ControllerChanged { .. } => "Your account was moved to another owner",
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
    let mut keys = Keys::new();
    // Every device key an entry took out, up to here.
    let mut gone = BTreeSet::new();
    let mut prev: &[Commitment] = &[];
    for (entry, signed) in &entries {
        let at = entry.seq;
        let after = keys_after(&keys, entry);
        let added: Vec<_> = after.keys().filter(|k| !keys.contains_key(*k)).collect();
        let removed: Vec<_> = keys.keys().filter(|k| !after.contains_key(*k)).collect();
        // The first entry makes the identity; there is nothing before it.
        if at > 0 && at >= from as u64 {
            let signer = signed.signer().fingerprint();
            if role_in(prev, &signer) == Some(Role::Recovery) {
                out.push(Concern::KitUsed { at });
            } else {
                commitments(prev, entry, &signer, keys.len(), added.len(), &mut out);
                match removed.as_slice() {
                    [] => {}
                    [one] if own == Some(*one) => {}
                    [_] => out.push(Concern::ComputerRemoved { at }),
                    _ => out.push(Concern::KeysRemoved { at }),
                }
                if added.len() > 1 {
                    out.push(Concern::KeysAdded { at });
                }
                if keys
                    .iter()
                    .any(|(k, enc)| after.get(k).is_some_and(|e| e != enc))
                {
                    out.push(Concern::EncryptionKeyChanged { at });
                }
                let wallet = |op: &Op| matches!(op, Op::Bind(_) | Op::Unbind(_));
                if entry.ops.iter().any(wallet) {
                    out.push(Concern::WalletChanged { at });
                }
                if entry
                    .ops
                    .iter()
                    .any(|op| matches!(op, Op::SetController(_)))
                {
                    out.push(Concern::ControllerChanged { at });
                }
            }
            if own.is_some_and(|k| removed.contains(&k)) {
                out.push(Concern::ThisComputerRemoved { at });
            }
            if added.iter().any(|k| gone.contains(*k)) {
                out.push(Concern::KeyBack { at });
            }
            if entry.at > now.saturating_add(CLOCK_SLACK) {
                out.push(Concern::FromTheFuture { at });
            }
        }
        gone.extend(removed.into_iter().cloned());
        keys = after;
        prev = &entry.next;
    }
    let left = (MAX_ENTRIES - RECOVERY_ENTRIES).saturating_sub(log.entries().len());
    if left <= ROOM_WARNING {
        out.push(Concern::NearlyFull { left });
    }
    out
}

/// The device keys in an account, each with its encryption key.
pub(crate) type Keys = BTreeMap<PublicKey, Option<Vec<u8>>>;

/// The device keys once `entry` is applied, as the log applies it. What an
/// entry did to them is judged by the difference, so a key added and taken
/// out again, or taken out while not in, counts for nothing.
pub(crate) fn keys_after(before: &Keys, entry: &Entry) -> Keys {
    let mut keys = before.clone();
    for op in &entry.ops {
        match op {
            Op::AddKey { key, enc } => {
                keys.insert(key.clone(), enc.as_ref().map(|e| e.to_vec()));
            }
            Op::RemoveKey(key) => {
                keys.remove(key);
            }
            _ => {}
        }
    }
    keys
}

/// The concerns about the rotation keys an entry by a device-role key
/// commits. It may put a new key in place of its own. One more is for the
/// computer it adds, or for the email login when the account first signs in
/// with email: that entry does nothing else, and until then no more keys
/// hold the device role than there are computers.
///
/// Commitments are compared with their role, so a key already committed that
/// comes back under another role is a change too.
fn commitments(
    prev: &[Commitment],
    entry: &Entry,
    signer: &Digest,
    computers: usize,
    added: usize,
    out: &mut Vec<Concern>,
) {
    let at = entry.seq;
    let after: BTreeSet<_> = entry.next.iter().collect();
    let before: BTreeSet<_> = prev.iter().collect();
    if before.difference(&after).any(|c| c.key != *signer) {
        out.push(Concern::CommitmentDropped { at });
    }
    let holders = prev.iter().filter(|c| c.role == Role::Device).count();
    let first_email = entry.ops.is_empty() && holders <= computers;
    let most = if added == 1 || first_email { 2 } else { 1 };
    let new: Vec<_> = after.difference(&before).collect();
    let known = |c: &Commitment| prev.iter().any(|p| p.key == c.key);
    if new.len() > most || new.iter().any(|c| known(c)) {
        out.push(Concern::CommitmentsAdded { at });
    }
}
