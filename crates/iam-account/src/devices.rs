// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computers in an account, read from its key log, and signing out.

use crate::{Account, AccountError};
use id_core::log::{BindingCheck, Commitment, Entry, Log, Op, Role, State};
use id_core::{frame, from_cbor, Digest, PublicKey, Signer, Timestamp};
use std::collections::BTreeMap;

/// A device key of the account: one computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The device key. A signature shows which computer made it.
    pub key: PublicKey,
    /// The position of the entry that added the key.
    pub added_in: u64,
    /// When that entry says it was written.
    pub added_at: Timestamp,
}

/// The account's current device keys, oldest first, with the entry that
/// added each. Names are the engine's; the log carries none. A key that
/// was removed and added again counts from the entry that added it last.
#[must_use]
pub fn devices(log: &Log) -> Vec<Device> {
    let mut added: BTreeMap<PublicKey, (u64, Timestamp)> = BTreeMap::new();
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            continue;
        };
        for op in &entry.ops {
            match op {
                Op::AddKey { key, .. } => {
                    added.insert(key.clone(), (entry.seq, entry.at));
                }
                Op::RemoveKey(key) => {
                    added.remove(key);
                }
                _ => {}
            }
        }
    }
    let current = &log.state().keys;
    let mut out: Vec<Device> = added
        .into_iter()
        .filter(|(key, _)| current.contains_key(key))
        .map(|(key, (added_in, added_at))| Device {
            key,
            added_in,
            added_at,
        })
        .collect();
    out.sort_by(|a, b| (a.added_in, &a.key).cmp(&(b.added_in, &b.key)));
    out
}

/// What every computer already in the account shows when a new one joins,
/// once per join: [`crate::notice::Shown`] says when.
pub const NEW_COMPUTER_NOTICE: &str = "A new computer signed in to your account";

/// The commitments after this computer signs out: the current ones without
/// its own rotation key `rotation`, which signs the entry and commits no
/// successor. Every other commitment stays as it was. This is the `next`
/// [`sign_out_entry`] takes.
///
/// It checks nothing: a fingerprint the log does not commit leaves the
/// commitments as they are, and the log then refuses the entry.
#[must_use]
pub fn sign_out_next(state: &State, rotation: &Digest) -> Vec<Commitment> {
    state
        .next
        .iter()
        .filter(|c| c.key != *rotation)
        .copied()
        .collect()
}

/// The keys a computer signs itself out with.
#[derive(Clone, Copy)]
pub struct SignOutKeys<'a> {
    /// The computer's device key, which the entry removes.
    pub device: &'a dyn Signer,
    /// The computer's own committed rotation key, which signs the entry.
    pub rotation: &'a dyn Signer,
    /// The fingerprint of the email login's current managed key, as the
    /// email login reported it, or `None` when the account has none. It is
    /// committed like a computer's rotation key, so the log alone cannot
    /// tell them apart.
    pub managed: Option<Digest>,
}

/// The domain of the short proof that the caller holds the device key it
/// signs out.
const SIGN_OUT_PROOF: &str = "iam-account/sign-out-device";

/// Signs this computer out of the account: one entry that removes its own
/// device key, signed by its committed rotation key. It needs no network;
/// the change reaches the chain when the computer is next online. The
/// person's sign-out still waits while "Only this device" is on
/// ([`crate::Step::SignOut`]), since it also tells the email login and the
/// account's other computers.
///
/// `keys` are this computer's own. Its device key, the one the entry
/// removes, signs a short proof here, so the call is made by the computer
/// that holds that key together with the rotation key, and one computer
/// cannot remove another's device key. The proof is not stored.
///
/// `keys.managed` is the email login's current managed key. `account` says
/// whether there is one: it cannot be left out while the account has a
/// managed key, nor given when it has none.
/// The managed key is refused as the signer.
///
/// `next` is the account's commitments after the entry: exactly the current
/// ones without the signing rotation key's, which [`sign_out_next`] gives. Every other computer's
/// commitment, the email login's managed key and the recovery commitments
/// stay as they were, so signing out cannot lock anyone else out. A
/// recovery key is not this computer's and is refused here. The computer
/// then goes back to a local identity of its own. Nothing changes if the
/// entry is refused.
///
/// # Errors
///
/// [`AccountError::NotADevice`] when `keys.device` is not a current device
/// key of the account or does not sign the proof.
/// [`AccountError::OtherIdentity`] when `log` is another identity's.
/// [`AccountError::NotManaged`] when `keys.managed` is missing for an account
/// that has a managed key, is given for one that has none, or is not
/// committed by the log under the role `device`. [`AccountError::BadEntry`] when
/// `keys.rotation` is the managed key or a recovery key, or `next` is not
/// the current commitments without the signing key's.
/// [`AccountError::Log`] when the key log refuses the entry, for instance
/// because `keys.rotation` is not committed.
pub fn sign_out_entry<'a>(
    log: &'a mut Log,
    account: &Account,
    keys: SignOutKeys<'_>,
    next: Vec<Commitment>,
    at: Timestamp,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let SignOutKeys {
        device: device_key,
        rotation: rotation_key,
        managed,
    } = keys;
    let state = log.state();
    account.same_identity(state)?;
    let own_key = device_key.public_key();
    if !state.keys.contains_key(&own_key) {
        return Err(AccountError::NotADevice);
    }
    let signer = rotation_key.public_key().fingerprint();
    holds(device_key, &state.head, &signer)?;
    if managed.is_some() != account.methods().managed_key {
        return Err(AccountError::NotManaged);
    }
    if let Some(managed) = managed {
        if !crate::managed::has_managed(state, &managed) {
            return Err(AccountError::NotManaged);
        }
        if signer == managed {
            return Err(AccountError::BadEntry);
        }
    }
    // A rotation key the log does not commit is the log's to refuse, and
    // nothing changes then.
    let mut signer_roles = state.next.iter().filter(|c| c.key == signer);
    if let Some(first) = signer_roles.next() {
        if first.role != Role::Device || signer_roles.any(|c| c.role != Role::Device) {
            return Err(AccountError::BadEntry);
        }
        let mut expected: Vec<Commitment> = state
            .next
            .iter()
            .filter(|c| c.key != signer)
            .copied()
            .collect();
        expected.sort();
        let mut given = next.clone();
        given.sort();
        if given != expected {
            return Err(AccountError::BadEntry);
        }
    }
    let ops = vec![Op::RemoveKey(own_key)];
    log.append(ops, next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}

/// Checks that `device_key` holds the private half of the key it reports:
/// it signs the log's head and the rotation key's fingerprint, and the
/// signature is checked against that public key.
fn holds(device_key: &dyn Signer, head: &Digest, rotation: &Digest) -> Result<(), AccountError> {
    let mut msg = head.as_bytes().to_vec();
    msg.extend_from_slice(rotation.as_bytes());
    let key = device_key.public_key();
    let sig = device_key
        .sign(&frame(SIGN_OUT_PROOF, &msg))
        .map_err(|_| AccountError::NotADevice)?;
    key.verify(SIGN_OUT_PROOF, &msg, &sig)
        .map_err(|_| AccountError::NotADevice)?;
    Ok(())
}
