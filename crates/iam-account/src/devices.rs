// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computers in an account, read from its key log, and signing out.

use crate::managed::{role_of, sorted};
use crate::AccountError;
use id_core::log::{
    BindingCheck, Commitment, Entry, Log, LogError, Op, Role, State, MAX_ENTRIES, RECOVERY_ENTRIES,
};
use id_core::{frame, from_cbor, Digest, PublicKey, Signer, Timestamp};
use std::collections::BTreeMap;

/// The domain of the short proof that the caller holds the device key it
/// signs out.
const SIGN_OUT_PROOF: &str = "iam-account/sign-out-device";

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

/// Signs this computer out of the account: one entry that removes its own
/// device key, signed by its committed rotation key. It needs no network;
/// the change reaches the chain when the computer is next online. The
/// person's sign-out still waits while "Only this device" is on
/// ([`crate::Step::SignOut`]), since it also tells the email login and the
/// account's other computers.
///
/// `next` is the account's commitments after the entry: exactly the current
/// ones without the signing key's, in any order ([`sign_out_next`] gives
/// them). Every other computer's, the email login's and the recovery
/// commitments stay as they were.
///
/// `device_key` signs a proof that the caller holds it, so this function
/// takes out only the computer it runs on. That is a check on this computer
/// and no rule of the log: the proof is not in the entry, and an entry
/// written another way can take out any computer. So the account's other
/// computers show every removal ([`crate::Concern::ComputerRemoved`]).
///
/// `rotation_key` must be committed under the role `device`. The log does
/// not say which computer a rotation key belongs to, so the caller passes
/// its own. Only once the log has reached the entries kept for the recovery
/// kit ([`RECOVERY_ENTRIES`]), where the log takes no other signer, does a
/// recovery key sign a computer out. `next` then leaves out this computer's
/// rotation key and no other device commitment, adds none, and holds at
/// least one recovery commitment: the kit's own next one.
///
/// The computer then goes back to a local identity of its own, with new
/// keys: a device key taken out of an account does not come back to it.
/// Nothing changes if the entry is refused.
///
/// # Errors
///
/// [`AccountError::NotADevice`] when `device_key` is not a current device key
/// of the account, or signs with another key; [`AccountError::BadEntry`]
/// when `rotation_key` is a recovery key and the log still has room for the
/// computer's own, or `next` drops or adds any other commitment; and
/// [`AccountError::Log`] when a key store fails to sign
/// ([`LogError::Signing`]) or the key log refuses the entry, for instance
/// because `rotation_key` is not committed or, near the log's end, because
/// only the kit can sign ([`LogError::KeptForRecovery`]).
pub fn sign_out_entry<'a>(
    log: &'a mut Log,
    device_key: &dyn Signer,
    next: Vec<Commitment>,
    at: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let state = log.state();
    let own_key = device_key.public_key();
    if !state.keys.contains_key(&own_key) {
        return Err(AccountError::NotADevice);
    }
    let signer = rotation_key.public_key().fingerprint();
    holds(device_key, &state.head, &signer)?;
    let fits = match role_of(state, &signer) {
        Some(Role::Device) => sorted(&next) == sorted(&sign_out_next(state, &signer)),
        Some(Role::Recovery) => {
            log.entries().len() >= MAX_ENTRIES - RECOVERY_ENTRIES && kit_signs_out(state, &next)
        }
        None => {
            let n = state.seq + 1;
            return Err(AccountError::Log(LogError::NotCommitted(n)));
        }
    };
    if !fits {
        return Err(AccountError::BadEntry);
    }
    let ops = vec![Op::RemoveKey(own_key)];
    log.append(ops, next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}

/// True when `next` is what the kit may commit when it signs a computer out:
/// the current device commitments without one at most, none added, and a
/// recovery commitment. A recovery key also committed as a device key acts
/// as a recovery key and need not stay.
fn kit_signs_out(state: &State, next: &[Commitment]) -> bool {
    let device = |c: &&Commitment| c.role == Role::Device;
    let added = next.iter().filter(device).any(|c| !state.next.contains(c));
    let dropped = state
        .next
        .iter()
        .filter(device)
        .filter(|c| role_of(state, &c.key) == Some(Role::Device) && !next.contains(c));
    !added && dropped.count() <= 1 && next.iter().any(|c| c.role == Role::Recovery)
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
        .map_err(|_| AccountError::Log(LogError::Signing))?;
    key.verify(SIGN_OUT_PROOF, &msg, &sig)
        .map_err(|_| AccountError::NotADevice)?;
    Ok(())
}
