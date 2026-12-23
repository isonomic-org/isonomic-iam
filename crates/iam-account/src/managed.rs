// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The email login's managed key in the account's key log.
//!
//! The managed key is a rotation key committed under the role `device`,
//! like any computer's. So it can add a computer and move the log on by
//! one entry, and it cannot touch the recovery commitments: the recovery
//! kit outranks it and can remove it. Each managed key signs once and the
//! entry it signs commits the next one. This version of the log does not
//! name which commitment is the managed one; the computer keeps its
//! fingerprint, as the email login reports it.
//!
//! Because of that, each entry here is checked against the whole of the
//! account's current commitments: it may change the one or two of them
//! its step is for and must leave every other one as it was. A computer's
//! fingerprint passed by mistake as the managed key's is refused where the
//! log can tell, and elsewhere changes that one commitment and nothing
//! else.

use crate::AccountError;
use id_core::log::{BindingCheck, Commitment, Entry, Log, Op, Role, State};
use id_core::{from_cbor, Digest, PublicKey, Signed, Signer, Timestamp};

/// The managed key's commitment, by the fingerprint of its rotation key:
/// a commitment under the role `device`, like a computer's.
pub fn managed(key: Digest) -> Commitment {
    Commitment {
        key,
        role: Role::Device,
    }
}

pub(crate) fn role_of(state: &State, key: &Digest) -> Option<Role> {
    role_in(&state.next, key)
}

/// The role under which `key` may sign after `next`, as the log decides
/// it: a key committed under both roles acts as a recovery key.
pub(crate) fn role_in(next: &[Commitment], key: &Digest) -> Option<Role> {
    let mut roles = next.iter().filter(|c| c.key == *key).map(|c| c.role);
    let first = roles.next()?;
    let recovery = first == Role::Recovery || roles.any(|r| r == Role::Recovery);
    Some(if recovery { Role::Recovery } else { first })
}

/// True when `next` commits `key` once, as a managed key, and not under
/// any other role.
fn commits_once(next: &[Commitment], key: Digest) -> bool {
    let mut found = next.iter().filter(|c| c.key == key);
    found.next() == Some(&managed(key)) && found.next().is_none()
}

/// The commitments in `next` under `role`, sorted.
fn of_role(next: &[Commitment], role: Role) -> Vec<Commitment> {
    let mut out: Vec<Commitment> = next.iter().filter(|c| c.role == role).copied().collect();
    out.sort();
    out
}

fn sorted(next: &[Commitment]) -> Vec<Commitment> {
    let mut out = next.to_vec();
    out.sort();
    out
}

fn committed(state: &State, key: &Digest) -> bool {
    state.next.iter().any(|c| c.key == *key)
}

/// True when the log's current commitments include `key` as a managed key.
/// The log cannot tell a managed key from a computer's rotation key, so
/// `key` is the fingerprint the email login reported.
pub fn has_managed(state: &State, key: &Digest) -> bool {
    role_of(state, key) == Some(Role::Device)
}

/// Email sign-in on this computer: one entry, signed by the computer's own
/// rotation key, that commits the email login's first managed key. It adds
/// and removes no key, so the identity and its address stay as they were.
///
/// `next` is every commitment after the entry: the current ones without the
/// signing key, plus this computer's next rotation key and `key`, both under
/// the role `device`. Nothing else may change. A `key` the log already
/// commits, a computer's rotation key among them, is refused.
///
/// # Errors
///
/// [`AccountError::BadEntry`] when the log already commits `key`, or `next`
/// is not exactly the commitments described above.
/// [`AccountError::NotADevice`] when `rotation_key` is not committed under
/// the role `device`. [`AccountError::Log`] when the key log refuses the
/// entry.
pub fn commit_managed_entry<'a>(
    log: &'a mut Log,
    key: Digest,
    next: Vec<Commitment>,
    at: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let state = log.state();
    let signer = rotation_key.public_key().fingerprint();
    if committed(state, &key) || !commits_once(&next, key) {
        return Err(AccountError::BadEntry);
    }
    if role_of(state, &signer) != Some(Role::Device) {
        return Err(AccountError::NotADevice);
    }
    // What is left once the signer's own commitment and the managed key are
    // taken out must be the current commitments plus one new device key.
    let kept: Vec<Commitment> = state
        .next
        .iter()
        .filter(|c| c.key != signer)
        .copied()
        .collect();
    let mut added: Vec<Commitment> = next.iter().filter(|c| c.key != key).copied().collect();
    for c in &kept {
        match added.iter().position(|a| a == c) {
            Some(i) => {
                added.remove(i);
            }
            None => return Err(AccountError::BadEntry),
        }
    }
    match added.as_slice() {
        [own] if own.role == Role::Device && !committed(state, &own.key) => {}
        _ => return Err(AccountError::BadEntry),
    }
    log.append(Vec::new(), next, at, rotation_key, checks)
        .map_err(AccountError::Log)
}

/// The managed key that signs an admission and the one it commits next, by
/// their fingerprints. `now` is as recorded when it was committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handover {
    /// The managed key that signs this admission. It signs nothing after.
    pub now: Digest,
    /// The managed key the admission commits, which signs the next one.
    pub then: Digest,
}

/// A computer the email login lets in: its device key and the fingerprint
/// of its first rotation key, which lets it sign itself out or approve
/// another computer later.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joining {
    /// The new computer's device key, which the admission adds.
    pub key: PublicKey,
    /// The fingerprint of the new computer's first rotation key, which the
    /// admission commits under the role `device`.
    pub rotation: Digest,
}

/// The commitments after an admission: the current ones, with the managed
/// key `keys.now` swapped for `keys.then` and the joining computer's first
/// rotation key added. Every other commitment stays as it was.
pub fn admission_next(state: &State, keys: Handover, rotation: Digest) -> Vec<Commitment> {
    let mut next: Vec<Commitment> = state
        .next
        .iter()
        .filter(|c| c.key != keys.now)
        .copied()
        .collect();
    next.push(managed(keys.then));
    next.push(Commitment {
        key: rotation,
        role: Role::Device,
    });
    next
}

/// The entries of `log`, decoded, each with its signed form. A [`Log`] is
/// verified when it is made, opened or added to, so every entry decodes;
/// positions are read from each entry's own `seq`, never from where it sits
/// in the list.
pub(crate) fn decoded(log: &Log) -> Vec<(Entry, &Signed)> {
    log.entries()
        .iter()
        .filter_map(|s| from_cbor::<Entry>(s.payload()).ok().map(|e| (e, s)))
        .collect()
}

/// True when `entry`, read after `prev`, is a computer signing itself out
/// as [`crate::sign_out_entry`] writes it: it removes `key` and does
/// nothing else, it is signed by a rotation key committed under the role
/// `device`, and its commitments are exactly the ones before without the
/// signing key's.
fn signs_itself_out(prev: &Entry, entry: &Entry, signed: &Signed, key: &PublicKey) -> bool {
    let signer = signed.signer().fingerprint();
    if role_in(&prev.next, &signer) != Some(Role::Device)
        || entry.ops != [Op::RemoveKey(key.clone())]
    {
        return false;
    }
    let kept: Vec<Commitment> = prev
        .next
        .iter()
        .filter(|c| c.key != signer)
        .copied()
        .collect();
    sorted(&kept) == sorted(&entry.next)
}

/// True when an entry before position `end` took `key` out of the account
/// other than by the computer signing itself out: the recovery kit removed
/// it, another computer did, or the entry did more than a sign-out. Such a
/// computer stays out for good. A computer that only ever signed itself out
/// may come back.
pub(crate) fn taken_out_before(entries: &[(Entry, &Signed)], key: &PublicKey, end: u64) -> bool {
    entries.iter().enumerate().any(|(i, (entry, signed))| {
        if entry.seq >= end
            || !entry
                .ops
                .iter()
                .any(|op| matches!(op, Op::RemoveKey(k) if k == key))
        {
            return false;
        }
        let prev = i
            .checked_sub(1)
            .map(|j| &entries[j].0)
            .filter(|p| p.seq + 1 == entry.seq);
        !prev.is_some_and(|p| signs_itself_out(p, entry, signed, key))
    })
}

/// The email login lets a new computer in: one entry, signed by the current
/// managed key, that adds the computer's device key, commits its first
/// rotation key and commits the next managed key `keys.then`. It does
/// nothing else: `next` must hold exactly [`admission_next`]'s commitments,
/// in any order, so every other computer's commitment and the recovery
/// commitments stay as they were. `managed_key` must be `keys.now`.
///
/// A computer that signed itself out ([`crate::sign_out_entry`]) and kept
/// its device key may come back this way, as
/// [`crate::SignOutGuard::WarnEmailBringsBack`] promises. A device key that
/// was ever taken out any other way (by the recovery kit, by another
/// computer, or by an entry that did more than a sign-out) is refused: a
/// computer removed from the account does not come back by email.
///
/// Whether the email code alone is enough is [`crate::Account::admit`]'s
/// answer, checked before this is called.
///
/// # Errors
///
/// [`AccountError::NotManaged`] when `managed_key` is not `keys.now`, or the
/// log does not commit `keys.now` under the role `device`.
/// [`AccountError::BadEntry`] when the computer's device key is already in
/// the account or was taken out of it other than by signing itself out,
/// when `keys.then` or the computer's rotation key is already
/// committed or the two are the same key, or when `next` is not
/// [`admission_next`]'s commitments. [`AccountError::Log`] when the key log
/// refuses the entry.
pub fn admit_entry<'a>(
    log: &'a mut Log,
    joining: Joining,
    keys: Handover,
    next: Vec<Commitment>,
    at: Timestamp,
    managed_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let Handover { now, then } = keys;
    let state = log.state();
    if managed_key.public_key().fingerprint() != now || !has_managed(state, &now) {
        return Err(AccountError::NotManaged);
    }
    if state.keys.contains_key(&joining.key)
        || taken_out_before(&decoded(log), &joining.key, u64::MAX)
        || then == joining.rotation
        || committed(state, &then)
        || committed(state, &joining.rotation)
    {
        return Err(AccountError::BadEntry);
    }
    if sorted(&next) != sorted(&admission_next(state, keys, joining.rotation)) {
        return Err(AccountError::BadEntry);
    }
    log.append(vec![Op::add(joining.key)], next, at, managed_key, checks)
        .map_err(AccountError::Log)
}

/// The recovery kit takes the email login's key out of the account: one
/// entry, signed by a recovery key, whose commitments leave out the managed
/// key. Only the kit can; a computer's rotation key is refused here, and
/// the email login cannot stop it.
///
/// Every other device commitment must stay; the kit may replace its own
/// recovery commitments in the same entry, and must leave at least one, so
/// the kit, or the one replacing it, can still sign the entry after. If a computer's rotation
/// fingerprint is passed by mistake, that one commitment is all that goes:
/// the computer stays in the account and the managed key stays committed.
///
/// # Errors
///
/// [`AccountError::NotManaged`] when the log does not commit `key` under the
/// role `device`. [`AccountError::NotRecovery`] when `recovery_key` is not a
/// committed recovery key. [`AccountError::BadEntry`] when `next` still
/// holds `key` or changes any other device commitment.
/// [`AccountError::Log`] when the key log refuses the entry.
pub fn remove_managed_entry<'a>(
    log: &'a mut Log,
    key: Digest,
    next: Vec<Commitment>,
    at: Timestamp,
    recovery_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let state = log.state();
    if !has_managed(state, &key) {
        return Err(AccountError::NotManaged);
    }
    let signer = recovery_key.public_key().fingerprint();
    if role_of(state, &signer) != Some(Role::Recovery) {
        return Err(AccountError::NotRecovery);
    }
    let mut kept = of_role(&state.next, Role::Device);
    kept.retain(|c| c.key != key);
    if of_role(&next, Role::Device) != kept
        || next.iter().any(|c| c.key == key)
        || of_role(&next, Role::Recovery).is_empty()
    {
        return Err(AccountError::BadEntry);
    }
    log.append(Vec::new(), next, at, recovery_key, checks)
        .map_err(AccountError::Log)
}

#[cfg(test)]
mod tests {
    use super::*;
    use id_core::log::Kind;
    use id_core::KeyAlg;
    use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
    use std::sync::Arc;

    #[test]
    fn removals_are_placed_by_seq_not_by_list_position() {
        let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
        let k = |l: &str| StoredKey::generate(store.clone(), KeyAlg::Ed25519, l).expect("key");
        let (d1, d2, r0, r1, r2, r3, kit) = (
            k("d1"),
            k("d2"),
            k("r0"),
            k("r1"),
            k("r2"),
            k("r3"),
            k("kit"),
        );
        let dev = |s: &StoredKey| Commitment::device(&s.public_key());
        let rec = Commitment::recovery(&kit.public_key());
        let ops = vec![Op::add(d1.public_key())];
        let mut log =
            Log::create(Kind::Person, None, ops, vec![dev(&r0), rec], 0, &d1).expect("new");
        // seq 1: d2 joins with r2; seq 2: d2 signs itself out; seq 3: d1
        // removes d2's key again by hand (not a sign-out: r1 stays).
        let ops = vec![Op::add(d2.public_key())];
        log.append(ops, vec![dev(&r1), dev(&r2), rec], 1, &r0, &[])
            .expect("join");
        let ops = vec![Op::RemoveKey(d2.public_key())];
        log.append(ops, vec![dev(&r1), rec], 2, &r2, &[])
            .expect("out");
        let ops = vec![Op::add(d2.public_key())];
        log.append(ops, vec![dev(&r3), rec], 3, &r1, &[])
            .expect("back");
        let ops = vec![Op::RemoveKey(d2.public_key())];
        log.append(ops, vec![dev(&r1), rec], 4, &r3, &[])
            .expect("removed");

        let mut entries = decoded(&log);
        assert!(entries
            .iter()
            .enumerate()
            .all(|(i, (e, _))| e.seq == i as u64));
        let d2 = d2.public_key();
        assert!(!taken_out_before(&entries, &d2, 4));
        assert!(taken_out_before(&entries, &d2, 5));
        // With the first entry missing from the list, the answers stay the
        // same: each entry is placed by its own seq.
        entries.remove(0);
        assert!(!taken_out_before(&entries, &d2, 4));
        assert!(taken_out_before(&entries, &d2, 5));
        // An entry whose predecessor is missing cannot be read as a
        // sign-out, so it counts as a removal.
        entries.remove(0);
        assert!(taken_out_before(&entries, &d2, 3));
    }
}
