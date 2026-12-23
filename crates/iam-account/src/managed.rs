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

use crate::{Account, AccountError, AccountKind};
use id_core::log::{BindingCheck, Commitment, Entry, Log, Op, Role, State};
use id_core::{from_cbor, Digest, PublicKey, Signer, Timestamp};

/// The managed key's commitment, by the fingerprint of its rotation key:
/// a commitment under the role `device`, like a computer's.
#[must_use]
pub fn commitment(key: Digest) -> Commitment {
    Commitment {
        key,
        role: Role::Device,
    }
}

/// The managed key's commitment, by the fingerprint of its rotation key.
#[deprecated(note = "use `managed::commitment`")]
pub fn managed(key: Digest) -> Commitment {
    commitment(key)
}

fn role_of(state: &State, key: &Digest) -> Option<Role> {
    let mut roles = state.next.iter().filter(|c| c.key == *key).map(|c| c.role);
    let first = roles.next()?;
    Some(if roles.any(|r| r == Role::Recovery) {
        Role::Recovery
    } else {
        first
    })
}

/// True when `next` commits `key` once, as a managed key, and not under
/// any other role.
fn commits_once(next: &[Commitment], key: Digest) -> bool {
    let mut found = next.iter().filter(|c| c.key == key);
    found.next() == Some(&commitment(key)) && found.next().is_none()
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
#[must_use]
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
#[must_use]
pub fn admission_next(state: &State, keys: Handover, rotation: Digest) -> Vec<Commitment> {
    let mut next: Vec<Commitment> = state
        .next
        .iter()
        .filter(|c| c.key != keys.now)
        .copied()
        .collect();
    next.push(commitment(keys.then));
    next.push(Commitment {
        key: rotation,
        role: Role::Device,
    });
    next
}

/// The email login lets a new computer in: one entry, signed by the current
/// managed key, that adds the computer's device key, commits its first
/// rotation key and commits the next managed key `keys.then`. It does
/// nothing else: `next` must hold exactly [`admission_next`]'s commitments,
/// in any order, so every other computer's commitment and the recovery
/// commitments stay as they were. `managed_key` must be `keys.now`.
///
/// Whether the email code alone is enough is [`crate::Account::admit`]'s
/// answer, checked before this is called.
///
/// # Errors
///
/// [`AccountError::NotManaged`] when `managed_key` is not `keys.now`, or the
/// log does not commit `keys.now` under the role `device`.
/// [`AccountError::BadEntry`] when the computer's device key is already in
/// the account, when `keys.then` or the computer's rotation key is already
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

/// [`admit_entry`] with the commitments worked out here, so they cannot be
/// passed wrong: the entry commits exactly [`admission_next`]'s, in that
/// order. Use [`admit_entry`] only when the order of the commitments is
/// fixed elsewhere.
///
/// # Errors
///
/// As [`admit_entry`]'s, except that the commitments are never the cause.
pub fn admit_computer<'a>(
    log: &'a mut Log,
    joining: Joining,
    keys: Handover,
    at: Timestamp,
    managed_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let next = admission_next(log.state(), keys, joining.rotation);
    admit_entry(log, joining, keys, next, at, managed_key, checks)
}

/// The recovery kit takes the email login's key out of the account: one
/// entry, signed by a recovery key, whose commitments leave out the managed
/// key. Only the kit can; a computer's rotation key is refused here, and
/// the email login cannot stop it.
///
/// Every other device commitment must stay; the kit may replace its own
/// recovery commitments in the same entry. If a computer's rotation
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
    if of_role(&next, Role::Device) != kept || next.iter().any(|c| c.key == key) {
        return Err(AccountError::BadEntry);
    }
    log.append(Vec::new(), next, at, recovery_key, checks)
        .map_err(AccountError::Log)
}

/// True when the recovery kit took the managed key `key` out of the log
/// and nothing has committed it again: the last entry that dropped `key`
/// from the commitments was signed by a committed recovery key, `key` was
/// committed under the role `device` before it, and the log commits it no
/// more. Any entry of the kit counts, not only [`remove_managed_entry`]'s: a
/// recovery that replaces every device commitment also took the email
/// login out. A digest the log never committed, or one that a computer's own
/// entry or a managed handover moved on from, gives false.
pub fn removed_by_kit(log: &Log, key: &Digest) -> bool {
    if committed(log.state(), key) {
        return false;
    }
    let mut removed = false;
    for_each_dropped(log, |c, by_kit| {
        if *c == commitment(*key) {
            removed = by_kit;
        }
    });
    removed
}

/// True when the recovery kit ever took a key committed under the role
/// `device` out of the log. An account the person took over from the email
/// login has such an entry; the log cannot say whose key it was.
pub(crate) fn kit_removed_a_key(log: &Log) -> bool {
    let mut found = false;
    for_each_dropped(log, |c, by_kit| {
        found |= by_kit && c.role == Role::Device;
    });
    found
}

/// Calls `f` for each commitment an entry of the log dropped, in order,
/// with whether a committed recovery key signed that entry.
fn for_each_dropped(log: &Log, mut f: impl FnMut(&Commitment, bool)) {
    let mut before: Vec<Commitment> = Vec::new();
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            debug_assert!(false, "a verified log decodes");
            return;
        };
        let signer = signed.signer().fingerprint();
        let by_kit = before
            .iter()
            .any(|c| c.key == signer && c.role == Role::Recovery);
        for c in &before {
            if !entry.next.iter().any(|n| n.key == c.key) {
                f(c, by_kit);
            }
        }
        before = entry.next;
    }
}

impl Account {
    /// "Manage it myself": an email account takes the email login out of
    /// the account. `log` is the account's verified key log, and `key` the
    /// fingerprint of the managed key that the recovery kit's entry
    /// ([`remove_managed_entry`]) took out of it. The change
    /// is refused unless `log` shows that removal
    /// ([`removed_by_kit`]), so a digest the log never
    /// committed, or a managed key handed over to a newer one, leaves the
    /// account as it was. The email login then deletes its key and the
    /// email address, so the account keeps its address, its computers and
    /// the kit, and has no email, no managed key and no strict sign-in. The
    /// email code no longer lets a computer in.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity,
    /// [`AccountError::WrongKind`] for a wallet account,
    /// [`AccountError::NotManaged`] when the account has no managed key,
    /// [`AccountError::OtherIdentity`] when `log` is another identity's,
    /// [`AccountError::StillManaged`] while `log` still commits `key`, and
    /// [`AccountError::NotRemoved`] when `log` shows no entry of the
    /// recovery kit that removed `key`.
    pub fn leave_managed(&self, log: &Log, key: &Digest) -> Result<Self, AccountError> {
        self.need(AccountKind::Email)?;
        if !self.methods.managed_key {
            return Err(AccountError::NotManaged);
        }
        self.same_identity(log.state())?;
        if committed(log.state(), key) {
            return Err(AccountError::StillManaged);
        }
        if !removed_by_kit(log, key) {
            return Err(AccountError::NotRemoved);
        }
        let mut next = self.clone();
        next.methods.managed_key = false;
        next.methods.email = None;
        next.strict = false;
        Ok(next)
    }

    /// An email account the person manages themselves, as it is after
    /// [`Account::leave_managed`]: what an export of one is read back to.
    pub(crate) fn self_managed(&self) -> Self {
        let mut next = self.clone();
        next.kind = AccountKind::Email;
        next
    }
}
