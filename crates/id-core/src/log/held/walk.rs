// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Walking a chain for the held log: what each entry is, and where chains
//! part.

use super::super::{committed_role, BindingCheck, LogError, Role, State, DOMAIN, MAX_ENTRIES};
use super::OfferError;
use crate::{clock, Digest, PublicKey, Signed, Timestamp};

/// What one entry of a verified chain is: whose rotation key signed it,
/// the signing keys it adds, takes out or gives another encryption key,
/// whether it takes anything else that is no signing key's, whether it
/// gives more than an admission does, and its date.
pub(super) struct Step {
    pub(super) role: Role,
    pub(super) adds: Vec<PublicKey>,
    pub(super) cuts: Vec<PublicKey>,
    pub(super) rekeys: Vec<PublicKey>,
    pub(super) narrows: bool,
    pub(super) widens: bool,
    pub(super) at: Timestamp,
}

impl Step {
    /// Whether it waits for a second computer when `by` brings it: a
    /// computer may take out or rekey its own signing key at once.
    pub(super) fn held(&self, by: Option<&PublicKey>) -> bool {
        let others = self.cuts.iter().chain(&self.rekeys).any(|k| Some(k) != by);
        self.role == Role::Device && (self.narrows || others)
    }

    /// Whether it lets the computer `by` in and does nothing else: under a
    /// device's rotation key (the email login's included), or by the word
    /// of an owner the log binds, it adds that one signing key and takes
    /// nothing.
    pub(super) fn admits(&self, by: &PublicKey) -> bool {
        let only_by = matches!(self.adds.as_slice(), [added] if added == by);
        let takes = !self.cuts.is_empty() || !self.rekeys.is_empty() || self.narrows;
        self.role == Role::Device && only_by && !takes && !self.widens
    }
}

/// Whether `after` takes what `before` had, other than from a signing
/// key: a device rotation key other than `signer`'s, a bound account or
/// owner, or the controller.
fn narrows(before: &State, after: &State, signer: &Digest) -> bool {
    let devices = |s: &State| -> Vec<Digest> {
        let device = s.next.iter().filter(|c| c.role == Role::Device);
        device.map(|c| c.key).collect()
    };
    let kept = devices(after);
    let dropped = devices(before)
        .into_iter()
        .any(|k| k != *signer && !kept.contains(&k));
    let rebound = before
        .bindings
        .iter()
        .any(|(s, b)| after.bindings.get(s) != Some(b));
    let owners = !before.owners.is_subset(&after.owners);
    dropped || rebound || owners || before.controller != after.controller
}

/// Whether `after` gives what `before` did not, beyond what an admission
/// commits: one device rotation key for the computer it lets in, and one
/// for the signer in place of its own. A new recovery key, binding, owner
/// or controller is more.
fn widens(before: &State, after: &State, signer: &Digest) -> bool {
    let fresh: Vec<_> = after
        .next
        .iter()
        .filter(|c| !before.next.contains(c))
        .collect();
    let committed = |s: &State| s.next.iter().any(|c| c.key == *signer);
    let replaced = committed(before) && !committed(after);
    let devices = fresh.iter().all(|c| c.role == Role::Device);
    let rebound = before.bindings != after.bindings || before.owners != after.owners;
    fresh.len() > 1 + usize::from(replaced)
        || !devices
        || rebound
        || before.controller != after.controller
}

/// Verifies `chain` from its first entry, and says what each entry is.
pub(super) fn walk(
    chain: &[Signed],
    checks: &[&dyn BindingCheck],
) -> Result<(State, Vec<Step>), LogError> {
    let (first, rest) = chain.split_first().ok_or(LogError::Empty)?;
    if chain.len() > MAX_ENTRIES {
        return Err(LogError::TooLong);
    }
    let mut state = State::start(first, checks)?;
    let mut steps = vec![Step {
        role: Role::Device,
        adds: Vec::new(),
        cuts: Vec::new(),
        rekeys: Vec::new(),
        narrows: false,
        widens: false,
        at: state.at,
    }];
    for signed in rest {
        let signer = signed.signer().fingerprint();
        let role = committed_role(&state.next, &signer);
        let before = state.clone();
        state.step(signed, checks)?;
        let adds = state.keys.keys().filter(|k| !before.keys.contains_key(*k));
        let cuts = before.keys.keys().filter(|k| !state.keys.contains_key(*k));
        let rekeys = before
            .keys
            .iter()
            .filter(|(k, enc)| state.keys.get(*k).is_some_and(|e| e != *enc));
        steps.push(Step {
            role: role.unwrap_or(Role::Device),
            adds: adds.cloned().collect(),
            cuts: cuts.cloned().collect(),
            rekeys: rekeys.map(|(k, _)| k.clone()).collect(),
            narrows: narrows(&before, &state, &signer),
            widens: widens(&before, &state, &signer),
            at: state.at,
        });
    }
    Ok((state, steps))
}

pub(super) fn id(signed: &Signed) -> Digest {
    signed.id(DOMAIN)
}

/// How many entries two chains share from the start.
pub(super) fn shared(a: &[Signed], b: &[Signed]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| id(a) == id(b)).count()
}

/// The position after the last entry under a recovery key from `from` on.
pub(super) fn past_recovery(steps: &[Step], from: usize) -> Option<usize> {
    let last = steps[from..].iter().rposition(|s| s.role == Role::Recovery);
    last.map(|i| from + i + 1)
}

/// Refuses the first entry from position `from` on dated too far ahead.
pub(super) fn dated(steps: &[Step], from: usize, now: Timestamp) -> Result<(), OfferError> {
    let before = |i: usize| i.checked_sub(1).map_or(0, |i| steps[i].at);
    let ahead = (from..steps.len()).find(|&i| clock::ahead(steps[i].at, before(i), now));
    ahead.map_or(Ok(()), |i| Err(OfferError::Ahead(i as u64)))
}
