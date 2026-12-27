// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log as a service holds it, when it cannot confirm anything
//! itself: what it applied, what it holds, and a branch that forked.
//!
//! - A continuation is applied, when a current computer brings it or a
//!   recovery key signed its last entry.
//! - An entry under a device's rotation key that takes something from a
//!   computer other than the one that brings it (a signing key or its
//!   encryption key, a device rotation key it does not sign with, a bound
//!   account, or the controller) is held until a second current computer
//!   brings a log that contains it, or an entry under a recovery key
//!   follows it. The second is not the one that brought it first, not one
//!   it takes out, and was current here [`CONFIRM_AFTER_SECS`] before the
//!   entry was first held, by the reader's clock, counted for the first
//!   log's computers from when it was taken: a computer the first one just
//!   added cannot confirm it. Each computer has one held entry at
//!   most, a newer one replacing it; [`MAX_HELD`] at once.
//! - A log that parts from the applied one is a fork, and so is an entry
//!   that competes with a held one. The first branch is kept, and nothing
//!   moves until an entry under a recovery key arrives: on a branch the
//!   applied log has none on since they parted, the branch replaces it; on
//!   the applied log, the fork ends. A branch from before a recovery entry
//!   the applied log has is refused: that entry settled the place.
//! - A computer that takes itself out brings nothing after that entry.
//! - An entry dated further ahead than [`crate::clock`] allows is refused.
//!
//! Every entry is verified as [`super::replay`] does.

use super::{committed_role, BindingCheck, Entry, LogError, Role, State, DOMAIN, MAX_ENTRIES};
use crate::{clock, from_cbor, to_cbor, Digest, Error, PublicKey, Signed, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The most entries held at once.
pub const MAX_HELD: usize = 8;

/// How long a computer is current here before it may confirm an entry
/// held: 48 hours.
pub const CONFIRM_AFTER_SECS: u64 = 48 * 3600;

/// An entry held, and the fingerprint of the computer that brought it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    #[serde(rename = "e")]
    pub entry: Signed,
    #[serde(rename = "by")]
    pub by: Digest,
    /// When it was first held, by the reader's clock.
    #[serde(rename = "t")]
    pub since: Timestamp,
}

/// The branch that did not become the log: where it parts, and its
/// entries from there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fork {
    #[serde(rename = "at")]
    pub at: u64,
    #[serde(rename = "e")]
    pub entries: Vec<Signed>,
}

/// What an offer led to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing new.
    Unchanged,
    /// The applied log grew. Entries after a recovery entry that no
    /// current computer brought were dropped.
    Advanced,
    /// The entry with this ID waits for a second computer; whatever came
    /// before it was applied, whatever came after it was dropped.
    Held(Digest),
    /// The log is forked from this position.
    Forked(u64),
    /// A branch with an entry under a recovery key replaced the log. When
    /// an entry after it waits for a second computer, the answer is
    /// [`Outcome::Held`] instead.
    Switched,
}

/// Why an offer was refused. Nothing changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfferError {
    /// The entries do not verify.
    Log(LogError),
    /// They attach to nothing held, or are another identity's.
    Gap,
    /// No current computer brought them, and no recovery key signed the
    /// last of them.
    NotRecovery,
    /// The log is forked: only an entry under a recovery key moves it.
    Frozen,
    /// They part from the applied log before an entry under a recovery key
    /// that it has, which settled that place.
    Superseded,
    /// [`MAX_HELD`] entries are held already.
    TooManyHeld,
    /// The entry at this position is dated too far ahead.
    Ahead(u64),
}

impl From<LogError> for OfferError {
    fn from(e: LogError) -> Self {
        OfferError::Log(e)
    }
}

/// What one entry of a verified chain is: whose rotation key signed it,
/// the signing keys it takes out or gives another encryption key, whether
/// it takes anything else that is no signing key's, and its date.
struct Step {
    role: Role,
    cuts: Vec<PublicKey>,
    rekeys: Vec<PublicKey>,
    narrows: bool,
    at: Timestamp,
}

impl Step {
    /// Whether it waits for a second computer when `by` brings it: a
    /// computer may take out or rekey its own signing key at once.
    fn held(&self, by: Option<&PublicKey>) -> bool {
        let others = self.cuts.iter().chain(&self.rekeys).any(|k| Some(k) != by);
        self.role == Role::Device && (self.narrows || others)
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

/// Verifies `chain` from its first entry, and says what each entry is.
fn walk(chain: &[Signed], checks: &[&dyn BindingCheck]) -> Result<(State, Vec<Step>), LogError> {
    let (first, rest) = chain.split_first().ok_or(LogError::Empty)?;
    if chain.len() > MAX_ENTRIES {
        return Err(LogError::TooLong);
    }
    let mut state = State::start(first, checks)?;
    let mut steps = vec![Step {
        role: Role::Device,
        cuts: Vec::new(),
        rekeys: Vec::new(),
        narrows: false,
        at: state.at,
    }];
    for signed in rest {
        let signer = signed.signer().fingerprint();
        let role = committed_role(&state.next, &signer);
        let before = state.clone();
        state.step(signed, checks)?;
        let cuts = before.keys.keys().filter(|k| !state.keys.contains_key(*k));
        let rekeys = before
            .keys
            .iter()
            .filter(|(k, enc)| state.keys.get(*k).is_some_and(|e| e != *enc));
        steps.push(Step {
            role: role.unwrap_or(Role::Device),
            cuts: cuts.cloned().collect(),
            rekeys: rekeys.map(|(k, _)| k.clone()).collect(),
            narrows: narrows(&before, &state, &signer),
            at: state.at,
        });
    }
    Ok((state, steps))
}

fn id(signed: &Signed) -> Digest {
    signed.id(DOMAIN)
}

/// How many entries two chains share from the start.
fn shared(a: &[Signed], b: &[Signed]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| id(a) == id(b)).count()
}

/// The position after the last entry under a recovery key from `from` on.
fn past_recovery(steps: &[Step], from: usize) -> Option<usize> {
    let last = steps[from..].iter().rposition(|s| s.role == Role::Recovery);
    last.map(|i| from + i + 1)
}

/// An offer once verified: the whole chain and its steps, where its last
/// recovery entry ends, the current computer that brings it, and when.
#[derive(Clone, Copy)]
struct Offered<'a> {
    chain: &'a [Signed],
    steps: &'a [Step],
    recovery: Option<usize>,
    by: Option<&'a PublicKey>,
    now: Timestamp,
    checks: &'a [&'a dyn BindingCheck],
}

/// The stored form: what is applied, held and forked.
#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(rename = "log")]
    applied: Vec<Signed>,
    #[serde(rename = "held")]
    held: Vec<Held>,
    #[serde(rename = "fork", default, skip_serializing_if = "Option::is_none")]
    fork: Option<Fork>,
    #[serde(rename = "since")]
    since: Vec<(PublicKey, Timestamp)>,
}

/// A key log as a service holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldLog {
    applied: Vec<Signed>,
    held: Vec<Held>,
    fork: Option<Fork>,
    /// Always the state of `applied`.
    state: State,
    /// When each current signing key became current here, by the reader's
    /// clock; those of the first log taken from when it was taken.
    since: BTreeMap<PublicKey, Timestamp>,
}

impl HeldLog {
    /// Takes a first log, with nothing to compare it with: any log that
    /// verifies and is not dated ahead of `now`.
    pub fn open(
        log: &[Signed],
        now: Timestamp,
        checks: &[&dyn BindingCheck],
    ) -> Result<Self, OfferError> {
        let (state, steps) = walk(log, checks)?;
        dated(&steps, 0, now)?;
        // Nothing says how long the first log's computers have been in it.
        let since = state.keys.keys().map(|k| (k.clone(), now)).collect();
        Ok(HeldLog {
            applied: log.to_vec(),
            held: Vec::new(),
            fork: None,
            state,
            since,
        })
    }

    /// The state of the applied log.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The applied entries, oldest first.
    pub fn applied(&self) -> &[Signed] {
        &self.applied
    }

    /// The entries held, each after the applied log.
    pub fn held(&self) -> &[Held] {
        &self.held
    }

    /// The branch kept, while the log is forked.
    pub fn fork(&self) -> Option<&Fork> {
        self.fork.as_ref()
    }

    /// The chains that stored entries make: the applied log, the fork and
    /// the applied log with each held entry.
    fn chains(&self) -> Vec<Vec<Signed>> {
        let mut chains = vec![self.applied.clone()];
        if let Some(fork) = &self.fork {
            let mut chain = self.applied[..fork.at as usize].to_vec();
            chain.extend_from_slice(&fork.entries);
            chains.push(chain);
        }
        for held in &self.held {
            let mut chain = self.applied.clone();
            chain.push(held.entry.clone());
            chains.push(chain);
        }
        chains
    }

    /// The stored chain `first` attaches to, cut just before it.
    fn base(&self, first: &Signed) -> Result<Vec<Signed>, OfferError> {
        let entry: Entry = from_cbor(first.payload()).map_err(|_| OfferError::Gap)?;
        let seq = usize::try_from(entry.seq).map_err(|_| OfferError::Gap)?;
        if seq == 0 {
            let same = id(first) == id(&self.applied[0]);
            return same.then(Vec::new).ok_or(OfferError::Gap);
        }
        let ends = |chain: &Vec<Signed>| chain.get(seq - 1).map(id) == entry.prev;
        let mut chain = self
            .chains()
            .into_iter()
            .find(ends)
            .ok_or(OfferError::Gap)?;
        chain.truncate(seq);
        Ok(chain)
    }

    /// Offers entries: a whole log, or the part after one stored. `by` is
    /// the signing key of the computer that brings them, whose request the
    /// caller has checked, if one does; `now` is the reader's clock.
    pub fn offer(
        &mut self,
        entries: &[Signed],
        by: Option<&PublicKey>,
        now: Timestamp,
        checks: &[&dyn BindingCheck],
    ) -> Result<Outcome, OfferError> {
        let first = entries.first().ok_or(LogError::Empty)?;
        let mut chain = self.base(first)?;
        let trusted = chain.len();
        chain.extend_from_slice(entries);
        let (_, steps) = walk(&chain, checks)?;
        dated(&steps, trusted, now)?;
        let common = shared(&chain, &self.applied);
        if common == chain.len() {
            return Ok(Outcome::Unchanged);
        }
        let by = by.filter(|k| self.state.keys.contains_key(*k));
        let recovery = past_recovery(&steps, common);
        if by.is_none() && recovery != Some(chain.len()) {
            return Err(OfferError::NotRecovery);
        }
        let offered = Offered {
            chain: &chain,
            steps: &steps,
            recovery,
            by,
            now,
            checks,
        };
        let mut next = self.clone();
        let outcome = if common == self.applied.len() {
            next.follow(&offered, common)?
        } else {
            next.branch(&offered, common)?
        };
        *self = next;
        Ok(outcome)
    }

    /// `chain` continues the applied log from position `at`.
    fn follow(&mut self, offered: &Offered<'_>, at: usize) -> Result<Outcome, OfferError> {
        let Offered {
            chain,
            steps,
            recovery,
            by,
            now,
            checks,
        } = *offered;
        if let Some(end) = recovery {
            self.adopt(&chain[..end], now, checks)?;
        } else if self.fork.is_some() {
            return Err(OfferError::Frozen);
        }
        // A recovery entry may have taken the computer that brings them out.
        let by = by.filter(|k| self.state.keys.contains_key(*k));
        let from = recovery.unwrap_or(at);
        if self.competes(chain.get(from).zip(steps.get(from)), by) {
            let fork = self.fork.insert(Fork {
                at: from as u64,
                entries: chain[from..].to_vec(),
            });
            return Ok(Outcome::Forked(fork.at));
        }
        for (signed, step) in chain.iter().zip(steps).skip(from) {
            // Past the last recovery entry only a current computer brings
            // entries; without one the rest are dropped.
            let Some(by) = by else { break };
            if step.held(Some(by)) && !self.confirms(signed, step, by, now)? {
                return Ok(Outcome::Held(id(signed)));
            }
            self.state.step(signed, checks)?;
            self.applied.push(signed.clone());
            self.held.clear();
            self.settle(now);
            // A computer that took itself out brings nothing after.
            if !self.state.keys.contains_key(by) {
                break;
            }
        }
        Ok(Outcome::Advanced)
    }

    /// Whether an entry at the end of the applied log competes with the
    /// entries held there: it would be applied at once, and is none of
    /// them. One that waits too is held beside them.
    fn competes(&self, entry: Option<(&Signed, &Step)>, by: Option<&PublicKey>) -> bool {
        let Some((entry, _)) = entry.filter(|(_, step)| !step.held(by)) else {
            return false;
        };
        !self.held.is_empty() && self.held.iter().all(|h| id(&h.entry) != id(entry))
    }

    /// Whether `by` is the second computer for an entry that takes from
    /// another. If not, and nobody brought it before, the entry is held,
    /// as first brought by `by` at `now`, in place of any `by` brought.
    fn confirms(
        &mut self,
        signed: &Signed,
        step: &Step,
        by: &PublicKey,
        now: Timestamp,
    ) -> Result<bool, OfferError> {
        let fingerprint = by.fingerprint();
        if let Some(h) = self.held.iter().find(|h| id(&h.entry) == id(signed)) {
            let joined = self.since.get(by).copied().unwrap_or(Timestamp::MAX);
            let senior = joined.saturating_add(CONFIRM_AFTER_SECS) <= h.since;
            return Ok(h.by != fingerprint && !step.cuts.contains(by) && senior);
        }
        self.held.retain(|h| h.by != fingerprint);
        if self.held.len() == MAX_HELD {
            return Err(OfferError::TooManyHeld);
        }
        self.held.push(Held {
            entry: signed.clone(),
            by: fingerprint,
            since: now,
        });
        Ok(false)
    }

    /// `chain` parts from the applied log at position `at`.
    fn branch(&mut self, offered: &Offered<'_>, at: usize) -> Result<Outcome, OfferError> {
        let (chain, recovery) = (offered.chain, offered.recovery);
        let (_, ours) = walk(&self.applied, offered.checks)?;
        if past_recovery(&ours, at).is_some() {
            return Err(OfferError::Superseded);
        }
        if recovery.is_some() {
            return match self.follow(offered, at)? {
                Outcome::Held(id) => Ok(Outcome::Held(id)),
                _ => Ok(Outcome::Switched),
            };
        }
        let fork = self.fork.get_or_insert_with(|| Fork {
            at: at as u64,
            entries: chain[at..].to_vec(),
        });
        Ok(Outcome::Forked(fork.at))
    }

    fn adopt(
        &mut self,
        chain: &[Signed],
        now: Timestamp,
        checks: &[&dyn BindingCheck],
    ) -> Result<(), LogError> {
        self.state = walk(chain, checks)?.0;
        self.applied = chain.to_vec();
        self.held.clear();
        self.fork = None;
        self.settle(now);
        Ok(())
    }

    /// Keeps `since` to the current signing keys, a new one current from
    /// `now`.
    fn settle(&mut self, now: Timestamp) {
        let keys = &self.state.keys;
        self.since.retain(|k, _| keys.contains_key(k));
        for key in keys.keys() {
            self.since.entry(key.clone()).or_insert(now);
        }
    }

    /// The bytes to store.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        to_cbor(&Stored {
            applied: self.applied.clone(),
            held: self.held.clone(),
            fork: self.fork.clone(),
            since: self.since.clone().into_iter().collect(),
        })
    }

    /// Takes stored bytes up again, verifying all of it as when it was
    /// offered, except for the dates.
    pub fn from_bytes(bytes: &[u8], checks: &[&dyn BindingCheck]) -> Result<Self, OfferError> {
        let stored: Stored = from_cbor(bytes).map_err(|_| LogError::Malformed(0))?;
        let held_log = HeldLog::open(&stored.applied, Timestamp::MAX, checks)?;
        let fork_fits = stored.fork.as_ref().is_none_or(|f| {
            (1..=held_log.applied.len() as u64).contains(&f.at) && !f.entries.is_empty()
        });
        let since: BTreeMap<PublicKey, Timestamp> = stored.since.into_iter().collect();
        let keys_fit = since.keys().eq(held_log.state.keys.keys());
        let bringers: BTreeSet<Digest> = stored.held.iter().map(|h| h.by).collect();
        let current: BTreeSet<Digest> = since.keys().map(PublicKey::fingerprint).collect();
        let held_fits = bringers.len() == stored.held.len() && bringers.is_subset(&current);
        if stored.held.len() > MAX_HELD || !fork_fits || !keys_fit || !held_fits {
            return Err(LogError::Malformed(0).into());
        }
        let restored = HeldLog {
            held: stored.held,
            fork: stored.fork,
            since,
            ..held_log
        };
        for chain in restored.chains() {
            walk(&chain, checks)?;
        }
        Ok(restored)
    }
}

/// Refuses the first entry from position `from` on dated too far ahead.
fn dated(steps: &[Step], from: usize, now: Timestamp) -> Result<(), OfferError> {
    let before = |i: usize| i.checked_sub(1).map_or(0, |i| steps[i].at);
    let ahead = (from..steps.len()).find(|&i| clock::ahead(steps[i].at, before(i), now));
    ahead.map_or(Ok(()), |i| Err(OfferError::Ahead(i as u64)))
}
