// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log as a service holds it, when it cannot confirm anything
//! itself: what it applied, what it holds, and a branch that forked.
//!
//! - A continuation is applied, when a current computer brings it or a
//!   recovery key signed its last entry. A computer that is not current
//!   yet may bring its own admission, while nothing is held or forked:
//!   the next entry, under a device's rotation key or an owner's word,
//!   adding its signing key and one device rotation key for it, replacing
//!   at most the signer's own, and nothing else. This is how the email
//!   login's key lets one computer in. Any device rotation key still
//!   committed can do it, which is why taking a computer out must leave
//!   out its rotation key too.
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

mod walk;

use super::{BindingCheck, Entry, LogError, Op, State};
use crate::{from_cbor, to_cbor, Digest, Error, PublicKey, Signed, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use walk::{dated, id, past_recovery, shared, walk, Step};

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
        let recovery = past_recovery(&steps, common);
        let by = self.bringer(by, (&steps, common), recovery);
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

    /// Who brings an offer whose entries from `at` on are `steps`: `by`
    /// if it is a current computer, or a newcomer whose own admission is
    /// the first of them, right after the applied log, with no recovery
    /// entry among them, while nothing is held or forked: a newcomer
    /// neither settles nor forks what current computers brought.
    fn bringer<'a>(
        &self,
        by: Option<&'a PublicKey>,
        (steps, at): (&[Step], usize),
        recovery: Option<usize>,
    ) -> Option<&'a PublicKey> {
        let current = |k: &&PublicKey| self.state.keys.contains_key(*k);
        let quiet = self.held.is_empty() && self.fork.is_none();
        let next = quiet && at == self.applied.len() && recovery.is_none();
        let admitted = |k: &&PublicKey| next && steps.get(at).is_some_and(|s| s.admits(k));
        by.filter(|k| current(k) || admitted(k))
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
            self.adopt(&chain[..end], &steps[..end], now, checks)?;
        } else if self.fork.is_some() {
            return Err(OfferError::Frozen);
        }
        // A recovery entry may have taken the computer that brings them out.
        let by = by.filter(|k| recovery.is_none() || self.state.keys.contains_key(*k));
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
            self.forget_interrupted(signed, step)?;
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
            let senior = self
                .since
                .get(by)
                .and_then(|joined| h.since.min(now).checked_sub(*joined))
                .is_some_and(|age| age >= CONFIRM_AFTER_SECS);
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
        steps: &[Step],
        now: Timestamp,
        checks: &[&dyn BindingCheck],
    ) -> Result<(), LogError> {
        self.state = walk(chain, checks)?.0;
        // Recovery can apply several entries at once or replace a branch.
        // Only admissions continuous through the shared prefix keep their age.
        let common = shared(&self.applied, chain);
        for (signed, step) in chain.iter().zip(steps).skip(common) {
            self.forget_interrupted(signed, step)?;
        }
        self.applied = chain.to_vec();
        self.held.clear();
        self.fork = None;
        self.settle(now);
        Ok(())
    }

    /// A signing key can leave and return even within one verified entry.
    /// Comparing only the keys before and after would miss that interruption.
    fn forget_interrupted(&mut self, signed: &Signed, step: &Step) -> Result<(), LogError> {
        for key in &step.adds {
            self.since.remove(key);
        }
        let entry: Entry = from_cbor(signed.payload()).map_err(|_| LogError::Malformed(0))?;
        for op in entry.ops {
            if let Op::RemoveKey(key) = op {
                self.since.remove(&key);
            }
        }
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
