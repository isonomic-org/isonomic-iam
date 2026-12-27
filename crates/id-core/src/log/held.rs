// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log as a service holds it, when it cannot confirm anything
//! itself: what it applied, what it holds, and a branch that forked.
//!
//! - A continuation is applied, when a current computer brings it or a
//!   recovery key signed its last entry.
//! - An entry under a device's rotation key that takes something from
//!   another computer (a signing key or its encryption key, a device
//!   rotation key it does not sign with, or a bound account) is held until a second current
//!   computer, not the one that brought it first and not one it takes
//!   out, brings a log that contains it, or an entry under a recovery key
//!   follows it. Each computer has one held entry at most, a newer one
//!   replacing it; [`MAX_HELD`] at once.
//! - A log that parts from the applied one is a fork, and so is an entry
//!   that competes with a held one. The first branch is kept, and nothing
//!   moves until an entry under a recovery key arrives: on a branch the
//!   applied log has none on since they parted, the branch replaces it; on
//!   the applied log, the fork ends.
//! - An entry dated further ahead than [`crate::clock`] allows is refused.
//!
//! Every entry is verified as [`super::replay`] does.

use super::{committed_role, BindingCheck, Entry, LogError, Role, State, DOMAIN, MAX_ENTRIES};
use crate::{clock, from_cbor, to_cbor, Digest, Error, PublicKey, Signed, Timestamp};
use serde::{Deserialize, Serialize};

/// The most entries held at once.
pub const MAX_HELD: usize = 8;

/// An entry held, and the fingerprint of the computer that brought it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    #[serde(rename = "e")]
    pub entry: Signed,
    #[serde(rename = "by")]
    pub by: Digest,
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
/// the signing keys it takes out, whether it takes anything else from
/// another computer, and its date.
struct Step {
    role: Role,
    cuts: Vec<PublicKey>,
    narrows: bool,
    at: Timestamp,
}

impl Step {
    /// Whether it waits for a second computer.
    fn held(&self) -> bool {
        self.role == Role::Device && (self.narrows || !self.cuts.is_empty())
    }
}

/// Whether `after` takes from another computer what `before` had, other
/// than a signing key: a device rotation key other than `signer`'s, a
/// signing key's encryption key, or a bound account or owner.
fn narrows(before: &State, after: &State, signer: &Digest) -> bool {
    let devices = |s: &State| -> Vec<Digest> {
        let device = s.next.iter().filter(|c| c.role == Role::Device);
        device.map(|c| c.key).collect()
    };
    let kept = devices(after);
    let dropped = devices(before)
        .into_iter()
        .any(|k| k != *signer && !kept.contains(&k));
    let rekeyed = before
        .keys
        .iter()
        .any(|(k, enc)| after.keys.get(k).is_some_and(|e| e != enc));
    let rebound = before
        .bindings
        .iter()
        .any(|(s, b)| after.bindings.get(s) != Some(b));
    dropped || rekeyed || rebound || !before.owners.is_subset(&after.owners)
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
        narrows: false,
        at: state.at,
    }];
    for signed in rest {
        let signer = signed.signer().fingerprint();
        let role = committed_role(&state.next, &signer);
        let before = state.clone();
        state.step(signed, checks)?;
        let cuts = before.keys.keys().filter(|k| !state.keys.contains_key(*k));
        steps.push(Step {
            role: role.unwrap_or(Role::Device),
            cuts: cuts.cloned().collect(),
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

/// The stored form: what is applied, held and forked.
#[derive(Serialize, Deserialize)]
struct Stored {
    #[serde(rename = "log")]
    applied: Vec<Signed>,
    #[serde(rename = "held")]
    held: Vec<Held>,
    #[serde(rename = "fork", default, skip_serializing_if = "Option::is_none")]
    fork: Option<Fork>,
}

/// A key log as a service holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldLog {
    applied: Vec<Signed>,
    held: Vec<Held>,
    fork: Option<Fork>,
    /// Always the state of `applied`.
    state: State,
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
        Ok(HeldLog {
            applied: log.to_vec(),
            held: Vec::new(),
            fork: None,
            state,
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
        let mut next = self.clone();
        let outcome = if common == self.applied.len() {
            next.follow(&chain, &steps, common, recovery, by, checks)?
        } else {
            next.branch(&chain, &steps, common, recovery, by, checks)?
        };
        *self = next;
        Ok(outcome)
    }

    /// `chain` continues the applied log from position `at`.
    fn follow(
        &mut self,
        chain: &[Signed],
        steps: &[Step],
        at: usize,
        recovery: Option<usize>,
        by: Option<&PublicKey>,
        checks: &[&dyn BindingCheck],
    ) -> Result<Outcome, OfferError> {
        if let Some(end) = recovery {
            self.adopt(&chain[..end], checks)?;
        } else if self.fork.is_some() {
            return Err(OfferError::Frozen);
        }
        // A recovery entry may have taken the computer that brings them out.
        let by = by.filter(|k| self.state.keys.contains_key(*k));
        let from = recovery.unwrap_or(at);
        if self.competes(chain.get(from).zip(steps.get(from))) {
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
            if step.held() && !self.confirms(signed, step, by)? {
                return Ok(Outcome::Held(id(signed)));
            }
            self.state.step(signed, checks)?;
            self.applied.push(signed.clone());
            self.held.clear();
        }
        Ok(Outcome::Advanced)
    }

    /// Whether an entry at the end of the applied log competes with the
    /// entries held there: it would be applied at once, and is none of
    /// them. One that waits too is held beside them.
    fn competes(&self, entry: Option<(&Signed, &Step)>) -> bool {
        let Some((entry, _)) = entry.filter(|(_, step)| !step.held()) else {
            return false;
        };
        !self.held.is_empty() && self.held.iter().all(|h| id(&h.entry) != id(entry))
    }

    /// Whether `by` is the second computer for an entry that takes from
    /// another. If not, the entry is held, as first brought by `by`, in
    /// place of any `by` brought before.
    fn confirms(
        &mut self,
        signed: &Signed,
        step: &Step,
        by: &PublicKey,
    ) -> Result<bool, OfferError> {
        let fingerprint = by.fingerprint();
        if let Some(h) = self.held.iter().find(|h| id(&h.entry) == id(signed)) {
            return Ok(h.by != fingerprint && !step.cuts.contains(by));
        }
        self.held.retain(|h| h.by != fingerprint);
        if self.held.len() == MAX_HELD {
            return Err(OfferError::TooManyHeld);
        }
        self.held.push(Held {
            entry: signed.clone(),
            by: fingerprint,
        });
        Ok(false)
    }

    /// `chain` parts from the applied log at position `at`.
    fn branch(
        &mut self,
        chain: &[Signed],
        steps: &[Step],
        at: usize,
        recovery: Option<usize>,
        by: Option<&PublicKey>,
        checks: &[&dyn BindingCheck],
    ) -> Result<Outcome, OfferError> {
        let (_, ours) = walk(&self.applied, checks)?;
        if recovery.is_some() && past_recovery(&ours, at).is_none() {
            return match self.follow(chain, steps, at, recovery, by, checks)? {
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

    fn adopt(&mut self, chain: &[Signed], checks: &[&dyn BindingCheck]) -> Result<(), LogError> {
        self.state = walk(chain, checks)?.0;
        self.applied = chain.to_vec();
        self.held.clear();
        self.fork = None;
        Ok(())
    }

    /// The bytes to store.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        to_cbor(&Stored {
            applied: self.applied.clone(),
            held: self.held.clone(),
            fork: self.fork.clone(),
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
        if stored.held.len() > MAX_HELD || !fork_fits {
            return Err(LogError::Malformed(0).into());
        }
        let restored = HeldLog {
            held: stored.held,
            fork: stored.fork,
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
