// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Choosing the steps each life attempts.

use super::model::{Change, Model, Next, Rot, Step};
use super::KITS;
use id_core::log::Role;

/// A small, fixed pseudo-random sequence (xorshift64*).
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub(crate) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub(crate) fn pick<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        if from.is_empty() {
            None
        } else {
            Some(from[self.below(from.len() as u64) as usize])
        }
    }
}

/// Chooses what to try next. It reads the model to aim, mostly at steps
/// that should pass; the model alone decides whether they do.
pub(crate) struct Planner {
    pub(crate) rng: Rng,
    pub(crate) fresh: u64,
    /// Rotation keys that were committed once and no longer are.
    pub(crate) retired: Vec<Rot>,
    /// For each kit, the first key no accepted entry has committed to.
    pub(crate) unused: [u32; KITS],
}

impl Planner {
    pub(crate) fn fresh(&mut self) -> u64 {
        self.fresh += 1;
        self.fresh
    }

    pub(crate) fn new_device(&mut self) -> (Rot, Role) {
        (Rot::Device(self.fresh()), Role::Device)
    }

    fn some_kit(&mut self) -> Rot {
        let kit = self.rng.below(KITS as u64) as usize;
        Rot::Kit(kit, self.unused[kit])
    }

    /// Takes note of an accepted entry.
    pub(crate) fn accepted(&mut self, before: &[(Rot, Role)], after: &[(Rot, Role)]) {
        for (key, _) in before {
            if !after.iter().any(|c| c.0 == *key) && !self.retired.contains(key) {
                self.retired.push(*key);
            }
        }
        for (key, _) in after {
            if let Rot::Kit(kit, index) = key {
                self.unused[*kit] = self.unused[*kit].max(index + 1);
            }
        }
    }

    pub(crate) fn plan(&mut self, model: &Model) -> Step {
        let devices = model.acting(Role::Device);
        let recoveries = model.acting(Role::Recovery);
        let recovering = devices.is_empty() || self.rng.below(5) == 0;
        let device = self.rng.pick(&devices);
        let recovery = self.rng.pick(&recoveries);
        let mut step = match (recovering, recovery, device) {
            (true, Some(key), _) | (_, Some(key), None) => self.recover(model, key),
            (_, _, Some(key)) => self.everyday(model, key),
            // Nothing is committed: the log is closed, whoever signs.
            (_, None, None) => Step {
                signer: Rot::Device(self.fresh()),
                changes: vec![Change::Add(self.fresh(), None)],
                next: vec![self.new_device()],
                at: model.at,
            },
        };
        step.at = model.at + self.rng.below(3);
        if self.rng.below(100) < 35 {
            self.spoil(model, &mut step);
            if self.rng.below(4) == 0 {
                self.spoil(model, &mut step);
            }
        }
        step
    }

    /// An entry from a device: an append, a rotation or a revocation. The
    /// device's rotation key is replaced where it stood.
    fn everyday(&mut self, model: &Model, signer: Rot) -> Step {
        let stood = model.next.iter().position(|c| c.0 == signer).unwrap_or(0);
        let mut next: Next = model.next.clone();
        next.retain(|c| c.0 != signer);
        let replacement = self.new_device();
        next.insert(stood.min(next.len()), replacement);
        let held: Vec<u64> = model.signing.keys().copied().collect();
        let mut changes = Vec::new();
        match self.rng.below(13) {
            // Append: one to three changes.
            0..=5 => {
                for _ in 0..=self.rng.below(3) {
                    changes.push(self.change(&held));
                }
            }
            // Rotate: nothing but new commitments, sometimes for one more
            // device.
            6..=9 => {
                let devices = next.iter().filter(|c| c.1 == Role::Device).count();
                if devices < 3 && self.rng.below(3) == 0 {
                    let another = self.new_device();
                    next.push(another);
                }
            }
            // Revoke: a signing key goes, and with it another device's say
            // over the log.
            _ => {
                let unknown = self.fresh();
                let key = match self.rng.below(6) {
                    0 => unknown,
                    _ => self.rng.pick(&held).unwrap_or(unknown),
                };
                changes.push(Change::Remove(key));
                let others: Vec<usize> = (0..next.len())
                    .filter(|i| next[*i].1 == Role::Device && next[*i] != replacement)
                    .collect();
                if let Some(other) = self.rng.pick(&others) {
                    next.remove(other);
                }
            }
        }
        Step {
            signer,
            changes,
            next,
            at: model.at,
        }
    }

    fn change(&mut self, held: &[u64]) -> Change {
        let new = self.fresh();
        let old = self.rng.pick(held).unwrap_or(new);
        let marker = self.rng.below(250) as u8;
        match self.rng.below(10) {
            0..=1 => Change::Add(new, None),
            2..=3 => Change::Add(new, Some(marker)),
            // A key already there gets another encryption key.
            4 => Change::Add(old, Some(marker)),
            5 => Change::Remove(old),
            6 => Change::Bind {
                wallet: self.rng.below(3),
                proved: true,
            },
            7 => Change::Unbind,
            _ => Change::Owner(self.rng.below(3)),
        }
    }

    /// A recovery: every signing key and every device's rotation key is
    /// replaced, and the kit moves to its next key, or a new kit takes over,
    /// or both are kept.
    fn recover(&mut self, model: &Model, signer: Rot) -> Step {
        let mut changes: Vec<Change> = model.signing.keys().map(|k| Change::Remove(*k)).collect();
        changes.push(Change::Add(self.fresh(), None));
        let mut next = vec![self.new_device()];
        let other = (self.some_kit(), Role::Recovery);
        let same = match signer {
            Rot::Kit(kit, index) => Some((Rot::Kit(kit, index + 1), Role::Recovery)),
            Rot::Device(_) => None,
        };
        match (same, self.rng.below(20)) {
            (Some(same), 0..=11) => next.push(same),
            (Some(same), 12..=14) => {
                next.push(same);
                if other != same {
                    next.push(other);
                }
            }
            _ => next.push(other),
        }
        Step {
            signer,
            changes,
            next,
            at: model.at,
        }
    }

    /// The entry that closes a log: it commits to nothing.
    pub(crate) fn close(&mut self, model: &Model) -> Step {
        let committed = [model.acting(Role::Recovery), model.acting(Role::Device)].concat();
        Step {
            signer: committed.first().copied().unwrap_or(Rot::Device(0)),
            changes: Vec::new(),
            next: Vec::new(),
            at: model.at,
        }
    }

    /// Bends a step. Most bends break a rule; a few only look as if they do.
    fn spoil(&mut self, model: &Model, step: &mut Step) {
        let first = |next: &Next, role: Role| next.iter().find(|c| c.1 == role).copied();
        let place = self.rng.below(step.changes.len() as u64 + 1) as usize;
        match self.rng.below(13) {
            0 => step.at = model.at.saturating_sub(1),
            // A key nobody committed to, or one whose time has passed.
            1 => step.signer = Rot::Device(self.fresh()),
            2 => step.signer = self.rng.pick(&self.retired).unwrap_or(step.signer),
            // The signer commits to itself again, under either role.
            3 => step.next.push((step.signer, Role::Device)),
            4 => step.next.insert(0, (step.signer, Role::Recovery)),
            // The recovery side loses a key.
            5 => {
                if let Some(at) = step.next.iter().position(|c| c.1 == Role::Recovery) {
                    step.next.remove(at);
                }
            }
            // It gains a key of another kit, or a later key of a kit that
            // is already there.
            6 => {
                let later = match first(&step.next, Role::Recovery) {
                    Some((Rot::Kit(kit, index), _)) if self.rng.below(2) == 0 => {
                        Rot::Kit(kit, index + 1 + self.rng.below(3) as u32)
                    }
                    _ => self.some_kit(),
                };
                step.next.push((later, Role::Recovery));
            }
            // The same recovery keys, written twice and in another order.
            7 => {
                step.next.extend(first(&step.next, Role::Recovery));
                step.next.reverse();
            }
            // A key committed under both roles: a recovery key also as a
            // device key, or a device key also as a recovery key.
            8 => {
                let both = first(&step.next, Role::Recovery).map(|c| (c.0, Role::Device));
                step.next.extend(both);
            }
            9 => {
                let both = first(&step.next, Role::Device).map(|c| (c.0, Role::Recovery));
                step.next.extend(both);
            }
            10 => step.changes.insert(place, Change::AddBroken(self.fresh())),
            11 => {
                let wallet = self.rng.below(3);
                let proved = false;
                step.changes.insert(place, Change::Bind { wallet, proved });
            }
            // A rotation key from the past is committed to once more. The
            // rules only stop an entry committing to its own signer.
            _ => {
                let old = self.rng.pick(&self.retired);
                step.next.extend(old.map(|key| (key, Role::Device)));
            }
        }
    }
}
