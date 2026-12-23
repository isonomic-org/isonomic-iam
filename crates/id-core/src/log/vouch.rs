// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one entry no rotation key signs: a device that adds itself on the
//! word of an outside account the log binds as an owner.

use super::{BindingCheck, Commitment, Entry, Op, Role, State};
use crate::{Digest, PublicKey, Timestamp};
use serde::{Deserialize, Serialize};

/// How far above the last number the next one may be. So no word can use the
/// numbers up: every entry a log can hold could skip this many.
pub const MAX_NUMBER_STEP: u64 = 1 << 32;

/// An outside account's word for one new device, carried by the entry that
/// adds it. What the account signs is its scheme's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vouch {
    /// The scheme of the account, which the log binds.
    #[serde(rename = "s")]
    pub scheme: String,
    /// The account on the chain it signed for, as the scheme writes one. It
    /// is not the outside account itself, which the log's binding names.
    #[serde(rename = "a", with = "serde_bytes")]
    pub account: Vec<u8>,
    /// The number of this word. Each one in a log is above the one before,
    /// so an old word is never taken again. Numbers may be skipped, up to
    /// [`MAX_NUMBER_STEP`] at once.
    #[serde(rename = "n")]
    pub sequence: u64,
    /// The last time at which the word counts.
    #[serde(rename = "exp")]
    pub deadline: Timestamp,
    /// The chain the account signed for.
    #[serde(rename = "c")]
    pub chain_id: u64,
    /// The contract on that chain the account signed for, as the scheme
    /// writes one.
    #[serde(rename = "x", with = "serde_bytes")]
    pub contract: Vec<u8>,
    /// The account's signature.
    #[serde(rename = "p", with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// What an outside account has to have signed for a [`Vouch`] to hold.
#[derive(Clone, Copy, Debug)]
pub struct Newcomer<'a> {
    /// The device key the entry adds, which also signs it.
    pub key: &'a PublicKey,
    /// The encryption key the entry adds with it, never empty.
    pub enc: &'a [u8],
    /// The word itself.
    pub vouch: &'a Vouch,
}

impl Entry {
    /// The new device, when this entry has the one shape an outside account
    /// can vouch for: it adds its own signer with an encryption key, and
    /// commits to what `before` held, in that order, then to one key more
    /// under the role `device`.
    fn newcomer(&self, before: &[Commitment], signer: &PublicKey) -> Option<Newcomer<'_>> {
        let [Op::AddKey {
            key,
            enc: Some(enc),
        }] = self.ops.as_slice()
        else {
            return None;
        };
        let (new, kept) = self.next.split_last()?;
        let fits = key == signer
            && !enc.is_empty()
            && kept == before
            && new.role == Role::Device
            && before.iter().all(|c| c.key != new.key);
        let vouch = self.vouch.as_ref().filter(|_| fits)?;
        Some(Newcomer { key, enc, vouch })
    }
}

impl State {
    /// Whether an owner's word may carry this number next: above the last
    /// one, and not further above it than [`MAX_NUMBER_STEP`].
    #[must_use]
    pub fn takes_number(&self, number: u64) -> bool {
        self.vouched.is_none_or(|last| number > last)
            && number - self.vouched.unwrap_or(0) <= MAX_NUMBER_STEP
    }

    /// True when an account this log binds lets the entry's signer in.
    pub(super) fn vouched(
        &self,
        entry: &Entry,
        signer: &PublicKey,
        checks: &[&dyn BindingCheck],
    ) -> bool {
        entry.newcomer(&self.next, signer).is_some_and(|new| {
            let binding = self.bindings.get(&new.vouch.scheme);
            let check = checks.iter().find(|c| c.scheme() == new.vouch.scheme);
            self.owners.contains(&new.vouch.scheme)
                && !self.keys.contains_key(new.key)
                && !self.removed.contains(new.key)
                && entry.at <= new.vouch.deadline
                && self.takes_number(new.vouch.sequence)
                && binding
                    .zip(check)
                    .is_some_and(|(b, c)| c.vouches(&self.id, b, &new))
        })
    }
}

/// The entry's parts [`super::Log::append_vouched`] writes for a device.
pub(super) fn parts(
    before: &[Commitment],
    key: PublicKey,
    enc: Vec<u8>,
    rotation: Digest,
) -> (Vec<Op>, Vec<Commitment>) {
    let add = Op::AddKey {
        key,
        enc: Some(enc.into()),
    };
    let new = Commitment {
        key: rotation,
        role: Role::Device,
    };
    (vec![add], [before, &[new]].concat())
}
