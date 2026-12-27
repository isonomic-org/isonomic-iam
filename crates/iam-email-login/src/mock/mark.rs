// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How far a key log had come: its length and head. A log sent later must
//! continue it, so a computer taken out before cannot come back with an
//! older log. It stays small however long the log grows.

use crate::client::CHECKS;
use id_core::log::{replay, State};
use id_core::{Digest, Signed};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Mark {
    pub(super) len: usize,
    pub(super) head: Digest,
}

impl Mark {
    /// The mark of `log`, whose state is `state`.
    pub(super) fn of(log: &[Signed], state: &State) -> Self {
        Self {
            len: log.len(),
            head: state.head,
        }
    }

    /// The state the log had at the mark, when `log` is it or continues
    /// it.
    pub(super) fn continued_by(&self, log: &[Signed]) -> Option<State> {
        let then = replay(log.get(..self.len)?, CHECKS).ok()?;
        (then.head == self.head).then_some(then)
    }
}
