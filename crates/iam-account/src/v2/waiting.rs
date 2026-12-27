// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What waits 48 hours on the chain, as the apps show it.

use id_eth::admission::Key;
use id_eth::log::{Entry, Proof, Replayed};

type Id = [u8; 32];

/// An entry that waits 48 hours on the chain before it applies, during
/// which a computer in the account may object ([`super::KeyLog::object`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// Its index in the log, from 0.
    pub index: usize,
    /// The number of the request it opens on the chain.
    pub counter: u64,
    /// The computer it brings in, if any.
    pub joins: Option<Id>,
    /// The computers it takes out.
    pub leaves: Vec<Id>,
}

impl Waiting {
    /// What waits in the log `entries`, as `replayed` read it.
    pub(super) fn all(entries: &[Entry], replayed: &Replayed) -> Vec<Self> {
        let at = |(index, counter): (usize, u64)| {
            let (joins, leaves) = match &entries.get(index)?.proof {
                Proof::Admission { admission, .. } => (
                    Some(Key::Public(admission.device_key.clone()).id()),
                    Vec::new(),
                ),
                Proof::Request(request) => (request.added, request.removed.clone()),
                Proof::Rotation(_) => return None,
            };
            Some(Waiting {
                index,
                counter,
                joins,
                leaves,
            })
        };
        replayed.waiting.iter().filter_map(|&w| at(w)).collect()
    }
}
