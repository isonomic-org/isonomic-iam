// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What waits 48 hours on the chain, as the apps show it.

use id_eth::admission::{Contract, Key};
use id_eth::log::{Entry, Proof, Replayed};

type Id = [u8; 32];

/// An entry that waits 48 hours on the chain before it applies. While the
/// chain holds it open, a computer in the account may object to it
/// ([`super::KeyLog::object`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// Its index in the log, from 0.
    pub index: usize,
    /// The computer it brings in, if any.
    pub joins: Option<Id>,
    /// The computers it takes out.
    pub leaves: Vec<Id>,
    /// The number of the request it is, where the chain holds it open: not
    /// sent yet, closed, or read offline, it is `None`.
    pub open: Option<u64>,
}

impl Waiting {
    /// What waits in the log `entries` of `account`, as `replayed` read
    /// it, with the request the chain holds `open`.
    pub(super) fn all(
        (entries, account): (&[Entry], &Contract),
        replayed: &Replayed,
        open: Option<(u64, Id)>,
    ) -> Vec<Self> {
        let at = |index: usize| {
            let entry = entries.get(index)?;
            let (joins, leaves) = match &entry.proof {
                Proof::Admission { admission, .. } => (
                    Some(Key::Public(admission.device_key.clone()).id()),
                    Vec::new(),
                ),
                Proof::Request(request) => (request.added, request.removed.clone()),
                Proof::Rotation(_) => return None,
            };
            let digest = entry.body.change(account).digest(account);
            Some(Waiting {
                index,
                joins,
                leaves,
                open: open.filter(|(_, d)| *d == digest).map(|(n, _)| n),
            })
        };
        replayed
            .waiting
            .iter()
            .filter_map(|&index| at(index))
            .collect()
    }
}
