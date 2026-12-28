// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What waits 48 hours on the chain, as the apps show it.

use id_eth::admission::{Contract, Key};
use id_eth::log::{Entry, OnChain, Proof, Replayed};

type Id = [u8; 32];

/// An entry that waits 48 hours on the chain before it applies: not sent
/// yet, or held open. While the chain holds it open, a computer in the
/// account may object to it ([`super::KeyLog::object`]). One the chain
/// took and closed unapplied, as a computer objected or it lapsed, waits
/// no more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// Its index in the log, from 0.
    pub index: usize,
    /// The computer it brings in, if any.
    pub joins: Option<Id>,
    /// The computers it takes out.
    pub leaves: Vec<Id>,
    /// The number of the request it is, where the chain holds it open: not
    /// sent yet, or read offline, it is `None`.
    pub open: Option<u64>,
}

impl Waiting {
    /// What waits in the log `entries` of `account`, as `replayed` read it
    /// with `chain`.
    pub(super) fn all(
        (entries, account): (&[Entry], &Contract),
        replayed: &Replayed,
        chain: &impl OnChain,
    ) -> Vec<Self> {
        let open = chain.open_request();
        let at = |index: usize| {
            let entry = entries.get(index)?;
            // A request names its number; an admission takes the next.
            let (joins, leaves, number) = match &entry.proof {
                Proof::Admission { admission, .. } => {
                    let joins = Key::Public(admission.device_key.clone()).id();
                    (Some(joins), Vec::new(), None)
                }
                Proof::Request(r) => (r.added, r.removed.clone(), Some(r.counter)),
                Proof::Rotation(_) => return None,
            };
            let digest = entry.body.change(account).digest(account);
            let open = open
                .filter(|&(n, d)| d == digest && number.is_none_or(|own| own == n))
                .map(|(n, _)| n);
            // Listed until the chain says it closed it.
            let seen = chain.seen(&entry.body.head(account));
            (!seen.is_some_and(|seen| seen.closed)).then_some(Waiting {
                index,
                joins,
                leaves,
                open,
            })
        };
        replayed
            .waiting
            .iter()
            .filter_map(|&index| at(index))
            .collect()
    }
}
