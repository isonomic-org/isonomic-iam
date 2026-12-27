// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Version 2 key logs, written for tests.

use super::computer::Computer;
use id_eth::admission::{Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::keys::KeySets;
use id_eth::log::{
    replay, Account, Body, ChainView, Entry, FirstKey, Genesis, LogError, OnChain, Proof, Replayed,
    Request, Seen, Signature,
};

pub const CHAIN: u64 = 4242;
pub const ADMISSIONS: Contract = Contract {
    chain_id: CHAIN,
    address: [9; 20],
};
/// The email login's key, and the one it hands on to.
pub const LOGIN: u8 = 50;
pub const NEXT_LOGIN: u8 = 51;
/// The person's recovery key.
pub const RECOVERY: u8 = 90;

/// The encryption key of the computer `seed`.
pub fn encryption(seed: u8) -> Vec<u8> {
    let point = Computer::new(seed.wrapping_add(150)).key().bytes;
    [&[0x02][..], &point].concat()
}

pub fn device(computer: u8, rotation: u8) -> Commit {
    Commit::Device {
        fingerprint: Computer::new(rotation).id(),
        device: Computer::new(computer).id(),
    }
}

pub fn login(seed: u8) -> Commit {
    Commit::Login(Computer::new(seed).id())
}

pub fn recovery(seed: u8) -> Commit {
    Commit::Recovery(Computer::new(seed).id())
}

/// `body` with the commitment `from` replaced by `to`.
pub fn replace(body: &mut Body, from: &Commit, to: Commit) {
    if let Some(commit) = body.next.iter_mut().find(|c| *c == from) {
        *commit = to;
    }
}

pub fn public(seed: u8) -> Key {
    Key::Public(Computer::new(seed).key())
}

pub fn signature(seed: u8, digest: &[u8; 32]) -> Signature {
    let computer = Computer::new(seed);
    Signature {
        key: computer.key(),
        signature: computer.sign(digest),
    }
}

/// A log and where it starts.
pub struct Log {
    pub genesis: Genesis,
    pub account: Contract,
    pub at_wallet: bool,
    pub entries: Vec<Entry>,
}

impl Log {
    /// A person's account that the computer `1` opened, with its rotation
    /// key `101`, a recovery key and the email login.
    pub fn person() -> Self {
        let record = GenesisRecord {
            kind: Kind::Person,
            signer: public(1),
            next: vec![device(1, 101), recovery(RECOVERY), login(LOGIN)],
            nonce: [5; 16],
        };
        let account = Contract {
            chain_id: CHAIN,
            address: [6; 20],
        };
        Self::opened(record, account, false)
    }

    /// The log of `record`, whose first computer `1` names its encryption key.
    pub fn opened(record: GenesisRecord, account: Contract, at_wallet: bool) -> Self {
        let keys = KeySets::start(&record, account, at_wallet).expect("a good record");
        let key = encryption(1);
        let signed = signature(
            1,
            &FirstKey {
                genesis: keys.genesis(),
                encryption_key: &key,
            }
            .digest(&account),
        );
        Log {
            genesis: Genesis {
                record,
                encryption: Some((key, signed.signature)),
            },
            account,
            at_wallet,
            entries: Vec::new(),
        }
    }

    pub fn replay(&self) -> Result<Replayed, LogError> {
        self.replay_with(&())
    }

    pub fn replay_with(&self, chain: &impl OnChain) -> Result<Replayed, LogError> {
        let account = Account {
            contract: self.account,
            at_wallet: self.at_wallet,
            admissions: ADMISSIONS,
        };
        replay(&self.genesis, &account, &self.entries, chain)
    }

    pub fn keys(&self) -> KeySets {
        self.replay().expect("a good log").state.keys
    }

    /// The next body: the keys now, less the computers `leave`, and with
    /// the computer `joins` and its rotation key.
    pub fn next(&self, leave: &[u8], joins: Option<(u8, u8)>) -> Body {
        let keys = self.keys();
        let gone: Vec<_> = leave.iter().map(|&s| Computer::new(s).id()).collect();
        let mut signers = keys.signers().to_vec();
        let mut next = keys.next().to_vec();
        signers.retain(|key| !gone.contains(&key.id()));
        next.retain(|c| !matches!(c, Commit::Device { device, .. } if gone.contains(device)));
        let mut added = Vec::new();
        if let Some((computer, rotation)) = joins {
            signers.push(public(computer));
            next.push(device(computer, rotation));
            added.push((Computer::new(computer).id(), encryption(computer)));
        }
        let (position, prev) = keys.head();
        Body {
            position: position + 1,
            prev,
            at: 1_000 * (position + 1),
            signers,
            next,
            encryption: added,
            new_implementation: None,
        }
    }

    /// The statement of `body`, signed by the key `seed`.
    pub fn rotation(&self, body: Body, seed: u8) -> Entry {
        let digest = body.change(&self.account).digest(&self.account);
        Entry {
            body,
            proof: Proof::Rotation(signature(seed, &digest)),
        }
    }

    /// The email login asks for `body`, with the approval of `approver`.
    pub fn request(&self, body: Body, counter: u64, approver: Option<u8>) -> Entry {
        let added = body.encryption.first().map(|(id, _)| *id);
        let mut request = Request {
            counter,
            deadline: 1 << 40,
            at_once: approver.is_some(),
            removed: Vec::new(),
            added,
            login: public(LOGIN),
            signature: Vec::new(),
            approval: None,
        };
        let digest = request
            .asks(&body.change(&self.account))
            .digest(&self.account);
        request.signature = Computer::new(LOGIN).sign(&digest);
        request.approval = approver.map(|seed| signature(seed, &digest));
        Entry {
            body,
            proof: Proof::Request(request),
        }
    }

    /// The chain as it holds the entries at `took`, the last of them its
    /// head, and what it says of each.
    pub fn chain(&self, took: &[(usize, Seen)]) -> ChainView {
        let mut chain = ChainView::default();
        for &(index, seen) in took {
            let body = &self.entries[index].body;
            chain.head = (body.position, body.head(&self.account));
            chain.seen.insert(chain.head.1, seen);
        }
        chain
    }

    pub fn push(&mut self, entry: Entry) -> &mut Self {
        self.entries.push(entry);
        self
    }
}

/// The login hands on to its next key and brings in the computer `seed`.
pub fn login_brings(log: &Log, seed: u8) -> Body {
    let mut body = log.next(&[], Some((seed, seed + 100)));
    replace(&mut body, &login(LOGIN), login(NEXT_LOGIN));
    body
}

/// The person's log with three entries: the first computer's rotation key
/// brings in the computer `2`, the login brings in `3` with the approval of
/// `1`, and `2`'s rotation key takes it out again.
pub fn three() -> Log {
    let mut log = Log::person();
    let mut body = log.next(&[], Some((2, 102)));
    replace(&mut body, &device(1, 101), device(1, 111));
    let entry = log.rotation(body, 101);
    log.push(entry);
    let entry = log.request(login_brings(&log, 3), 0, Some(1));
    log.push(entry);
    let entry = log.rotation(log.next(&[2], None), 102);
    log.push(entry);
    log
}

pub fn refused(log: &Log) -> LogError {
    log.replay().expect_err("refused")
}
