// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The version 2 key log, and what only the chain knows of it.

#[path = "support/computer.rs"]
mod computer;
#[path = "support/log.rs"]
mod logs;

use computer::Computer;
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::keys::ChangeError;
use id_eth::log::{Body, ChainView, Entry, EntryError, LogError, OnChain, Proof, Seen};
use id_eth::EthKey;
use logs::*;

/// The recovery key the person's hands on to.
const NEXT_RECOVERY: u8 = 91;

/// An account at the wallet's own address, with the computer `1`.
fn wallets(wallet: &EthKey) -> Log {
    let record = GenesisRecord {
        kind: Kind::Person,
        signer: public(1),
        next: vec![
            device(1, 101),
            Commit::Login(Key::Wallet(wallet.address()).id()),
        ],
        nonce: [3; 16],
    };
    let account = Contract {
        chain_id: CHAIN,
        address: wallet.address(),
    };
    Log::opened(record, account, true)
}

/// A chain whose head is not known.
struct NoHead(ChainView);

impl OnChain for NoHead {
    fn head(&self) -> Option<(u64, [u8; 32])> {
        None
    }

    fn seen(&self, head: &[u8; 32]) -> Option<Seen> {
        self.0.seen(head)
    }

    fn open_request(&self) -> Option<(u64, [u8; 32])> {
        self.0.open_request()
    }
}

#[test]
fn a_request_without_an_approval_waits() {
    let mut log = Log::person();
    let entry = log.request(login_brings(&log, 2), 0, None);
    log.push(entry);
    let replayed = log.replay().expect("a good log");
    assert_eq!(replayed.unconfirmed, [0]);
    // Until the chain carried it out, the new computer is not trusted.
    let (one, two) = (Computer::new(1).id(), Computer::new(2).id());
    assert!(replayed.state.encryption.contains_key(&two));
    assert!(!replayed.settled.encryption.contains_key(&two));
    assert_eq!(replayed.settled.keys.head().0, 0);
    assert_eq!(replayed.trusted().keys().collect::<Vec<_>>(), [&one]);
    // A computer that a later entry takes out at once is trusted no more,
    // though the chain is not yet sure of that entry either.
    let mut stolen = Log::person();
    stolen.entries.clone_from(&log.entries);
    let mut body = stolen.next(&[1], None);
    replace(&mut body, &recovery(RECOVERY), recovery(NEXT_RECOVERY));
    let entry = stolen.rotation(body, RECOVERY);
    stolen.push(entry);
    let replayed_stolen = stolen.replay().expect("a good log");
    assert!(replayed_stolen.settled.encryption.contains_key(&one));
    assert!(replayed_stolen.trusted().is_empty());
    // Nor are the entries after it.
    let mut body = log.next(&[], None);
    replace(&mut body, &device(1, 101), device(1, 111));
    let entry = log.rotation(body, 101);
    log.push(entry);
    let after = log.replay().expect("a good log");
    assert_eq!(
        (after.unconfirmed, after.settled),
        (replayed.unconfirmed, replayed.settled)
    );
}

#[test]
fn a_request_is_taken_by_its_deadline() {
    let mut log = Log::person();
    let mut entry = log.request(login_brings(&log, 2), 0, Some(1));
    entry.body.at = 1 << 40;
    let entry = log.request(entry.body, 0, Some(1));
    log.push(entry);
    assert!(log.replay().is_ok());
    log.entries[0].body.at += 1;
    let entry = log.request(log.entries[0].body.clone(), 0, Some(1));
    log.entries[0] = entry;
    assert_eq!(refused(&log), LogError::Entry(0, EntryError::Expired));
}

#[test]
fn a_request_number_is_skipped_only_where_the_chain_used_it() {
    let mut skipped = Log::person();
    let entry = skipped.request(login_brings(&skipped, 2), 3, None);
    skipped.push(entry);
    assert_eq!(skipped.replay().map(|r| r.unconfirmed), Ok(vec![0]));
    let chain = |requests_from| {
        let seen = Seen {
            requests_from: Some(requests_from),
            ..Seen::default()
        };
        skipped.chain(&[(0, seen)])
    };
    assert!(skipped.replay_with(&chain(3)).is_ok());
    let counter = LogError::Entry(0, EntryError::Change(ChangeError::RequestCounter));
    assert_eq!(skipped.replay_with(&chain(2)).map(|_| ()), Err(counter));
    assert_eq!(skipped.replay_with(&chain(4)).map(|_| ()), Err(counter));
    // The chain carried it out, with no word on the numbers.
    let carried_out = Seen {
        carried_out: true,
        ..Seen::default()
    };
    let chain = skipped.chain(&[(0, carried_out)]);
    let replayed = skipped.replay_with(&chain);
    assert_eq!(replayed.map(|r| r.unconfirmed), Ok(Vec::new()));
    // Or with no word on its head.
    let replayed = skipped.replay_with(&NoHead(chain));
    assert_eq!(replayed.map(|r| r.unconfirmed), Ok(Vec::new()));
}

/// A recovery key sets the three-entry log back to position 2, so that
/// the computer `3` never joined, and the log goes on from there.
#[test]
fn a_recovery_key_sets_the_log_back() {
    let mut log = three();
    let first = log.entries[0].body.clone();
    let head = first.head(&log.account);
    let next = vec![
        device(1, 111),
        recovery(NEXT_RECOVERY),
        // The login's key was used up in the entry this replaces, and
        // stays so.
        login(NEXT_LOGIN),
    ];
    let body = Body {
        position: 2,
        prev: head,
        at: 4_000,
        signers: vec![public(1)],
        next,
        encryption: Vec::new(),
        new_implementation: None,
    };
    let entry = log.rotation(body, RECOVERY);
    log.push(entry);
    let replayed = log.replay().expect("a good log");
    // The request it replaced is no longer waited for, and the computer
    // that request brought is trusted no more.
    assert!(replayed.unconfirmed.is_empty());
    assert_eq!(replayed.settled, replayed.state);
    let one = Computer::new(1).id();
    assert_eq!(replayed.trusted().into_keys().collect::<Vec<_>>(), [one]);
    assert_eq!(replayed.state.keys.head().0, 2);
    let named: Vec<_> = replayed.state.encryption.keys().copied().collect();
    assert_eq!(named, [Computer::new(1).id()]);
    // Once the chain took the recovery, the branch it set back is not the
    // account's, though the chain once took each of its entries.
    let took: Vec<_> = (0..4).map(|i| (i, Seen::default())).collect();
    let chain = log.chain(&took);
    assert!(log.replay_with(&chain).is_ok());
    assert_eq!(three().replay_with(&chain), Err(LogError::NotOnChain));
    // Before the chain took it, the log is ahead of the chain by it.
    let before = log.chain(&took[..3]);
    let ahead = log.replay_with(&before).expect("a good log");
    assert_eq!(ahead.state.keys.head().0, 2);
    // What follows follows the recovery, not the entries it replaced.
    let mut on = log.next(&[], None);
    on.at = 5_000;
    on.next[0] = device(1, 121);
    let entry = log.rotation(on.clone(), 111);
    log.push(entry);
    assert_eq!(log.replay().map(|r| r.state.keys.head().0), Ok(3));
    log.entries.pop();
    on.prev = three().entries[1].body.head(&log.account);
    let entry = log.rotation(on, 111);
    log.push(entry);
    assert_eq!(refused(&log), LogError::Entry(4, EntryError::WrongPrev));
}

#[test]
fn a_computer_the_wallet_admits_brings_the_encryption_key_it_signed() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let start = wallets(&wallet);
    let admit_by = |key: Vec<u8>, (signed_for, deadline): (Contract, u64), seen: Option<Seen>| {
        let mut log = wallets(&wallet);
        let body = log.next(&[], Some((2, 102)));
        let admission = Admission {
            account: wallet.address(),
            wallet: wallet.address(),
            genesis: start.keys().genesis(),
            device_key: Computer::new(2).key(),
            encryption_key: key,
            sequence: 0,
            deadline,
        };
        let digest = body.change(&log.account).digest(&log.account);
        let entry = Entry {
            proof: Proof::Admission {
                wallet_signature: wallet.sign_admission(&admission, &signed_for),
                admission,
                computer: signature(2, &digest),
                approval: None,
            },
            body,
        };
        log.push(entry);
        match seen {
            Some(seen) => log.replay_with(&log.chain(&[(0, seen)])),
            None => log.replay(),
        }
    };
    let admit = |key, seen| admit_by(key, (ADMISSIONS, 1 << 40), seen);
    let offline = None;
    // Signed for another contract, or after its deadline.
    let elsewhere = Contract {
        address: [8; 20],
        ..ADMISSIONS
    };
    let not_admitted = Err(LogError::Entry(
        0,
        EntryError::Change(ChangeError::NotAdmitted),
    ));
    let by = (elsewhere, 1 << 40);
    assert_eq!(admit_by(encryption(2), by, offline), not_admitted);
    let expired = Err(LogError::Entry(0, EntryError::Expired));
    let by = (ADMISSIONS, 999);
    assert_eq!(admit_by(encryption(2), by, offline), expired);
    let replayed = admit(encryption(2), offline).expect("a good log");
    assert_eq!(replayed.unconfirmed, [0]);
    let two = Computer::new(2).id();
    assert_eq!(replayed.state.encryption[&two], encryption(2));
    assert!(!replayed.trusted().contains_key(&two));
    let carried_out = Seen {
        carried_out: true,
        ..Seen::default()
    };
    let replayed = admit(encryption(2), Some(carried_out)).expect("a good log");
    assert!(replayed.unconfirmed.is_empty());
    assert_eq!(replayed.trusted()[&two], encryption(2));
    let other = Err(LogError::Entry(0, EntryError::Encryption));
    assert_eq!(admit(encryption(3), offline), other);
    // An admission that the chain says a removal ended.
    let ended = Seen {
        admissions_from: Some(1),
        ..carried_out
    };
    let spent = Err(LogError::Entry(
        0,
        EntryError::Change(ChangeError::AdmissionSpent),
    ));
    assert_eq!(admit(encryption(2), Some(ended)), spent);
}
