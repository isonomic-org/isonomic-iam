// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The version 2 key log, replayed from an account's first record.

#[path = "support/computer.rs"]
mod computer;
#[path = "support/log.rs"]
mod logs;

use computer::Computer;
use id_eth::keys::ChangeError;
use id_eth::log::{is_encryption_key, Body, EntryError, FirstKey, LogError, Proof, Seen};
use logs::*;

/// The last entry of `log`, changed by `edit` and signed again as before.
fn edited(mut log: Log, edit: impl FnOnce(&mut Body)) -> Log {
    let entry = log.entries.pop().expect("an entry");
    let mut body = entry.body;
    edit(&mut body);
    let entry = match entry.proof {
        Proof::Rotation(by) => {
            let seed = [101, 102, 111, RECOVERY]
                .into_iter()
                .find(|&s| Computer::new(s).key() == by.key)
                .expect("a known key");
            log.rotation(body, seed)
        }
        Proof::Request(asked) => log.request(body, asked.counter, Some(1)),
        Proof::Admission { .. } => panic!("not edited here"),
    };
    log.push(entry);
    log
}

#[test]
fn a_log_replays_to_the_keys_its_entries_name() {
    let log = three();
    let replayed = log.replay().expect("a good log");
    let last = &log.entries[2].body;
    let keys = &replayed.state.keys;
    assert_eq!(keys.head(), (3, last.head(&log.account)));
    assert_eq!(keys.signers(), last.signers);
    assert_eq!(keys.next(), last.next);
    assert_eq!(replayed.at, last.at);
    // Read offline, the login's request is not vouched for.
    assert_eq!(replayed.unconfirmed, [1]);
    assert_eq!(replayed.settled.keys.head().0, 1);
    // Its computer is not trusted, though another computer approved it: the
    // entry's date, by which its deadline was met, is its author's own.
    let one = Computer::new(1).id();
    assert_eq!(replayed.trusted().into_keys().collect::<Vec<_>>(), [one]);
    let all: Vec<_> = (0..3).map(|i| (i, Seen::default())).collect();
    let on_chain = log.replay_with(&log.chain(&all)).expect("a good log");
    assert!(on_chain.unconfirmed.is_empty());
    assert_eq!(on_chain.settled, on_chain.state);
    // A log may be ahead of the chain, but what is past it is not trusted.
    let ahead = log.replay_with(&log.chain(&all[..1])).expect("a good log");
    assert_eq!(ahead.unconfirmed, [1]);
    let behind = log.chain(&all);
    let mut short = three();
    short.entries.pop();
    assert_eq!(short.replay_with(&behind), Err(LogError::NotOnChain));
    // The computer that left takes its encryption key with it.
    let named_keys = &replayed.state.encryption;
    let named: Vec<_> = named_keys.keys().copied().collect();
    let mut kept = [Computer::new(1).id(), Computer::new(3).id()];
    kept.sort_unstable();
    assert_eq!(named, kept);
    assert_eq!(named_keys[&Computer::new(3).id()], encryption(3));
}

#[test]
fn each_entry_follows_the_one_before() {
    let not_next = LogError::Entry(2, EntryError::NotNext);
    assert_eq!(refused(&edited(three(), |b| b.position = 5)), not_next);
    assert_eq!(refused(&edited(three(), |b| b.position = 0)), not_next);
    // Only a recovery key sets the log back.
    let back = refused(&edited(three(), |b| {
        b.position = 2;
        b.prev = three().entries[0].body.head(&three().account);
    }));
    let not_next = LogError::Entry(2, EntryError::Change(ChangeError::NotNext));
    assert_eq!(back, not_next);
    let wrong = LogError::Entry(2, EntryError::WrongPrev);
    assert_eq!(refused(&edited(three(), |b| b.prev = [7; 32])), wrong);
    let backwards = LogError::Entry(2, EntryError::Backwards);
    assert_eq!(refused(&edited(three(), |b| b.at = 1_999)), backwards);
    // The same date is not backwards.
    assert!(edited(three(), |b| b.at = 2_000).replay().is_ok());
}

#[test]
fn a_signature_covers_the_whole_entry() {
    let mut log = three();
    log.entries[2].body.at += 1;
    let not_signed = LogError::Entry(2, EntryError::Change(ChangeError::NotSigned));
    assert_eq!(refused(&log), not_signed);
    let mut log = three();
    log.entries[1].body.encryption[0].1 = encryption(4);
    let not_signed = LogError::Entry(1, EntryError::Change(ChangeError::NotSigned));
    assert_eq!(refused(&log), not_signed);
    // The account's own rules hold: a computer's rotation key does not
    // take out another computer.
    let mut log = three();
    log.entries.pop();
    let entry = log.rotation(log.next(&[3], None), 111);
    log.push(entry);
    let other = refused(&log);
    assert!(
        matches!(other, LogError::Entry(2, EntryError::Change(_))),
        "{other}"
    );
}

#[test]
fn every_key_that_joins_names_a_good_encryption_key() {
    let bad = LogError::Entry(2, EntryError::Encryption);
    let joins = |edit: fn(&mut Body)| {
        let mut log = three();
        log.entries.pop();
        let mut body = login_brings(&log, 4);
        // The login's next key is the one entry 2 handed on to.
        replace(&mut body, &login(NEXT_LOGIN), login(NEXT_LOGIN + 1));
        edit(&mut body);
        let mut entry = log.request(body, 1, Some(1));
        if let Proof::Request(asked) = &mut entry.proof {
            asked.login = public(NEXT_LOGIN);
            let digest = asked
                .asks(&entry.body.change(&log.account))
                .digest(&log.account);
            asked.signature = Computer::new(NEXT_LOGIN).sign(&digest);
            asked.approval = Some(signature(1, &digest));
        }
        log.push(entry);
        log.replay()
    };
    assert!(joins(|_| {}).is_ok());
    assert_eq!(joins(|b| b.encryption.clear()), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1.truncate(65)), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1[0] = 0x04), Err(bad));
    assert_eq!(joins(|b| b.encryption[0].1[65] ^= 1), Err(bad));
    // One for a key that is not new, or twice for the same key.
    assert_eq!(
        joins(|b| b.encryption.push((Computer::new(1).id(), encryption(1)))),
        Err(bad)
    );
    assert_eq!(
        joins(|b| b.encryption.push(b.encryption[0].clone())),
        Err(bad)
    );
}

#[test]
fn the_first_computer_signs_its_encryption_key() {
    let bad = Err(LogError::Genesis(None));
    let mut log = three();
    log.genesis.encryption = None;
    assert_eq!(log.replay().map(|_| ()), bad);
    let mut log = three();
    if let Some((key, _)) = &mut log.genesis.encryption {
        *key = encryption(2);
    }
    assert_eq!(log.replay().map(|_| ()), bad);
    let mut log = three();
    if let Some((_, signature)) = &mut log.genesis.encryption {
        *signature = signature.clone().into_iter().rev().collect();
    }
    assert_eq!(log.replay().map(|_| ()), bad);
    assert!(!is_encryption_key(&[0x02; 66]));
    assert!(is_encryption_key(&encryption(1)));
}

const VECTORS: &str = include_str!("vectors/log.txt");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The digests of the three-entry log, pinned so that the format does not
/// move. `ISONOMIC_WRITE_LOG_VECTORS=1` writes the file again.
#[test]
fn the_vectors_hold() {
    let log = three();
    let replayed = log.replay().expect("a good log");
    let genesis = replayed.state.keys.genesis();
    let key = encryption(1);
    let mut lines = vec![
        "# The version 2 key log: the first computer's key, then each entry's head.".to_owned(),
        format!(
            "first-key {} {} {}",
            hex(&genesis),
            hex(&key),
            hex(&FirstKey {
                genesis,
                encryption_key: &key
            }
            .digest(&log.account))
        ),
    ];
    for entry in &log.entries {
        let body = &entry.body;
        lines.push(format!(
            "entry {} {} {}",
            body.position,
            hex(&body.prev),
            hex(&body.head(&log.account))
        ));
    }
    let text = lines.join("\n") + "\n";
    if std::env::var_os("ISONOMIC_WRITE_LOG_VECTORS").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/log.txt");
        std::fs::write(path, &text).expect("written");
    } else {
        assert_eq!(VECTORS, text);
    }
}
