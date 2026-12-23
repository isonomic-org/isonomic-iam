// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening an identity with a kit: which recovery key a kit finds, and what
//! a wrong phrase can do (nothing).

mod common;

use common::log::{dev, person, refused, sign, start, Keys};
use common::{indices_of, join, kit, seed, words_of};
use id_core::log::LogError;
use id_core::Signer;
use id_recovery::{RecoveryKit, MAX_RECOVERY_KEYS};

#[test]
fn a_kit_finds_its_key_wherever_the_commitment_stands() {
    let mut keys = Keys::new();
    let kit = kit(1);
    let (a, b, c) = (keys.make(), keys.make(), keys.make());
    let orders = [
        vec![kit.commitment(0)],
        vec![kit.commitment(0), dev(&a)],
        vec![dev(&a), kit.commitment(0), dev(&b)],
        vec![dev(&a), dev(&b), dev(&c), kit.commitment(0)],
        vec![kit.commitment(0), kit.commitment(0)],
    ];
    for next in orders {
        let log = start(&mut keys, next);
        let key = kit.find(log.state()).expect("this kit's turn");
        assert_eq!(key.index(), 0);
        // Looking changes nothing and gives the same key again.
        let again = kit.find(log.state()).expect("still");
        assert_eq!(again.public_key(), key.public_key());
        assert_eq!(key.public_key(), kit.recovery_key(0).public_key());
    }
    // Only device commitments, or none at all: no kit.
    for next in [vec![], vec![dev(&a)], vec![dev(&a), dev(&b)]] {
        let log = start(&mut keys, next);
        assert!(kit.find(log.state()).is_none());
    }
}

#[test]
fn a_kit_finds_a_key_that_was_committed_out_of_turn() {
    let mut keys = Keys::new();
    let kit = kit(2);
    let rotation = keys.make();
    // Key 5 with nothing before it.
    let log = start(&mut keys, vec![dev(&rotation), kit.commitment(5)]);
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(5));
    // Two of its keys at once: the earlier one, whatever the order.
    for next in [
        vec![kit.commitment(7), kit.commitment(3)],
        vec![kit.commitment(3), kit.commitment(7)],
    ] {
        let mut log = start(&mut keys, next);
        let key = kit.find(log.state()).expect("a key");
        assert_eq!(key.index(), 3);
        // Signing with it and keeping key 7 leaves key 7 to be found.
        sign(&mut log, vec![], vec![kit.commitment(7)], &key).expect("signs");
        assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(7));
    }
}

#[test]
fn the_last_key_a_kit_looks_for_is_the_last_a_log_has_room_for() {
    let mut keys = Keys::new();
    let kit = kit(3);
    let last = MAX_RECOVERY_KEYS - 1;
    let log = start(&mut keys, vec![kit.commitment(last)]);
    assert_eq!(kit.find(log.state()).map(|k| k.index()), Some(last));
    let log = start(&mut keys, vec![kit.commitment(MAX_RECOVERY_KEYS)]);
    assert!(kit.find(log.state()).is_none(), "past the end");
}

#[test]
fn each_of_two_kits_finds_its_own_key_and_either_can_drop_the_other() {
    let mut keys = Keys::new();
    let (first, second, stranger) = (kit(4), kit(5), kit(6));
    for dropped in [0, 1] {
        let rotation = keys.make();
        let next = vec![first.commitment(0), dev(&rotation), second.commitment(2)];
        let mut log = start(&mut keys, next);
        assert_eq!(first.find(log.state()).map(|k| k.index()), Some(0));
        assert_eq!(second.find(log.state()).map(|k| k.index()), Some(2));
        assert!(stranger.find(log.state()).is_none());

        let (signer, index, other) = match dropped {
            0 => (&second, 2, &first),
            _ => (&first, 0, &second),
        };
        let key = signer.find(log.state()).expect("its key");
        let next = vec![dev(&rotation), signer.commitment(index + 1)];
        sign(&mut log, vec![], next, &key).expect("a recovery key may");
        assert!(other.find(log.state()).is_none(), "dropped");
        assert_eq!(signer.find(log.state()).map(|k| k.index()), Some(index + 1));
        // The dropped kit's keys sign nothing from here on.
        for i in 0..4 {
            let next = vec![dev(&rotation), other.commitment(i + 1)];
            let error = LogError::NotCommitted(2);
            refused(&mut log, error, |log| {
                sign(log, vec![], next, &other.recovery_key(i))
            });
        }
    }
}

#[test]
fn a_wrong_phrase_that_adds_up_opens_nothing() {
    let mut keys = Keys::new();
    let right = indices_of(&seed(7));
    let owner = RecoveryKit::restore(&join(&right)).expect("valid");
    let (mut log, rotation) = person(&mut keys, &owner);

    // The seven other last words that add up with the same first 23, and
    // the nearest phrases with an earlier word changed that add up.
    let mut wrong = Vec::new();
    for last in (0..2048).filter(|&last| last != right[23]) {
        let mut indices = right;
        indices[23] = last;
        wrong.extend(RecoveryKit::restore(&join(&indices)).ok());
    }
    assert_eq!(wrong.len(), 7);
    for position in [0, 11, 22] {
        let found = (1..2048).find_map(|step| {
            let mut indices = right;
            indices[position] = (right[position] + step) % 2048;
            RecoveryKit::restore(&join(&indices)).ok()
        });
        wrong.push(found.expect("one in 256 adds up"));
    }

    for kit in &wrong {
        assert_ne!(kit.phrase().reveal(), owner.phrase().reveal());
        assert!(kit.find(log.state()).is_none());
        // Its keys are not the owner's, at any index tried, and sign nothing.
        for index in [0, 1] {
            let key = kit.recovery_key(index);
            assert_ne!(key.public_key(), owner.recovery_key(index).public_key());
            for next in [
                vec![dev(&rotation), kit.commitment(index + 1)],
                vec![dev(&rotation), owner.commitment(0)],
                vec![],
            ] {
                let error = LogError::NotCommitted(1);
                refused(&mut log, error, |log| sign(log, vec![], next, &key));
            }
        }
        assert_ne!(kit.eth_key().address(), owner.eth_key().address());
    }
    // The right words still open it.
    let again = RecoveryKit::restore(&words_of(&seed(7)).to_uppercase()).expect("valid");
    assert_eq!(again.find(log.state()).map(|k| k.index()), Some(0));
}
