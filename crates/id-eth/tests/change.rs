// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How an account's keys change in version 2, against the contracts' own
//! examples.

mod support;

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Commit, Contract, Key};
use id_eth::change::{is_signed_by_key, is_signed_by_wallet, Hold, LoginChange};
use id_eth::EthKey;
use support::{examples, Example, Signed, KEY_CHANGES, LOGIN_CHANGES};

fn counts(digest: &[u8; 32], by: &Key, signature: &[u8]) -> bool {
    match by {
        Key::Public(key) => is_signed_by_key(digest, key, signature),
        Key::Wallet(wallet) => is_signed_by_wallet(digest, wallet, signature),
    }
}

#[test]
fn every_example_has_the_digest_and_signatures_the_contract_checks() {
    // A login change's own key change is an example too, without a signature.
    for (text, count, signatures) in [(KEY_CHANGES, 16, 21), (LOGIN_CHANGES, 10, 9)] {
        let all = examples(text);
        assert_eq!(all.len(), count);
        assert_eq!(
            all.iter().map(|e| e.signatures.len()).sum::<usize>(),
            signatures
        );
        for example in &all {
            let digest = example.signed.digest(&example.account);
            assert_eq!(digest, example.digest, "{:?}", example.signed);
            for (by, signature, good) in &example.signatures {
                assert_eq!(counts(&digest, by, signature), *good, "{by:?}");
            }
        }
    }
}

/// The wallet's request, the last of the examples.
fn wallets_request(all: &[Example]) -> (&Example, &LoginChange) {
    let mut requests = all.iter().filter_map(|e| match &e.signed {
        Signed::Login(request) => Some((e, request)),
        _ => None,
    });
    requests.next_back().expect("the wallet's")
}

#[test]
fn a_hold_is_signed_by_the_login_and_a_computer() {
    let all = examples(LOGIN_CHANGES);
    let held = all.last().expect("the hold");
    let Signed::Hold(hold) = &held.signed else {
        panic!("not a hold");
    };
    let (by, signature, _) = &held.signatures[0];
    assert!(matches!(by, Key::Wallet(_)) && counts(&held.digest, by, signature));
    for other in [
        Hold {
            counter: hold.counter + 1,
            ..*hold
        },
        Hold {
            deadline: hold.deadline + 1,
            ..*hold
        },
    ] {
        assert!(!counts(&other.digest(&held.account), by, signature));
    }
}

#[test]
fn every_part_of_a_request_is_signed() {
    let all = examples(LOGIN_CHANGES);
    let (last, request) = wallets_request(&all);
    assert!(!request.removed.is_empty());
    let changes: [&dyn Fn(&mut LoginChange); 12] = [
        &|r| r.counter += 1,
        &|r| r.deadline += 1,
        &|r| r.at_once = !r.at_once,
        &|r| r.removed.clear(),
        &|r| r.removed[0][0] ^= 1,
        &|r| r.added = None,
        &|r| r.change.position += 1,
        &|r| r.change.head[0] ^= 1,
        &|r| r.change.signers_after.clear(),
        &|r| r.change.next_after.swap(0, 1),
        &|r| r.change.next_after[1] = Commit::Recovery([1; 32]),
        &|r| r.change.new_implementation = Some([1; 20]),
    ];
    let mut digests = vec![last.digest];
    for change in changes {
        let mut other = request.clone();
        change(&mut other);
        digests.push(other.digest(&last.account));
    }
    for account in [
        Contract {
            chain_id: last.account.chain_id + 1,
            ..last.account
        },
        Contract {
            address: [1; 20],
            ..last.account
        },
    ] {
        digests.push(request.digest(&account));
    }
    let count = digests.len();
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(digests.len(), count);
}

#[test]
fn only_the_form_the_contract_takes_counts() {
    let all = examples(LOGIN_CHANGES);
    let (last, request) = wallets_request(&all);
    let wallet = EthKey::from_seed(&[7; 32]);
    let signature = wallet.sign_login_change(request, &last.account);
    let by_wallet = |s: &[u8]| is_signed_by_wallet(&last.digest, &wallet.address(), s);
    assert!(by_wallet(&signature));
    let mut early = signature.clone();
    early[64] -= 27;
    assert!(!by_wallet(&early));
    assert!(!by_wallet(&signature[..64]));
    assert!(!by_wallet(&[]));

    let (by, signature, _) = &all[1].signatures[0];
    let Key::Public(key) = by else {
        panic!("not a computer's or a login's key");
    };
    let digest = &all[1].digest;
    assert!(is_signed_by_key(digest, key, signature));
    assert!(!is_signed_by_key(&all[0].digest, key, signature));
    assert!(!is_signed_by_key(digest, key, &signature[..63]));
    assert!(!is_signed_by_key(digest, key, &[0; 64]));
    let mut off = key.clone();
    off.bytes[64] ^= 1;
    assert!(!is_signed_by_key(digest, &off, signature));
    let other = PublicKey {
        alg: KeyAlg::Ed25519,
        ..key.clone()
    };
    assert!(!is_signed_by_key(digest, &other, signature));
}
