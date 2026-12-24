// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How an account's keys change in version 2, against the contracts' own
//! examples.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Commit, Contract, Key};
use id_eth::change::{is_signed_by_key, is_signed_by_wallet, KeyChange, LoginChange, Objection};
use id_eth::EthKey;

const KEY_CHANGES: &str = include_str!("vectors/key-changes.txt");
const LOGIN_CHANGES: &str = include_str!("vectors/login-changes.txt");

fn bytes(hex: &str) -> Vec<u8> {
    let pairs = hex.as_bytes().chunks(2);
    let byte = |pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok();
    pairs.map(byte).collect::<Option<_>>().expect("hex")
}

fn fixed<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().expect("length")
}

fn number(text: &str) -> u64 {
    text.parse().expect("number")
}

fn some<const N: usize>(hex: &str) -> Option<[u8; N]> {
    Some(fixed(hex)).filter(|bytes| *bytes != [0; N])
}

fn p256(hex: &str) -> PublicKey {
    PublicKey::new(KeyAlg::P256, bytes(hex)).expect("a P-256 key")
}

#[derive(Clone, Debug)]
enum Signed {
    Change(KeyChange),
    Login(LoginChange),
    Objection(Objection),
}

impl Signed {
    fn digest(&self, account: &Contract) -> [u8; 32] {
        match self {
            Signed::Change(change) => change.digest(account),
            Signed::Login(request) => request.digest(account),
            Signed::Objection(objection) => objection.digest(account),
        }
    }
}

/// One thing that is signed, its digest, and each signature: who by, the
/// bytes, and whether it counts.
#[derive(Clone, Debug)]
struct Example {
    account: Contract,
    signed: Signed,
    digest: [u8; 32],
    signatures: Vec<(Key, Vec<u8>, bool)>,
}

fn examples(text: &str) -> Vec<Example> {
    let mut all: Vec<Example> = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let l: Vec<&str> = line.split(' ').collect();
        let account = || Contract {
            chain_id: number(l[1]),
            address: fixed(l[2]),
        };
        let new = match l[0] {
            "key-change" => Some((
                account(),
                Signed::Change(KeyChange {
                    position: number(l[3]),
                    head: fixed(l[4]),
                    signers_after: Vec::new(),
                    next_after: Vec::new(),
                    new_implementation: some(l[5]),
                }),
                l[6],
            )),
            "objection" => Some((
                account(),
                Signed::Objection(Objection {
                    counter: number(l[3]),
                    change_digest: fixed(l[4]),
                }),
                l[5],
            )),
            "login-change" => {
                let before = all.last().expect("a key change").clone();
                let Signed::Change(change) = before.signed else {
                    panic!("no key change before");
                };
                let removed = l[5].split(',').filter(|id| *id != "-");
                let request = LoginChange {
                    counter: number(l[1]),
                    deadline: number(l[2]),
                    at_once: l[3] == "true",
                    removed: removed.map(fixed).collect(),
                    added: some(l[4]),
                    change,
                };
                Some((before.account, Signed::Login(request), l[6]))
            }
            _ => None,
        };
        if let Some((account, signed, digest)) = new {
            all.push(Example {
                account,
                signed,
                digest: fixed(digest),
                signatures: Vec::new(),
            });
            continue;
        }
        let last = all.last_mut().expect("something signed");
        match (l[0], &mut last.signed) {
            ("signer", Signed::Change(change)) => change.signers_after.push(match l[1] {
                "2" => Key::Public(p256(l[2])),
                "3" => Key::Wallet(fixed(l[2])),
                other => panic!("scheme {other}"),
            }),
            ("commit", Signed::Change(change)) => change.next_after.push(match l[1] {
                "1" => Commit::Device {
                    fingerprint: fixed(l[2]),
                    device: fixed(l[3]),
                },
                "2" => Commit::Recovery(fixed(l[2])),
                "3" => Commit::Login(fixed(l[2])),
                other => panic!("role {other}"),
            }),
            (kind @ ("signature" | "bad-signature"), _) => {
                let by = Key::Public(p256(l[1]));
                let good = kind == "signature";
                last.signatures.push((by, bytes(l[2]), good));
            }
            ("wallet-signature", _) => {
                let by = Key::Wallet(fixed(l[1]));
                last.signatures.push((by, bytes(l[2]), true));
            }
            other => panic!("{other:?}"),
        }
    }
    all
}

fn counts(digest: &[u8; 32], by: &Key, signature: &[u8]) -> bool {
    match by {
        Key::Public(key) => is_signed_by_key(digest, key, signature),
        Key::Wallet(wallet) => is_signed_by_wallet(digest, wallet, signature),
    }
}

#[test]
fn every_example_has_the_digest_and_signatures_the_contract_checks() {
    // A login change's own key change is an example too, without a signature.
    for (text, count, signatures) in [(KEY_CHANGES, 14, 19), (LOGIN_CHANGES, 9, 7)] {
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

#[test]
fn every_part_of_a_request_is_signed() {
    let all = examples(LOGIN_CHANGES);
    let last = all.last().expect("the wallet's");
    let Signed::Login(request) = &last.signed else {
        panic!("not a request");
    };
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
    let last = all.last().expect("the wallet's");
    let Signed::Login(request) = &last.signed else {
        panic!("not a request");
    };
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
