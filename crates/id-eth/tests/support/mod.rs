// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads the contracts' examples of how an account's keys change.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Commit, Contract, Key};
use id_eth::change::{Hold, KeyChange, LoginChange, Objection};

mod hex;

use hex::bytes;
pub use hex::fixed;

pub const KEY_CHANGES: &str = include_str!("../vectors/key-changes.txt");
pub const LOGIN_CHANGES: &str = include_str!("../vectors/login-changes.txt");

fn number(text: &str) -> u64 {
    text.parse().expect("number")
}

fn some<const N: usize>(hex: &str) -> Option<[u8; N]> {
    Some(fixed(hex)).filter(|bytes| *bytes != [0; N])
}

pub fn p256(hex: &str) -> PublicKey {
    PublicKey::new(KeyAlg::P256, bytes(hex)).expect("a P-256 key")
}

#[derive(Clone, Debug)]
pub enum Signed {
    Change(KeyChange),
    Login(LoginChange),
    Objection(Objection),
    Hold(Hold),
}

impl Signed {
    pub fn digest(&self, account: &Contract) -> [u8; 32] {
        match self {
            Signed::Change(change) => change.digest(account),
            Signed::Login(request) => request.digest(account),
            Signed::Objection(objection) => objection.digest(account),
            Signed::Hold(hold) => hold.digest(account),
        }
    }
}

/// One thing that is signed, its digest, and each signature: who by, the
/// bytes, and whether it counts.
#[derive(Clone, Debug)]
pub struct Example {
    pub account: Contract,
    pub signed: Signed,
    pub digest: [u8; 32],
    pub signatures: Vec<(Key, Vec<u8>, bool)>,
}

pub fn examples(text: &str) -> Vec<Example> {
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
            "hold" => Some((
                account(),
                Signed::Hold(Hold {
                    counter: number(l[3]),
                    deadline: number(l[4]),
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
            ("commit", Signed::Change(change)) => change.next_after.push(commit(&l)),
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

pub fn commit(l: &[&str]) -> Commit {
    let fingerprint = fixed(l[2]);
    match l[1] {
        "1" => Commit::Device {
            fingerprint,
            device: fixed(l[3]),
        },
        "2" => Commit::Recovery(fingerprint),
        "3" => Commit::Login(fingerprint),
        other => panic!("role {other}"),
    }
}
