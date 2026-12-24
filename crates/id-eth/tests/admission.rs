// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Version 2 of what a wallet signs, against the contracts' own examples.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::EthKey;

const EXAMPLES: &str = include_str!("vectors/admissions.txt");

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

fn key(scheme: u64, bytes: Vec<u8>) -> Key {
    let alg = match scheme {
        1 => KeyAlg::Ed25519,
        2 => KeyAlg::P256,
        3 => return Key::Wallet(bytes.try_into().expect("an address")),
        _ => panic!("scheme {scheme}"),
    };
    Key::Public(PublicKey { alg, bytes })
}

struct Example {
    admission: Admission,
    contract: Contract,
    key_id: [u8; 32],
    digest: [u8; 32],
    signature: Vec<u8>,
}

fn lines(kind: &str) -> Vec<Vec<&'static str>> {
    let lines = EXAMPLES.lines().map(|l| l.split(' ').collect::<Vec<_>>());
    lines.filter(|l| l[0] == kind).collect()
}

fn admissions() -> Vec<Example> {
    let read = |l: Vec<&str>| {
        let device = bytes(l[6]);
        let Key::Public(device_key) = key(device[0].into(), device[1..].to_vec()) else {
            panic!("a wallet's key");
        };
        Example {
            contract: Contract {
                chain_id: number(l[1]),
                address: fixed(l[2]),
            },
            admission: Admission {
                account: fixed(l[3]),
                wallet: fixed(l[4]),
                genesis: fixed(l[5]),
                device_key,
                encryption_key: bytes(l[7]),
                sequence: number(l[8]),
                deadline: number(l[9]),
            },
            key_id: fixed(l[10]),
            digest: fixed(l[11]),
            signature: bytes(l[12]),
        }
    };
    lines("admission").into_iter().map(read).collect()
}

#[test]
fn the_wallet_signs_what_the_contract_checks() {
    let all = admissions();
    assert_eq!(all.len(), 4);
    for example in all {
        let Example {
            admission,
            contract,
            ..
        } = &example;
        assert_eq!(admission.digest(contract), example.digest);
        assert!(admission.is_signed(contract, &example.signature));
        let device = Key::Public(admission.device_key.clone());
        assert_eq!(device.id(), example.key_id);
    }
}

#[test]
fn a_signature_counts_for_one_admission_only() {
    let example = &admissions()[2];
    let (good, contract) = (&example.admission, &example.contract);
    let mut changed = vec![good.clone(); 7];
    changed[0].account[0] ^= 1;
    changed[1].wallet[0] ^= 1;
    changed[2].genesis[0] ^= 1;
    changed[3].device_key.bytes[1] ^= 1;
    changed[4].encryption_key[1] ^= 1;
    changed[5].sequence += 1;
    changed[6].deadline += 1;
    for other in &changed {
        assert!(!other.is_signed(contract, &example.signature), "{other:?}");
    }
    for change in [
        |c: &mut Contract| c.chain_id += 1,
        |c: &mut Contract| {
            c.address[0] ^= 1;
        },
    ] {
        let mut other = *contract;
        change(&mut other);
        assert!(!good.is_signed(&other, &example.signature));
    }
}

/// What the contract refuses is refused here too, so an app does not wait
/// for a transaction that cannot land.
#[test]
fn only_the_form_the_contract_takes_counts() {
    let example = &admissions()[0];
    let (admission, contract) = (&example.admission, &example.contract);
    let wallet = EthKey::from_seed(&[7; 32]);
    let own = Admission {
        account: wallet.address(),
        wallet: wallet.address(),
        ..admission.clone()
    };
    let signature = wallet.sign_admission(&own, contract);
    assert!(own.is_signed(contract, &signature));
    assert!(!admission.is_signed(contract, &signature));

    let mut early = signature.clone();
    early[64] -= 27;
    assert!(!own.is_signed(contract, &early));
    assert!(!own.is_signed(contract, &signature[..64]));
    assert!(!own.is_signed(contract, &[]));
    // The same text as a personal message is another signature.
    let message = wallet.sign_message(&own.digest(contract));
    assert!(!own.is_signed(contract, &message));
}

#[test]
fn an_accounts_identity_is_its_first_record() {
    let mut records = Vec::new();
    for line in EXAMPLES.lines().filter(|l| !l.starts_with('#')) {
        let l: Vec<&str> = line.split(' ').collect();
        match l[0] {
            "record" => {
                let owner = fixed(l[2]);
                let kind = match l[1] {
                    "1" => Kind::Person,
                    "2" => Kind::Agent(owner),
                    "3" => Kind::App(owner),
                    other => panic!("kind {other}"),
                };
                let record = GenesisRecord {
                    kind,
                    signer: key(number(l[3]), bytes(l[4])),
                    next: Vec::new(),
                    nonce: fixed(l[5]),
                };
                records.push((record, fixed::<32>(l[6])));
            }
            "commit" => {
                let fingerprint = fixed(l[2]);
                let commit = match l[1] {
                    "1" => Commit::Device {
                        fingerprint,
                        device: fixed(l[3]),
                    },
                    "2" => Commit::Recovery(fingerprint),
                    "3" => Commit::Login(fingerprint),
                    other => panic!("role {other}"),
                };
                records.last_mut().expect("a record").0.next.push(commit);
            }
            _ => {}
        }
    }
    assert_eq!(records.len(), 5);
    for (record, genesis) in &records {
        assert_eq!(record.genesis(), *genesis, "{record:?}");
    }
    // The admissions name two of them, and the wallet that signed three of
    // them is the login of the last.
    let all = admissions();
    let named = |i: usize| records[i].1;
    let names: Vec<_> = all.iter().map(|a| a.admission.genesis).collect();
    assert_eq!(names, [named(4), named(4), named(4), named(0)]);
    let login = Commit::Login(Key::Wallet(all[0].admission.wallet).id());
    assert!(records[4].0.next.contains(&login));
}
