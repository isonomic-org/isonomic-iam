// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Version 2 of what a wallet signs, against the contracts' own examples.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind, Move, RecordError};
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

#[test]
fn an_admission_the_contract_cannot_take_does_not_count() {
    let example = &admissions()[2];
    let wallet = EthKey::from_seed(&[7; 32]);
    let good = Admission {
        account: wallet.address(),
        wallet: wallet.address(),
        ..example.admission.clone()
    };
    let counts = |change: &dyn Fn(&mut Admission)| {
        let mut other = good.clone();
        change(&mut other);
        let signature = wallet.sign_admission(&other, &example.contract);
        other.is_signed(&example.contract, &signature)
    };
    assert!(counts(&|_| ()));
    assert!(counts(&|a| a.encryption_key = vec![1; 2048]));
    assert!(!counts(&|a| a.encryption_key = vec![1; 2049]));
    assert!(!counts(&|a| a.encryption_key.clear()));
    // Somebody else's account.
    assert!(!counts(&|a| a.account = [5; 20]));
    assert!(!counts(&|a| a.genesis = [0; 32]));
    assert!(!counts(&|a| a.device_key.bytes[64] ^= 1));
    assert!(!counts(&|a| a.device_key.bytes.truncate(64)));
    assert!(!counts(&|a| a.device_key.alg = KeyAlg::Ed25519));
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

/// Each example record with its genesis.
fn records() -> Vec<(GenesisRecord, [u8; 32])> {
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
    records
}

#[test]
fn an_accounts_identity_is_its_first_record() {
    let records = records();
    assert_eq!(records.len(), 5);
    for (record, genesis) in &records {
        assert_eq!(record.genesis(None), Ok(*genesis), "{record:?}");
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

/// The contracts' move, and the move it was signed for.
fn the_move() -> (Contract, Move, [u8; 32], Vec<u8>) {
    let l = lines("move").pop().expect("a move");
    let contract = Contract {
        chain_id: number(l[1]),
        address: fixed(l[2]),
    };
    let to = Move {
        account: fixed(l[3]),
        wallet: fixed(l[4]),
        genesis: fixed(l[5]),
        new_genesis: fixed(l[6]),
        sequence: number(l[7]),
        deadline: number(l[8]),
    };
    (contract, to, fixed(l[9]), bytes(l[10]))
}

#[test]
fn a_move_is_signed_by_the_wallet_and_names_a_new_record() {
    let (contract, to, digest, signature) = the_move();
    assert_eq!(to.digest(&contract), digest);
    assert!(to.is_signed(&contract, &signature));
    let records = records();
    assert_eq!((to.genesis, to.new_genesis), (records[4].1, records[3].1));
    let mut changed = vec![to; 6];
    changed[0].account[0] ^= 1;
    changed[1].wallet[0] ^= 1;
    changed[2].genesis[0] ^= 1;
    changed[3].new_genesis[0] ^= 1;
    changed[4].sequence += 1;
    changed[5].deadline += 1;
    for other in &changed {
        assert!(!other.is_signed(&contract, &signature), "{other:?}");
    }
    let unchanged = Move {
        new_genesis: to.genesis,
        ..to
    };
    let zero = Move {
        new_genesis: [0; 32],
        ..to
    };
    let wallet = EthKey::from_seed(&[7; 32]);
    let own = |other: Move| Move {
        wallet: wallet.address(),
        account: wallet.address(),
        ..other
    };
    let elsewhere = Move {
        account: [1; 20],
        ..own(to)
    };
    let cases = [
        (own(to), true),
        (own(unchanged), false),
        (own(zero), false),
        (elsewhere, false),
    ];
    for (by_wallet, good) in cases {
        let signature = wallet.sign_move(&by_wallet, &contract);
        assert_eq!(by_wallet.is_signed(&contract, &signature), good);
    }
}

/// A wallet that signed for such a record could never have an account.
#[test]
fn a_record_no_account_can_start_from_has_no_identity() {
    let (good, _) = records().swap_remove(4);
    let id = |change: &dyn Fn(&mut GenesisRecord)| {
        let mut other = good.clone();
        change(&mut other);
        other.genesis(None).err()
    };
    let signer = good.signer.id();
    let device = |f, device| Commit::Device {
        fingerprint: [f; 32],
        device,
    };
    let Key::Public(public) = good.signer.clone() else {
        panic!("a public key");
    };
    let off = |change: &dyn Fn(&mut PublicKey)| {
        let mut key = public.clone();
        change(&mut key);
        Key::Public(key)
    };
    assert_eq!(id(&|_| ()), None);

    let why = Some(RecordError::BadSigner);
    assert_eq!(id(&|r| r.signer = off(&|k| k.bytes[64] ^= 1)), why);
    assert_eq!(id(&|r| r.signer = off(&|k| k.bytes.truncate(33))), why);
    let ed = PublicKey {
        alg: KeyAlg::Ed25519,
        bytes: vec![1; 32],
    };
    assert_eq!(id(&|r| r.signer = Key::Public(ed.clone())), why);
    assert_eq!(id(&|r| r.signer = Key::Wallet([0; 20])), why);

    let why = Some(RecordError::NoOwner);
    assert_eq!(id(&|r| r.kind = Kind::Agent([0; 20])), why);
    assert_eq!(id(&|r| r.kind = Kind::App([0; 20])), why);
    assert_eq!(id(&|r| r.kind = Kind::App([1; 20])), None);

    let why = Some(RecordError::BadCommits);
    let recovery = |n| (1..=n).map(|i| Commit::Recovery([i; 32])).collect();
    assert_eq!(id(&|r| r.next = recovery(16)), None);
    assert_eq!(id(&|r| r.next = recovery(17)), why);
    assert_eq!(id(&|r| r.next = vec![Commit::Login([0; 32])]), why);
    assert_eq!(id(&|r| r.next = vec![device(1, [0; 32])]), why);

    let why = Some(RecordError::SignerCommitted);
    assert_eq!(id(&|r| r.next = vec![Commit::Recovery(signer)]), why);

    let why = Some(RecordError::DeviceTwice);
    let twice = vec![device(1, signer), device(2, signer)];
    assert_eq!(id(&|r| r.next = twice.clone()), why);
    let why = Some(RecordError::OtherDevice);
    assert_eq!(id(&|r| r.next = vec![device(1, [9; 32])]), why);

    let why = Some(RecordError::BadLogin);
    let login = |f| Commit::Login([f; 32]);
    assert_eq!(id(&|r| r.next = vec![login(1), login(2)]), why);
    assert_eq!(id(&|r| r.next = vec![login(1), login(1)]), why);
    let mixed = [Commit::Recovery([1; 32]), device(1, signer)];
    for other in mixed {
        assert_eq!(id(&|r| r.next = vec![login(1), other]), why);
        assert_eq!(id(&|r| r.next = vec![other, login(1)]), why);
    }
}

/// An account at a wallet's address has that wallet as a key already.
#[test]
fn a_wallets_own_key_is_not_the_signer_of_its_account() {
    let (mut record, _) = records().swap_remove(1);
    let Key::Wallet(wallet) = record.signer else {
        panic!("a wallet");
    };
    assert!(record.genesis(None).is_ok());
    let refused = record.genesis(Some(&wallet));
    assert_eq!(refused, Err(RecordError::BadSigner));

    // It may be named as a computer there, and nowhere else.
    let (person, _) = records().swap_remove(3);
    record = person;
    record.next = vec![Commit::Device {
        fingerprint: [1; 32],
        device: Key::Wallet(wallet).id(),
    }];
    assert!(record.genesis(Some(&wallet)).is_ok());
    assert_eq!(record.genesis(None), Err(RecordError::OtherDevice));
}
