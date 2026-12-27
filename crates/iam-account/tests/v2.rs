// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An account in version 2 of the format, as a computer holds it.
#![cfg(feature = "format-v2")]

use iam_account::v2::{Joining, KeyLog, SignIn, Signs, StepError};
use id_core::{KeyAlg, PublicKey};
use id_eth::admission::{Admission, Commit, Contract, GenesisRecord, Key, Kind};
use id_eth::change::{is_signed_by_key, LoginChange, DOMAIN_NAME, DOMAIN_VERSION};
use id_eth::log::{Account, ChainView, Entry, LogError, Proof, Request, Seen};
use id_eth::{keccak256, EthKey};
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};

const ADMISSIONS: Contract = Contract {
    chain_id: 4242,
    address: [9; 20],
};

/// A key made from a seed, which signs typed data.
struct Seeded(SigningKey);

impl Seeded {
    fn new(seed: u8) -> Self {
        Seeded(SigningKey::from_slice(&[seed; 32]).expect("a key"))
    }

    fn id(&self) -> [u8; 32] {
        Key::Public(self.public_key()).id()
    }

    /// Its encryption key: 0x02, then a P-256 point.
    fn encryption(&self) -> Vec<u8> {
        let point = Seeded::new(self.0.to_bytes()[0] ^ 0x80).public_key().bytes;
        [&[0x02][..], &point].concat()
    }
}

impl Signs for Seeded {
    fn public_key(&self) -> PublicKey {
        let point = self.0.verifying_key().to_encoded_point(false);
        PublicKey::new(KeyAlg::P256, point.as_bytes().to_vec()).expect("a P-256 key")
    }

    fn sign_typed(&self, separator: &[u8; 32], hash: &[u8; 32]) -> Result<Vec<u8>, id_core::Error> {
        let digest = keccak256(&[b"\x19\x01", separator, hash]);
        let signature: Signature = self.0.sign_prehash(&digest).expect("a signature");
        Ok(signature
            .normalize_s()
            .unwrap_or(signature)
            .to_bytes()
            .to_vec())
    }
}

fn device(computer: &Seeded, rotation: &Seeded) -> Commit {
    Commit::Device {
        fingerprint: rotation.id(),
        device: computer.id(),
    }
}

/// An account that the computer `1` opened, with its rotation key `101`
/// and the login `login`.
fn opened(login: Commit, contract: Contract, at_wallet: bool) -> KeyLog {
    let first = Seeded::new(1);
    let record = GenesisRecord {
        kind: Kind::Person,
        signer: Key::Public(first.public_key()),
        next: vec![device(&first, &Seeded::new(101)), login],
        nonce: [3; 16],
    };
    let account = Account {
        contract,
        at_wallet,
        admissions: ADMISSIONS,
    };
    KeyLog::open(record, account, (&first, first.encryption())).expect("opened")
}

fn wallets(wallet: &EthKey) -> KeyLog {
    let contract = Contract {
        chain_id: 4242,
        address: wallet.address(),
    };
    opened(
        Commit::Login(Key::Wallet(wallet.address()).id()),
        contract,
        true,
    )
}

fn admission(
    log: &KeyLog,
    wallet: &EthKey,
    computer: &Seeded,
    key: Vec<u8>,
) -> (Admission, Vec<u8>) {
    let admission = Admission {
        account: wallet.address(),
        wallet: wallet.address(),
        genesis: log.read(&()).expect("read").replayed.state.keys.genesis(),
        device_key: computer.public_key(),
        encryption_key: key,
        sequence: 0,
        deadline: 1 << 40,
    };
    let signature = wallet.sign_admission(&admission, &ADMISSIONS);
    (admission, signature)
}

fn joining(computer: &Seeded, rotation: u8) -> Joining<'_> {
    Joining {
        device: computer,
        encryption_key: computer.encryption(),
        rotation: Seeded::new(rotation).id(),
        at: 1_000,
    }
}

/// The trust of each computer, by ID.
fn trust(log: &KeyLog, chain: &ChainView) -> Vec<([u8; 32], bool)> {
    let view = log.read(chain).expect("read");
    view.computers.iter().map(|c| (c.id, c.trusted)).collect()
}

/// The chain as it holds every entry of `log`.
fn took_all(log: &KeyLog) -> ChainView {
    let contract = &log.account().contract;
    let genesis = log.read(&()).expect("read").replayed.state.keys.genesis();
    let mut chain = ChainView {
        head: (0, genesis),
        ..ChainView::default()
    };
    for entry in log.entries() {
        chain.head = (entry.body.position, entry.body.head(contract));
        let seen = Seen {
            carried_out: true,
            ..Seen::default()
        };
        chain.seen.insert(chain.head.1, seen);
    }
    chain
}

#[test]
fn a_computer_the_wallet_admits_joins_and_is_trusted_once_the_chain_says() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let view = log.read(&()).expect("read");
    assert_eq!(view.sign_in, Some(SignIn::Wallet(wallet.address())));
    assert_eq!(view.sign_in_after, None);
    let (one, two) = (Seeded::new(1), Seeded::new(2));
    assert_eq!(trust(&log, &took_all(&log)), [(one.id(), true)]);

    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log
        .join(admitted.clone(), &joining(&two, 102))
        .expect("an entry");
    // A computer in the account approves, but it is the chain's word that
    // counts.
    // Not by itself, nor by a key that is no computer's.
    for by in [&two, &Seeded::new(9)] {
        let refused = log.approve(entry.clone(), by);
        assert!(matches!(refused, Err(StepError::Log(_))), "{refused:?}");
    }
    let entry = log.approve(entry, &one).expect("approved");
    log.push(entry).expect("taken");
    let mut expected = vec![(one.id(), true), (two.id(), false)];
    expected.sort_unstable();
    let offline = log.read(&()).expect("read");
    let offline: Vec<_> = offline
        .computers
        .iter()
        .map(|c| (c.id, c.trusted))
        .collect();
    assert_eq!(offline, expected);
    let on_chain = trust(&log, &took_all(&log));
    assert!(on_chain.iter().all(|(_, trusted)| *trusted));

    // Not for another encryption key, nor for a computer already in.
    let other = admission(&log, &wallet, &two, one.encryption());
    let refused = log.join(other, &joining(&two, 102));
    assert_eq!(refused, Err(StepError::NotThisAdmission));
    let again = log.join(admitted, &joining(&two, 103));
    assert_eq!(again, Err(StepError::NotInAccount));
}

#[test]
fn a_computer_signs_out_by_its_rotation_key() {
    let wallet = EthKey::from_seed(&[7; 32]);
    let mut log = wallets(&wallet);
    let two = Seeded::new(2);
    let admitted = admission(&log, &wallet, &two, two.encryption());
    let entry = log.join(admitted, &joining(&two, 102)).expect("an entry");
    log.push(entry).expect("taken");
    let wrong = log.sign_out(&two.id(), &Seeded::new(103), 2_000);
    assert!(matches!(wrong, Err(StepError::Log(LogError::Entry(1, _)))));
    let entry = log
        .sign_out(&two.id(), &Seeded::new(102), 2_000)
        .expect("an entry");
    log.push(entry).expect("taken");
    let left = trust(&log, &took_all(&log));
    assert_eq!(left, [(Seeded::new(1).id(), true)]);
    let gone = log.sign_out(&two.id(), &Seeded::new(102), 3_000);
    assert_eq!(gone, Err(StepError::NotInAccount));
}

/// The email login, `50`, asks to add the computer `2`, and the computer
/// `1` objects.
#[test]
fn a_computer_objects_to_what_the_login_asks_for() {
    let login = Seeded::new(50);
    let contract = Contract {
        chain_id: 4242,
        address: [6; 20],
    };
    let log = opened(Commit::Login(login.id()), contract, false);
    assert_eq!(
        log.read(&()).expect("read").sign_in,
        Some(SignIn::Login(login.id()))
    );
    let two = Seeded::new(2);
    let state = log.read(&()).expect("read").replayed.state;
    let (position, prev) = state.keys.head();
    let mut next = state.keys.next().to_vec();
    next.retain(|c| !matches!(c, Commit::Login(_)));
    next.extend([
        Commit::Login(Seeded::new(51).id()),
        device(&two, &Seeded::new(102)),
    ]);
    let body = id_eth::log::Body {
        position: position + 1,
        prev,
        at: 1_000,
        signers: [state.keys.signers(), &[Key::Public(two.public_key())]].concat(),
        next,
        encryption: vec![(two.id(), two.encryption())],
        new_implementation: None,
    };
    let mut request = Request {
        counter: 0,
        deadline: 1 << 40,
        at_once: false,
        removed: Vec::new(),
        added: Some(two.id()),
        login: Key::Public(login.public_key()),
        signature: Vec::new(),
        approval: None,
    };
    let asked: LoginChange = request.asks(&body.change(&contract));
    let separator = contract.separator(DOMAIN_NAME, DOMAIN_VERSION);
    request.signature = login
        .sign_typed(&separator, &asked.struct_hash())
        .expect("signed");
    let entry = Entry {
        body,
        proof: Proof::Request(request),
    };
    let mut taken = log.clone();
    taken.push(entry.clone()).expect("taken");
    // Until the chain carried it out, the person signs in as before.
    let view = taken.read(&()).expect("read");
    assert_eq!(view.sign_in, Some(SignIn::Login(login.id())));
    let next = Seeded::new(51).id();
    assert_eq!(view.sign_in_after, Some(Some(SignIn::Login(next))));
    // It waits, so there is nothing to approve, but a computer may object.
    let one = Seeded::new(1);
    assert_eq!(
        log.approve(entry.clone(), &one),
        Err(StepError::NothingToApprove)
    );
    let (objection, signature) = log.object(&entry, &one).expect("objected");
    assert_eq!(objection.counter, 0);
    let digest = objection.digest(&contract);
    assert!(is_signed_by_key(&digest, &one.public_key(), &signature));
}
