// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The stored form of every kind of key log entry, of an owner's consent
//! and of a new computer's notice, pinned byte for byte in
//! `vectors/records.txt`.
//!
//! The records are made from fixed seeds with Ed25519 keys, so making them
//! again gives the same bytes. A renamed field, a reordered field or
//! another encoding fails here even where the new bytes would still read
//! back. `ISONOMIC_WRITE_ACCOUNT_VECTORS=1` writes the file; a change to a
//! line already in it is a change of format.

use iam_account::notice::{self, Notice, SignedNotice};
use iam_account::{Account, AdmissionContract, JoinWay, JoiningKeys, WalletJoin};
use id_core::log::{self, BindingCheck, Commitment, Entry, Genesis, Kind, Log, Op};
use id_core::transfer::{self, Consent, SignedConsent};
use id_core::{from_cbor, to_cbor, PrincipalId, Signed, Signer};
use id_eth::{EthBinding, EthKey, SCHEME};
use id_keys::{MemoryKeyStore, StoredKey};
use std::fmt::Write as _;
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

type Next = Vec<Commitment>;

/// The Ed25519 key whose seed is `n`, 32 times.
fn key(n: u8) -> StoredKey {
    let store = Arc::new(MemoryKeyStore::new());
    let handle = store.insert_ed25519_seed("key", &[n; 32]).expect("seed");
    StoredKey::open(store, handle).expect("key")
}

/// The commitments of device rotation key `n` and of the kit.
fn next(n: u8) -> Next {
    vec![
        Commitment::device(&key(n).public_key()),
        Commitment::recovery(&key(99).public_key()),
    ]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// A log written entry by entry, so that nothing in it is random. What
/// `Log::create` would draw for the first entry's nonce is fixed here.
struct Writer {
    entries: Vec<Signed>,
}

impl Writer {
    fn start(kind: Kind, owner: Option<&PrincipalId>, signer: &StoredKey, op: Op, n: Next) -> Self {
        let genesis = Genesis {
            kind,
            controller: owner.cloned(),
            nonce: [3; 16],
        };
        let mut w = Writer { entries: vec![] };
        w.push(Some(genesis), vec![op], n, signer);
        w
    }

    fn push(&mut self, genesis: Option<Genesis>, ops: Vec<Op>, next: Next, signer: &StoredKey) {
        let seq = self.entries.len() as u64;
        let entry = Entry {
            version: log::VERSION,
            seq,
            prev: self.entries.last().map(|e| e.id(log::DOMAIN)),
            genesis,
            ops,
            next,
            at: 100 + 10 * seq,
            vouch: None,
        };
        let payload = to_cbor(&entry).expect("encode");
        let signed = Signed::seal(log::DOMAIN, payload, signer).expect("seal");
        self.entries.push(signed);
    }

    /// The log, once the rules have accepted every entry of it.
    fn log(&self) -> Log {
        Log::open(self.entries.clone(), CHECKS).expect("the log verifies")
    }
}

/// A person whose log holds every change a person's log can: a key added
/// with and without an encryption key, a key removed, a wallet bound and
/// unbound.
fn person() -> Log {
    let first = Op::AddKey {
        key: key(1).public_key(),
        enc: Some(vec![7; 32].into()),
    };
    let mut w = Writer::start(Kind::Person, None, &key(1), first, next(11));
    let wallet = EthKey::from_seed(&[9; 32]).bind(w.log().id());
    let steps = [
        Op::add(key(2).public_key()),
        Op::Bind(wallet),
        Op::Unbind(SCHEME.to_string()),
        Op::RemoveKey(key(1).public_key()),
    ];
    for (n, op) in (11u8..).zip(steps) {
        w.push(None, vec![op], next(n + 1), &key(n));
    }
    w.log()
}

/// A person whose owner wallet let a second computer in.
fn wallet_joined() -> Log {
    let first = Op::add(key(61).public_key());
    let mut w = Writer::start(Kind::Person, None, &key(61), first, next(62));
    let wallet = EthKey::from_seed(&[9; 32]);
    let owner = wallet.bind_owner(w.log().id());
    w.push(None, vec![Op::Bind(owner)], next(63), &key(62));
    let mut log = w.log();
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("wallet account");
    let contract = AdmissionContract {
        chain_id: 8453,
        address: [0xad; 20],
    };
    let join = WalletJoin {
        account: wallet.address(),
        wallet: wallet.address(),
        genesis: log.id().genesis().expect("an id"),
        device_key: key(64).public_key(),
        encryption_key: [&[2, 4][..], &[66; 64]].concat(),
        sequence: 0,
        deadline: 900,
        contract,
    };
    let keys = JoiningKeys {
        device: &key(64),
        rotation: key(65).public_key().fingerprint(),
    };
    let sig = wallet.sign_join(&join);
    account
        .join_by_wallet(&mut log, &join, &sig, &contract, 120, &keys)
        .expect("join");
    log
}

/// An app that moves from one owner to another.
fn app(from: &PrincipalId, to: &PrincipalId) -> Log {
    let next = vec![Commitment::device(&key(32).public_key())];
    let first = Op::add(key(31).public_key());
    let mut w = Writer::start(Kind::App, Some(from), &key(31), first, next);
    w.push(None, vec![Op::SetController(to.clone())], vec![], &key(32));
    w.log()
}

/// Every record, by the name it has in the file, in the file's order.
fn records() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut put = |name: String, bytes: Vec<u8>| out.push((name, bytes));

    let person = person();
    let first = Op::add(key(41).public_key());
    let other = Writer::start(Kind::Person, None, &key(41), first, vec![]).log();
    let app = app(person.id(), other.id());
    let first = Op::add(key(51).public_key());
    let agent = Writer::start(Kind::Agent, Some(app.id()), &key(51), first, vec![]).log();
    for (name, log) in [
        ("person", &person),
        ("other", &other),
        ("app", &app),
        ("agent", &agent),
    ] {
        for (n, entry) in log.entries().iter().enumerate() {
            put(format!("log.{name}.{n}"), entry.to_bytes().expect("bytes"));
        }
    }

    // The old owner's consent names the owner before; a consent to a first
    // owner has none to name.
    let moved = app.entries()[1].id(log::DOMAIN);
    for (name, from) in [("move", Some(person.id().clone())), ("first", None)] {
        let to = other.id().clone();
        let consent = Consent::new(person.id().clone(), app.id().clone(), from, to, moved);
        let signed = consent.sign(&key(2)).expect("consent");
        put(format!("consent.{name}"), signed.to_bytes().expect("bytes"));
    }

    // The second computer joined with a device rotation key. The kit's way
    // is put in by hand, since this log has no such join.
    let joined = key(2).public_key();
    let by_code = Notice::of(&person, &joined, JoinWay::EmailCode).expect("notice");
    for (name, way) in WAYS.into_iter().filter(|(_, w)| *w != JoinWay::Wallet) {
        let notice = Notice {
            way,
            ..by_code.clone()
        };
        let signed = notice.sign(&key(2)).expect("sign");
        put(format!("notice.{name}"), signed.to_bytes().expect("bytes"));
    }

    let joined = wallet_joined();
    for (n, entry) in joined.entries().iter().enumerate() {
        put(format!("log.joined.{n}"), entry.to_bytes().expect("bytes"));
    }
    let by_wallet = Notice::of(&joined, &key(64).public_key(), JoinWay::Wallet).expect("notice");
    let signed = by_wallet.sign(&key(64)).expect("sign");
    put("notice.wallet".into(), signed.to_bytes().expect("bytes"));
    out
}

const WAYS: [(&str, JoinWay); 4] = [
    ("email-code", JoinWay::EmailCode),
    ("recovery-kit", JoinWay::RecoveryKit),
    ("approval", JoinWay::Approval),
    ("wallet", JoinWay::Wallet),
];

fn frozen() -> Vec<(String, Vec<u8>)> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/records.txt");
    if std::env::var_os("ISONOMIC_WRITE_ACCOUNT_VECTORS").is_some() {
        let text = records().iter().fold(String::new(), |mut out, (n, b)| {
            let _ = writeln!(out, "{n} {}", hex(b));
            out
        });
        std::fs::write(&path, text).expect("write vectors");
    }
    let text =
        std::fs::read_to_string(&path).expect("crates/iam-account/tests/vectors/records.txt");
    text.lines()
        .map(|l| l.split_once(' ').expect("name and bytes"))
        .map(|(name, bytes)| (name.to_string(), unhex(bytes)))
        .collect()
}

#[test]
fn every_record_is_written_as_the_file_has_it() {
    let (made, frozen) = (records(), frozen());
    let names = |v: &[(String, Vec<u8>)]| v.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(&made), names(&frozen));
    for ((name, made), (_, frozen)) in made.iter().zip(&frozen) {
        assert_eq!(hex(made), hex(frozen), "the stored form of {name} changed");
    }
}

/// Reading a record and writing what was read gives the same bytes, so no
/// field is dropped or changed on the way in.
#[test]
fn every_record_reads_back_whole() {
    let mut ops = [false; 5];
    let mut kinds = Vec::new();
    for (name, bytes) in frozen() {
        let envelope = Signed::from_bytes(&bytes).expect(&name);
        let again = match name.split('.').next() {
            Some("log") => {
                envelope.verify(log::DOMAIN).expect(&name);
                let entry: Entry = from_cbor(envelope.payload()).expect(&name);
                kinds.extend(entry.genesis.iter().map(|g| g.kind));
                for op in &entry.ops {
                    // No arm for the rest: a new kind of change has to be
                    // added to the file before this builds.
                    ops[match op {
                        Op::AddKey { .. } => 0,
                        Op::RemoveKey(_) => 1,
                        Op::Bind(_) => 2,
                        Op::Unbind(_) => 3,
                        Op::SetController(_) => 4,
                    }] = true;
                }
                to_cbor(&entry)
            }
            Some("consent") => {
                envelope.verify(transfer::DOMAIN).expect(&name);
                to_cbor(SignedConsent::from_bytes(&bytes).expect(&name).consent())
            }
            Some("notice") => {
                envelope.verify(notice::DOMAIN).expect(&name);
                let read = SignedNotice::from_bytes(&bytes).expect(&name);
                let way = WAYS.iter().find(|(_, w)| *w == read.notice().way);
                assert_eq!(way.map(|(n, _)| format!("notice.{n}")), Some(name.clone()));
                to_cbor(read.notice())
            }
            _ => panic!("{name}: no such record"),
        };
        assert_eq!(again.expect("encode"), envelope.payload(), "{name}");
    }
    assert_eq!(ops, [true; 5], "every kind of change is in the file");
    for kind in [Kind::Person, Kind::Agent, Kind::App] {
        assert!(kinds.contains(&kind), "{kind:?} is in the file");
    }
}
