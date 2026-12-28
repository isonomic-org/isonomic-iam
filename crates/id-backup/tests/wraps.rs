// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The list of a backup's key wraps, run over
//! `crates/id-core/tests/vectors/backup-wraps.txt`. With
//! `ISONOMIC_WRITE_BACKUP_VECTORS` set, the test writes the file instead.

mod common;

use common::{hex, read, state, unhex, vectors, writing, Computer};
use id_backup::hpke::Agreement;
use id_backup::wallet::{root, KeyOf};
use id_backup::wraps::{computers, Opener, RootRecord, To, Wraps, WrapsError};
use id_backup::Root;
use id_core::backup::WRAPS;
use id_core::{to_cbor, PublicKey, Signed, Signer};
use id_eth::EthKey;

const HEADER: &str = "\
# Lists of a backup's key wraps (id_backup::wraps), and what reading and
# opening each leads to. Made by tests/wraps.rs in crates/id-backup.
#
# Computers a, b and c sign with the Ed25519 seed of 32 bytes of 1, 2 and 3,
# and their P-256 encryption secrets are 32 bytes of 1, 2 and 3. The key
# log holds a and b; only a is established. The root is the owner wallet's
# (EthKey::from_seed(32 bytes of 7)) for key number 1 on chain 901; other
# is its root for key number 2. Each list is of the backup capsule-1, key
# 1, and the backup key is 32 bytes of 0x42.
#
# list NAME HEX: the signed list, as an envelope.
# read NAME OUTCOME: ok root, ok no-root (its root is dropped), or the
# refusal.
# open NAME OPENER KEY: what OPENER (a computer, root or other) opens, or
# none.
";

const BACKUP: (&str, u64) = ("capsule-1", 1);
const BACKUP_KEY: [u8; 32] = [0x42; 32];

struct World {
    a: Computer,
    b: Computer,
    c: Computer,
    root: Root,
    other: Root,
}

fn world() -> World {
    let owner = EthKey::from_seed(&[7; 32]);
    let key = KeyOf {
        account: owner.address(),
        chain_id: 901,
        number: 1,
    };
    let two = KeyOf { number: 2, ..key };
    let root_of = |key: &KeyOf| {
        let signature = owner.sign_message(&key.message());
        root(key, &owner.address(), &signature).expect("a root")
    };
    World {
        a: Computer::new(1),
        b: Computer::new(2),
        c: Computer::new(3),
        root: root_of(&key),
        other: root_of(&two),
    }
}

fn established(w: &World) -> impl Fn(&PublicKey) -> bool + '_ {
    move |key| *key == w.a.public_key()
}

fn record(w: &World, by: &Computer) -> RootRecord {
    RootRecord::new(1, &w.root, by).expect("recorded")
}

/// A list `by` writes for a and b, and for the root `root` records.
fn written(w: &World, by: &Computer, root: Option<RootRecord>) -> Signed {
    let log = state(&[&w.a, &w.b]);
    let mut to = computers(&log);
    let record = root.clone();
    if let Some(record) = &record {
        to.push(To::Root(record));
    }
    Wraps::write(BACKUP, &BACKUP_KEY, (&to, root), by).expect("written")
}

/// A list signed as it is, however it is made.
fn sealed(by: &Computer, list: &Wraps) -> Signed {
    Signed::seal(WRAPS, to_cbor(list).expect("encoded"), by).expect("signed")
}

fn lists(w: &World) -> Vec<(&'static str, Signed)> {
    let good = written(w, &w.a, Some(record(w, &w.a)));
    let log = state(&[&w.a, &w.b]);
    let read = Wraps::read(&good, &log, &|_| true).expect("read");
    let mut later = read.clone();
    later.version = 2;
    let mut twice = read.clone();
    twice.to.push(read.to[0].clone());
    let mut changed = read.clone();
    changed.to[0].ciphertext[0] ^= 1;
    let mut forged = record(w, &w.a);
    forged.by = w.b.public_key();
    vec![
        ("good", good),
        ("root-by-newcomer", written(w, &w.a, Some(record(w, &w.b)))),
        ("root-by-stranger", written(w, &w.a, Some(record(w, &w.c)))),
        ("root-forged", written(w, &w.a, Some(forged))),
        ("no-root", written(w, &w.b, None)),
        ("by-stranger", written(w, &w.c, Some(record(w, &w.a)))),
        ("later-version", sealed(&w.a, &later)),
        ("named-twice", sealed(&w.a, &twice)),
        ("wrap-changed", sealed(&w.a, &changed)),
    ]
}

fn read_outcome(w: &World, signed: &Signed) -> String {
    let log = state(&[&w.a, &w.b]);
    match Wraps::read(signed, &log, &established(w)) {
        Ok(list) if list.root.is_some() => "ok root".into(),
        Ok(_) => "ok no-root".into(),
        Err(WrapsError::Malformed) => "malformed".into(),
        Err(WrapsError::NotTheAccounts) => "not-the-accounts".into(),
        Err(e) => format!("{e:?}"),
    }
}

fn opened(w: &World, list: &Wraps, opener: &str) -> String {
    let key = match opener {
        "root" => list.open_by_root(&w.root),
        "other" => list.open_by_root(&w.other),
        _ => {
            let computer = [("a", &w.a), ("b", &w.b), ("c", &w.c)]
                .into_iter()
                .find(|(name, _)| *name == opener)
                .map(|(_, c)| c)
                .expect("a computer");
            let fingerprint = computer.public_key().fingerprint();
            list.open(Opener::Computer(fingerprint), &computer.encryption)
        }
    };
    key.map_or_else(|| "none".into(), |key| hex(&key))
}

const OPENERS: [&str; 5] = ["a", "b", "c", "root", "other"];

fn write(w: &World) {
    let mut out = String::from(HEADER);
    let log = state(&[&w.a, &w.b]);
    for (name, signed) in lists(w) {
        out += &format!("\nlist {name} {}", hex(&signed.to_bytes().expect("bytes")));
        out += &format!("\nread {name} {}", read_outcome(w, &signed));
        if let Ok(list) = Wraps::read(&signed, &log, &established(w)) {
            for opener in OPENERS {
                out += &format!("\nopen {name} {opener} {}", opened(w, &list, opener));
            }
        }
        out.push('\n');
    }
    std::fs::write(vectors("backup-wraps.txt"), out).expect("written");
}

#[test]
fn lists_of_wraps_are_what_the_vectors_say() {
    let w = world();
    if writing() {
        write(&w);
    }
    let log = state(&[&w.a, &w.b]);
    let mut lists = std::collections::BTreeMap::new();
    let mut checked = 0;
    for fields in read("backup-wraps.txt") {
        let name = fields[1].clone();
        match fields[0].as_str() {
            "list" => {
                let signed = Signed::from_bytes(&unhex(&fields[2])).expect("an envelope");
                lists.insert(name, signed);
            }
            "read" => {
                assert_eq!(
                    read_outcome(&w, &lists[&name]),
                    fields[2..].join(" "),
                    "{name}"
                );
                checked += 1;
            }
            "open" => {
                let list = Wraps::read(&lists[&name], &log, &established(&w)).expect("read");
                assert_eq!(
                    opened(&w, &list, &fields[2]),
                    fields[3],
                    "{name} {}",
                    fields[2]
                );
                checked += 1;
            }
            other => panic!("unknown line {other}"),
        }
    }
    assert!(checked >= 9 + 4 * OPENERS.len(), "{checked}");
}

#[test]
fn each_party_opens_its_own_wrap_and_nothing_else_does() {
    let w = world();
    let log = state(&[&w.a, &w.b]);
    let signed = written(&w, &w.a, Some(record(&w, &w.a)));
    let list = Wraps::read(&signed, &log, &established(&w)).expect("read");
    assert!(list.only_for(&log));
    assert!(!list.only_for(&state(&[&w.a])));
    let key = hex(&BACKUP_KEY);
    for (opener, expected) in [("a", &key), ("b", &key), ("root", &key)] {
        assert_eq!(&opened(&w, &list, opener), expected, "{opener}");
    }
    for opener in ["c", "other"] {
        assert_eq!(opened(&w, &list, opener), "none", "{opener}");
    }
    // A computer's key does not open another's wrap.
    let b_print = w.b.public_key().fingerprint();
    assert!(list
        .open(Opener::Computer(b_print), &w.a.encryption)
        .is_none());
}

#[test]
fn a_list_with_no_one_to_seal_to_is_refused() {
    let w = world();
    let no_key = PublicKey::new(id_core::KeyAlg::Ed25519, vec![9; 32]).expect("a key");
    let to = [To::Computer(&no_key, b"\x01not a key")];
    let refused = Wraps::write(BACKUP, &BACKUP_KEY, (&to, None), &w.a);
    assert_eq!(refused, Err(WrapsError::BadKey));
    let long = "x".repeat(256);
    let refused = Wraps::write((&long, 1), &BACKUP_KEY, (&[], None), &w.a);
    assert_eq!(refused, Err(WrapsError::Malformed));
    assert_eq!(w.c.encryption.public_key().len(), 65);
}
