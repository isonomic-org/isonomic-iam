// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The list of a backup's key wraps, run over
//! `crates/id-core/tests/vectors/backup-wraps.txt`. With
//! `ISONOMIC_WRITE_BACKUP_VECTORS` set, the test writes the file instead.

mod common;

use common::{hex, read, state, unhex, vectors, writing, Computer};
use id_backup::hpke::Agreement;
use id_backup::wallet::{root, KeyOf};
use id_backup::wraps::{computers, Account, Opener, RootRecord, To, Wraps, WrapsError, MAX_GAP};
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
# 1, generation 1, and the backup key is 32 bytes of 0x42.
#
# list NAME HEX: the signed list, as an envelope.
# read NAME OUTCOME: ok root, ok no-root (its root and the wrap to it are
# dropped), or the refusal. Each is read as capsule-1's list.
# open NAME OPENER KEY: what OPENER (a computer, root or other) opens, or
# none.
";

const BACKUP: (&str, u64, u64) = ("capsule-1", 1, 1);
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

/// Reads `signed` as capsule-1's list, with a and b in the log and a
/// established.
fn read_list(w: &World, signed: &Signed) -> Result<Wraps, WrapsError> {
    let log = state(&[&w.a, &w.b]);
    let established = |key: &PublicKey| *key == w.a.public_key();
    let account = Account {
        state: &log,
        established: &established,
    };
    account.read(signed, BACKUP.0)
}

fn record(w: &World, by: &Computer) -> RootRecord {
    RootRecord::new(BACKUP.0, 1, &w.root, by).expect("recorded")
}

/// A list `by` writes for a and b, and for the root `root` records.
fn written(w: &World, by: &Computer, root: Option<RootRecord>) -> Signed {
    written_as(w, BACKUP, by, root)
}

/// As [`written`], for `place`: the backup, key number and generation.
fn written_as(
    w: &World,
    place: (&str, u64, u64),
    by: &Computer,
    root: Option<RootRecord>,
) -> Signed {
    let log = state(&[&w.a, &w.b]);
    Wraps::write(place, &BACKUP_KEY, (&computers(&log), root), by).expect("written")
}

/// A list signed as it is, however it is made.
fn sealed(by: &Computer, list: &Wraps) -> Signed {
    Signed::seal(WRAPS, to_cbor(list).expect("encoded"), by).expect("signed")
}

fn lists(w: &World) -> Vec<(&'static str, Signed)> {
    let good = written(w, &w.a, Some(record(w, &w.a)));
    let read = read_list(w, &good).expect("read");
    let mut later = read.clone();
    later.version = 3;
    let mut twice = read.clone();
    twice.to.push(read.to[0].clone());
    let mut changed = read.clone();
    changed.to[0].ciphertext[0] ^= 1;
    let mut unrecorded = read.clone();
    unrecorded.root = None;
    let mut forged = record(w, &w.a);
    forged.by = w.b.public_key();
    let lifted = RootRecord::new("capsule-2", 1, &w.root, &w.a).expect("recorded");
    vec![
        ("good", good),
        ("root-by-newcomer", written(w, &w.a, Some(record(w, &w.b)))),
        ("root-by-stranger", written(w, &w.a, Some(record(w, &w.c)))),
        ("root-forged", written(w, &w.a, Some(forged))),
        ("root-of-other-backup", written(w, &w.a, Some(lifted))),
        ("no-root", written(w, &w.b, None)),
        ("by-stranger", written(w, &w.c, Some(record(w, &w.a)))),
        ("later-version", sealed(&w.a, &later)),
        ("named-twice", sealed(&w.a, &twice)),
        ("wrap-changed", sealed(&w.a, &changed)),
        ("root-wrap-unrecorded", sealed(&w.a, &unrecorded)),
        (
            "other-backup",
            Wraps::write(("capsule-2", 1, 1), &BACKUP_KEY, (&[], None), &w.a).expect("written"),
        ),
    ]
}

fn read_outcome(w: &World, signed: &Signed) -> String {
    match read_list(w, signed) {
        Ok(list) if list.root.is_some() => "ok root".into(),
        Ok(_) => "ok no-root".into(),
        Err(WrapsError::Malformed) => "malformed".into(),
        Err(WrapsError::NotTheAccounts) => "not-the-accounts".into(),
        Err(WrapsError::OtherBackup) => "other-backup".into(),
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
    for (name, signed) in lists(w) {
        out += &format!("\nlist {name} {}", hex(&signed.to_bytes().expect("bytes")));
        out += &format!("\nread {name} {}", read_outcome(w, &signed));
        if let Ok(list) = read_list(w, &signed) {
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
                let list = read_list(&w, &lists[&name]).expect("read");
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
    assert!(checked >= 12 + 6 * OPENERS.len(), "{checked}");
}

#[test]
fn each_party_opens_its_own_wrap_and_nothing_else_does() {
    let w = world();
    let log = state(&[&w.a, &w.b]);
    let signed = written(&w, &w.a, Some(record(&w, &w.a)));
    let list = read_list(&w, &signed).expect("read");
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
    let to = [To {
        key: &no_key,
        encryption: b"\x01not a key",
    }];
    let refused = Wraps::write(BACKUP, &BACKUP_KEY, (&to, None), &w.a);
    assert_eq!(refused, Err(WrapsError::BadKey));
    let long = "x".repeat(256);
    let refused = Wraps::write((&long, 1, 1), &BACKUP_KEY, (&[], None), &w.a);
    assert_eq!(refused, Err(WrapsError::Malformed));
    assert_eq!(w.c.encryption.public_key().len(), 65);
}

#[test]
fn only_an_established_computer_changes_the_root() {
    let w = world();
    let log = state(&[&w.a, &w.b]);
    let established = |key: &PublicKey| *key == w.a.public_key();
    let account = Account {
        state: &log,
        established: &established,
    };
    let kept = written(&w, &w.a, Some(record(&w, &w.a)));
    let previous = account.read(&kept, BACKUP.0).expect("read");
    // b, on probation, writes the list again: keeping the root it may.
    let same = previous
        .rewrite(&BACKUP_KEY, &computers(&log), &w.b)
        .expect("written");
    assert!(account.read_after(&same, &previous).is_ok());
    // Without the root, with its own, sealing afresh to a's, or moving to
    // another key with the old wrap to the root, it may not.
    let next = (BACKUP.0, BACKUP.1, 2);
    let resealed = written_as(&w, next, &w.b, Some(record(&w, &w.a)));
    let dropped = written_as(&w, next, &w.b, None);
    let changed = written_as(&w, next, &w.b, Some(record(&w, &w.b)));
    let mut moved = previous.clone();
    moved.key = 2;
    moved.generation = 2;
    let moved = sealed(&w.b, &moved);
    for list in [&dropped, &changed, &resealed, &moved] {
        assert_eq!(
            account.read_after(list, &previous),
            Err(WrapsError::RootChanged)
        );
    }
    // Nor copy the record and seal something else to the root.
    let mut list = previous.clone();
    list.generation = 2;
    let root_wrap = list
        .to
        .iter_mut()
        .find(|wrap| matches!(wrap.to, Opener::Root(_)));
    root_wrap.expect("a root wrap").ciphertext[0] ^= 1;
    assert_eq!(
        account.read_after(&sealed(&w.b, &list), &previous),
        Err(WrapsError::RootChanged)
    );
    // a, established, may drop it.
    let by_a = written_as(&w, next, &w.a, None);
    assert!(account.read_after(&by_a, &previous).is_ok());
}

#[test]
fn a_list_follows_only_an_earlier_one_of_the_account() {
    let w = world();
    let log = state(&[&w.a, &w.b]);
    let established = |key: &PublicKey| *key == w.a.public_key();
    let account = Account {
        state: &log,
        established: &established,
    };
    let kept = written(&w, &w.a, Some(record(&w, &w.a)));
    let previous = account.read(&kept, BACKUP.0).expect("read");
    // The same list again is kept; another of the same generation is not.
    assert_eq!(account.read_after(&kept, &previous), Ok(previous.clone()));
    let other = written(&w, &w.a, None);
    assert_eq!(
        account.read_after(&other, &previous),
        Err(WrapsError::Older)
    );
    // Nor an earlier generation, though it is of the same key.
    let next = previous
        .rewrite(&BACKUP_KEY, &computers(&log), &w.a)
        .expect("written");
    let next = account.read_after(&next, &previous).expect("follows");
    assert_eq!(account.read_after(&kept, &next), Err(WrapsError::Older));
    // Nor an earlier key, though of a later generation.
    let two = written_as(&w, (BACKUP.0, 2, 3), &w.a, None);
    let two = account.read(&two, BACKUP.0).expect("read");
    let back = written_as(&w, (BACKUP.0, 1, 4), &w.a, None);
    assert_eq!(account.read_after(&back, &two), Err(WrapsError::Older));
    // A reader that missed some generations catches up.
    let caught_up = written_as(&w, (BACKUP.0, 1, 1 + MAX_GAP), &w.a, None);
    assert!(account.read_after(&caught_up, &previous).is_ok());
    // But none skips further, so none can take the last generation.
    let ahead = written_as(&w, (BACKUP.0, 1, 2 + MAX_GAP), &w.a, None);
    assert_eq!(
        account.read_after(&ahead, &previous),
        Err(WrapsError::Older)
    );
    let ahead = written_as(&w, (BACKUP.0, 1, u64::MAX), &w.a, None);
    assert_eq!(
        account.read_after(&ahead, &previous),
        Err(WrapsError::Older)
    );
    let last = account.read(&ahead, BACKUP.0).expect("read");
    let past = last.rewrite(&BACKUP_KEY, &computers(&log), &w.a);
    assert_eq!(past, Err(WrapsError::Malformed));
    // The same list is the same, also once its root's recorder is
    // established and the root is kept where it was dropped before.
    let by_b = written(&w, &w.a, Some(record(&w, &w.b)));
    let dropped = account.read(&by_b, BACKUP.0).expect("read");
    let both = |key: &PublicKey| *key == w.a.public_key() || *key == w.b.public_key();
    let later = Account {
        state: &log,
        established: &both,
    };
    let kept = later.read_after(&by_b, &dropped).expect("the same list");
    assert!(kept.root.is_some());
    // A list that still seals to a computer gone from the log is refused.
    let without_b = state(&[&w.a]);
    let after_removal = Account {
        state: &without_b,
        established: &established,
    };
    let stale = previous
        .rewrite(&BACKUP_KEY, &computers(&log), &w.a)
        .expect("written");
    assert_eq!(
        after_removal.read_after(&stale, &previous),
        Err(WrapsError::Outsider)
    );
}
