// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A verifier's directory takes a continuation of a log it knows by
//! verifying only the new entries and the known bindings, and still refuses
//! anything changed.

use id_core::log::{replay, Binding, BindingCheck, Commitment, Directory, Kind, Log, LogError, Op};
use id_core::{Error, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::cell::Cell;

struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(n: u8) -> Self {
        Ed(Ed25519KeyPair::from_seed_unchecked(&[n; 32]).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}

/// Accepts every binding of the scheme `test` and counts the checks.
#[derive(Default)]
struct Counting(Cell<usize>);

impl BindingCheck for Counting {
    fn scheme(&self) -> &str {
        "test"
    }
    fn verify(&self, _id: &PrincipalId, _binding: &Binding) -> bool {
        self.0.set(self.0.get() + 1);
        true
    }
}

/// Accepts bindings of the scheme `test` except the one for subject 1.
struct Picky;

impl BindingCheck for Picky {
    fn scheme(&self) -> &str {
        "test"
    }
    fn verify(&self, _id: &PrincipalId, binding: &Binding) -> bool {
        binding.subject != [1]
    }
}

fn next(n: u8) -> Vec<Commitment> {
    vec![
        Commitment::device(&Ed::new(n).public_key()),
        Commitment::recovery(&Ed::new(200).public_key()),
    ]
}

/// Binds `subject` under the scheme `test`.
fn bind(subject: u8) -> Op {
    Op::Bind(Binding {
        scheme: "test".into(),
        subject: vec![subject],
        proof: vec![2],
    })
}

/// A log of `len` entries: entry `n` is signed by key `n`, commits key
/// `n + 1` and carries `ops(n)`.
fn log_of(len: u8, ops: impl Fn(u8) -> Vec<Op>, checks: &[&dyn BindingCheck]) -> Log {
    let add = Op::add(Ed::new(100).public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], next(1), 10, &Ed::new(100)).expect("genesis");
    for n in 1..len {
        let at = 10 + u64::from(n);
        log.append(ops(n), next(n + 1), at, &Ed::new(n), checks)
            .expect("entry");
    }
    log
}

/// A log of `len` entries where entry 1 binds an account of the scheme
/// `test`.
fn log(len: u8, checks: &[&dyn BindingCheck]) -> Log {
    log_of(
        len,
        |n| if n == 1 { vec![bind(1)] } else { Vec::new() },
        checks,
    )
}

/// The envelope with the last byte of its signature changed.
fn tampered(signed: &Signed) -> Signed {
    let mut bytes = signed.to_bytes().expect("encode");
    *bytes.last_mut().expect("bytes") ^= 1;
    let back = Signed::from_bytes(&bytes).expect("decode");
    assert_eq!(back.payload(), signed.payload());
    back
}

#[test]
fn a_continuation_verifies_only_its_new_entries() {
    let check = Counting::default();
    let full = log(6, &[&check]);
    let entries = full.entries();
    let mut directory = Directory::default();
    check.0.set(0);
    directory.accept(&entries[..4], &[&check]).expect("first");
    assert_eq!(check.0.get(), 1, "entry 1's binding was checked");
    let state = directory.accept(entries, &[&check]).expect("longer");
    assert_eq!(
        check.0.get(),
        2,
        "entry 1's binding is checked again, as replay would"
    );
    assert_eq!(*state, replay(entries, &[&check]).expect("replays"));
    assert_eq!(directory.version(), 2);
    // The same log again, and an older copy, change nothing.
    directory.accept(entries, &[&check]).expect("same");
    let older = directory.accept(&entries[..2], &[&check]).expect("older");
    assert_eq!(older.seq, 5);
    assert_eq!(directory.version(), 2);
}

#[test]
fn a_known_binding_without_its_checker_is_still_refused() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    for shown in [full.entries(), &full.entries()[..3], &full.entries()[..2]] {
        assert_eq!(
            directory.accept(shown, &[]).err(),
            Some(LogError::Binding(1)),
            "{} entries",
            shown.len()
        );
    }
    // A copy that ends before the binding has nothing to check.
    let older = directory.accept(&full.entries()[..1], &[]).expect("older");
    assert_eq!(older.seq, 2);
    assert_eq!(directory.version(), 1);
}

#[test]
fn a_changed_signature_on_a_known_entry_is_still_refused() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    let mut shown = full.entries().to_vec();
    shown[2] = tampered(&shown[2]);
    assert_eq!(
        directory.accept(&shown, &[&check]).err(),
        Some(LogError::BadSignature(2))
    );
    // An older copy with a changed signature is refused too.
    assert_eq!(
        directory.accept(&shown[..3], &[&check]).err(),
        Some(LogError::BadSignature(2))
    );
    assert_eq!(directory.version(), 1);
    assert_eq!(
        directory.state(full.id()).map(|s| s.seq),
        Some(2),
        "the known log is kept"
    );
}

#[test]
fn a_bad_new_entry_is_refused_and_nothing_changes() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let mut directory = Directory::default();
    directory
        .accept(&full.entries()[..3], &[&check])
        .expect("first");
    let mut shown = full.entries().to_vec();
    shown[4] = tampered(&shown[4]);
    assert_eq!(
        directory.accept(&shown, &[&check]).err(),
        Some(LogError::BadSignature(4))
    );
    // Entry 4 in entry 3's place.
    let mut skipped = full.entries()[..3].to_vec();
    skipped.push(full.entries()[4].clone());
    assert_eq!(
        directory.accept(&skipped, &[&check]).err(),
        Some(LogError::Malformed(3))
    );
    assert_eq!(directory.version(), 1);
    assert_eq!(directory.state(full.id()).map(|s| s.seq), Some(2));
    // The good continuation is still taken.
    directory.accept(full.entries(), &[&check]).expect("good");
    assert_eq!(directory.state(full.id()).map(|s| s.seq), Some(4));
}

#[test]
fn a_fork_of_a_known_log_is_still_a_fork() {
    let check = Counting::default();
    let full = log(4, &[&check]);
    let mut directory = Directory::default();
    directory.accept(full.entries(), &[&check]).expect("first");
    let mut other = Log::open(full.entries()[..3].to_vec(), &[&check]).expect("open");
    other
        .append(Vec::new(), next(77), 99, &Ed::new(3), &[&check])
        .expect("other entry");
    assert_eq!(
        directory.accept(other.entries(), &[&check]).err(),
        Some(LogError::Fork {
            at: 3,
            by_recovery: false
        })
    );
}

#[test]
fn an_empty_log_is_refused() {
    let mut directory = Directory::default();
    assert_eq!(directory.accept(&[], &[]).err(), Some(LogError::Empty));
}

/// For every copy known and every copy shown, under each set of checkers,
/// the directory answers as `replay` does: a longer copy gets replay's
/// state, an older or equal copy replay's error or the known state.
fn answers_like_replay(full: &Log) {
    let check = Counting::default();
    let sets: [&[&dyn BindingCheck]; 3] = [&[&check], &[&Picky], &[]];
    let entries = full.entries();
    for known in 1..=entries.len() {
        for shown in 1..=entries.len() {
            for checks in sets {
                let mut directory = Directory::default();
                let before = directory.accept(&entries[..known], &[&check]);
                let before = before.expect("known").clone();
                let got = directory.accept(&entries[..shown], checks).cloned();
                let want = replay(&entries[..shown], checks);
                let want = match want {
                    Ok(_) if shown <= known => Ok(before),
                    other => other,
                };
                assert_eq!(got, want, "known {known}, shown {shown}");
            }
        }
    }
}

#[test]
fn a_dropped_binding_is_answered_like_replay() {
    let check = Counting::default();
    let ops = |n| match n {
        1 => vec![bind(1)],
        3 => vec![Op::Unbind("test".into())],
        _ => Vec::new(),
    };
    let full = log_of(6, ops, &[&check]);
    let state = replay(full.entries(), &[&check]).expect("replays");
    assert!(state.bindings.is_empty(), "the binding was dropped");
    // The dropped binding is still checked, so without its checker, or
    // with one that refuses it, every copy from entry 1 on is refused.
    assert_eq!(
        replay(full.entries(), &[&Picky]).err(),
        Some(LogError::Binding(1))
    );
    answers_like_replay(&full);
}

#[test]
fn a_replaced_binding_is_answered_like_replay() {
    let check = Counting::default();
    let ops = |n| match n {
        1 => vec![bind(1)],
        3 => vec![bind(3)],
        _ => Vec::new(),
    };
    let full = log_of(6, ops, &[&check]);
    let state = replay(full.entries(), &[&check]).expect("replays");
    assert_eq!(state.bindings.len(), 1);
    assert_eq!(state.bindings["test"].subject, [3]);
    // The replaced binding is still checked.
    assert_eq!(
        replay(full.entries(), &[&Picky]).err(),
        Some(LogError::Binding(1))
    );
    answers_like_replay(&full);
}

#[test]
fn a_changed_entry_gets_replays_first_error() {
    let check = Counting::default();
    let full = log(5, &[&check]);
    let entries = full.entries();
    for known in 1..=entries.len() {
        for bad in 0..entries.len() {
            let mut shown = entries.to_vec();
            shown[bad] = tampered(&shown[bad]);
            // A second, later change: the first one is still the answer.
            let last = shown.len() - 1;
            if bad < last {
                shown[last] = entries[0].clone();
            }
            let mut directory = Directory::default();
            directory
                .accept(&entries[..known], &[&check])
                .expect("known");
            assert_eq!(
                directory.accept(&shown, &[&check]).err(),
                replay(&shown, &[&check]).err(),
                "known {known}, changed {bad}"
            );
        }
    }
}
