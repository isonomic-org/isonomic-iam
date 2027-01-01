// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The held log's rules, run over `tests/vectors/held.txt`, which a backup
//! service runs too. `cargo test -p id-core --test held -- --ignored` writes
//! a new file (new identities: the first entry carries a random nonce).

mod common;
#[path = "held/restart.rs"]
mod restart;

use common::Ed;
use id_core::log::{Commitment, HeldLog, Kind, Log, OfferError, Op, Outcome, CONFIRM_AFTER_SECS};
use id_core::{hex, Signed, Signer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn key(n: u8) -> Ed {
    Ed::seeded(&[n; 32])
}

/// The computers: a, b, c and d.
fn computer(name: &str) -> Ed {
    key(match name {
        "a" => 100,
        "b" => 101,
        "c" => 102,
        _ => 103,
    })
}

fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/held.txt")
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex");
    (0..text.len()).step_by(2).map(digit).collect()
}

/// What an offer is written down as.
fn written(result: &Result<Outcome, OfferError>) -> String {
    match result {
        Ok(Outcome::Unchanged) => "unchanged".into(),
        Ok(Outcome::Advanced) => "advanced".into(),
        Ok(Outcome::Held(_)) => "held".into(),
        Ok(Outcome::Forked(at)) => format!("forked-{at}"),
        Ok(Outcome::Switched) => "switched".into(),
        Err(OfferError::Gap) => "gap".into(),
        Err(OfferError::NotRecovery) => "not-recovery".into(),
        Err(OfferError::Frozen) => "frozen".into(),
        Err(OfferError::Superseded) => "superseded".into(),
        Err(OfferError::TooManyHeld) => "too-many-held".into(),
        Err(OfferError::Ahead(at)) => format!("ahead-{at}"),
        Err(OfferError::Log(e)) => format!("log-{e:?}"),
    }
}

#[test]
fn the_held_log_does_what_the_vectors_say() {
    let text = std::fs::read_to_string(path()).expect("vectors");
    let mut entries: BTreeMap<&str, Signed> = BTreeMap::new();
    let mut log: Option<HeldLog> = None;
    let list = |names: &str, entries: &BTreeMap<&str, Signed>| -> Vec<Signed> {
        names.split(',').map(|n| entries[n].clone()).collect()
    };
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let words: Vec<&str> = line.split(' ').collect();
        match words[..] {
            ["entry", name, bytes] => {
                let signed = Signed::from_bytes(&unhex(bytes)).expect("entry");
                entries.insert(name, signed);
            }
            ["open", names, now] => {
                let now = now.parse().expect("now");
                log = Some(HeldLog::open(&list(names, &entries), now, &[]).expect("open"));
            }
            ["offer", names, by, now, expected, applied] => {
                let held = log.as_mut().expect("opened");
                let by = (by != "-").then(|| computer(by).public_key());
                let now = now.parse().expect("now");
                let result = held.offer(&list(names, &entries), by.as_ref(), now, &[]);
                assert_eq!(written(&result), expected, "{line}");
                let len: usize = applied.parse().expect("applied");
                assert_eq!(held.applied().len(), len, "{line}");
                let again = HeldLog::from_bytes(&held.to_bytes().expect("bytes"), &[]);
                assert_eq!(again.as_ref(), Ok(&*held), "{line}");
            }
            _ => panic!("unknown line: {line}"),
        }
    }
}

/// The two ways a rotation key may be committed: `device(n)` and the
/// recovery key `200 + r`.
fn next(n: u8, r: u8) -> Vec<Commitment> {
    vec![
        Commitment::device(&key(n).public_key()),
        Commitment::recovery(&key(200 + r).public_key()),
    ]
}

/// The entry `log` would take next: `ops`, committing `next`, signed by
/// `signer`, dated `at`.
fn entry(log: &Log, ops: Vec<Op>, next: Vec<Commitment>, at: u64, signer: &Ed) -> Signed {
    let mut log = log.clone();
    log.append(ops, next, at, signer, &[]).expect("entry");
    log.entries().last().expect("entry").clone()
}

#[test]
fn readmission_restarts_seniority_across_recovery_and_storage() {
    const T: u64 = 1_767_000_000;
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| computer(name).public_key());
    let keys = [&a, &b, &c, &d].into_iter().cloned().map(Op::add).collect();
    let base =
        Log::create(Kind::Person, None, keys, next(1, 0), T, &computer("a")).expect("genesis");
    let later = T + CONFIRM_AFTER_SECS;
    for separate in [false, true] {
        let mut log = base.clone();
        let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
        let mut ops = vec![Op::RemoveKey(b.clone())];
        if separate {
            log.append(ops, next(2, 0), T, &key(1), &[])
                .expect("remove");
            ops = Vec::new();
        }
        ops.push(Op::add(b.clone()));
        log.append(ops, next(3, 1), T, &key(200), &[])
            .expect("recover");
        assert_eq!(
            held.offer(&log.entries()[1..], None, later, &[]),
            Ok(Outcome::Advanced)
        );
        let cut = entry(&log, vec![Op::RemoveKey(d.clone())], next(4, 1), T, &key(3));
        let offered = &[cut];
        for age in [0, CONFIRM_AFTER_SECS - 1, CONFIRM_AFTER_SECS] {
            let now = later + age;
            let mut pending = held.clone();
            let first = pending.offer(offered, Some(&a), now, &[]);
            assert!(matches!(first, Ok(Outcome::Held(_))));
            let bytes = pending.to_bytes().expect("store");
            let mut restored = HeldLog::from_bytes(&bytes, &[]).expect("restore");
            assert_eq!(restored.offer(offered, Some(&a), now, &[]), first);
            let second = restored.offer(offered, Some(&b), now, &[]);
            if age < CONFIRM_AFTER_SECS {
                assert_eq!(second, first);
                assert_eq!(restored, pending);
                assert_eq!(
                    restored.offer(offered, Some(&c), now, &[]),
                    Ok(Outcome::Advanced)
                );
            } else {
                assert_eq!(second, Ok(Outcome::Advanced));
            }
        }
    }
}

#[test]
fn switching_to_a_separate_admission_of_the_same_key_resets_its_age() {
    const T: u64 = 1_767_000_000;
    let [a, b, c] = ["a", "b", "c"].map(|name| computer(name).public_key());
    let keys = vec![Op::add(a.clone()), Op::add(c.clone())];
    let mut log =
        Log::create(Kind::Person, None, keys, next(1, 0), T, &computer("a")).expect("genesis");
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let admit = vec![Op::add(b.clone())];
    let original = entry(&log, admit.clone(), next(2, 0), T, &key(1));
    assert_eq!(
        held.offer(&[original], Some(&a), T, &[]),
        Ok(Outcome::Advanced)
    );
    log.append(admit, next(3, 1), T, &key(200), &[])
        .expect("recover");
    let now = T + CONFIRM_AFTER_SECS;
    assert_eq!(
        held.offer(&log.entries()[1..], None, now, &[]),
        Ok(Outcome::Switched)
    );
    let cut = [entry(&log, vec![Op::RemoveKey(c)], next(4, 1), T, &key(3))];
    let first = held.offer(&cut, Some(&a), now, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));
    assert_eq!(held.offer(&cut, Some(&b), now, &[]), first);
}

#[test]
fn a_clock_at_its_limit_does_not_grant_seniority() {
    let [a, b, c] = ["a", "b", "c"].map(|name| computer(name).public_key());
    let keys = vec![Op::add(a.clone()), Op::add(b.clone()), Op::add(c.clone())];
    let log =
        Log::create(Kind::Person, None, keys, next(1, 0), 1, &computer("a")).expect("genesis");
    let mut held = HeldLog::open(log.entries(), u64::MAX - 1, &[]).expect("open");
    let cut = [entry(&log, vec![Op::RemoveKey(c)], next(2, 0), 1, &key(1))];
    let first = held.offer(&cut, Some(&a), u64::MAX, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));
    assert_eq!(held.offer(&cut, Some(&b), u64::MAX, &[]), first);
}

#[test]
fn moving_an_agent_to_another_owner_waits_for_a_second_computer() {
    const T: u64 = 1_767_000_000;
    let owner = |n: u8| {
        let ops = vec![Op::add(key(n).public_key())];
        let log = Log::create(Kind::Person, None, ops, next(n, 0), T, &key(n)).expect("owner");
        log.id().clone()
    };
    let (a, b) = (computer("a").public_key(), computer("b").public_key());
    let mut agent = Log::create(
        Kind::Agent,
        Some(owner(50)),
        vec![Op::add(a.clone()), Op::add(b)],
        next(1, 0),
        T,
        &computer("a"),
    )
    .expect("agent");
    let mut held = HeldLog::open(agent.entries(), T, &[]).expect("open");
    let moved = vec![Op::SetController(owner(51))];
    agent
        .append(moved, next(2, 0), T, &key(1), &[])
        .expect("moved");
    let offered = &agent.entries()[1..];
    let later = T + CONFIRM_AFTER_SECS;
    let first = held.offer(offered, Some(&a), later, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))), "{first:?}");
    let second = held.offer(offered, Some(&computer("b").public_key()), later, &[]);
    assert_eq!(second, Ok(Outcome::Advanced));
}

#[test]
fn a_newcomer_brings_an_admission_that_gives_nothing_more() {
    const T: u64 = 1_767_000_000;
    let a = computer("a").public_key();
    let d = computer("d").public_key();
    let genesis = (vec![Op::add(a)], next(1, 0));
    let log =
        Log::create(Kind::Person, None, genesis.0, genesis.1, T, &computer("a")).expect("genesis");
    let admit = |commit: Vec<Commitment>| entry(&log, vec![Op::add(d.clone())], commit, T, &key(1));
    let mut two_devices = next(2, 0);
    two_devices.insert(1, Commitment::device(&key(3).public_key()));
    let offers = [
        (admit(next(2, 0)), Ok(Outcome::Advanced)),
        (admit(two_devices), Ok(Outcome::Advanced)),
    ];
    for (n, (offered, expected)) in offers.into_iter().enumerate() {
        let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
        assert_eq!(held.offer(&[offered], Some(&d), T, &[]), expected, "{n}");
    }
    // A third new device rotation key is more than an admission commits.
    let mut three = next(2, 0);
    three.insert(1, Commitment::device(&key(3).public_key()));
    three.insert(1, Commitment::device(&key(4).public_key()));
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let offered = admit(three);
    assert_eq!(
        held.offer(&[offered], Some(&d), T, &[]),
        Err(OfferError::NotRecovery)
    );
}

#[test]
#[ignore = "writes new vectors"]
fn write_vectors() {
    const T: u64 = 1_767_000_000;
    let a = computer("a").public_key();
    let add = |name: &str| vec![Op::add(computer(name).public_key())];
    let mut base = Log::create(
        Kind::Person,
        None,
        vec![Op::add(a)],
        next(1, 0),
        T,
        &computer("a"),
    )
    .expect("genesis");
    base.append(add("b"), next(2, 0), T, &key(1), &[])
        .expect("b");
    base.append(add("c"), next(3, 0), T, &key(2), &[])
        .expect("c");
    let remove = |name: &str| vec![Op::RemoveKey(computer(name).public_key())];
    let rekey_b = vec![Op::AddKey {
        key: computer("b").public_key(),
        enc: Some(serde_bytes::ByteBuf::from(vec![9; 65])),
    }];
    let mut wide = next(4, 0);
    wide.insert(1, Commitment::device(&key(9).public_key()));
    // (name, the entry it follows or "" for e2, ops, next, date, signer)
    let plan = [
        ("plain3", "", vec![], next(4, 0), 1, 3),
        ("other3", "", vec![], next(5, 0), 1, 3),
        ("cut3", "", remove("c"), next(4, 0), 1, 3),
        ("cutb3", "", remove("b"), next(4, 0), 1, 3),
        ("recovery3", "", remove("c"), next(4, 1), 1, 200),
        ("ahead3", "", vec![], next(4, 0), 1_000, 3),
        ("wide3", "", vec![], wide, 1, 3),
        ("rekey3", "", rekey_b, next(4, 0), 1, 3),
        ("add-d3", "", add("d"), next(4, 0), 1, 3),
        ("plain4", "plain3", vec![], next(6, 0), 2, 4),
        ("other4", "other3", vec![], next(6, 1), 2, 200),
        ("after-cut4", "cut3", vec![], next(6, 1), 2, 200),
        ("drop4", "wide3", vec![], next(6, 0), 2, 4),
        ("after-recovery4", "recovery3", vec![], next(6, 1), 2, 4),
        ("cut-after-d4", "add-d3", remove("c"), next(6, 0), 2, 4),
        ("cutb-after-cut4", "cut3", remove("b"), next(6, 0), 2, 4),
    ];
    let mut named: Vec<(&str, Signed)> = ["e0", "e1", "e2"]
        .into_iter()
        .zip(base.entries().iter().cloned())
        .collect();
    for (name, follows, ops, commit, after, signer) in plan {
        let mut log = base.clone();
        if let Some((_, prior)) = named.iter().find(|(n, _)| *n == follows) {
            let mut all = log.entries().to_vec();
            all.push(prior.clone());
            log = Log::open(all, &[]).expect("open");
        }
        named.push((name, entry(&log, ops, commit, T + after, &key(signer))));
    }
    let mut out = String::from(HEADER);
    for (name, signed) in &named {
        let bytes = signed.to_bytes().expect("bytes");
        out += &format!("entry {name} {}\n", hex(&bytes));
    }
    let later = (T + 700).to_string();
    let days = (T + CONFIRM_AFTER_SECS).to_string();
    out += &SCENARIOS
        .replace("LATER", &later)
        .replace("DAYS", &days)
        .replace("TWICE", &(T + 2 * CONFIRM_AFTER_SECS).to_string())
        .replace("NOW", &T.to_string());
    std::fs::write(path(), out).expect("write");
}

const HEADER: &str = "\
# Offers to a held log (id_core::log::HeldLog), and what each leads to.
# Made by `write_vectors` in tests/held.rs.
#
# entry NAME HEX: a log entry's envelope, CBOR. e0 to e2 are a person's
# log: computer a (Ed25519 seed of 32 bytes of 100) starts it, b (101) and
# c (102) are added. Entry n is signed by the device rotation key of seed
# n; the recovery keys have seeds 200 and 201. At 3: plain3 and other3 add
# nothing, cut3 takes c out, cutb3 takes b out, recovery3 takes c out
# under the recovery key, ahead3 is dated 1000 seconds on, wide3 commits a
# second device rotation key (seed 9), rekey3 gives b's key another
# encryption key (65 bytes of 9), add-d3 adds computer d (103). At 4: plain4 follows plain3, other4
# follows other3 under the recovery key, after-cut4 follows cut3 under it,
# drop4 follows wide3 and leaves out seed 9, after-recovery4 follows
# recovery3, cut-after-d4 follows add-d3 and takes c out, cutb-after-cut4
# follows cut3 and takes b out.
#
# open NAMES TIME: a held log takes these entries, the reader's clock at TIME.
# offer NAMES BY TIME OUTCOME APPLIED: entries offered, brought by computer
# BY (- for none), what it leads to, and how many entries are applied
# after. Each scenario starts with open.

";

const SCENARIOS: &str = "\
# A continuation needs a computer, or a recovery key on its last entry.
open e0,e1,e2 NOW
offer plain3 - NOW not-recovery 3
offer plain3 a NOW advanced 4
offer e0,e1,e2,plain3 - NOW unchanged 4
offer plain4 b NOW advanced 5

# Taking a computer out waits for a second one, not the first. The one
# taken out may agree to it.
open e0,e1,e2 NOW
offer cut3 a DAYS held 3
offer cut3 a DAYS held 3
offer cut3 b DAYS advanced 4
open e0,e1,e2 NOW
offer cut3 a DAYS held 3
offer cut3 c DAYS advanced 4

# A computer that takes itself out brings nothing after it.
open e0,e1,e2 NOW
offer cut3,cutb-after-cut4 c NOW advanced 4

# A recovery key after the held entry settles it.
open e0,e1,e2 NOW
offer cut3 a NOW held 3
offer cut3,after-cut4 - NOW advanced 5

# Under the recovery key itself, it is applied at once.
open e0,e1,e2 NOW
offer recovery3 - NOW advanced 4

# Two entries at 3: the second is a fork, and nothing moves.
open e0,e1,e2 NOW
offer plain3 a NOW advanced 4
offer other3 b NOW forked-3 4
offer plain4 a NOW frozen 4

# A recovery key on the fork's branch replaces the log.
open e0,e1,e2 NOW
offer plain3 a NOW advanced 4
offer other3 b NOW forked-3 4
offer other3,other4 - NOW switched 5

# An entry that competes with a held one is a fork.
open e0,e1,e2 NOW
offer cut3 a DAYS held 3
offer plain3 b DAYS forked-3 3
offer cut3 b DAYS frozen 3

# Each computer has one held entry: a newer one replaces it.
open e0,e1,e2 NOW
offer cut3 a DAYS held 3
offer cutb3 a DAYS held 3
offer cut3 b DAYS held 3
offer cut3 a DAYS advanced 4

# Leaving out another computer's rotation key waits too.
open e0,e1,e2 NOW
offer wide3 a DAYS advanced 4
offer drop4 a DAYS held 4
offer drop4 b DAYS advanced 5

# So does giving another computer's key another encryption key.
open e0,e1,e2 NOW
offer rekey3 a DAYS held 3
offer rekey3 c DAYS advanced 4

# A computer may rekey or take out its own key at once, alone.
open e0,e1,e2 NOW
offer rekey3 b NOW advanced 4
open e0,e1,e2 NOW
offer cut3 c NOW advanced 4

# A computer confirms only once it was current here for 48 hours before
# the entry was first held, those of the first log too: a computer added
# since cannot confirm at once.
open e0,e1,e2 NOW
offer cut3 a NOW held 3
offer cut3 b NOW held 3
open e0,e1,e2 NOW
offer add-d3 a DAYS advanced 4
offer cut-after-d4 a DAYS held 4
offer cut-after-d4 d DAYS held 4
offer cut-after-d4 b DAYS advanced 5
open e0,e1,e2 NOW
offer add-d3 a DAYS advanced 4
offer cut-after-d4 a TWICE held 4
offer cut-after-d4 d TWICE advanced 5

# A branch from before a recovery entry the log has is refused.
open e0,e1,e2 NOW
offer recovery3 - NOW advanced 4
offer plain3 a NOW superseded 4
offer other3,other4 - NOW superseded 4

# A computer a recovery entry takes out brings nothing after it.
open e0,e1,e2 NOW
offer recovery3,after-recovery4 c NOW advanced 4
offer after-recovery4 a NOW advanced 5

# A computer that is not current yet brings its own admission: an entry
# under a device rotation key (the email login's too) that adds it and
# takes nothing. Its next entries follow the usual rules; another entry
# it brings is not its admission; and it is not taken while an entry is
# held.
open e0,e1,e2 NOW
offer add-d3 d NOW advanced 4
open e0,e1,e2 NOW
offer e0,e1,e2,add-d3,cut-after-d4 d DAYS held 4
open e0,e1,e2 NOW
offer cut3 d NOW not-recovery 3
offer plain3 d NOW not-recovery 3
open e0,e1,e2 NOW
offer cut3 a DAYS held 3
offer add-d3 d DAYS not-recovery 3

# Too far ahead, and nothing to attach to.
open e0,e1,e2 NOW
offer ahead3 a NOW ahead-3 3
offer ahead3 a LATER advanced 4
offer plain4 a NOW gap 4
";
