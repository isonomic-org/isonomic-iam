// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The held log's rules, run over `tests/vectors/held.txt`, which a backup
//! service runs too. `cargo test -p id-core --test held -- --ignored` writes
//! a new file (new identities: the first entry carries a random nonce).

mod common;

use common::Ed;
use id_core::log::{Commitment, HeldLog, Kind, Log, OfferError, Op, Outcome};
use id_core::{hex, Signed, Signer};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn key(n: u8) -> Ed {
    Ed::seeded(&[n; 32])
}

/// The computers: a, b and c.
fn computer(name: &str) -> Ed {
    key(match name {
        "a" => 100,
        "b" => 101,
        _ => 102,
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
    let none = Vec::new;
    let remove_c = vec![Op::RemoveKey(computer("c").public_key())];
    let named = [
        ("e0", base.entries()[0].clone()),
        ("e1", base.entries()[1].clone()),
        ("e2", base.entries()[2].clone()),
        ("plain3", entry(&base, none(), next(4, 0), T + 1, &key(3))),
        ("other3", entry(&base, none(), next(5, 0), T + 1, &key(3))),
        (
            "cut3",
            entry(&base, remove_c.clone(), next(4, 0), T + 1, &key(3)),
        ),
        (
            "recovery3",
            entry(&base, remove_c, next(4, 1), T + 1, &key(200)),
        ),
        (
            "ahead3",
            entry(&base, none(), next(4, 0), T + 1_000, &key(3)),
        ),
    ];
    let after = |name: &str| {
        let signed = named
            .iter()
            .find(|(n, _)| *n == name)
            .expect("named")
            .1
            .clone();
        let mut all = base.entries().to_vec();
        all.push(signed);
        Log::open(all, &[]).expect("open")
    };
    let (plain, other, cut) = (after("plain3"), after("other3"), after("cut3"));
    let more = [
        ("plain4", entry(&plain, none(), next(6, 0), T + 2, &key(4))),
        (
            "other4",
            entry(&other, none(), next(6, 1), T + 2, &key(200)),
        ),
        (
            "after-cut4",
            entry(&cut, none(), next(6, 1), T + 2, &key(200)),
        ),
    ];
    let mut out = String::from(HEADER);
    for (name, signed) in named.iter().chain(&more) {
        let bytes = signed.to_bytes().expect("bytes");
        out += &format!("entry {name} {}\n", hex(&bytes));
    }
    let later = (T + 700).to_string();
    out += &SCENARIOS
        .replace("LATER", &later)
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
# nothing, cut3 takes c out, recovery3 takes c out under the recovery
# key, ahead3 is dated 1000 seconds on. At 4: plain4 follows plain3,
# other4 follows other3 under the recovery key, after-cut4 follows cut3
# under it.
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

# Taking a computer out waits for a second one, not the first and not the
# one taken out.
open e0,e1,e2 NOW
offer cut3 a NOW held 3
offer cut3 a NOW held 3
offer cut3 c NOW held 3
offer cut3 b NOW advanced 4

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

# Too far ahead, and nothing to attach to.
open e0,e1,e2 NOW
offer ahead3 a NOW ahead-3 3
offer ahead3 a LATER advanced 4
offer plain4 a NOW gap 4
";
