// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

use super::{computer, entry, key, next};
use id_core::log::{Commitment, HeldLog, Kind, Log, OfferError, Op, Outcome, CONFIRM_AFTER_SECS};
use id_core::Signer;

const T: u64 = 1_767_000_000;

fn two_computers() -> Log {
    let keys = ["a", "b"].map(|name| Op::add(computer(name).public_key()));
    Log::create(
        Kind::Person,
        None,
        keys.to_vec(),
        next(1, 0),
        T,
        &computer("a"),
    )
    .expect("genesis")
}

fn restart(log: &HeldLog) -> HeldLog {
    let bytes = log.to_bytes().expect("store");
    let restored = HeldLog::from_bytes(&bytes, &[]).expect("restore");
    assert_eq!(&restored, log);
    restored
}

#[test]
fn repeating_a_pending_offer_across_restarts_never_supplies_a_second_vote() {
    let log = two_computers();
    let a = computer("a").public_key();
    let remove = vec![Op::RemoveKey(computer("b").public_key())];
    let cut = [entry(&log, remove, next(2, 0), T, &key(1))];
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let first = held.offer(&cut, Some(&a), T, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));
    let pending = held.clone();
    for age in [
        0,
        CONFIRM_AFTER_SECS - 1,
        CONFIRM_AFTER_SECS,
        2 * CONFIRM_AFTER_SECS,
    ] {
        held = restart(&held);
        assert_eq!(held.offer(&cut, Some(&a), T + age, &[]), first);
        assert_eq!(held, pending);
    }
}

#[test]
fn a_senior_proposer_cannot_confirm_its_own_offer_after_restart() {
    let [a, b, c] = ["a", "b", "c"].map(|name| computer(name).public_key());
    let keys = vec![Op::add(a.clone()), Op::add(b.clone()), Op::add(c.clone())];
    let log =
        Log::create(Kind::Person, None, keys, next(1, 0), T, &computer("a")).expect("genesis");
    let mut pending = HeldLog::open(log.entries(), T, &[]).expect("open");
    let now = T + CONFIRM_AFTER_SECS + 1;
    let remove = vec![Op::RemoveKey(b)];
    let cut = [entry(&log, remove, next(2, 0), now, &key(1))];
    let first = pending.offer(&cut, Some(&a), now, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));

    let mut retry = restart(&pending);
    let mut control = restart(&pending);
    assert_eq!(retry.offer(&cut, Some(&a), now + 1, &[]), first);
    assert_eq!(retry, pending);
    assert_eq!(
        control.offer(&cut, Some(&c), now + 1, &[]),
        Ok(Outcome::Advanced)
    );
    assert_eq!(control.applied().last(), cut.first());
    assert!(control.held().is_empty());
}

#[test]
fn only_a_recovery_signature_can_settle_without_a_current_computer() {
    let mut log = two_computers();
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let a = computer("a").public_key();
    let outsider = computer("c").public_key();
    let competing = [entry(&log, vec![], next(4, 1), T, &key(200))];
    let remove = vec![Op::RemoveKey(computer("b").public_key())];
    log.append(remove, next(2, 0), T, &key(1), &[])
        .expect("cut");
    assert!(matches!(
        held.offer(&log.entries()[1..], Some(&a), T, &[]),
        Ok(Outcome::Held(_))
    ));
    held = restart(&held);
    let pending = held.clone();
    let device = [entry(&log, vec![], next(3, 0), T, &key(2))];
    for by in [None, Some(&outsider)] {
        assert_eq!(
            held.offer(&device, by, T, &[]),
            Err(OfferError::NotRecovery)
        );
        assert_eq!(held, pending);
    }
    let recovery = [entry(&log, vec![], next(3, 1), T, &key(200))];
    let mut restored = restart(&held);
    assert_eq!(
        restored.offer(&recovery, None, T, &[]),
        Ok(Outcome::Advanced)
    );
    assert!(restored.held().is_empty());
    assert_eq!(restored.applied(), [log.entries(), &recovery].concat());
    let mut settled = restart(&restored);
    assert_eq!(
        settled.offer(&competing, None, T, &[]),
        Err(OfferError::Superseded)
    );
    assert_eq!(restored, settled);
}

// These logs have only device commitments. None of the cases can settle
// by presenting a recovery signature.
fn device(n: u8) -> Vec<Commitment> {
    vec![Commitment::device(&key(n).public_key())]
}

fn person(names: &[&str]) -> Log {
    let keys = names
        .iter()
        .map(|name| Op::add(computer(name).public_key()));
    Log::create(
        Kind::Person,
        None,
        keys.collect(),
        device(1),
        T,
        &computer("a"),
    )
    .expect("genesis")
}

#[test]
fn both_branches_survive_restart_and_time_cannot_resolve_them() {
    let [a, b, c] = ["a", "b", "c"].map(|name| computer(name).public_key());
    let mut left = person(&["a", "b", "c"]);
    let mut right = left.clone();
    let mut held = HeldLog::open(left.entries(), T, &[]).expect("open");
    left.append(vec![], device(2), T, &key(1), &[])
        .expect("left");
    right
        .append(vec![], device(3), T, &key(1), &[])
        .expect("right");
    right
        .append(vec![], device(4), T, &key(3), &[])
        .expect("second entry");
    assert_eq!(
        held.offer(left.entries(), Some(&a), T, &[]),
        Ok(Outcome::Advanced)
    );

    // Two distinct current computers supply the same competing history.
    // Check retention after both reports without assuming when to freeze.
    for by in [&b, &c] {
        held.offer(&right.entries()[1..], Some(by), T, &[])
            .expect("branch");
        held = restart(&held);
        assert_eq!(held.applied(), left.entries());
    }
    let fork = held.fork().expect("retained branch");
    assert_eq!(fork.at, 1);
    assert_eq!(fork.entries, right.entries()[1..]);
    let unresolved = held.clone();
    let later = T + 30 * CONFIRM_AFTER_SECS;
    let continuation = [entry(&left, vec![], device(5), later, &key(2))];
    assert_eq!(
        held.offer(&continuation, Some(&a), later, &[]),
        Err(OfferError::Frozen)
    );
    assert_eq!(restart(&held), unresolved);
}

#[test]
fn a_computer_admitted_only_after_a_pending_cut_cannot_confirm_it() {
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| computer(name).public_key());
    let mut log = person(&["a", "b", "c"]);
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let now = T + CONFIRM_AFTER_SECS;
    log.append(vec![Op::RemoveKey(b)], device(2), now, &key(1), &[])
        .expect("cut");
    log.append(vec![Op::add(d.clone())], device(3), now, &key(2), &[])
        .expect("join");
    assert!(matches!(
        held.offer(&log.entries()[1..], Some(&a), now, &[]),
        Ok(Outcome::Held(_))
    ));
    let mut restored = restart(&held);
    // Neither a full chain nor a suffix attaching to the held entry can
    // make its own future admission count as a present vote.
    for chain in [log.entries(), &log.entries()[2..]] {
        assert_eq!(
            restored.offer(chain, Some(&d), now, &[]),
            Err(OfferError::NotRecovery)
        );
        assert_eq!(restored, held);
    }
    assert_eq!(
        restored.offer(&log.entries()[1..2], Some(&c), now, &[]),
        Ok(Outcome::Advanced)
    );
    assert_eq!(restored.applied(), &log.entries()[..2]);
    assert!(!restored.state().keys.contains_key(&d));
    assert_eq!(
        restored.offer(&log.entries()[2..], Some(&d), now, &[]),
        Ok(Outcome::Advanced)
    );
    assert_eq!(restart(&restored).applied(), log.entries());
}

#[test]
fn neither_affected_computer_can_confirm_a_joint_removal() {
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| computer(name).public_key());
    let log = person(&["a", "b", "c", "d"]);
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let now = T + CONFIRM_AFTER_SECS;
    let ops = vec![Op::RemoveKey(b.clone()), Op::RemoveKey(c.clone())];
    let cut = [entry(&log, ops, device(2), now, &key(1))];
    let first = held.offer(&cut, Some(&a), now, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));
    let mut restored = restart(&held);
    for by in [&b, &c] {
        assert_eq!(restored.offer(&cut, Some(by), now, &[]), first);
        assert_eq!(restored, held);
    }
    assert_eq!(
        restored.offer(&cut, Some(&d), now, &[]),
        Ok(Outcome::Advanced)
    );
    assert_eq!(restored.applied().last(), cut.first());
    assert!(restored.held().is_empty());
}

#[test]
fn device_readmission_resets_age_even_if_the_reader_clock_moves_back() {
    let [a, b, c, d] = ["a", "b", "c", "d"].map(|name| computer(name).public_key());
    let mut log = person(&["a", "b", "c", "d"]);
    let mut held = HeldLog::open(log.entries(), T, &[]).expect("open");
    let rejoined = T + CONFIRM_AFTER_SECS;
    log.append(
        vec![Op::RemoveKey(b.clone())],
        device(2),
        rejoined,
        &key(1),
        &[],
    )
    .expect("leave");
    assert_eq!(
        held.offer(&log.entries()[1..], Some(&b), rejoined, &[]),
        Ok(Outcome::Advanced)
    );
    held = restart(&held);
    log.append(vec![Op::add(b.clone())], device(3), rejoined, &key(2), &[])
        .expect("return");
    assert_eq!(
        held.offer(&log.entries()[2..], Some(&b), rejoined, &[]),
        Ok(Outcome::Advanced)
    );
    let boundary = rejoined + CONFIRM_AFTER_SECS;
    let cut = [entry(
        &log,
        vec![Op::RemoveKey(c)],
        device(4),
        rejoined,
        &key(3),
    )];
    let first = held.offer(&cut, Some(&a), boundary, &[]);
    assert!(matches!(first, Ok(Outcome::Held(_))));
    let mut restored = restart(&held);
    // At confirmation the returning computer is a second short. The
    // uninterrupted peer was present throughout both intervals.
    assert_eq!(restored.offer(&cut, Some(&b), boundary - 1, &[]), first);
    assert_eq!(restored, held);
    assert_eq!(
        restored.offer(&cut, Some(&d), boundary, &[]),
        Ok(Outcome::Advanced)
    );
    assert_eq!(restored.applied().last(), cut.first());
}
