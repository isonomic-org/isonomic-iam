// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

use super::{computer, entry, key, next};
use id_core::log::{HeldLog, Kind, Log, OfferError, Op, Outcome, CONFIRM_AFTER_SECS};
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
