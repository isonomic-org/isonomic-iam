// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Computers that come in by the kit or an approval, and accounts near
//! their limits.

mod common;

use common::*;
use iam_account::devices;
use iam_email_login::mock::MockService;
use iam_email_login::{notices, LoginError, Refusal, Verified, Way};
use id_core::log::Op;
use id_core::Signer;

#[test]
fn an_approved_computer_is_not_shown_as_let_in_by_the_code() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let (c1, now) = (client(&first.device), mock.now());
    c1.set_strict(&mut mock, &first.log, true, now)
        .expect("strict");
    mock.advance(60);
    let second = computer(&first.store, "second");
    let theirs = second.device.public_key();
    let approval = c1
        .approve(&first.log, theirs.clone(), mock.now())
        .expect("approve");
    join(&mut mock, &second, &first.email, Some(approval)).expect("join");
    let now = mock.now();
    let held = c1.fetch(&mut mock, &first.log, now).expect("fetch");
    let own = first.device.public_key();
    let shown = notices(
        &devices(&first.log),
        &devices(&held.log),
        &held.admissions,
        &own,
    );
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].device.key, theirs);
    assert_eq!(shown[0].way, Way::KitOrComputer);
}

#[test]
fn a_computer_the_kit_brought_in_sends_the_new_log() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let now = mock.now();
    let fresh = computer(&first.store, "fresh");
    let kit2 = key(&first.store, "kit-2");
    // The kit adds the new computer and takes the lost one out.
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != first.recovery() && *c != dev(&first.rotation));
    next.push(id_core::log::Commitment::recovery(&kit2.public_key()));
    next.push(dev(&fresh.rotation));
    let ops = vec![
        Op::add(fresh.device.public_key()),
        Op::RemoveKey(first.device.public_key()),
    ];
    let mut after = first.log.clone();
    after.append(ops, next, now, &first.kit, &[]).expect("kit");

    let stranger = computer(&first.store, "stranger");
    let sent = client(&stranger.device).update(&mut mock, &first.log, &after, now);
    assert_eq!(sent, Err(LoginError::NotThisAccount));
    let back = client(&fresh.device);
    assert_eq!(back.update(&mut mock, &first.log, &after, now), Ok(true));
    let held = back.fetch(&mut mock, &after, now).expect("fetch");
    assert_eq!(held.log.entries(), after.entries());
    let lost = client(&first.device).fetch(&mut mock, &first.log, now);
    assert_eq!(lost.err(), Some(LoginError::Refused(Refusal::NotAComputer)));
}

#[test]
fn a_capital_letter_does_not_make_another_address() {
    let mut mock = MockService::new(T0);
    first_sign_in(&mut mock, "ana@home.test");
    mock.advance(60);
    let second = computer(&store(), "second");
    let (_, found) = sign_in(&mut mock, &second.device, &email("Ana@home.test"));
    assert!(matches!(found, Verified::Account(_)));
}

#[test]
fn an_account_never_grows_past_what_can_be_sent() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let mut log = first.log.clone();
    let (c1, mut rotation) = (client(&first.device), first.rotation.clone());
    // The first computer renews its rotation key until the email login
    // takes no longer log.
    let mut n = 0;
    let stopped = loop {
        let mut longer = log.clone();
        for _ in 0..8 {
            n += 1;
            let fresh = key(&first.store, &format!("again-{n}"));
            let mut next = longer.state().next.clone();
            next.retain(|c| *c != dev(&rotation));
            next.push(dev(&fresh));
            longer
                .append(Vec::new(), next, T0, &rotation, &[])
                .expect("append");
            rotation = fresh;
        }
        match c1.update(&mut mock, &log, &longer, T0) {
            Ok(true) => log = longer,
            other => break other,
        }
    };
    assert!(stopped.is_err());
    c1.fetch(&mut mock, &log, T0).expect("still sent whole");
    // New computers come in while there is room, then are told why not,
    // and the account can still be read.
    let mut last = Ok(());
    for i in 0..40 {
        mock.advance(86_400);
        let c = computer(&first.store, &format!("more-{i}"));
        last = join(&mut mock, &c, &first.email, None).map(|_| ());
        if last.is_err() {
            break;
        }
    }
    assert_eq!(last, Err(LoginError::Refused(Refusal::TooLarge)));
    let now = mock.now();
    c1.fetch(&mut mock, &log, now).expect("still sent whole");
}
