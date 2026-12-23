// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Computers that come in by the kit or an approval, and accounts near
//! their limits.

mod common;

use common::*;
use iam_account::managed::{commit_managed_entry, commitment};
use iam_account::notice::Shown;
use iam_account::{sign_out_entry, Account, WalletJoin};
use iam_email_login::mock::MockService;
use iam_email_login::{notices, LoginError, Refusal, Verified, Way};
use id_core::log::{Kind, Log, Op};
use id_core::Signer;
use id_eth::{EthBinding, EthKey};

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
    let shown = notices(&mut Shown::new(), &held.log, &held.admissions, &own);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].join.computer, theirs);
    assert_eq!(shown[0].way, Way::ComputerOrUnsaid);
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
        let (mut longer, mut latest) = (log.clone(), rotation.clone());
        for _ in 0..8 {
            n += 1;
            let fresh = key(&first.store, &format!("again-{n}"));
            let mut next = longer.state().next.clone();
            next.retain(|c| *c != dev(&latest));
            next.push(dev(&fresh));
            longer
                .append(Vec::new(), next, T0, &latest, &[])
                .expect("append");
            latest = fresh;
        }
        match c1.update(&mut mock, &log, &longer, T0) {
            Ok(true) => (log, rotation) = (longer, latest),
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
    // There is room left to take a computer out.
    let now = mock.now();
    let mut held = c1.fetch(&mut mock, &log, now).expect("still sent whole");
    // One at a time, up to where only taking one out is left.
    for i in 0.. {
        let fresh = key(&first.store, &format!("fill-{i}"));
        let mut next = held.log.state().next.clone();
        next.retain(|c| *c != dev(&rotation));
        next.push(dev(&fresh));
        let mut longer = held.log.clone();
        longer
            .append(Vec::new(), next, now, &rotation, &[])
            .expect("append");
        if c1.update(&mut mock, &held.log, &longer, now).is_err() {
            break;
        }
        (held.log, rotation) = (longer, fresh);
    }
    let mut next = held.log.state().next.clone();
    next.retain(|c| *c != dev(&rotation));
    let mut out = held.log.clone();
    sign_out_entry(&mut out, &first.device, next, now, &rotation, &[]).expect("out");
    // Not to swap one for another.
    let swap = vec![
        Op::add(key(&first.store, "swapped").public_key()),
        Op::RemoveKey(first.device.public_key()),
    ];
    let (mut other, r) = (held.log.clone(), key(&first.store, "swap-r"));
    let mut with = other.state().next.clone();
    with.retain(|c| *c != dev(&rotation));
    with.push(dev(&r));
    other.append(swap, with, now, &rotation, &[]).expect("swap");
    let sent = c1.update(&mut mock, &held.log, &other, now);
    assert_eq!(sent, Err(LoginError::Refused(Refusal::TooLarge)));
    // The answer may be lost: the same is answered the same again.
    for _ in 0..2 {
        assert_eq!(c1.update(&mut mock, &held.log, &out, now), Ok(true));
    }
}

#[test]
fn a_name_that_grows_in_lower_case_is_refused() {
    let mut mock = MockService::new(T0);
    let c = computer(&store(), "c");
    let address = email(&format!("{}@home.test", "\u{130}".repeat(30)));
    let asked = client(&c.device).begin(&mut mock, &address, T0);
    assert_eq!(asked, Err(LoginError::Refused(Refusal::BadEmail)));
}

#[test]
fn an_identity_a_wallet_owns_does_not_become_an_email_account() {
    let mut mock = MockService::new(T0);
    let store = store();
    let (c, wallet) = (computer(&store, "c"), EthKey::from_seed(&[7; 32]));
    let add = vec![Op::add(c.device.public_key())];
    let next = vec![dev(&c.rotation)];
    let mut log = Log::create(Kind::Person, None, add, next, T0, &c.device).expect("log");
    let bind = vec![Op::Bind(wallet.bind_owner(log.id()))];
    let r2 = key(&store, "r2");
    log.append(bind, vec![dev(&r2)], T0, &c.rotation, &[&EthBinding])
        .expect("bind");
    let (challenge, _) = sign_in(&mut mock, &c.device, &email(ADDRESS));
    let asked = client(&c.device).new_account(&mut mock, &challenge, &log, T0);
    assert_eq!(asked, Err(LoginError::OwnerWallet));
}

#[test]
fn once_a_wallet_owns_the_account_the_code_alone_lets_nobody_in() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let wallet = EthKey::from_seed(&[7; 32]);
    let (c1, r) = (client(&first.device), key(&first.store, "r-owner"));
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != dev(&first.rotation));
    next.push(dev(&r));
    let bind = vec![Op::Bind(wallet.bind_owner(first.log.id()))];
    let mut log = first.log.clone();
    log.append(bind, next, T0, &first.rotation, &[&EthBinding])
        .expect("bind");
    assert_eq!(c1.update(&mut mock, &first.log, &log, T0), Ok(true));
    // It says so, and strict sign-in cannot be turned off there.
    assert!(c1.fetch(&mut mock, &log, T0).expect("fetch").strict);
    assert_eq!(c1.set_strict(&mut mock, &log, false, T0), Ok(true));
    mock.advance(60);
    let second = computer(&first.store, "second");
    let refused = join(&mut mock, &second, &first.email, None).err();
    assert_eq!(refused, Some(LoginError::Refused(Refusal::NeedsApproval)));
    mock.advance(60);
    let approval = c1.approve(&log, second.device.public_key(), mock.now());
    let approval = approval.expect("approve");
    join(&mut mock, &second, &first.email, Some(approval)).expect("join");

    // The wallet lets a third one in, and that is what is shown.
    let now = mock.now();
    let mut log = c1.fetch(&mut mock, &log, now).expect("fetch").log;
    let mut seen = Shown::caught_up(&log);
    let third = computer(&first.store, "third");
    let account = Account::local(first.local.clone())
        .connect_wallet(log.state())
        .expect("wallet account");
    let asks = WalletJoin {
        account: wallet.address(),
        wallet: wallet.address(),
        identity: first.local.clone(),
        device_key: third.device.public_key(),
        rotation_key: fp(&third.rotation),
        seq: log.state().seq + 1,
        deadline: now + 600,
        chain_id: 1,
    };
    let signed = wallet.sign_message(&asks.message());
    account
        .join_by_wallet(&mut log, &asks, &signed, 1, now, &third.device)
        .expect("join");
    let own = first.device.public_key();
    let shown = notices(&mut seen, &log, &[], &own);
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0].way, Way::Wallet);
}

#[test]
fn a_log_too_long_for_more_computers_is_not_registered() {
    let mut mock = MockService::new(T0);
    let store = store();
    let (c, mut last) = (computer(&store, "c"), key(&store, "r0"));
    let add = vec![Op::add(c.device.public_key())];
    let next = vec![dev(&last)];
    let mut log = Log::create(Kind::Person, None, add, next, T0, &c.device).expect("log");
    let bytes = |log: &Log| id_core::to_cbor(&log.entries().to_vec()).map_or(0, |b| b.len());
    while bytes(&log) < 57 * 1024 {
        let fresh = key(&store, &format!("r{}", log.entries().len()));
        log.append(Vec::new(), vec![dev(&fresh)], T0, &last, &[])
            .expect("append");
        last = fresh;
    }
    let (challenge, _) = sign_in(&mut mock, &c.device, &email(ADDRESS));
    let cl = client(&c.device);
    let managed = cl
        .new_account(&mut mock, &challenge, &log, T0)
        .expect("key");
    let next = vec![dev(&c.rotation), commitment(managed)];
    commit_managed_entry(&mut log, managed, next, T0, &last, &[]).expect("commit");
    let sent = cl.register(&mut mock, &challenge, &log, managed, T0);
    assert_eq!(sent, Err(LoginError::Refused(Refusal::TooLarge)));
    assert_eq!(mock.account_of(&email(ADDRESS)), None);
}

#[test]
fn a_computer_cannot_take_the_managed_key_out() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let r = key(&first.store, "r-next");
    let mut log = first.log.clone();
    log.append(
        Vec::new(),
        vec![dev(&r), first.recovery()],
        T0,
        &first.rotation,
        &[],
    )
    .expect("append");
    let sent = client(&first.device).update(&mut mock, &first.log, &log, T0);
    assert_eq!(sent, Err(LoginError::Refused(Refusal::BadLog)));
    assert_eq!(mock.account_of(&first.email), Some(&first.local));

    // The kit can still, on top of that log.
    let kit2 = key(&first.store, "kit-2");
    let recovery = id_core::log::Commitment::recovery(&kit2.public_key());
    log.append(Vec::new(), vec![dev(&r), recovery], T0, &first.kit, &[])
        .expect("kit");
    let sent = client(&first.device).update(&mut mock, &first.log, &log, T0);
    assert_eq!(sent, Ok(false));
    assert_eq!(mock.account_of(&first.email), None);
}

#[test]
fn a_computer_that_kept_only_the_newer_log_sends_that() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let r = key(&first.store, "r-next");
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != dev(&first.rotation));
    next.push(dev(&r));
    let mut log = first.log.clone();
    log.append(Vec::new(), next, T0, &first.rotation, &[])
        .expect("append");
    let c1 = client(&first.device);
    let behind = c1.fetch(&mut mock, &log, T0).err();
    assert_eq!(behind, Some(LoginError::Behind));
    assert_eq!(c1.update(&mut mock, &log, &log, T0), Ok(true));
    c1.fetch(&mut mock, &log, T0).expect("fetch");
}

#[test]
fn a_computer_the_kit_took_out_does_not_register_the_older_log() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let (fresh, kit2) = (computer(&first.store, "fresh"), key(&first.store, "kit-2"));
    // The kit takes out the stolen computer and the managed key.
    let mut after = first.log.clone();
    let recovery = id_core::log::Commitment::recovery(&kit2.public_key());
    let ops = vec![
        Op::add(fresh.device.public_key()),
        Op::RemoveKey(first.device.public_key()),
    ];
    let next = vec![dev(&fresh.rotation), recovery];
    after.append(ops, next, T0, &first.kit, &[]).expect("kit");
    let back = client(&fresh.device);
    assert_eq!(back.update(&mut mock, &first.log, &after, T0), Ok(false));
    let bytes = mock.save().expect("save");
    let mut mock = MockService::restore(&bytes, T0).expect("restore");

    let mut register = |c: &Computer, log: &Log, address: &str| {
        let kept = log.state().next.clone();
        let (challenge, _) = sign_in(&mut mock, &c.device, &email(address));
        let cl = client(&c.device);
        let managed = cl.new_account(&mut mock, &challenge, log, T0).expect("key");
        let r = key(&first.store, &format!("again-{address}"));
        let mut next = kept;
        next.retain(|x| *x != dev(&c.rotation));
        next.extend([dev(&r), commitment(managed)]);
        let mut log = log.clone();
        commit_managed_entry(&mut log, managed, next, T0, &c.rotation, &[]).expect("commit");
        cl.register(&mut mock, &challenge, &log, managed, T0)
    };
    let stolen = Computer {
        device: first.device.clone(),
        rotation: first.rotation.clone(),
    };
    let refused = Err(LoginError::Refused(Refusal::NotAContinuation));
    assert_eq!(register(&stolen, &first.log, "thief@home.test"), refused);
    assert_eq!(register(&fresh, &after, "ana@home.test"), Ok(()));
}

/// The first computer's log with a new rotation key, written at `at`.
fn renewed(first: &First, at: u64) -> Log {
    let r = key(&first.store, &format!("renewed-{at}"));
    renewed_with(first, at, &r)
}

fn renewed_with(first: &First, at: u64, r: &id_keys::StoredKey) -> Log {
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != dev(&first.rotation));
    next.push(dev(r));
    let mut log = first.log.clone();
    log.append(Vec::new(), next, at, &first.rotation, &[])
        .expect("append");
    log
}

#[test]
fn a_log_dated_ahead_is_neither_sent_nor_taken() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let c1 = client(&first.device);
    let log = renewed(&first, T0 + 301);
    let sent = c1.update(&mut mock, &first.log, &log, T0);
    assert_eq!(sent, Err(LoginError::DatedAhead));
    // A computer that holds only that log cannot tell; the service can.
    let sent = c1.update(&mut mock, &log, &log, T0);
    assert_eq!(sent, Err(LoginError::Refused(Refusal::Clock)));
    let log = renewed(&first, T0 + 300);
    assert_eq!(c1.update(&mut mock, &first.log, &log, T0), Ok(true));
}

#[test]
fn the_same_entry_signed_twice_is_no_fork() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let c1 = client(&first.device);
    let r = key(&first.store, "r-next");
    let (once, twice) = (renewed_with(&first, T0, &r), renewed_with(&first, T0, &r));
    assert_ne!(once.entries(), twice.entries());
    assert_eq!(c1.update(&mut mock, &first.log, &once, T0), Ok(true));
    assert_eq!(c1.update(&mut mock, &first.log, &twice, T0), Ok(true));
    c1.fetch(&mut mock, &twice, T0).expect("no fork");
}

#[test]
fn what_the_kit_signed_is_not_shown_as_the_code() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let fresh = computer(&first.store, "fresh");
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != first.recovery());
    let kit2 = key(&first.store, "kit-2");
    next.push(id_core::log::Commitment::recovery(&kit2.public_key()));
    next.push(dev(&fresh.rotation));
    let mut log = first.log.clone();
    let add = vec![Op::add(fresh.device.public_key())];
    log.append(add, next, T0, &first.kit, &[]).expect("kit");
    let said = iam_email_login::AdmissionRecord {
        device: fresh.device.public_key(),
        seq: log.state().seq,
        at: T0,
    };
    let own = first.device.public_key();
    let shown = notices(&mut Shown::new(), &log, &[said], &own);
    assert_eq!(shown[0].way, Way::Kit);
}

#[test]
fn the_code_alone_does_not_count_again_when_the_kit_ends_the_wallets_hold() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let wallet = EthKey::from_seed(&[7; 32]);
    let c1 = client(&first.device);
    let r = key(&first.store, "r-owner");
    let mut next = first.log.state().next.clone();
    next.retain(|c| *c != dev(&first.rotation));
    next.push(dev(&r));
    let bind = vec![Op::Bind(wallet.bind_owner(first.log.id()))];
    let mut log = first.log.clone();
    log.append(bind, next.clone(), T0, &first.rotation, &[&EthBinding])
        .expect("bind");

    let kit2 = key(&first.store, "kit-2");
    next.retain(|c| *c != first.recovery());
    next.push(id_core::log::Commitment::recovery(&kit2.public_key()));
    // Even when the email login hears of both at once.
    log.append(Vec::new(), next, T0, &first.kit, &[&EthBinding])
        .expect("kit");
    assert_eq!(c1.update(&mut mock, &first.log, &log, T0), Ok(true));
    assert!(c1.fetch(&mut mock, &log, T0).expect("fetch").strict);
    assert_eq!(c1.set_strict(&mut mock, &log, false, T0), Ok(false));
}
