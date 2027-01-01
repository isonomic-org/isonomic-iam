// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Getting back in when no computer is left in the account, without a
//! recovery kit.

mod common;

use common::*;
use email_login_test::{LocalService, WalletLogError};
use iam_account::{sign_out_entry, sign_out_next, Account, Email, Reach, SignOutGuard};
use iam_email_login::Client;
use id_core::log::{Commitment, Kind, Log, Op, Role};
use id_core::Signer;
use id_eth::{EthBinding, EthKey};
use id_keys::StoredKey;

struct Computer {
    device: StoredKey,
    rotation: StoredKey,
}

fn computer() -> Computer {
    let store = store();
    Computer {
        device: key(&store, "d"),
        rotation: key(&store, "r"),
    }
}

/// A computer makes a wallet account and leaves its log with the program.
fn wallet_account(service: &mut LocalService, wallet: &EthKey) -> (Computer, Account, Log) {
    let (first, c) = (computer(), computer());
    let own = |k: &StoredKey| Commitment::device(&k.public_key());
    let kit = Commitment::recovery(&computer().rotation.public_key());
    let add = vec![Op::add(c.device.public_key())];
    let next = vec![own(&first.rotation), kit];
    let mut log = Log::create(Kind::Person, None, add, next, now(), &c.device).expect("log");
    let bind = vec![Op::Bind(wallet.bind_owner(log.id()))];
    let next = vec![own(&c.rotation), kit];
    log.append(bind, next, now(), &first.rotation, &[&EthBinding])
        .expect("bind");
    let account = Account::local(log.id().clone()).connect_wallet(log.state());
    service.keep_wallet_log(&log).expect("kept");
    (c, account.expect("wallet account"), log)
}

fn sign_out(log: &mut Log, c: &Computer) {
    let own = c.rotation.public_key().fingerprint();
    let next = sign_out_next(log.state(), &own);
    sign_out_entry(log, &c.device, next, now(), &c.rotation, &[&EthBinding]).expect("signed out");
}

#[test]
fn a_wallet_lookup_cannot_replace_the_only_computer() {
    let dir = Dir::new();
    let wallet = EthKey::generate();
    let (_, account, log) = wallet_account(&mut start(&dir.0), &wallet);
    assert_eq!(
        account.sign_out_guard_checked(&log, false),
        Ok(SignOutGuard::KeepLastComputer)
    );
    let kept = start(&dir.0)
        .wallet_log(&wallet.address())
        .expect("answered")
        .expect("stored");
    assert_eq!(kept.state(), log.state());
}

#[test]
fn an_only_computer_signs_out_of_an_email_account_and_the_code_brings_it_back() {
    let dir = Dir::new();
    let mut service = start(&dir.0);
    for (address, recovery) in [("ana@home.test", true), ("ben@home.test", false)] {
        let (device, rotation, log) = first_sign_in_with(&mut service, &dir.0, address, recovery);
        let account = Account::local(log.id().clone())
            .sign_in_with_email(Email::parse(address).expect("email"))
            .expect("email account");
        let guard = account.sign_out_guard_checked(&log, false);
        assert_eq!(guard, Ok(SignOutGuard::WarnEmailBringsBack));

        let mut after = log.clone();
        let own = Computer { device, rotation };
        sign_out(&mut after, &own);
        assert!(after.state().keys.is_empty());
        let client = Client::new(&own.device, Reach::default());
        let sent = client.update(&mut service, &log, &after, now());
        assert_eq!(sent, Ok(true));
        let kits = after.state().next.iter();
        let kits = kits.filter(|c| c.role == Role::Recovery).count();
        assert_eq!(kits, usize::from(recovery));

        let joined = join(&mut service, &dir.0, address);
        assert_eq!(joined.log.id(), account.id());
        assert_eq!(joined.log.state().keys.len(), 1);
        assert_eq!(joined.log.entries().len(), after.entries().len() + 1);
    }
}

#[test]
fn a_wallet_that_lost_its_say_gets_no_second_account() {
    let (dir, elsewhere) = (Dir::new(), Dir::new());
    let mut service = start(&dir.0);
    let wallet = EthKey::generate();
    let (_, _, second) = wallet_account(&mut start(&elsewhere.0), &wallet);

    // An account whose recovery key signs once.
    let (c, kit) = (computer(), computer().rotation);
    let next = |k: &StoredKey| {
        let kit = Commitment::recovery(&kit.public_key());
        vec![Commitment::device(&k.public_key()), kit]
    };
    let add = vec![Op::add(c.device.public_key())];
    let first = Log::create(Kind::Person, None, add, next(&c.rotation), now(), &c.device);
    let mut log = first.expect("log");
    let bind = vec![Op::Bind(wallet.bind_owner(log.id()))];
    log.append(
        bind,
        next(&computer().rotation),
        now(),
        &c.rotation,
        &[&EthBinding],
    )
    .expect("bind");
    service.keep_wallet_log(&log).expect("kept");
    let after = vec![
        Commitment::device(&computer().rotation.public_key()),
        Commitment::recovery(&computer().rotation.public_key()),
    ];
    log.append(Vec::new(), after, now(), &kit, &[&EthBinding])
        .expect("recovery");
    service.keep_wallet_log(&log).expect("kept");

    let found = service.wallet_log(&wallet.address());
    assert!(matches!(found, Err(WalletLogError::NotOwnerNow)));
    let kept = service.keep_wallet_log(&second);
    assert_eq!(kept, Err(WalletLogError::HasAccount));
}

#[test]
fn a_wallet_that_was_replaced_gets_no_second_account() {
    let (dir, elsewhere) = (Dir::new(), Dir::new());
    let mut service = start(&dir.0);
    let (wallet, other) = (EthKey::generate(), EthKey::generate());
    let (_, _, second) = wallet_account(&mut start(&elsewhere.0), &wallet);

    let (c, _, mut log) = wallet_account(&mut service, &wallet);
    let mut next = log.state().next.clone();
    next.retain(|n| n.role == Role::Recovery);
    next.push(Commitment::device(&computer().rotation.public_key()));
    let bind = vec![Op::Bind(other.bind_owner(log.id()))];
    log.append(bind, next, now(), &c.rotation, &[&EthBinding])
        .expect("bind");
    service.keep_wallet_log(&log).expect("kept");

    let found = service.wallet_log(&other.address());
    assert!(matches!(found, Ok(Some(_))));
    let found = service.wallet_log(&wallet.address());
    assert!(matches!(found, Err(WalletLogError::NotOwnerNow)));
    let kept = service.keep_wallet_log(&second);
    assert_eq!(kept, Err(WalletLogError::HasAccount));
}

#[test]
fn a_log_too_long_for_the_program_is_said_to_be() {
    let dir = Dir::new();
    let mut service = start(&dir.0);
    let wallet = EthKey::generate();
    let (mut c, _, mut log) = wallet_account(&mut service, &wallet);
    let mut kept = Ok(());
    while kept.is_ok() {
        assert!(log.entries().len() < 1000);
        let rotation = computer().rotation;
        let own = Commitment::device(&rotation.public_key());
        let mut next = log.state().next.clone();
        next.retain(|n| n.role == Role::Recovery);
        next.push(own);
        log.append(Vec::new(), next, now(), &c.rotation, &[&EthBinding])
            .expect("entry");
        c.rotation = rotation;
        kept = service.keep_wallet_log(&log);
    }
    assert_eq!(kept, Err(WalletLogError::TooLong));
    let held = service.wallet_log(&wallet.address()).expect("answered");
    let held = held.expect("the account").entries().len();
    assert_eq!(held + 1, log.entries().len());
}

#[test]
fn what_is_not_a_wallet_accounts_log_is_not_kept() {
    let dir = Dir::new();
    let mut service = start(&dir.0);
    let wallet = EthKey::generate();
    assert!(matches!(service.wallet_log(&wallet.address()), Ok(None)));

    // No wallet owns it.
    let c = computer();
    let next = vec![Commitment::device(&c.rotation.public_key())];
    let add = vec![Op::add(c.device.public_key())];
    let log = Log::create(Kind::Person, None, add, next, now(), &c.device).expect("log");
    let kept = service.keep_wallet_log(&log);
    assert_eq!(kept, Err(WalletLogError::NoWallet));

    // The wallet has another account already.
    wallet_account(&mut service, &wallet);
    let elsewhere = Dir::new();
    let (_, _, second) = wallet_account(&mut start(&elsewhere.0), &wallet);
    let kept = service.keep_wallet_log(&second);
    assert_eq!(kept, Err(WalletLogError::HasAccount));
}
