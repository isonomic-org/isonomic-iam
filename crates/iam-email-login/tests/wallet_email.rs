// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A wallet account adds an email address: a new computer then finds the
//! account with a code, and the wallet lets it in.

mod common;

use common::*;
use iam_account::Email;
use iam_email_login::mock::MockService;
use iam_email_login::{Challenge, Held, LoginError, Refusal, Verified};
use id_core::log::{Kind, Log, Op};
use id_core::Signer;
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, StoredKey};
use std::sync::Arc;

/// A wallet account on its first computer, and the rotation key its log
/// commits now.
fn wallet_account(store: &Arc<dyn KeyStore>, c: &Computer) -> (Log, StoredKey) {
    let wallet = EthKey::from_seed(&[7; 32]);
    let add = vec![Op::add(c.device.public_key())];
    let next = vec![dev(&c.rotation)];
    let mut log = Log::create(Kind::Person, None, add, next, T0, &c.device).expect("log");
    let bind = vec![Op::Bind(wallet.bind_owner(log.id()))];
    let r2 = key(store, &format!("{}-r2", log.id().as_str()));
    log.append(bind, vec![dev(&r2)], T0, &c.rotation, &[&EthBinding])
        .expect("bind");
    (log, r2)
}

/// A code to `mail` finds a wallet account: its key log.
fn found_wallet(mock: &mut MockService, device: &StoredKey, mail: &Email) -> (Challenge, Log) {
    let now = mock.now();
    let c = client(device);
    let challenge = c.begin(mock, mail, now).expect("begin");
    let code = mock.last_code(mail).expect("code");
    match c.verify(mock, &challenge, &code, now) {
        Err(LoginError::WalletAccount(entries)) => {
            let log = Log::open(entries, &[&EthBinding]).expect("log");
            (challenge, log)
        }
        other => panic!("expected a wallet account, got {other:?}"),
    }
}

fn refused(why: Refusal) -> Result<(), LoginError> {
    Err(LoginError::Refused(why))
}

#[test]
fn a_new_computer_finds_the_wallet_account_and_is_not_let_in() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, _) = wallet_account(&store, &c);
    let mail = email(ADDRESS);
    let (challenge, found) = sign_in(&mut mock, &c.device, &mail);
    assert!(matches!(found, Verified::NoAccount));
    client(&c.device)
        .add_email(&mut mock, &challenge, &log, T0)
        .expect("add");

    // A new computer, after a restart of the email login.
    let mut mock = MockService::restore(&mock.save().expect("save"), T0).expect("restore");
    let fresh = computer(&store, "fresh");
    let (challenge, found) = found_wallet(&mut mock, &fresh.device, &mail);
    assert_eq!(found.entries(), log.entries());
    // The code is spent: it lets nobody in.
    let held = Held {
        log: found,
        managed: fp(&c.rotation),
        strict: false,
        admissions: Vec::new(),
    };
    let r = fp(&key(&store, "fresh-r"));
    let joined = client(&fresh.device).join(&mut mock, &challenge, &held, r, None, T0);
    assert_eq!(
        joined.err(),
        Some(LoginError::Refused(Refusal::NoChallenge))
    );
}

#[test]
fn only_a_wallet_account_with_no_address_adds_a_free_one() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, _) = wallet_account(&store, &c);
    let cl = client(&c.device);

    // An identity no wallet owns.
    let other = computer(&store, "other");
    let add = vec![Op::add(other.device.public_key())];
    let next = vec![dev(&other.rotation)];
    let plain = Log::create(Kind::Person, None, add, next, T0, &other.device).expect("log");
    let (challenge, _) = sign_in(&mut mock, &other.device, &email("plain@home.test"));
    let asked = client(&other.device).add_email(&mut mock, &challenge, &plain, T0);
    assert_eq!(asked, Err(LoginError::NotOwnedByWallet));

    // A computer that is not in the account.
    let (challenge, _) = sign_in(&mut mock, &other.device, &email("x@home.test"));
    let asked = client(&other.device).add_email(&mut mock, &challenge, &log, T0);
    assert_eq!(asked, Err(LoginError::NotThisAccount));

    // A code not checked yet.
    let mail = email(ADDRESS);
    let challenge = cl.begin(&mut mock, &mail, T0).expect("begin");
    assert_eq!(
        cl.add_email(&mut mock, &challenge, &log, T0),
        refused(Refusal::NotVerified)
    );

    // The address of an email account.
    first_sign_in(&mut mock, "taken@home.test");
    let (challenge, _) = sign_in(&mut mock, &c.device, &email("taken@home.test"));
    assert!(cl.add_email(&mut mock, &challenge, &log, T0).is_err());

    // A second address for the same account.
    mock.set_now(T0 + 60);
    let (challenge, _) = sign_in(&mut mock, &c.device, &mail);
    cl.add_email(&mut mock, &challenge, &log, T0 + 60)
        .expect("add");
    let (challenge, _) = sign_in(&mut mock, &c.device, &email("second@home.test"));
    let asked = cl.add_email(&mut mock, &challenge, &log, T0 + 60);
    assert_eq!(asked, refused(Refusal::HasAccount));
}

#[test]
fn the_email_login_keeps_the_wallet_accounts_log_current() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, r2) = wallet_account(&store, &c);
    let mail = email(ADDRESS);
    let (challenge, _) = sign_in(&mut mock, &c.device, &mail);
    let cl = client(&c.device);
    cl.add_email(&mut mock, &challenge, &log, T0).expect("add");

    let mut longer = log.clone();
    let r3 = key(&store, "r3");
    longer
        .append(vec![], vec![dev(&r3)], T0, &r2, &[&EthBinding])
        .expect("rotate");
    assert_eq!(cl.update(&mut mock, &log, &longer, T0), Ok(true));
    // An older log does not come back.
    let asked = cl.update(&mut mock, &log, &log, T0);
    assert_eq!(asked, Err(LoginError::Refused(Refusal::NotAContinuation)));

    mock.set_now(T0 + 60);
    let fresh = computer(&store, "fresh");
    let (_, found) = found_wallet(&mut mock, &fresh.device, &mail);
    assert_eq!(found.entries(), longer.entries());
}

#[test]
fn an_address_is_held_by_one_account_and_a_lost_answer_is_asked_again() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, _) = wallet_account(&store, &c);
    let mail = email(ADDRESS);
    // Another computer starts a first sign-in with the same address.
    let other = computer(&store, "other");
    let add = vec![Op::add(other.device.public_key())];
    let next = vec![dev(&other.rotation)];
    let plain = Log::create(Kind::Person, None, add, next, T0, &other.device).expect("log");
    let (theirs, _) = sign_in(&mut mock, &other.device, &mail);
    let co = client(&other.device);
    let managed = co.new_account(&mut mock, &theirs, &plain, T0).expect("key");

    let (challenge, _) = sign_in(&mut mock, &c.device, &mail);
    let cl = client(&c.device);
    cl.add_email(&mut mock, &challenge, &log, T0).expect("add");
    cl.add_email(&mut mock, &challenge, &log, T0)
        .expect("again");

    let mut plain = plain;
    let ahead = vec![
        dev(&key(&store, "other-r2")),
        iam_account::managed::commitment(managed),
    ];
    iam_account::managed::commit_managed_entry(
        &mut plain,
        managed,
        ahead,
        T0,
        &other.rotation,
        &[],
    )
    .expect("commit");
    let asked = co.register(&mut mock, &theirs, &plain, managed, T0);
    assert_eq!(asked, Err(LoginError::Refused(Refusal::HasAccount)));
    MockService::restore(&mock.save().expect("save"), T0).expect("restore");
}
