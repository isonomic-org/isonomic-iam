// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A wallet account adds an email address: a new computer then finds the
//! account with a code, without signing in. The account can change the
//! address, and remove it.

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
fn only_a_wallet_account_adds_a_free_address() {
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
}

#[test]
fn a_wallet_account_changes_its_address_and_removes_it() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, r2) = wallet_account(&store, &c);
    let cl = client(&c.device);
    let mail = email(ADDRESS);
    let (challenge, _) = sign_in(&mut mock, &c.device, &mail);
    cl.add_email(&mut mock, &challenge, &log, T0).expect("add");

    // A second address takes the place of the first, once its code is in.
    mock.set_now(T0 + 60);
    let second = email("second@home.test");
    let (for_second, _) = sign_in(&mut mock, &c.device, &second);
    cl.add_email(&mut mock, &for_second, &log, T0 + 60)
        .expect("change");
    let (_, found) = sign_in(&mut mock, &computer(&store, "a").device, &mail);
    assert!(matches!(found, Verified::NoAccount));
    let (_, found) = found_wallet(&mut mock, &computer(&store, "b").device, &second);
    assert_eq!(found.entries(), log.entries());
    // A copy of the request that added the first address cannot undo it.
    let asked = cl.add_email(&mut mock, &challenge, &log, T0 + 60);
    assert_eq!(asked, refused(Refusal::NoChallenge));

    // A change needs the log the email login holds, or a newer one.
    let mut longer = log.clone();
    let r3 = key(&store, "r3");
    longer
        .append(vec![], vec![dev(&r3)], T0, &r2, &[&EthBinding])
        .expect("rotate");
    assert_eq!(cl.update(&mut mock, &log, &longer, T0 + 60), Ok(true));
    mock.set_now(T0 + 120);
    let third = email("third@home.test");
    let (challenge, _) = sign_in(&mut mock, &c.device, &third);
    let asked = cl.add_email(&mut mock, &challenge, &log, T0 + 120);
    assert_eq!(asked, refused(Refusal::NotAContinuation));

    // Only a computer in the account removes it; twice changes nothing.
    let other = computer(&store, "other");
    let asked = client(&other.device).remove_email(&mut mock, &second, &longer, T0 + 120);
    assert_eq!(asked, Err(LoginError::NotThisAccount));
    assert_eq!(
        cl.remove_email(&mut mock, &second, &log, T0 + 120),
        Err(LoginError::Refused(Refusal::NotAContinuation))
    );
    assert_eq!(
        cl.remove_email(&mut mock, &second, &longer, T0 + 120),
        Ok(true)
    );
    assert_eq!(
        cl.remove_email(&mut mock, &second, &longer, T0 + 120),
        Ok(false)
    );
    // The email login keeps the log current, and holds no address.
    assert_eq!(cl.update(&mut mock, &longer, &longer, T0 + 120), Ok(false));
    // The code that added the removed address went with it, so it cannot
    // bring it back, and a code to it finds nothing, after a restart too.
    let asked = cl.add_email(&mut mock, &for_second, &longer, T0 + 120);
    assert_eq!(asked, refused(Refusal::NoChallenge));
    let mut mock = MockService::restore(&mock.save().expect("save"), T0 + 120).expect("restore");
    mock.set_now(T0 + 180);
    let (_, found) = sign_in(&mut mock, &computer(&store, "d").device, &second);
    assert!(matches!(found, Verified::NoAccount));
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
    // A lost answer asked again with the log from before is answered the
    // same, and changes nothing.
    cl.add_email(&mut mock, &challenge, &log, T0)
        .expect("again");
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

#[test]
fn a_computer_taken_out_and_an_email_account_remove_nothing() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, r2) = wallet_account(&store, &c);
    // A second computer joins, and is then taken out.
    let d = computer(&store, "d");
    let mut with_d = log.clone();
    let r3 = key(&store, "r3");
    with_d
        .append(
            vec![Op::add(d.device.public_key())],
            vec![dev(&r3)],
            T0,
            &r2,
            &[&EthBinding],
        )
        .expect("add d");
    let (challenge, _) = sign_in(&mut mock, &c.device, &email(ADDRESS));
    client(&c.device)
        .add_email(&mut mock, &challenge, &with_d, T0)
        .expect("add");
    let mut without_d = with_d.clone();
    let r4 = key(&store, "r4");
    let remove = vec![Op::RemoveKey(d.device.public_key())];
    without_d
        .append(remove, vec![dev(&r4)], T0, &r3, &[&EthBinding])
        .expect("take d out");
    let asked = client(&d.device).remove_email(&mut mock, &email(ADDRESS), &without_d, T0);
    assert_eq!(asked, Err(LoginError::NotThisAccount));

    // An identity no wallet owns keeps its address.
    let other = computer(&store, "other");
    let add = vec![Op::add(other.device.public_key())];
    let plain = Log::create(
        Kind::Person,
        None,
        add,
        vec![dev(&other.rotation)],
        T0,
        &other.device,
    )
    .expect("log");
    let asked = client(&other.device).remove_email(&mut mock, &email(ADDRESS), &plain, T0);
    assert_eq!(asked, Err(LoginError::NotOwnedByWallet));

    // The address is still there.
    mock.set_now(T0 + 60);
    let (_, found) = found_wallet(&mut mock, &computer(&store, "e").device, &email(ADDRESS));
    assert_eq!(found.entries(), with_d.entries());

    // The account removes its address with the log without d, which it
    // has sent nowhere yet. That log is kept, also after a restart, so d's
    // old log adds no address of its own.
    let cl = client(&c.device);
    let removed = cl.remove_email(&mut mock, &email(ADDRESS), &without_d, T0 + 60);
    assert_eq!(removed, Ok(true));
    let mut mock = MockService::restore(&mock.save().expect("save"), T0 + 60).expect("restore");
    let theirs = email("d@elsewhere.test");
    let (challenge, _) = sign_in(&mut mock, &d.device, &theirs);
    let asked = client(&d.device).add_email(&mut mock, &challenge, &with_d, T0 + 60);
    assert_eq!(asked, refused(Refusal::NotAContinuation));

    // With no address held, the log is still kept current: f joins and is
    // taken out, and f's log is then refused too.
    let f = computer(&store, "f");
    let (mut with_f, r5) = (without_d.clone(), key(&store, "r5"));
    with_f
        .append(
            vec![Op::add(f.device.public_key())],
            vec![dev(&r5)],
            T0,
            &r4,
            &[&EthBinding],
        )
        .expect("add f");
    assert_eq!(
        cl.update(&mut mock, &without_d, &with_f, T0 + 60),
        Ok(false)
    );
    let mut without_f = with_f.clone();
    let remove = vec![Op::RemoveKey(f.device.public_key())];
    without_f
        .append(
            remove,
            vec![dev(&key(&store, "r6"))],
            T0,
            &r5,
            &[&EthBinding],
        )
        .expect("take f out");
    // Sent with a removal the account no longer needs, it is kept too.
    let asked = cl.remove_email(&mut mock, &email(ADDRESS), &without_f, T0 + 60);
    assert_eq!(asked, Ok(false));
    let theirs = email("f@elsewhere.test");
    let (challenge, _) = sign_in(&mut mock, &f.device, &theirs);
    let asked = client(&f.device).add_email(&mut mock, &challenge, &with_f, T0 + 60);
    assert_eq!(asked, refused(Refusal::NotAContinuation));
    // The account itself adds one again.
    let (challenge, _) = sign_in(&mut mock, &c.device, &email(ADDRESS));
    cl.add_email(&mut mock, &challenge, &without_f, T0 + 60)
        .expect("add again");
}

#[test]
fn a_removal_names_its_address_and_ends_every_code_for_it() {
    let mut mock = MockService::new(T0);
    let store = store();
    let c = computer(&store, "c");
    let (log, _) = wallet_account(&store, &c);
    let cl = client(&c.device);
    let mail = email(ADDRESS);
    let (challenge, _) = sign_in(&mut mock, &c.device, &mail);
    cl.add_email(&mut mock, &challenge, &log, T0).expect("add");
    // Someone else asks for a code to the same address.
    let stranger = computer(&store, "stranger");
    let theirs = client(&stranger.device).begin(&mut mock, &mail, T0);
    let theirs = theirs.expect("begin");

    // Removing another address changes nothing: the account has one.
    let asked = cl.remove_email(&mut mock, &email("old@home.test"), &log, T0);
    assert_eq!(asked, Err(LoginError::Refused(Refusal::HasAccount)));
    mock.set_now(T0 + 60);
    let (_, found) = found_wallet(&mut mock, &computer(&store, "a").device, &mail);
    assert_eq!(found.entries(), log.entries());

    assert_eq!(cl.remove_email(&mut mock, &mail, &log, T0 + 60), Ok(true));
    // Every code for it ended, the stranger's too, who asks again.
    let code = mock.last_code(&mail).expect("code");
    let verified = client(&stranger.device).verify(&mut mock, &theirs, &code, T0 + 60);
    assert_eq!(
        verified.err(),
        Some(LoginError::Refused(Refusal::NoChallenge))
    );
}
