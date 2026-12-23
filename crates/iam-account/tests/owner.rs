// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An owner wallet that is not the account's: every computer sees it,
//! removing a computer ends it, and exports still work meanwhile. And what
//! the last computer is told near the end of the longest log.

mod common;

use ciborium::Value;
use common::{email, email_state, key, with, Person, CHECKS};
use iam_account::{Account, AccountError, AccountState, SignOutGuard};
use id_core::log::{Op, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::Signer;
use id_eth::{bound_address, owner_address, EthKey};

fn wallet_account() -> (Person, EthKey, Account) {
    let mut p = Person::new();
    let wallet = EthKey::generate();
    p.bind_owner(&wallet);
    let account = p.local().connect_wallet(p.log.state()).expect("connect");
    (p, wallet, account)
}

fn email_account(wallet: Option<&EthKey>) -> (Person, Account) {
    let mut p = Person::new();
    p.commit_managed();
    let mut account = p.local().sign_in_with_email(email("ana@example.com"));
    if let Some(wallet) = wallet {
        p.bind(wallet);
        account = account.and_then(|a| a.link_wallet(p.log.state()));
    }
    (p, account.expect("account"))
}

fn unbind() -> Op {
    Op::Unbind(id_eth::SCHEME.to_string())
}

/// Another computer joins, binds `wallet` as the owner, and is removed.
fn removed_with(p: &mut Person, account: &Account, wallet: &EthKey, by_kit: bool) -> Vec<Op> {
    let theirs = key(&p.store, "theirs").public_key();
    p.append(vec![Op::add(theirs.clone())]);
    p.bind_owner(wallet);
    let state = p.log.state();
    assert_eq!(account.wrong_owner(state), Ok(Some(wallet.address())));
    let ops = account.remove_computer(&p.log, &theirs).expect("ops");
    assert_eq!(ops[0], Op::RemoveKey(theirs.clone()));
    if by_kit {
        p.by_kit(ops.clone());
    } else {
        p.append(ops.clone());
    }
    assert!(!p.log.state().keys.contains_key(&theirs));
    assert_eq!(account.wrong_owner(p.log.state()), Ok(None));
    ops
}

#[test]
fn removing_a_computer_ends_the_wallet_it_bound_to_an_email_account() {
    for by_kit in [false, true] {
        // No wallet linked: the wallet is unbound.
        let (mut p, account) = email_account(None);
        let ops = removed_with(&mut p, &account, &EthKey::generate(), by_kit);
        assert_eq!(ops[1..], [unbind()]);
        assert_eq!(bound_address(p.log.state()), None);

        // The linked wallet comes back as it was, an owner of nothing,
        // whether another wallet took its place or it was made the owner.
        let linked = EthKey::generate();
        for bound in [&EthKey::generate(), &linked] {
            let (mut p, account) = email_account(Some(&linked));
            removed_with(&mut p, &account, bound, by_kit);
            assert_eq!(bound_address(p.log.state()), Some(linked.address()));
            assert_eq!(owner_address(p.log.state()), None);
            p.state(account).export().expect("export");
        }
    }
}

#[test]
fn removing_a_computer_gives_a_wallet_account_its_own_wallet_back() {
    for by_kit in [false, true] {
        let (mut p, wallet, account) = wallet_account();
        removed_with(&mut p, &account, &EthKey::generate(), by_kit);
        assert_eq!(owner_address(p.log.state()), Some(wallet.address()));
        p.state(account).export().expect("export");
    }
}

#[test]
fn a_wallet_that_had_stopped_being_the_owner_is_not_made_it_again() {
    type End = fn(&mut Person, &EthKey);
    let ends: [End; 3] = [
        |p, _| p.by_kit(vec![]),
        |p, _| p.unbind(),
        |p, wallet| p.bind(wallet),
    ];
    for end in ends {
        let (mut p, wallet, account) = wallet_account();
        end(&mut p, &wallet);
        assert_eq!(account.wrong_owner(p.log.state()), Ok(None));
        let ops = removed_with(&mut p, &account, &EthKey::generate(), false);
        assert_eq!(ops[1..], [unbind()]);
        assert_eq!(owner_address(p.log.state()), None);
    }
}

#[test]
fn a_rightful_owner_and_a_local_identity_are_left_alone() {
    let (mut p, wallet, account) = wallet_account();
    let other = key(&p.store, "other").public_key();
    p.append(vec![Op::add(other.clone())]);
    assert_eq!(account.wrong_owner(p.log.state()), Ok(None));
    assert_eq!(account.end_wrong_owner(&p.log), Ok(None));
    assert_eq!(p.local().wrong_owner(p.log.state()), Ok(None));
    let ops = account.remove_computer(&p.log, &other).expect("ops");
    assert_eq!(ops, [Op::RemoveKey(other.clone())]);
    p.append(ops);
    assert_eq!(owner_address(p.log.state()), Some(wallet.address()));

    let gone = account.remove_computer(&p.log, &other);
    assert_eq!(gone, Err(AccountError::NotADevice));
    let foreign = Person::new().log;
    let refused = AccountError::OtherIdentity;
    assert_eq!(account.wrong_owner(foreign.state()), Err(refused.clone()));
    assert_eq!(account.end_wrong_owner(&foreign), Err(refused.clone()));
    assert_eq!(account.remove_computer(&foreign, &other), Err(refused));
}

#[test]
fn an_email_account_with_an_owner_wallet_exports_and_the_import_reports_it() {
    let linked = EthKey::generate();
    for wallet in [None, Some(&linked)] {
        let (mut p, account) = email_account(wallet);
        p.bind_owner(&linked);
        let bytes = p.state(account.clone()).export().expect("export");
        let back = AccountState::import(&bytes, CHECKS).expect("import");
        assert_eq!(back.account, account);
        let wrong = back.account.wrong_owner(back.log.state());
        assert_eq!(wrong, Ok(Some(linked.address())));
    }
}

#[test]
fn the_last_computer_saves_the_kit_when_no_later_join_has_room() {
    let kits = (MAX_ENTRIES - RECOVERY_ENTRIES) as u64;
    let (wallet_person, _, by_wallet) = wallet_account();
    let (email_person, by_email) = email_account(None);
    for (mut p, account, warned) in [
        (wallet_person, by_wallet, SignOutGuard::WarnWalletBringsBack),
        (email_person, by_email, SignOutGuard::WarnEmailBringsBack),
    ] {
        // The sign-out at the next position, the join at the one after.
        while p.log.state().seq + 3 < kits {
            p.append(vec![]);
        }
        let guard = |p: &Person, kit| account.sign_out_guard_checked(&p.log, kit);
        assert_eq!(guard(&p, false), Ok(warned));
        p.append(vec![]);
        assert_eq!(guard(&p, false), Ok(SignOutGuard::SaveKitFirst));
        assert_eq!(guard(&p, true), Ok(SignOutGuard::Proceed));
    }
}

#[test]
fn strict_sign_in_asks_for_the_kit_as_before() {
    let (p, state) = email_state();
    let guard = state.account.sign_out_guard_checked(&p.log, false);
    assert_eq!(guard, Ok(SignOutGuard::SaveKitFirst));
}

#[test]
fn a_wallet_account_exports_whatever_wallet_its_log_binds_now() {
    let thief = EthKey::generate();
    let ends: [fn(&mut Person, &EthKey); 3] = [
        |p, thief| p.bind_owner(thief),
        |p, thief| p.bind(thief),
        |p, _| p.unbind(),
    ];
    for (i, end) in ends.into_iter().enumerate() {
        let (mut p, wallet, account) = wallet_account();
        end(&mut p, &thief);
        let bytes = p.state(account.clone()).export().expect("export");
        let back = AccountState::import(&bytes, CHECKS).expect("import");
        assert_eq!(back.account, account);
        assert_eq!(back.account.wallet_address(), Some(wallet.address()));
        let wrong = back.account.wrong_owner(back.log.state());
        assert_eq!(wrong, Ok((i == 0).then(|| thief.address())));
    }
    // An email account too, while an owner has its linked wallet's place.
    let (mut p, account) = email_account(Some(&EthKey::generate()));
    p.bind_owner(&thief);
    let bytes = p.state(account.clone()).export().expect("export");
    let back = AccountState::import(&bytes, CHECKS).expect("import");
    assert_eq!(back.account, account);
}

#[test]
fn a_file_that_names_another_owner_as_the_account_s_is_noticed() {
    let (mut p, wallet, account) = wallet_account();
    assert_eq!(account.other_owners(&p.log), Ok(vec![]));
    let thief = EthKey::generate();
    p.bind_owner(&thief);
    p.bind_owner(&thief);
    assert_eq!(account.other_owners(&p.log), Ok(vec![thief.address()]));
    // The same log, with the other wallet written in as the account's: the
    // log cannot refuse it, and nothing is a wrong owner for it.
    let bytes = p.state(account).export().expect("export");
    let named = Some(Value::Bytes(thief.address().to_vec()));
    let back = AccountState::import(&with(&bytes, "wallet", named), CHECKS).expect("import");
    assert_eq!(back.account.wrong_owner(back.log.state()), Ok(None));
    let others = back.account.other_owners(&back.log);
    assert_eq!(others, Ok(vec![wallet.address()]), "so the person is asked");

    let (p, email) = email_account(None);
    assert_eq!(email.other_owners(&p.log), Ok(vec![]));
    let foreign = Person::new().log;
    let refused = Err(AccountError::OtherIdentity);
    assert_eq!(email.other_owners(&foreign), refused);
}
