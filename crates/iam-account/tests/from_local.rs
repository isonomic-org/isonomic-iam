// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer already in use joins an account that exists, and keeps its
//! local identity beside it.

mod common;

use common::{email_state, key, local_state, Person};
use iam_account::{AccountError, AccountState};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{PublicKey, Signer};
use id_eth::EthKey;
use serde_bytes::ByteBuf;

/// The account, after it let in a computer whose new key is `joined`.
fn account_with(p: &mut Person, base: &AccountState, joined: Op) -> AccountState {
    p.append(vec![joined]);
    p.state(base.account.clone())
}

fn new_key(p: &Person, label: &str) -> PublicKey {
    key(&p.store, label).public_key()
}

#[test]
fn a_used_computer_joins_and_keeps_its_local_identity() {
    let local = local_state();
    let (mut p, base) = email_state();
    let device = new_key(&p, "joined");
    let account = account_with(&mut p, &base, Op::add(device.clone()));
    let joined = local.clone().join_from_local(account.clone(), &device);
    let joined = joined.expect("joins");
    assert_eq!(joined.account().account, account.account);
    assert_eq!(joined.account().log.state(), account.log.state());
    assert_eq!(joined.kept().account, local.account);
    assert_eq!(joined.kept().log.state(), local.log.state());
}

#[test]
fn only_a_local_identity_joins_an_account_by_a_key_it_lists() {
    let local = local_state();
    let (mut p, base) = email_state();
    let device = new_key(&p, "joined");
    let account = account_with(&mut p, &base, Op::add(device.clone()));
    let refused = |from: &AccountState, into: &AccountState, key: &PublicKey| {
        from.clone().join_from_local(into.clone(), key).err()
    };
    assert_eq!(
        refused(&account, &account, &device),
        Some(AccountError::NotLocal)
    );
    assert_eq!(
        refused(&local, &local, &device),
        Some(AccountError::NotSignedIn)
    );
    let other = new_key(&p, "other");
    assert_eq!(
        refused(&local, &account, &other),
        Some(AccountError::NotADevice)
    );
    let mut wrong_log = account.clone();
    wrong_log.log = local.log.clone();
    assert_eq!(
        refused(&local, &wrong_log, &device),
        Some(AccountError::OtherIdentity)
    );
    let mut itself = account.clone();
    itself.log = p.log.clone();
    let mut as_local = local.clone();
    as_local.account = p.local();
    as_local.log = p.log.clone();
    assert_eq!(
        refused(&as_local, &itself, &device),
        Some(AccountError::SameIdentity)
    );
}

/// A local identity whose one key is `device`, with `enc`, and a fresh
/// rotation key.
fn local_with(p: &Person, device: &dyn Signer, enc: &[u8]) -> AccountState {
    let rotation = key(&p.store, "local rotation");
    let add = Op::AddKey {
        key: device.public_key(),
        enc: Some(ByteBuf::from(enc.to_vec())),
    };
    let next = vec![Commitment::device(&rotation.public_key())];
    let log = Log::create(Kind::Person, None, vec![add], next, 100, device).expect("log");
    let account = iam_account::Account::local(log.id().clone());
    AccountState {
        account,
        log,
        reach: Default::default(),
        managed_key: None,
    }
}

#[test]
fn the_account_and_the_local_identity_share_no_key() {
    let (mut p, base) = email_state();
    let own = key(&p.store, "local device");
    let local = local_with(&p, &own, &[2; 33]);
    let device = new_key(&p, "joined");
    let shared = |op: Op, p: &mut Person| {
        let account = account_with(p, &base, op);
        local.clone().join_from_local(account, &device).err()
    };
    let fresh = Op::AddKey {
        key: device.clone(),
        enc: Some(ByteBuf::from(vec![3; 33])),
    };
    assert_eq!(shared(fresh, &mut p), None);
    let same_enc = Op::AddKey {
        key: new_key(&p, "same enc"),
        enc: Some(ByteBuf::from(vec![2; 33])),
    };
    assert_eq!(
        shared(same_enc, &mut p),
        Some(AccountError::SharedWithLocal)
    );
}

#[test]
fn the_local_identitys_key_in_the_account_is_refused() {
    let (mut p, base) = email_state();
    let own = key(&p.store, "local device");
    let local = local_with(&p, &own, &[2; 33]);
    let device = new_key(&p, "joined");
    p.append(vec![Op::add(device.clone())]);
    let account = account_with(&mut p, &base, Op::add(own.public_key()));
    let refused = local.join_from_local(account, &device).err();
    assert_eq!(refused, Some(AccountError::SharedWithLocal));
}

#[test]
fn a_key_the_local_identity_once_had_is_refused_too() {
    let (mut p, base) = email_state();
    let mut local = Person::new();
    let old = local.log.state().keys.keys().next().expect("a key").clone();
    let newer = key(&local.store, "newer").public_key();
    local.append(vec![Op::add(newer), Op::RemoveKey(old.clone())]);
    assert!(!local.log.state().keys.contains_key(&old));
    let kept = local.state(local.local());
    let device = new_key(&p, "joined");
    p.append(vec![Op::add(device.clone())]);
    let account = account_with(&mut p, &base, Op::add(old));
    let refused = kept.join_from_local(account, &device).err();
    assert_eq!(refused, Some(AccountError::SharedWithLocal));
}

#[test]
fn a_wallet_both_bind_is_refused() {
    let wallet = EthKey::generate();
    let (mut p, base) = email_state();
    let mut local = Person::new();
    local.bind(&wallet);
    let kept = local.state(local.local());
    let device = new_key(&p, "joined");
    p.append(vec![Op::add(device.clone())]);
    let bound = Op::Bind(wallet.bind(p.log.id()));
    let account = account_with(&mut p, &base, bound);
    let refused = kept.join_from_local(account, &device).err();
    assert_eq!(refused, Some(AccountError::SharedWithLocal));
}

#[test]
fn one_encryption_key_in_two_encodings_is_shared() {
    use p256::ecdsa::{SigningKey, VerifyingKey};
    let secret = SigningKey::from_slice(&[7; 32]).expect("key");
    let point = VerifyingKey::from(&secret);
    let written = |compressed: bool| {
        let bytes = point.to_encoded_point(compressed);
        [&[2u8][..], bytes.as_bytes()].concat()
    };
    let (mut p, base) = email_state();
    let own = key(&p.store, "local device");
    let local = local_with(&p, &own, &written(true));
    let device = new_key(&p, "joined");
    let other = Op::AddKey {
        key: device.clone(),
        enc: Some(ByteBuf::from(written(false))),
    };
    let account = account_with(&mut p, &base, other);
    let refused = local.join_from_local(account, &device).err();
    assert_eq!(refused, Some(AccountError::SharedWithLocal));
}

#[test]
fn a_later_state_that_shares_a_key_is_refused() {
    let local = local_state();
    let (mut p, base) = email_state();
    let device = new_key(&p, "joined");
    let account = account_with(&mut p, &base, Op::add(device.clone()));
    let joined = local
        .clone()
        .join_from_local(account, &device)
        .expect("joins");
    let own = local.log.state().keys.keys().next().expect("a key").clone();
    let later = account_with(&mut p, &base, Op::add(own));
    let refused = joined.clone().with_account(later).err();
    assert_eq!(refused, Some(AccountError::SharedWithLocal));
    let third = Op::add(new_key(&p, "third"));
    let fresh = account_with(&mut p, &base, third);
    let refused_kept = joined.clone().with_kept(fresh.clone()).err();
    assert_eq!(refused_kept, Some(AccountError::NotLocal));
    let (account, kept) = joined.into_parts();
    assert_eq!(kept.account, local.account);
    assert!(account.log.state().keys.contains_key(&device));
}

#[test]
fn replacements_keep_each_identity() {
    let (p, account) = email_state();
    let device = p.log.state().keys.keys().next().expect("device");
    let joined = local_state()
        .join_from_local(account, device)
        .expect("joins");
    let (_, other) = email_state();
    assert_eq!(
        joined.clone().with_account(other).err(),
        Some(AccountError::OtherIdentity)
    );
    assert_eq!(
        joined.with_kept(local_state()).err(),
        Some(AccountError::OtherIdentity)
    );
}

#[test]
fn both_logs_must_continue_the_held_history() {
    let (mut p, account) = email_state();
    let mut local = Person::new();
    let kept = local.state(local.local());
    let first = p.log.state().keys.keys().next().expect("device");
    let joined = kept
        .clone()
        .join_from_local(account.clone(), first)
        .expect("joins");
    let joined = joined
        .with_account(account.clone())
        .expect("same account log")
        .with_kept(kept.clone())
        .expect("same local log");
    p.append(vec![Op::add(new_key(&p, "joined"))]);
    local.append(vec![Op::add(new_key(&local, "second"))]);
    let joined = joined
        .with_account(p.state(account.account.clone()))
        .expect("account extension")
        .with_kept(local.state(local.local()))
        .expect("local extension");
    let refused = |account, kept| {
        let error = Some(AccountError::BadEntry);
        assert_eq!(joined.clone().with_account(account).err(), error);
        assert_eq!(joined.clone().with_kept(kept).err(), error);
    };
    refused(account.clone(), kept.clone());

    // Extend each earlier log with the original kit and a distinct
    // rotation key, leaving the first branch's keys in the store.
    let fork = |p: &mut Person, mut log: Log| {
        let rotation = key(&p.store, "alternate rotation");
        let kit = key(&p.store, "alternate kit");
        let next = vec![
            Commitment::device(&rotation.public_key()),
            Commitment::recovery(&kit.public_key()),
        ];
        let ops = vec![Op::add(new_key(p, "alternate"))];
        let at = log.state().at + 10;
        log.append(ops, next, at, &p.kit, common::CHECKS)
            .expect("alternate branch");
        p.log = log;
        p.rotation = rotation;
        p.kit = kit;
    };
    fork(&mut p, account.log);
    fork(&mut local, kept.log);
    refused(p.state(account.account.clone()), local.state(local.local()));
    p.append(vec![Op::add(new_key(&p, "later"))]);
    local.append(vec![Op::add(new_key(&local, "later"))]);
    refused(p.state(account.account), local.state(local.local()));
}

#[test]
fn encryption_cannot_reuse_a_signing_or_committed_rotation_key() {
    use p256::ecdsa::VerifyingKey;

    let (mut p, base) = email_state();
    let own = key(&p.store, "local device");
    let device = new_key(&p, "joined");
    let account = account_with(&mut p, &base, Op::add(device.clone()));
    let rotation = p.rotation.public_key();
    let enc = [&[2u8][..], rotation.bytes.as_slice()].concat();
    let local = local_with(&p, &own, &enc);
    assert_eq!(
        local.join_from_local(account.clone(), &device).err(),
        Some(AccountError::SharedWithLocal)
    );

    let local = local_with(&Person::new(), &own, &[3; 33]);
    let joined = local.join_from_local(account, &device).expect("joins");
    let point = VerifyingKey::from_sec1_bytes(&own.public_key().bytes).expect("point");
    let enc = [&[2u8][..], point.to_encoded_point(true).as_bytes()].concat();
    let add = Op::AddKey {
        key: new_key(&p, "later"),
        enc: Some(ByteBuf::from(enc)),
    };
    let later = account_with(&mut p, &base, add);
    assert_eq!(
        joined.with_account(later).err(),
        Some(AccountError::SharedWithLocal)
    );
}
