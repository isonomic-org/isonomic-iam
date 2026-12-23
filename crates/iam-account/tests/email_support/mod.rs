// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An email account with a real key log, for the tests of joining and
//! leaving one.
#![allow(dead_code)]

use iam_account::managed::{commit_managed_entry, commitment, has_managed, Handover, Joining};
use iam_account::{Account, Email, SignOutKeys};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{Digest, KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

pub fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

pub fn keys(now: &StoredKey, then: &StoredKey) -> Handover {
    Handover {
        now: fp(now),
        then: fp(then),
    }
}

pub fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

pub fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

/// One computer that signed in with email: the genesis entry, then the
/// entry that commits the email login's first managed key `m1`.
pub struct Email1 {
    pub store: Arc<dyn KeyStore>,
    pub log: Log,
    pub dev1: StoredKey,
    pub rot: StoredKey,
    pub kit: StoredKey,
    pub m1: StoredKey,
    /// The email account over `log`.
    pub account: Account,
}

pub fn email_account() -> Email1 {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r1), rec], 100, &d1).expect("new");
    let (r2, m1) = (key(&store, "r2"), key(&store, "m1"));
    let next = vec![dev(&r2), commitment(fp(&m1)), rec];
    let state = commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[]).expect("commit");
    assert!(has_managed(state, &fp(&m1)));
    assert_eq!(state.keys.len(), 1, "no key added or removed");
    let account = Account::local(log.id().clone())
        .sign_in_with_email(email("ana@example.com"))
        .expect("in");
    Email1 {
        account,
        store,
        log,
        dev1: d1,
        rot: r2,
        kit,
        m1,
    }
}

pub fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

pub fn signed_in(strict: bool) -> Account {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d, r) = (key(&store, "d"), key(&store, "r"));
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d.public_key())],
        vec![dev(&r)],
        1,
        &d,
    )
    .expect("new");
    let a = Account::local(log.id().clone());
    let a = a.sign_in_with_email(email("ana@example.com")).expect("in");
    a.with_strict_sign_in(strict).expect("strict")
}

/// The joining computer's device key and first rotation key.
pub fn joining(a: &Email1, name: &str) -> (StoredKey, StoredKey, Joining) {
    let d = key(&a.store, &format!("{name}-device"));
    let r = key(&a.store, &format!("{name}-rotation"));
    let j = Joining {
        key: d.public_key(),
        rotation: fp(&r),
    };
    (d, r, j)
}

/// What a computer signs itself out with.
pub fn leaving<'a>(
    device: &'a dyn Signer,
    rotation: &'a StoredKey,
    managed: Option<Digest>,
) -> SignOutKeys<'a> {
    SignOutKeys {
        device,
        rotation,
        managed,
    }
}
