// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signing a computer out of an account with two computers and the email
//! login's key: it takes out only itself, and only its own commitment goes.

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, commitment, Handover, Joining,
};
use iam_account::{sign_out_entry, AccountError};
use id_core::log::{Commitment, Kind, Log, LogError, Op};
use id_core::{Digest, KeyAlg, PublicKey, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

/// An email account with two computers: `d1` signed in with email, then
/// the email login let `d2` in.
struct Two {
    store: Arc<dyn KeyStore>,
    log: Log,
    d1: StoredKey,
    d2: StoredKey,
    r1: StoredKey,
    r2: StoredKey,
    m: StoredKey,
    kit: StoredKey,
}

impl Two {
    fn rec(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }
}

fn two() -> Two {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r0, kit) = (key(&store, "d1"), key(&store, "r0"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r0), rec], 100, &d1).expect("new");
    let (r1, m1) = (key(&store, "r1"), key(&store, "m1"));
    let next = vec![dev(&r1), commitment(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, 110, &r0, &[]).expect("commit");
    let (d2, r2, m2) = (key(&store, "d2"), key(&store, "r2"), key(&store, "m2"));
    let keys = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    let joining = Joining {
        key: d2.public_key(),
        rotation: fp(&r2),
    };
    let next = admission_next(log.state(), keys, fp(&r2));
    admit_entry(&mut log, joining, keys, next, 120, &m1, &[]).expect("admit");
    Two {
        store,
        log,
        d1,
        d2,
        r1,
        r2,
        m: m2,
        kit,
    }
}

#[test]
fn signing_out_leaves_every_other_commitment_as_it_was() {
    let mut t = two();
    let before = t.log.state().clone();
    let own = t.d2.public_key();
    let (rec, spare) = (t.rec(), key(&t.store, "spare"));
    let tries = [
        // Drops the email login's key.
        vec![dev(&t.r1), rec],
        // Drops the other computer.
        vec![commitment(fp(&t.m)), rec],
        // Drops the recovery commitment.
        vec![dev(&t.r1), commitment(fp(&t.m))],
        // Adds a key of its own.
        vec![dev(&t.r1), commitment(fp(&t.m)), dev(&spare), rec],
        // Keeps its own commitment.
        vec![dev(&t.r1), commitment(fp(&t.m)), dev(&t.r2), rec],
    ];
    for next in tries {
        let r = sign_out_entry(&mut t.log, &t.d2, next, 130, &t.r2, &[]);
        assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    }
    // A recovery key does not sign a computer out.
    let next = vec![dev(&t.r1), commitment(fp(&t.m)), dev(&t.r2)];
    let r = sign_out_entry(&mut t.log, &t.d2, next, 130, &t.kit, &[]);
    assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    assert_eq!(t.log.state(), &before, "nothing was appended");

    let next = vec![rec, commitment(fp(&t.m)), dev(&t.r1)];
    let state = sign_out_entry(&mut t.log, &t.d2, next, 130, &t.r2, &[]).expect("out");
    assert!(!state.keys.contains_key(&own));
    assert!(state.keys.contains_key(&t.d1.public_key()));
}

/// A device key whose private half this computer does not hold.
struct Claims(PublicKey, StoredKey);

impl Signer for Claims {
    fn public_key(&self) -> PublicKey {
        self.0.clone()
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, id_core::Error> {
        self.1.sign(framed)
    }
}

#[test]
fn a_computer_signs_out_only_itself() {
    let mut t = two();
    let before = t.log.state().clone();
    // The first computer, with its own rotation key, claims the second's
    // device key; so does the email login with its managed key.
    let claims = Claims(t.d2.public_key(), t.d1.clone());
    for signer in [&t.r1, &t.m] {
        let mut next = before.next.clone();
        next.retain(|c| c.key != fp(signer));
        let r = sign_out_entry(&mut t.log, &claims, next, 130, signer, &[]);
        assert_eq!(r.map(|_| ()), Err(AccountError::NotADevice));
    }
    assert_eq!(t.log.state(), &before, "nothing was appended");
}

#[test]
fn signing_out_with_a_key_not_committed_is_refused() {
    let mut t = two();
    let before = t.log.state().clone();
    let stranger = key(&t.store, "stranger");
    let next = vec![dev(&t.r1), commitment(fp(&t.m)), dev(&t.r2), t.rec()];
    let r = sign_out_entry(&mut t.log, &t.d2, next, 130, &stranger, &[]);
    assert_eq!(
        r.map(|_| ()),
        Err(AccountError::Log(LogError::NotCommitted(3)))
    );
    assert_eq!(t.log.state(), &before, "nothing was appended");
}
