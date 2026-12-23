// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An entry an outside account vouches for is taken by test builds only. CI
//! runs this with the feature `wallet-join-draft` and without it.

use id_core::log::{Binding, BindingCheck, Commitment, Kind, Log, LogError, Newcomer, Op, Vouch};
use id_core::{KeyAlg, PrincipalId, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

/// Agrees to everything.
struct Yes;

impl BindingCheck for Yes {
    fn scheme(&self) -> &str {
        "yes"
    }
    fn verify(&self, _: &PrincipalId, _: &Binding) -> bool {
        true
    }
    fn owns(&self, _: &PrincipalId, _: &Binding) -> bool {
        true
    }
    fn vouches(&self, _: &PrincipalId, _: &Binding, _: &Newcomer<'_>) -> bool {
        true
    }
}

#[test]
fn a_vouched_entry_is_for_test_builds_only() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let key = |label| StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key");
    let (device, r1, r2) = (key("device"), key("r1"), key("r2"));
    let next = |k: &StoredKey| vec![Commitment::device(&k.public_key())];
    let add = vec![Op::add(device.public_key())];
    let mut log = Log::create(Kind::Person, None, add, next(&r1), 1, &device).expect("log");
    let owner = Binding {
        scheme: "yes".into(),
        subject: vec![1],
        proof: vec![2],
    };
    log.append(vec![Op::Bind(owner)], next(&r2), 2, &r1, &[&Yes])
        .expect("bind");
    let vouch = Vouch {
        scheme: "yes".into(),
        account: vec![1],
        deadline: 9,
        chain_id: 1,
        proof: vec![3],
    };
    let (new, rotation) = (key("new"), key("new-rotation"));
    let rotation = rotation.public_key().fingerprint();
    let taken = log
        .append_vouched(rotation, vouch, 3, &new, &[&Yes])
        .map(|state| state.keys.len());
    if cfg!(feature = "wallet-join-draft") {
        assert_eq!(taken, Ok(2));
    } else {
        assert_eq!(taken, Err(LogError::NotVouched(2)));
        assert_eq!(log.entries().len(), 2);
    }
}
