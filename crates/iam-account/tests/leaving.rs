// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signing a computer out when the usual keys cannot sign: near the log's
//! end, where only the recovery kit can, and when the key store fails.

use iam_account::{sign_out_entry, sign_out_next, AccountError};
use id_core::log::{Commitment, Kind, Log, LogError, Op, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::{Error, KeyAlg, PublicKey, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::Ed25519, label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn rec(k: &StoredKey) -> Commitment {
    Commitment::recovery(&k.public_key())
}

struct Home {
    store: Arc<dyn KeyStore>,
    log: Log,
    device: StoredKey,
    rotation: StoredKey,
    other: StoredKey,
    kit: StoredKey,
}

/// An account of `len` entries, with this computer's rotation key, another
/// device-role key and the kit committed.
fn home(len: usize) -> Home {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let [device, other, kit] = ["device", "other", "kit"].map(|n| key(&store, n));
    let mut rotation = key(&store, "r0");
    let next = |r: &StoredKey| vec![dev(r), dev(&other), rec(&kit)];
    let add = vec![Op::add(device.public_key())];
    let mut log = Log::create(Kind::Person, None, add, next(&rotation), 0, &device).expect("new");
    for i in 1..len {
        let fresh = key(&store, &format!("r{i}"));
        log.append(vec![], next(&fresh), 0, &rotation, &[])
            .expect("append");
        rotation = fresh;
    }
    Home {
        store,
        log,
        device,
        rotation,
        other,
        kit,
    }
}

#[test]
fn the_kit_signs_a_computer_out_where_no_other_key_can_sign() {
    let mut h = home(MAX_ENTRIES - RECOVERY_ENTRIES);
    let before = h.log.state().clone();
    let at = h.log.entries().len() as u64;
    let own = h.rotation.public_key().fingerprint();
    let next = sign_out_next(&before, &own);
    let r = sign_out_entry(&mut h.log, &h.device, next, 1, &h.rotation, &[]);
    let kept = LogError::KeptForRecovery(at);
    assert_eq!(r.map(|_| ()), Err(AccountError::Log(kept)));

    let kit2 = key(&h.store, "kit2");
    let spare = key(&h.store, "spare");
    for next in [
        // Both device-role keys gone, one added, and no kit left.
        vec![rec(&kit2)],
        vec![dev(&h.other), dev(&spare), rec(&kit2)],
        vec![dev(&h.other), dev(&kit2), rec(&kit2)],
        vec![dev(&h.other)],
    ] {
        let r = sign_out_entry(&mut h.log, &h.device, next, 1, &h.kit, &[]);
        assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
    }
    assert_eq!(h.log.state(), &before, "nothing was appended");

    let next = vec![dev(&h.other), rec(&kit2)];
    let state = sign_out_entry(&mut h.log, &h.device, next, 1, &h.kit, &[]).expect("kit");
    assert!(state.keys.is_empty());
}

#[test]
fn the_kit_signs_no_computer_out_while_its_own_key_can() {
    let mut h = home(2);
    let kit2 = key(&h.store, "kit2");
    let next = vec![dev(&h.other), rec(&kit2)];
    let r = sign_out_entry(&mut h.log, &h.device, next, 1, &h.kit, &[]);
    assert_eq!(r.map(|_| ()), Err(AccountError::BadEntry));
}

/// A device key whose store does not sign, as when it is locked.
struct Locked(PublicKey);

impl Signer for Locked {
    fn public_key(&self) -> PublicKey {
        self.0.clone()
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Signer("locked".into()))
    }
}

#[test]
fn a_device_key_that_cannot_sign_is_a_signing_failure() {
    let mut h = home(1);
    let own = h.rotation.public_key().fingerprint();
    let next = sign_out_next(h.log.state(), &own);
    let locked = Locked(h.device.public_key());
    let r = sign_out_entry(&mut h.log, &locked, next, 1, &h.rotation, &[]);
    let failed = AccountError::Log(LogError::Signing);
    assert_eq!(failed.code(), "log_signing_failed");
    assert_eq!(r.map(|_| ()), Err(failed));
}
