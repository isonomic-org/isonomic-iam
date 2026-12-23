// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared by the tests that open an identity: a key store, new identities
//! with a kit committed, and checks that a refused change leaves the log as
//! it was.

use id_core::log::{Commitment, Kind, Log, LogError, Op, State};
use id_core::{KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use id_recovery::RecoveryKit;
use std::sync::Arc;

pub struct Keys(Arc<dyn KeyStore>, u32);

impl Keys {
    pub fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()), 0)
    }
    pub fn make(&mut self) -> StoredKey {
        self.1 += 1;
        StoredKey::generate(self.0.clone(), KeyAlg::Ed25519, &format!("k{}", self.1)).expect("key")
    }
}

pub fn dev(key: &dyn Signer) -> Commitment {
    Commitment::device(&key.public_key())
}

/// The kit's recovery key `index`, committed under the role `device`.
pub fn as_device(kit: &RecoveryKit, index: u32) -> Commitment {
    dev(&kit.recovery_key(index))
}

/// A new identity whose first entry commits to `next`.
pub fn start(keys: &mut Keys, next: Vec<Commitment>) -> Log {
    let device = keys.make();
    let ops = vec![Op::add(device.public_key())];
    Log::create(Kind::Person, None, ops, next, 100, &device).expect("create")
}

/// A person with one device rotation key and key 0 of `kit`.
pub fn person(keys: &mut Keys, kit: &RecoveryKit) -> (Log, StoredKey) {
    let rotation = keys.make();
    let log = start(keys, vec![dev(&rotation), kit.commitment(0)]);
    (log, rotation)
}

/// `attempt` must be refused with `error` and leave the log as it was.
pub fn refused(
    log: &mut Log,
    error: LogError,
    attempt: impl FnOnce(&mut Log) -> Result<State, LogError>,
) {
    let (state, entries) = (log.state().clone(), log.entries().len());
    assert_eq!(attempt(log).err(), Some(error));
    assert_eq!(*log.state(), state);
    assert_eq!(log.entries().len(), entries);
}

pub fn sign(
    log: &mut Log,
    ops: Vec<Op>,
    next: Vec<Commitment>,
    key: &dyn Signer,
) -> Result<State, LogError> {
    let at = log.state().at + 1;
    log.append(ops, next, at, key, &[]).cloned()
}
