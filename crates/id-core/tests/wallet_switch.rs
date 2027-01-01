// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reject the withdrawn wallet field even on correctly signed entries.

use ciborium::Value;
use id_core::log::{Commitment, Directory, Kind, Log, LogError, Op, DOMAIN};
use id_core::{from_cbor, to_cbor, KeyAlg, Signed, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

fn extra(entry: &Signed, key: &StoredKey, field: &str, value: Value) -> Signed {
    let mut body: Value = from_cbor(entry.payload()).expect("entry");
    body.as_map_mut().expect("map").push((field.into(), value));
    Signed::seal(DOMAIN, to_cbor(&body).expect("encode"), key).expect("sign")
}

#[test]
fn unknown_fields_are_malformed_even_with_a_committed_signer() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let key = |label| StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key");
    let (device, r1, r2) = (key("device"), key("r1"), key("r2"));
    let next = |k: &StoredKey| vec![Commitment::device(&k.public_key())];
    let add = vec![Op::add(device.public_key())];
    let mut log = Log::create(Kind::Person, None, add, next(&r1), 1, &device).expect("log");
    let mut directory = Directory::default();
    let before = directory
        .accept(log.entries(), &[])
        .expect("prefix")
        .clone();
    let version = directory.version();
    log.append(vec![], next(&r2), 2, &r1, &[]).expect("rotate");
    for (field, value) in [
        ("vch", Value::Null),
        ("vch", Value::Map(vec![])),
        ("unknown", Value::Null),
        ("seq", Value::from(1)),
    ] {
        let first = extra(&log.entries()[0], &device, field, value.clone());
        assert_eq!(
            Log::open(vec![first], &[]).err(),
            Some(LogError::Malformed(0))
        );
        let mut bad = log.entries().to_vec();
        bad[1] = extra(&bad[1], &r1, field, value);
        assert_eq!(
            Log::open(bad.clone(), &[]).err(),
            Some(LogError::Malformed(1))
        );
        assert_eq!(directory.accept(&bad, &[]), Err(LogError::Malformed(1)));
        assert_eq!(directory.version(), version);
        assert_eq!(directory.state(log.id()), Some(&before));
    }
    assert_eq!(directory.accept(log.entries(), &[]), Ok(log.state()));
}
