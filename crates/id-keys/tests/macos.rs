// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Mac key store against the real keychain. Runs only on a Mac, and only
//! when asked, because it writes to the login keychain and may prompt:
//!
//! ```sh
//! cargo test -p id-keys --test macos -- --ignored --nocapture
//! ```
#![cfg(target_os = "macos")]

use id_core::{frame, KeyAlg};
use id_keys::{KeyError, KeyHandle, KeyStore, MacKeyStore};
use std::time::{SystemTime, UNIX_EPOCH};

fn label(alg: &str) -> String {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos());
    format!("test-{alg}-{}", t.unwrap_or(0))
}

#[test]
#[ignore = "writes to the login keychain; run by hand on a Mac"]
fn keys_live_in_the_keychain_sign_and_are_destroyed() {
    let store = MacKeyStore::new();
    println!("P-256 keys are held by: {:?}", store.p256_protection());

    for (alg, name) in [(KeyAlg::P256, "p256"), (KeyAlg::Ed25519, "ed25519")] {
        let label = label(name);
        let handle = store.generate(alg, &label).expect("generate");
        assert_eq!(store.generate(alg, &label), Err(KeyError::Exists));
        let public = store.public_key(&handle).expect("public key");
        assert_eq!(public.alg, alg);

        // A fresh store finds the same key, and its signatures verify.
        let again = MacKeyStore::new();
        assert!(again.handles().contains(&handle), "{name} not listed");
        let sig = again.sign(&handle, &frame("test", b"hello")).expect("sign");
        public.verify("test", b"hello", &sig).expect("verifies");

        store.delete(&handle).expect("delete");
        assert_eq!(store.public_key(&handle), Err(KeyError::NotFound));
        assert_eq!(store.sign(&KeyHandle(label), b"x"), Err(KeyError::NotFound));
    }
}

#[test]
#[ignore = "writes to the login keychain; run by hand on a Mac"]
fn a_p256_key_signs_typed_data_with_low_s() {
    use id_keys::StoredKey;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use std::sync::Arc;
    let store = Arc::new(MacKeyStore::new());
    let key = StoredKey::generate(store.clone(), KeyAlg::P256, &label("digest")).expect("generate");
    let public =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&id_core::Signer::public_key(&key).bytes)
            .expect("key");
    for n in 0..32u8 {
        let data = id_keys::TypedData::new(&[n; 32], &[1; 32]);
        let digest = data.digest();
        let sig = key.sign_typed(&data).expect("sign");
        let parsed = p256::ecdsa::Signature::from_slice(&sig).expect("r and s");
        assert!(parsed.normalize_s().is_none(), "high s for digest {n}");
        assert!(
            public.verify_prehash(&digest, &parsed).is_ok(),
            "digest {n}"
        );
    }
    let ed = store
        .generate(KeyAlg::Ed25519, &label("digest-ed"))
        .expect("generate");
    assert_eq!(
        store.sign_typed(&ed, &id_keys::TypedData::new(&[1; 32], &[1; 32])),
        Err(KeyError::Unsupported(KeyAlg::Ed25519))
    );
    store.delete(&ed).expect("delete");
    let handle = key.handle().clone();
    key.destroy().expect("destroy");
    assert_eq!(
        store.sign_typed(&handle, &id_keys::TypedData::new(&[1; 32], &[1; 32])),
        Err(KeyError::NotFound)
    );
}
