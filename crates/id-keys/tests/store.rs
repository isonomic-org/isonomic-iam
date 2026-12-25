// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What every key store must do, run against the in-memory store.

use id_core::{frame, KeyAlg, Signed, Signer};
use id_keys::{KeyError, KeyHandle, KeyStore, MemoryKeyStore, Protection, StoredKey};
use std::sync::Arc;

fn store() -> Arc<dyn KeyStore> {
    Arc::new(MemoryKeyStore::new())
}

#[test]
fn both_schemes_sign_and_verify() {
    let store = store();
    for (alg, label) in [(KeyAlg::Ed25519, "ed"), (KeyAlg::P256, "p256")] {
        let key = StoredKey::generate(store.clone(), alg, label).expect("generate");
        let sealed = Signed::seal("test", b"payload".to_vec(), &key).expect("seal");
        sealed.verify("test").expect("verifies");
        assert_eq!(sealed.signer().alg, alg);
    }
    assert_eq!(store.handles().len(), 2);
    assert_eq!(store.protection(), Protection::Memory);
}

#[test]
fn labels_are_unique_and_missing_keys_are_reported() {
    let store = store();
    store.generate(KeyAlg::Ed25519, "a").expect("generate");
    assert_eq!(store.generate(KeyAlg::P256, "a"), Err(KeyError::Exists));
    let ghost = KeyHandle("ghost".into());
    assert_eq!(store.public_key(&ghost), Err(KeyError::NotFound));
    assert_eq!(store.sign(&ghost, b"x"), Err(KeyError::NotFound));
    assert_eq!(store.delete(&ghost), Err(KeyError::NotFound));
}

#[test]
fn a_deleted_key_can_never_sign_again() {
    let store = store();
    let key = StoredKey::generate(store.clone(), KeyAlg::P256, "device").expect("generate");
    let handle = key.handle().clone();
    let signer = key.clone();
    key.destroy().expect("destroy");
    assert!(signer.sign(&frame("test", b"x")).is_err());
    assert_eq!(store.sign(&handle, b"x"), Err(KeyError::NotFound));
    assert!(store.handles().is_empty());
}

#[test]
fn seeded_keys_are_the_same_on_every_run() {
    let a = MemoryKeyStore::new();
    let b = MemoryKeyStore::new();
    let ha = a.insert_ed25519_seed("k", &[9; 32]).expect("insert");
    let hb = b.insert_ed25519_seed("k", &[9; 32]).expect("insert");
    assert_eq!(a.public_key(&ha), b.public_key(&hb));
    assert_eq!(a.sign(&ha, b"m"), b.sign(&hb, b"m"));
}

fn checks(public: &[u8], digest: &[u8; 32], sig: &[u8; 64]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public).expect("a P-256 key");
    let sig = p256::ecdsa::Signature::from_slice(sig).expect("r and s");
    sig.normalize_s().is_none() && key.verify_prehash(digest, &sig).is_ok()
}

#[test]
fn a_p256_key_signs_a_ready_digest_with_low_s() {
    let store = store();
    let key = StoredKey::generate(store.clone(), KeyAlg::P256, "device").expect("generate");
    let public = key.public_key().bytes;
    // Enough digests that a store which left `s` as it came would show it.
    for n in 0..64u8 {
        let digest = [n; 32];
        let sig = key.sign_digest(&digest).expect("sign");
        assert!(checks(&public, &digest, &sig), "digest {n}");
        assert_eq!(store.sign_digest(key.handle(), &digest), Ok(sig));
    }
}

#[test]
fn a_digest_is_signed_as_it_is_and_not_hashed_again() {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let store = store();
    let key = StoredKey::generate(store, KeyAlg::P256, "device").expect("generate");
    let message = b"not a digest of anything";
    let digest: [u8; 32] = ring::digest::digest(&ring::digest::SHA256, message)
        .as_ref()
        .try_into()
        .expect("32 bytes");
    let sig = key.sign_digest(&digest).expect("sign");
    let public = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key().bytes).expect("key");
    let parsed = p256::ecdsa::Signature::from_slice(&sig).expect("r and s");
    // The signature is of the digest itself, so it checks as the message's.
    assert!(public.verify_prehash(&digest, &parsed).is_ok());
    let twice = ring::digest::digest(&ring::digest::SHA256, &digest);
    assert!(public.verify_prehash(twice.as_ref(), &parsed).is_err());
}

#[test]
fn only_a_p256_key_that_is_there_signs_a_digest() {
    let store = store();
    let ed = StoredKey::generate(store.clone(), KeyAlg::Ed25519, "ed").expect("generate");
    let unsupported = Err(KeyError::Unsupported(KeyAlg::Ed25519));
    assert_eq!(ed.sign_digest(&[1; 32]), unsupported);
    assert_eq!(store.sign_digest(ed.handle(), &[1; 32]), unsupported);
    let ghost = KeyHandle("ghost".into());
    assert_eq!(store.sign_digest(&ghost, &[1; 32]), Err(KeyError::NotFound));
    let key = StoredKey::generate(store.clone(), KeyAlg::P256, "gone").expect("generate");
    let signer = key.clone();
    key.destroy().expect("destroy");
    assert_eq!(signer.sign_digest(&[1; 32]), Err(KeyError::NotFound));
}

#[test]
fn a_store_without_digests_says_so() {
    struct Plain(MemoryKeyStore);
    impl KeyStore for Plain {
        fn generate(&self, alg: KeyAlg, label: &str) -> Result<KeyHandle, KeyError> {
            self.0.generate(alg, label)
        }
        fn public_key(&self, key: &KeyHandle) -> Result<id_core::PublicKey, KeyError> {
            self.0.public_key(key)
        }
        fn sign(&self, key: &KeyHandle, framed: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.0.sign(key, framed)
        }
        fn delete(&self, key: &KeyHandle) -> Result<(), KeyError> {
            self.0.delete(key)
        }
        fn handles(&self) -> Vec<KeyHandle> {
            self.0.handles()
        }
        fn protection(&self) -> Protection {
            self.0.protection()
        }
    }
    let store: Arc<dyn KeyStore> = Arc::new(Plain(MemoryKeyStore::new()));
    let key = StoredKey::generate(store, KeyAlg::P256, "device").expect("generate");
    let unsupported = Err(KeyError::Unsupported(KeyAlg::P256));
    assert_eq!(key.sign_digest(&[1; 32]), unsupported);
}

#[test]
fn a_store_whose_digest_signature_does_not_check_is_refused() {
    // A store that answers for one key with another key's signature.
    struct Swapped(MemoryKeyStore);
    impl KeyStore for Swapped {
        fn generate(&self, alg: KeyAlg, label: &str) -> Result<KeyHandle, KeyError> {
            self.0.generate(alg, label)
        }
        fn public_key(&self, key: &KeyHandle) -> Result<id_core::PublicKey, KeyError> {
            self.0.public_key(key)
        }
        fn sign(&self, key: &KeyHandle, framed: &[u8]) -> Result<Vec<u8>, KeyError> {
            self.0.sign(key, framed)
        }
        fn sign_digest(&self, _: &KeyHandle, digest: &[u8; 32]) -> Result<[u8; 64], KeyError> {
            self.0.sign_digest(&KeyHandle("other".into()), digest)
        }
        fn delete(&self, key: &KeyHandle) -> Result<(), KeyError> {
            self.0.delete(key)
        }
        fn handles(&self) -> Vec<KeyHandle> {
            self.0.handles()
        }
        fn protection(&self) -> Protection {
            self.0.protection()
        }
    }
    let inner = MemoryKeyStore::new();
    inner.generate(KeyAlg::P256, "other").expect("generate");
    let store: Arc<dyn KeyStore> = Arc::new(Swapped(inner));
    let key = StoredKey::generate(store, KeyAlg::P256, "device").expect("generate");
    assert!(matches!(key.sign_digest(&[1; 32]), Err(KeyError::Store(_))));
}

#[test]
fn a_p256_key_from_a_fixed_secret_is_the_same_on_every_run() {
    let a = MemoryKeyStore::new();
    let b = MemoryKeyStore::new();
    let ha = a.insert_p256_secret("k", &[7; 32]).expect("insert");
    let hb = b.insert_p256_secret("k", &[7; 32]).expect("insert");
    assert_eq!(a.public_key(&ha), b.public_key(&hb));
    assert_eq!(a.sign_digest(&ha, &[3; 32]), b.sign_digest(&hb, &[3; 32]));
    // Framed signing with the same key works and verifies as usual.
    let key = StoredKey::open(Arc::new(a), ha).expect("open");
    let sealed = Signed::seal("test", b"payload".to_vec(), &key).expect("seal");
    sealed.verify("test").expect("verifies");
    // Zero and the group order are no keys.
    assert!(b.insert_p256_secret("zero", &[0; 32]).is_err());
    assert!(b.insert_p256_secret("max", &[0xff; 32]).is_err());
}
