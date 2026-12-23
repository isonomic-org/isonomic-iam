// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Keys that can be written down. Only the stand-in has such a store: a key
//! store proper never hands a private key out.

use id_core::{KeyAlg, PublicKey};
use id_keys::{KeyError, KeyHandle, KeyStore, Protection};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

/// P-256 keys, each with its private half as PKCS #8 bytes.
#[derive(Default)]
pub(super) struct PlainKeys(Mutex<BTreeMap<String, Vec<u8>>>);

fn failed(what: &str) -> KeyError {
    KeyError::Store(what.into())
}

fn pair(pkcs8: &[u8]) -> Result<EcdsaKeyPair, KeyError> {
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8,
        &SystemRandom::new(),
    )
    .map_err(|_| failed("not a P-256 key"))
}

impl PlainKeys {
    fn keys(&self) -> Result<MutexGuard<'_, BTreeMap<String, Vec<u8>>>, KeyError> {
        self.0.lock().map_err(|_| failed("lock poisoned"))
    }

    /// Puts a key back under the label it had.
    pub(super) fn insert(&self, label: &str, pkcs8: Vec<u8>) -> Result<KeyHandle, KeyError> {
        pair(&pkcs8)?;
        let mut keys = self.keys()?;
        if keys.contains_key(label) {
            return Err(KeyError::Exists);
        }
        keys.insert(label.to_string(), pkcs8);
        Ok(KeyHandle(label.to_string()))
    }

    /// The private key, to be written down.
    pub(super) fn plain(&self, key: &KeyHandle) -> Result<Vec<u8>, KeyError> {
        self.keys()?.get(&key.0).cloned().ok_or(KeyError::NotFound)
    }
}

impl KeyStore for PlainKeys {
    fn generate(&self, alg: KeyAlg, label: &str) -> Result<KeyHandle, KeyError> {
        if alg != KeyAlg::P256 {
            return Err(KeyError::Unsupported(alg));
        }
        let rng = SystemRandom::new();
        let made = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| failed("key generation failed"))?;
        self.insert(label, made.as_ref().to_vec())
    }

    fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, KeyError> {
        let pair = pair(&self.plain(key)?)?;
        PublicKey::new(KeyAlg::P256, pair.public_key().as_ref().to_vec())
            .map_err(|e| KeyError::Store(e.to_string()))
    }

    fn sign(&self, key: &KeyHandle, framed: &[u8]) -> Result<Vec<u8>, KeyError> {
        let signed = pair(&self.plain(key)?)?.sign(&SystemRandom::new(), framed);
        let signature = signed.map_err(|_| failed("signing failed"))?;
        Ok(signature.as_ref().to_vec())
    }

    fn delete(&self, key: &KeyHandle) -> Result<(), KeyError> {
        let gone = self.keys()?.remove(&key.0);
        gone.map(|_| ()).ok_or(KeyError::NotFound)
    }

    fn handles(&self) -> Vec<KeyHandle> {
        let keys = self.keys();
        keys.map(|keys| keys.keys().cloned().map(KeyHandle).collect())
            .unwrap_or_default()
    }

    fn protection(&self) -> Protection {
        Protection::Memory
    }
}
