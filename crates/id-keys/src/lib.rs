// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Key stores.
//!
//! A key store creates keys, signs with them and deletes them. It has no way
//! to hand out a private key: there is no export call in the trait, so code
//! above a store cannot leak what it never sees.
//!
//! This crate ships the in-memory store used by tests and by keys that only
//! need to live as long as a process, and, on a Mac, the store backed by the
//! secure chip and the keychain.

#[cfg(target_os = "macos")]
mod macos;
mod memory;

#[cfg(target_os = "macos")]
pub use macos::MacKeyStore;
pub use memory::MemoryKeyStore;

use id_core::{Error, KeyAlg, PublicKey, Signer};
use std::fmt;
use std::sync::Arc;

/// Names one key inside one store. It is a label, not key material.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyHandle(pub String);

/// How well a store protects its private keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protection {
    /// Keys live in process memory and die with it.
    Memory,
    /// Keys are held by the operating system's keychain.
    OsKeychain,
    /// Keys are generated in, and never leave, a hardware secure chip.
    Hardware,
}

/// Why a key-store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// No key with that handle.
    NotFound,
    /// A key with that label already exists.
    Exists,
    /// This store cannot make keys of that scheme.
    Unsupported(KeyAlg),
    /// The store itself failed.
    Store(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotFound => write!(f, "no such key"),
            KeyError::Exists => write!(f, "a key with that label already exists"),
            KeyError::Unsupported(alg) => write!(f, "this store cannot hold {alg:?} keys"),
            KeyError::Store(why) => write!(f, "key store failed: {why}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// A place that holds private keys and signs with them.
pub trait KeyStore: Send + Sync {
    /// Creates a new key under `label`.
    fn generate(&self, alg: KeyAlg, label: &str) -> Result<KeyHandle, KeyError>;
    /// The public half of a key.
    fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, KeyError>;
    /// Signs `framed` (the output of `id_core::frame`) with a key.
    fn sign(&self, key: &KeyHandle, framed: &[u8]) -> Result<Vec<u8>, KeyError>;
    /// Signs typed data with a P-256 key: its digest as it is, hashing
    /// nothing more, as `r ‖ s` with `s` in the lower half of the group
    /// order, which is what an account contract checks.
    ///
    /// [`KeyError::Unsupported`] with [`KeyAlg::Ed25519`] for an Ed25519 key,
    /// and with [`KeyAlg::P256`] from a store that cannot sign typed data.
    fn sign_typed(&self, key: &KeyHandle, data: &TypedData) -> Result<[u8; 64], KeyError> {
        let _ = (key, data);
        Err(KeyError::Unsupported(KeyAlg::P256))
    }
    /// Destroys a key. Afterwards nothing can sign with it again.
    fn delete(&self, key: &KeyHandle) -> Result<(), KeyError>;
    /// Every key in the store.
    fn handles(&self) -> Vec<KeyHandle>;
    /// How this store protects its keys.
    fn protection(&self) -> Protection;
}

/// One key in a store, usable wherever a [`Signer`] is expected.
#[derive(Clone)]
pub struct StoredKey {
    store: Arc<dyn KeyStore>,
    handle: KeyHandle,
    public: PublicKey,
}

impl StoredKey {
    /// Creates a key in `store` and returns a signer for it.
    pub fn generate(store: Arc<dyn KeyStore>, alg: KeyAlg, label: &str) -> Result<Self, KeyError> {
        let handle = store.generate(alg, label)?;
        Self::open(store, handle)
    }

    /// A signer for an existing key.
    pub fn open(store: Arc<dyn KeyStore>, handle: KeyHandle) -> Result<Self, KeyError> {
        let public = store.public_key(&handle)?;
        Ok(StoredKey {
            store,
            handle,
            public,
        })
    }

    /// The key's handle.
    pub fn handle(&self) -> &KeyHandle {
        &self.handle
    }

    /// Destroys the key in its store.
    pub fn destroy(self) -> Result<(), KeyError> {
        self.store.delete(&self.handle)
    }
}

/// Typed data in the form the chain signs (EIP-712): the digest
/// `keccak256(0x19 ‖ 0x01 ‖ domain separator ‖ struct hash)`.
///
/// There is no way to sign a bare digest. A bare digest is the hash of some
/// message, and nothing in it says which: the SHA-256 of a framed message
/// that [`Signer::sign`] signs is one too, so a store that signed any digest
/// handed to it could sign anything its keys sign elsewhere. This digest is
/// always a Keccak hash of bytes that start `0x19 0x01`, which no framed
/// message does, and the domain separator names the contract and the chain
/// it is for. Which typed data to sign is still the caller's to get right:
/// build it from what the person was shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TypedData {
    digest: [u8; 32],
}

impl TypedData {
    /// The typed data with this domain separator and struct hash.
    pub fn new(domain_separator: &[u8; 32], struct_hash: &[u8; 32]) -> Self {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        hasher.update([0x19, 0x01]);
        hasher.update(domain_separator);
        hasher.update(struct_hash);
        TypedData {
            digest: hasher.finalize().into(),
        }
    }

    /// The 32 bytes that are signed.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl StoredKey {
    /// Signs typed data, as [`KeyStore::sign_typed`], and checks the
    /// signature against the key's public half before handing it out.
    pub fn sign_typed(&self, data: &TypedData) -> Result<[u8; 64], KeyError> {
        if self.public.alg != KeyAlg::P256 {
            return Err(KeyError::Unsupported(self.public.alg));
        }
        let sig = self.store.sign_typed(&self.handle, data)?;
        if !p256_low_s_valid(&self.public.bytes, &data.digest, &sig) {
            return Err(KeyError::Store(
                "the store's signature does not check".into(),
            ));
        }
        Ok(sig)
    }
}

/// `r ‖ s` in the lower half of the group order.
pub(crate) fn low_s(sig: p256::ecdsa::Signature) -> [u8; 64] {
    let low = sig.normalize_s().unwrap_or(sig);
    let mut out = [0; 64];
    out.copy_from_slice(&low.to_bytes());
    out
}

/// Whether `sig` is a low-`s` signature of the ready `digest` by the P-256
/// key `public` (SEC 1 bytes).
fn p256_low_s_valid(public: &[u8], digest: &[u8; 32], sig: &[u8; 64]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(public) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_slice(sig) else {
        return false;
    };
    sig.normalize_s().is_none() && key.verify_prehash(digest, &sig).is_ok()
}

impl Signer for StoredKey {
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        self.store
            .sign(&self.handle, framed)
            .map_err(|e| Error::Signer(e.to_string()))
    }
}
