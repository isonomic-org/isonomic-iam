// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's keys, made from a seed, for tests.

use id_core::{KeyAlg, PublicKey};
use id_eth::admission::Key;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature, SigningKey};

/// A computer's key, whose signatures are over a digest as it is.
pub struct Computer(SigningKey);

impl Computer {
    pub fn new(seed: u8) -> Self {
        Computer(SigningKey::from_slice(&[seed; 32]).expect("a key"))
    }

    pub fn key(&self) -> PublicKey {
        let point = self.0.verifying_key().to_encoded_point(false);
        PublicKey::new(KeyAlg::P256, point.as_bytes().to_vec()).expect("a P-256 key")
    }

    pub fn id(&self) -> [u8; 32] {
        Key::Public(self.key()).id()
    }

    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        let signature: Signature = self.0.sign_prehash(digest).expect("a signature");
        let low = signature.normalize_s().unwrap_or(signature);
        low.to_bytes().to_vec()
    }
}
