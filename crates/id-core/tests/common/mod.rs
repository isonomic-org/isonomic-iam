// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An Ed25519 signer from a fixed seed, so a test signs the same on every
//! run.

use id_core::{Error, KeyAlg, PublicKey, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};

pub struct Ed(Ed25519KeyPair);

impl Ed {
    pub fn seeded(seed: &[u8; 32]) -> Self {
        Ed(Ed25519KeyPair::from_seed_unchecked(seed).expect("seed"))
    }
}

impl Signer for Ed {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.0.public_key().as_ref().to_vec()).expect("key")
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign(framed).as_ref().to_vec())
    }
}
