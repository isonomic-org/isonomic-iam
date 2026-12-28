// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A root: the 32 bytes a backup's three values come from, whatever
//! brought them. The owner wallet's signature brings one
//! ([`crate::wallet`]); the recovery kit's seed is another kind, kept for
//! when kits return.

use crate::hpke::{Kem, Secret};
use id_core::{Error, KeyAlg, PublicKey, Signer};
use ring::hkdf;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::fmt;
use zeroize::Zeroizing;

/// The salt of the three values, the kit's own since it had them first.
const SALT: &[u8] = b"isonomic-id/v1";

struct Len32;

impl hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// HKDF-SHA256 of `ikm` with `salt`, to 32 bytes for `info`.
pub(crate) fn hkdf32(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is a valid HKDF-SHA256 output length, so neither step fails.
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(info, Len32)
        .and_then(|okm| okm.fill(out.as_mut_slice()))
        .expect("32 bytes from HKDF");
    out
}

/// What a backup's values come from. Kept in memory only while it is used.
pub struct Root(Zeroizing<[u8; 32]>);

impl Root {
    pub(crate) fn new(bytes: Zeroizing<[u8; 32]>) -> Self {
        Root(bytes)
    }

    /// The root of a recovery kit: its seed.
    #[must_use]
    pub fn of_kit_seed(seed: &[u8; 32]) -> Self {
        Root(Zeroizing::new(*seed))
    }

    /// The name the pointer to the backup is found by. The service sees it,
    /// hashed under the domain [`id_core::backup::POINTER`], so it opens
    /// nothing.
    #[must_use]
    pub fn find(&self) -> [u8; 32] {
        *self.derive(b"backup-find")
    }

    /// The X25519 secret that computers seal a backup's keys to, as the
    /// seed of the sealing key. Never sent anywhere.
    #[must_use]
    pub fn wrap_seed(&self) -> Zeroizing<[u8; 32]> {
        self.derive(b"backup-wrap")
    }

    /// The sealing key of [`Root::wrap_seed`], which opens a root's wraps.
    #[must_use]
    pub fn wrap_key(&self) -> Secret {
        // Every 32 bytes are an X25519 secret.
        Secret::new(Kem::X25519, &self.wrap_seed()).expect("an X25519 secret")
    }

    /// The key that signs an undo, a purge and a pointer rewrite of the
    /// backup. Its public half is what the service keeps.
    #[must_use]
    pub fn auth(&self) -> BackupAuthKey {
        let secret = self.derive(b"backup-auth");
        // Every 32 bytes are an Ed25519 seed.
        let pair = Ed25519KeyPair::from_seed_unchecked(secret.as_slice()).expect("an Ed25519 seed");
        BackupAuthKey { pair }
    }

    fn derive(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        hkdf32(SALT, self.0.as_slice(), &[info])
    }
}

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Root")
    }
}

/// The key a root signs for its backup with ([`Root::auth`]).
pub struct BackupAuthKey {
    pair: Ed25519KeyPair,
}

impl Signer for BackupAuthKey {
    fn public_key(&self) -> PublicKey {
        PublicKey {
            alg: KeyAlg::Ed25519,
            bytes: self.pair.public_key().as_ref().to_vec(),
        }
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.pair.sign(framed).as_ref().to_vec())
    }
}

impl fmt::Debug for BackupAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupAuthKey")
    }
}
