// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Fixed signers and key logs, so a test signs the same on every run, and
//! the vector files.

#![allow(dead_code)]

use id_backup::hpke::{Agreement, Kem, Secret};
use id_core::log::{Kind, State};
use id_core::{Digest, Error, KeyAlg, PrincipalId, PublicKey, Signer};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// A computer: an Ed25519 signing key from the seed `n`, and a P-256
/// encryption key from the secret `n`.
pub struct Computer {
    pair: Ed25519KeyPair,
    pub encryption: Secret,
}

impl Computer {
    pub fn new(n: u8) -> Self {
        Computer {
            pair: Ed25519KeyPair::from_seed_unchecked(&[n; 32]).expect("seed"),
            encryption: Secret::new(Kem::P256, &[n; 32]).expect("a P-256 secret"),
        }
    }

    /// Its encryption key as the key log holds it.
    pub fn encryption_key(&self) -> Vec<u8> {
        [&[0x02][..], &self.encryption.public_key()].concat()
    }
}

impl Signer for Computer {
    fn public_key(&self) -> PublicKey {
        PublicKey::new(KeyAlg::Ed25519, self.pair.public_key().as_ref().to_vec()).expect("key")
    }

    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.pair.sign(framed).as_ref().to_vec())
    }
}

/// An account's keys with `computers` in it.
pub fn state(computers: &[&Computer]) -> State {
    let keys: BTreeMap<_, _> = computers
        .iter()
        .map(|c| (c.public_key(), Some(c.encryption_key())))
        .collect();
    State {
        id: PrincipalId::new("did:iso:test").expect("an id"),
        kind: Kind::Person,
        controller: None,
        keys,
        next: Vec::new(),
        bindings: BTreeMap::new(),
        owners: Default::default(),
        head: Digest::of("test", b"head"),
        seq: 0,
        at: 0,
    }
}

pub fn vectors(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../id-core/tests/vectors")
        .join(name)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Lines of `name value…`, without comments and blank lines.
pub fn read(name: &str) -> Vec<Vec<String>> {
    std::fs::read_to_string(vectors(name))
        .expect("the vectors")
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split(' ').map(str::to_owned).collect())
        .collect()
}

/// Whether this run writes the vector files instead of checking them.
pub fn writing() -> bool {
    std::env::var_os("ISONOMIC_WRITE_BACKUP_VECTORS").is_some()
}
