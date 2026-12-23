// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Numbers made into real keys, kits, owners and wallets.

use super::model::{Change, Model, Rot};
use super::KITS;
use id_core::log::{Commitment, Op, Role, State};
use id_core::{Digest, Error, KeyAlg, PrincipalId, PublicKey, Signer};
use id_eth::{bound_address, Address, EthKey};
use id_recovery::RecoveryKit;
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::BTreeMap;

/// An Ed25519 key made from a number, so every run is the same.
pub(crate) struct Ed(Ed25519KeyPair);

impl Ed {
    fn new(tag: u8, n: u64) -> Self {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&n.to_be_bytes());
        seed[31] = tag;
        Ed(Ed25519KeyPair::from_seed_unchecked(&seed).expect("seed"))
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

pub(crate) fn signing_key(n: u64) -> Ed {
    Ed::new(0x51, n)
}

fn enc_key(marker: u8) -> Vec<u8> {
    vec![marker; 32]
}

/// The kits, owners and wallets every life draws on.
pub(crate) struct World {
    pub(crate) kits: Vec<RecoveryKit>,
    pub(crate) owners: Vec<PrincipalId>,
    pub(crate) wallets: Vec<(EthKey, Address)>,
}

impl World {
    pub(crate) fn new() -> Self {
        let vectors = include_str!("../../../../vectors/kit/vectors.txt");
        let phrases = vectors.lines().filter_map(|line| {
            let (name, words) = line.split_once(' ')?;
            name.ends_with(".phrase").then_some(words)
        });
        let kits: Vec<RecoveryKit> = phrases
            .map(|words| RecoveryKit::restore(words).expect("a vector phrase"))
            .collect();
        assert_eq!(kits.len(), KITS);
        let owners = (0..3u8)
            .map(|n| PrincipalId::from_genesis(&Digest::of("test", &[n])))
            .collect();
        let wallet = |n: u8| EthKey::from_seed(&[0x30 + n; 32]);
        let wallets = (0..3).map(|n| (wallet(n), wallet(n).address())).collect();
        World {
            kits,
            owners,
            wallets,
        }
    }

    pub(crate) fn rotation(&self, key: Rot) -> Box<dyn Signer> {
        match key {
            Rot::Device(n) => Box::new(Ed::new(0x52, n)),
            Rot::Kit(kit, index) => Box::new(self.kits[kit].recovery_key(index)),
        }
    }

    pub(crate) fn commitments(&self, next: &[(Rot, Role)]) -> Vec<Commitment> {
        let commit = |(key, role): &(Rot, Role)| Commitment {
            key: self.rotation(*key).public_key().fingerprint(),
            role: *role,
        };
        next.iter().map(commit).collect()
    }

    pub(crate) fn ops(&self, changes: &[Change], id: &PrincipalId) -> Vec<Op> {
        let op = |change: &Change| match change {
            Change::Add(key, enc) => Op::AddKey {
                key: signing_key(*key).public_key(),
                enc: enc.map(|marker| enc_key(marker).into()),
            },
            Change::AddBroken(key) => Op::add(PublicKey {
                alg: KeyAlg::Ed25519,
                bytes: vec![*key as u8; 31],
            }),
            Change::Remove(key) => Op::RemoveKey(signing_key(*key).public_key()),
            Change::Bind { wallet: n, proved } => {
                // An unproved binding carries the wallet's signature over
                // somebody else's ID.
                let signed = if *proved { id } else { &self.owners[0] };
                Op::Bind(self.wallets[*n as usize].0.bind(signed))
            }
            Change::Unbind => Op::Unbind(id_eth::SCHEME.to_string()),
            Change::Owner(owner) => Op::SetController(self.owners[*owner as usize].clone()),
        };
        changes.iter().map(op).collect()
    }

    /// Holds a verified state to the model, field by field.
    pub(crate) fn assert_same(&self, state: &State, model: &Model, id: &PrincipalId, note: &str) {
        let keys: BTreeMap<PublicKey, Option<Vec<u8>>> = model
            .signing
            .iter()
            .map(|(key, enc)| (signing_key(*key).public_key(), enc.map(enc_key)))
            .collect();
        assert_eq!(state.keys, keys, "{note}: signing keys");
        assert_eq!(
            state.next,
            self.commitments(&model.next),
            "{note}: commitments"
        );
        let owner = model.owner.map(|n| self.owners[n as usize].clone());
        assert_eq!(state.controller, owner, "{note}: owner");
        let address = model.wallet.map(|n| self.wallets[n as usize].1);
        assert_eq!(bound_address(state), address, "{note}: wallet");
        let bound = usize::from(model.wallet.is_some());
        assert_eq!(state.bindings.len(), bound, "{note}: bindings");
        assert_eq!((state.seq, state.at), (model.seq, model.at), "{note}");
        assert_eq!(state.id, *id, "{note}: the ID never changes");
    }
}
