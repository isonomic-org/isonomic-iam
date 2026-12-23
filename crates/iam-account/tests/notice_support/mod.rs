// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An email account to let computers into, and notices to tell of them,
//! shared by the notice tests.

#![allow(dead_code)]

use iam_account::managed::{
    admission_next, admit_entry, commit_managed_entry, commitment as managed, Handover, Joining,
};
use iam_account::notice::{self, Notice, SignedNotice};
use iam_account::{sign_out_entry, Account, JoinWay, SignOutKeys};
use id_core::log::{self, Commitment, Kind, Log, Op};
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use serde::Serialize;
use std::cell::Cell;
use std::sync::Arc;

pub fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

pub fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

pub fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

/// An email account: the first computer's genesis entry at 100, then the
/// entry at 110 that commits the email login's first managed key. The keys
/// held are the ones that may sign the next entry.
pub struct World {
    pub store: Arc<dyn KeyStore>,
    pub log: Log,
    /// The first computer's device key.
    pub first: StoredKey,
    /// The first computer's current rotation key.
    pub rot: StoredKey,
    /// The recovery kit's current key.
    pub kit: StoredKey,
    /// The email login's current managed key.
    pub managed: StoredKey,
    /// How many keys were made, so that each gets a label of its own.
    pub made: Cell<usize>,
}

pub fn email_account() -> World {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = Op::add(d1.public_key());
    let mut log =
        Log::create(Kind::Person, None, vec![add], vec![dev(&r1), rec], 100, &d1).expect("new");
    let (r2, m1) = (key(&store, "r2"), key(&store, "m1"));
    let next = vec![dev(&r2), managed(fp(&m1)), rec];
    commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[]).expect("commit");
    World {
        store,
        log,
        first: d1,
        rot: r2,
        kit,
        managed: m1,
        made: Cell::new(0),
    }
}

impl World {
    pub fn key(&self, label: &str) -> StoredKey {
        let n = self.made.get() + 1;
        self.made.set(n);
        key(&self.store, &format!("{label}-{n}"))
    }

    /// The email login lets `device` in with the email code. Returns the
    /// new computer's rotation key.
    pub fn join_by_email(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let then = self.key("managed");
        let keys = Handover {
            now: fp(&self.managed),
            then: fp(&then),
        };
        let next = admission_next(self.log.state(), keys, fp(&rotation));
        let joining = Joining {
            key: device.public_key(),
            rotation: fp(&rotation),
        };
        admit_entry(&mut self.log, joining, keys, next, at, &self.managed, &[]).expect("admit");
        self.managed = then;
        rotation
    }

    /// The recovery kit lets `device` in, and commits the kit's next key
    /// in place of its own. Returns the new computer's rotation key.
    pub fn join_by_kit(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let kit = self.key("kit");
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(&self.kit));
        next.push(Commitment::recovery(&kit.public_key()));
        next.push(dev(&rotation));
        let ops = vec![Op::add(device.public_key())];
        self.log
            .append(ops, next, at, &self.kit, &[])
            .expect("kit adds");
        self.kit = kit;
        rotation
    }

    /// The first computer approves `device` with its rotation key, and
    /// commits its own next one. Returns the new computer's rotation key.
    pub fn join_by_approval(&mut self, device: &StoredKey, at: u64) -> StoredKey {
        let rotation = self.key("rotation");
        let rot = self.key("rot");
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(&self.rot));
        next.push(dev(&rot));
        next.push(dev(&rotation));
        let ops = vec![Op::add(device.public_key())];
        self.log
            .append(ops, next, at, &self.rot, &[])
            .expect("approval adds");
        self.rot = rot;
        rotation
    }

    /// The computer with `device` signs itself out with its rotation key.
    pub fn sign_out(&mut self, device: &StoredKey, rotation: &StoredKey, at: u64) {
        let mut next = self.log.state().next.clone();
        next.retain(|c| c.key != fp(rotation));
        let account = Account::local(self.log.id().clone());
        let keys = SignOutKeys {
            device,
            rotation,
            managed: None,
        };
        sign_out_entry(&mut self.log, &account, keys, next, at, &[]).expect("sign out");
    }

    /// The digest of the entry at `seq`.
    pub fn entry(&self, seq: usize) -> Digest {
        self.log.entries()[seq].id(log::DOMAIN)
    }
}

/// The signed notice of `computer`'s latest join, by `way`.
pub fn tell(log: &Log, computer: &StoredKey, way: JoinWay, by: &dyn Signer) -> SignedNotice {
    Notice::of(log, &computer.public_key(), way)
        .expect("notice")
        .sign(by)
        .expect("sign")
}

/// A notice with any fields, as a careless or hostile sender might make.
pub fn claim(
    log: &Log,
    seq: u64,
    entry: Digest,
    computer: &PublicKey,
    way: JoinWay,
    by: &dyn Signer,
) -> SignedNotice {
    Notice {
        version: notice::VERSION,
        account: log.id().clone(),
        seq,
        entry,
        computer: computer.clone(),
        way,
    }
    .sign(by)
    .expect("sign")
}

/// The notice payload with its fields as plain values, to build payloads
/// the notice type itself would never write.
#[derive(Serialize)]
pub struct RawNotice {
    pub v: u8,
    pub acct: PrincipalId,
    pub seq: u64,
    pub entry: Digest,
    pub key: PublicKey,
    pub way: u8,
}

impl RawNotice {
    pub fn of(n: &Notice) -> Self {
        RawNotice {
            v: n.version,
            acct: n.account.clone(),
            seq: n.seq,
            entry: n.entry,
            key: n.computer.clone(),
            way: match n.way {
                JoinWay::EmailCode => 1,
                JoinWay::RecoveryKit => 2,
                JoinWay::Approval => 3,
            },
        }
    }

    pub fn seal(&self, by: &dyn Signer) -> Signed {
        Signed::seal(notice::DOMAIN, to_cbor(self).expect("encode"), by).expect("seal")
    }
}
