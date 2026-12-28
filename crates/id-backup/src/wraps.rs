// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The list of a backup's key wraps: the backup key sealed to each party
//! that may open it, kept beside the snapshots and readable by anyone, as
//! it holds no secret.
//!
//! A party is a computer of the account, sealed to its encryption key from
//! the key log (DHKEM(P-256)), or a root (DHKEM(X25519)) that an
//! established computer recorded. The computer that writes the list signs
//! it under [`id_core::backup::WRAPS`]; the one that records a root signs
//! that under [`id_core::backup::WRAPS_ROOT`]. Each wrap is HPKE in base
//! mode, with the info `isonomic-iam/v1/backup-wraps` and, as associated
//! data, the backup's name and key number:
//! `len(name) ‖ name ‖ key number`, both numbers 8 bytes big-endian.

use crate::hpke::{self, Agreement, Kem, Sealed};
use crate::root::Root;
use id_core::backup::{WRAPS, WRAPS_ROOT};
use id_core::log::State;
use id_core::{frame, from_cbor, to_cbor, Digest, Error, PublicKey, Signed, Signer};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// The only version of the list.
pub const VERSION: u8 = 1;
/// The longest backup name, in bytes.
pub const MAX_NAME: usize = 255;
/// The scheme byte of a P-256 encryption key in the key log.
const P256_ENCRYPTION: u8 = 0x02;
const INFO: &[u8] = b"isonomic-iam/v1/backup-wraps";

/// Who a wrap opens for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Opener {
    /// The computer whose signing key has this fingerprint.
    #[serde(rename = "computer")]
    Computer(Digest),
    /// The root of this key number.
    #[serde(rename = "root")]
    Root(u64),
}

impl Opener {
    fn kem(self) -> Kem {
        match self {
            Opener::Computer(_) => Kem::P256,
            Opener::Root(_) => Kem::X25519,
        }
    }
}

/// The backup key sealed to one opener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wrap {
    #[serde(rename = "to")]
    pub to: Opener,
    #[serde(rename = "enc", with = "serde_bytes")]
    pub enc: Vec<u8>,
    #[serde(rename = "ct", with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// A root's sealing key, recorded and signed by a computer of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRecord {
    /// The root's key number.
    #[serde(rename = "n")]
    pub number: u64,
    /// Its X25519 public key ([`Root::wrap_key`]).
    #[serde(rename = "pub", with = "serde_bytes")]
    pub public: [u8; 32],
    /// The computer that recorded it.
    #[serde(rename = "by")]
    pub by: PublicKey,
    #[serde(rename = "sig", with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl RootRecord {
    /// The record of `root`, key number `number`, signed by `by`.
    ///
    /// # Errors
    ///
    /// When `by` does not sign.
    pub fn new(number: u64, root: &Root, by: &dyn Signer) -> Result<Self, Error> {
        let public = root_public(root);
        let signature = by.sign(&frame(WRAPS_ROOT, &said(number, &public)?))?;
        Ok(RootRecord {
            number,
            public,
            by: by.public_key(),
            signature,
        })
    }

    fn holds(&self) -> bool {
        said(self.number, &self.public)
            .is_ok_and(|said| self.by.verify(WRAPS_ROOT, &said, &self.signature).is_ok())
    }
}

/// What a root record's signer signs.
fn said(number: u64, public: &[u8; 32]) -> Result<Vec<u8>, Error> {
    to_cbor(&(number, serde_bytes::Bytes::new(public)))
}

fn root_public(root: &Root) -> [u8; 32] {
    let mut public = [0u8; 32];
    public.copy_from_slice(&root.wrap_key().public_key());
    public
}

/// One party to seal a backup key to.
#[derive(Clone, Copy, Debug)]
pub enum To<'a> {
    /// A computer: its signing key, and its encryption key from the log.
    Computer(&'a PublicKey, &'a [u8]),
    /// A recorded root.
    Root(&'a RootRecord),
}

/// Why a list is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrapsError {
    /// It does not decode, is of another version, names a party twice, or
    /// its name is too long.
    Malformed,
    /// Its signature is bad, or its writer is not in the account's key log.
    NotTheAccounts,
    /// A party has no key it can be sealed to.
    BadKey,
    /// The writer did not sign.
    Signing,
}

impl fmt::Display for WrapsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WrapsError::Malformed => "the list of wraps is malformed",
            WrapsError::NotTheAccounts => "the list of wraps is not the account's",
            WrapsError::BadKey => "a party has no key to seal to",
            WrapsError::Signing => "the list of wraps could not be signed",
        })
    }
}

impl std::error::Error for WrapsError {}

/// The list of a backup's key wraps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wraps {
    #[serde(rename = "v")]
    pub version: u8,
    /// The backup's name.
    #[serde(rename = "backup")]
    pub backup: String,
    /// The backup key's number.
    #[serde(rename = "key")]
    pub key: u64,
    /// The root the account's computers seal to, if one is recorded.
    #[serde(rename = "root")]
    pub root: Option<RootRecord>,
    #[serde(rename = "to")]
    pub to: Vec<Wrap>,
}

impl Wraps {
    /// The list for key number `key` of the backup `backup`, sealing
    /// `backup_key` to each of `to`, signed by `by`.
    ///
    /// # Errors
    ///
    /// [`WrapsError::BadKey`] when a party has no key to seal to, and
    /// [`WrapsError::Malformed`] when the name is too long or a party is
    /// named twice.
    pub fn write(
        (backup, key): (&str, u64),
        backup_key: &[u8],
        (to, root): (&[To<'_>], Option<RootRecord>),
        by: &dyn Signer,
    ) -> Result<Signed, WrapsError> {
        let aad = aad(backup, key)?;
        let wraps = to
            .iter()
            .map(|party| {
                let (opener, public) = sealing_key(*party).ok_or(WrapsError::BadKey)?;
                let sealed = hpke::seal((opener.kem(), &public), (INFO, &aad), backup_key);
                let sealed = sealed.ok_or(WrapsError::BadKey)?;
                Ok(Wrap {
                    to: opener,
                    enc: sealed.enc,
                    ciphertext: sealed.ciphertext,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let list = Wraps {
            version: VERSION,
            backup: backup.to_owned(),
            key,
            root,
            to: wraps,
        };
        list.well_formed()?;
        let payload = to_cbor(&list).map_err(|_| WrapsError::Malformed)?;
        Signed::seal(WRAPS, payload, by).map_err(|_| WrapsError::Signing)
    }

    /// The list `signed` holds, if a computer in the account's key log
    /// (`state`) wrote it. Its root is kept only if a computer in the log
    /// recorded it that is `established`, as one on probation never sets
    /// the root; otherwise it is dropped.
    ///
    /// # Errors
    ///
    /// [`WrapsError`] for a list that is not the account's or not well
    /// formed.
    pub fn read(
        signed: &Signed,
        state: &State,
        established: &dyn Fn(&PublicKey) -> bool,
    ) -> Result<Self, WrapsError> {
        if signed.verify(WRAPS).is_err() || !state.keys.contains_key(signed.signer()) {
            return Err(WrapsError::NotTheAccounts);
        }
        let mut list: Wraps = from_cbor(signed.payload()).map_err(|_| WrapsError::Malformed)?;
        list.well_formed()?;
        list.root = list.root.filter(|root| {
            root.holds() && state.keys.contains_key(&root.by) && established(&root.by)
        });
        Ok(list)
    }

    /// The backup key, opened by `opener` with its key `with`, or `None`
    /// where no wrap opens for it.
    #[must_use]
    pub fn open(&self, opener: Opener, with: &dyn Agreement) -> Option<Zeroizing<Vec<u8>>> {
        let aad = aad(&self.backup, self.key).ok()?;
        let wrap = self.to.iter().find(|wrap| wrap.to == opener)?;
        let sealed = Sealed {
            enc: wrap.enc.clone(),
            ciphertext: wrap.ciphertext.clone(),
        };
        hpke::open(with, &sealed, (INFO, &aad))
    }

    /// The backup key, opened by `root` where the list's recorded root is
    /// its.
    #[must_use]
    pub fn open_by_root(&self, root: &Root) -> Option<Zeroizing<Vec<u8>>> {
        let recorded = self.root.as_ref()?;
        if recorded.public != root_public(root) {
            return None;
        }
        self.open(Opener::Root(recorded.number), &root.wrap_key())
    }

    /// Whether every computer it seals to is in the account's key log, as
    /// a service that keeps it checks.
    #[must_use]
    pub fn only_for(&self, state: &State) -> bool {
        self.to.iter().all(|wrap| match wrap.to {
            Opener::Computer(fingerprint) => state
                .keys
                .keys()
                .any(|key| key.fingerprint() == fingerprint),
            Opener::Root(_) => true,
        })
    }

    fn well_formed(&self) -> Result<(), WrapsError> {
        let mut seen = std::collections::BTreeSet::new();
        let unique = self.to.iter().all(|wrap| seen.insert(wrap.to));
        let ok = self.version == VERSION && self.backup.len() <= MAX_NAME && unique;
        ok.then_some(()).ok_or(WrapsError::Malformed)
    }
}

/// The parties of a key log: each computer with a P-256 encryption key.
#[must_use]
pub fn computers(state: &State) -> Vec<To<'_>> {
    state
        .keys
        .iter()
        .filter_map(|(key, enc)| Some(To::Computer(key, enc.as_deref()?)))
        .filter(|to| sealing_key(*to).is_some())
        .collect()
}

/// Who a party is, and the public key a wrap for it is sealed to.
fn sealing_key(to: To<'_>) -> Option<(Opener, Vec<u8>)> {
    match to {
        To::Computer(key, encryption) => {
            let point = match encryption.split_first() {
                Some((&P256_ENCRYPTION, point)) => p256::PublicKey::from_sec1_bytes(point).ok()?,
                _ => return None,
            };
            let public = point.to_encoded_point(false).as_bytes().to_vec();
            Some((Opener::Computer(key.fingerprint()), public))
        }
        To::Root(record) => Some((Opener::Root(record.number), record.public.to_vec())),
    }
}

fn aad(backup: &str, key: u64) -> Result<Vec<u8>, WrapsError> {
    if backup.len() > MAX_NAME {
        return Err(WrapsError::Malformed);
    }
    let len = (backup.len() as u64).to_be_bytes();
    Ok([&len[..], backup.as_bytes(), &key.to_be_bytes()].concat())
}
