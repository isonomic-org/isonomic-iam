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
//! that under [`id_core::backup::WRAPS_ROOT`], naming the backup, so a
//! record holds for one backup only. Each list has a generation, later
//! than the list it replaces by at most [`MAX_GAP`], so an earlier list
//! can't be put back and none can skip to the last. Each wrap is HPKE in base
//! mode, with the info `isonomic-iam/v1/backup-wraps` and, as associated
//! data, the backup's name and key number:
//! `len(name) ‖ name ‖ key number`, both numbers 8 bytes big-endian.
//!
//! A reader checks a list against the key log as it is when it reads, so a
//! list must be written again before its writer, or the computer that
//! recorded its root, leaves the account. The root's key number is 1 until
//! the owner wallet can be replaced.

use crate::hpke::{self, Agreement, Kem, Sealed};
use crate::root::Root;
use id_core::backup::{WRAPS, WRAPS_ROOT};
use id_core::log::State;
use id_core::{frame, from_cbor, to_cbor, Digest, Error, PublicKey, Signed, Signer};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// The only version of the list. Version 1, with no generation and root
/// records that did not name the backup, is no longer read.
pub const VERSION: u8 = 2;
/// The most generations a list may move on from the one it follows, so a
/// reader that missed some catches up, but none can reach the last.
pub const MAX_GAP: u64 = 1 << 16;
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
    /// The record of `root`, key number `number`, for the backup `backup`,
    /// signed by `by`.
    ///
    /// # Errors
    ///
    /// When `by` does not sign.
    pub fn new(backup: &str, number: u64, root: &Root, by: &dyn Signer) -> Result<Self, Error> {
        let public = root_public(root);
        let signature = by.sign(&frame(WRAPS_ROOT, &said(backup, number, &public)?))?;
        Ok(RootRecord {
            number,
            public,
            by: by.public_key(),
            signature,
        })
    }

    /// Whether its signature holds for the backup `backup`.
    fn holds(&self, backup: &str) -> bool {
        said(backup, self.number, &self.public)
            .is_ok_and(|said| self.by.verify(WRAPS_ROOT, &said, &self.signature).is_ok())
    }
}

/// What a root record's signer signs.
fn said(backup: &str, number: u64, public: &[u8; 32]) -> Result<Vec<u8>, Error> {
    to_cbor(&(backup, number, serde_bytes::Bytes::new(public)))
}

fn root_public(root: &Root) -> [u8; 32] {
    let mut public = [0u8; 32];
    public.copy_from_slice(&root.wrap_key().public_key());
    public
}

/// A computer to seal a backup key to: its signing key, and its encryption
/// key from the log.
#[derive(Clone, Copy, Debug)]
pub struct To<'a> {
    pub key: &'a PublicKey,
    pub encryption: &'a [u8],
}

/// Why a list is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WrapsError {
    /// It does not decode, is of another version, names a party twice, has
    /// a root wrap with no record of that root, or its name is too long.
    Malformed,
    /// Its signature is bad, or its writer is not in the account's key log.
    NotTheAccounts,
    /// It is the list of another backup.
    OtherBackup,
    /// It is of an earlier key or generation than the list it follows, or
    /// of the same generation but not the same list.
    Older,
    /// It seals to a computer that is not in the account's key log.
    Outsider,
    /// A computer that is not established changed the recorded root, or
    /// the wrap to it.
    RootChanged,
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
            WrapsError::OtherBackup => "the list of wraps is another backup's",
            WrapsError::Older => "the list of wraps is older than the one it follows",
            WrapsError::Outsider => "the list of wraps seals to a computer outside the account",
            WrapsError::RootChanged => "a computer on probation changed the root",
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
    /// Later than the generation of the list it replaces, by at most
    /// [`MAX_GAP`].
    #[serde(rename = "g")]
    pub generation: u64,
    /// The root the account's computers seal to, if one is recorded. The
    /// list then holds exactly one wrap to it.
    #[serde(rename = "root")]
    pub root: Option<RootRecord>,
    #[serde(rename = "to")]
    pub to: Vec<Wrap>,
}

impl Wraps {
    /// The list for key number `key` of the backup `backup`, of generation
    /// `generation`, sealing `backup_key` to each computer of `to` and to
    /// `root`, if one is given, signed by `by`.
    ///
    /// # Errors
    ///
    /// [`WrapsError::BadKey`] when a party has no key to seal to, and
    /// [`WrapsError::Malformed`] when the name is too long or a party is
    /// named twice.
    pub fn write(
        (backup, key, generation): (&str, u64, u64),
        backup_key: &[u8],
        (to, root): (&[To<'_>], Option<RootRecord>),
        by: &dyn Signer,
    ) -> Result<Signed, WrapsError> {
        let aad = aad(backup, key)?;
        let computers = to.iter().map(|to| computer_key(*to));
        let root_key = root
            .as_ref()
            .map(|record| Some((Opener::Root(record.number), record.public.to_vec())));
        let list = Wraps {
            version: VERSION,
            backup: backup.to_owned(),
            key,
            generation,
            root,
            to: seal_all(computers.chain(root_key), &aad, backup_key)?,
        };
        list.signed(by)
    }

    /// The same list as its next generation, written by `by`, sealing
    /// `backup_key` afresh to each computer of `to` and keeping the root
    /// and the wrap to it as they are, as a computer on probation does.
    ///
    /// # Errors
    ///
    /// As [`Wraps::write`]; [`WrapsError::Malformed`] past the last
    /// generation.
    pub fn rewrite(
        &self,
        backup_key: &[u8],
        to: &[To<'_>],
        by: &dyn Signer,
    ) -> Result<Signed, WrapsError> {
        let aad = aad(&self.backup, self.key)?;
        let mut wraps = seal_all(to.iter().map(|to| computer_key(*to)), &aad, backup_key)?;
        wraps.extend(self.root_wrap().cloned());
        let list = Wraps {
            to: wraps,
            generation: self
                .generation
                .checked_add(1)
                .ok_or(WrapsError::Malformed)?,
            ..self.clone()
        };
        list.signed(by)
    }

    fn signed(&self, by: &dyn Signer) -> Result<Signed, WrapsError> {
        self.well_formed()?;
        let payload = to_cbor(self).map_err(|_| WrapsError::Malformed)?;
        Signed::seal(WRAPS, payload, by).map_err(|_| WrapsError::Signing)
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

    /// Whether it may follow `previous`: of a later generation, by at most
    /// [`MAX_GAP`], and no earlier key, or `previous` itself, however a
    /// reader kept its root.
    fn follows(&self, previous: &Wraps) -> bool {
        let gap = self.generation.checked_sub(previous.generation);
        let next = gap.is_some_and(|gap| (1..=MAX_GAP).contains(&gap));
        let same = self.clone().without_root() == previous.clone().without_root();
        (next && self.key >= previous.key) || same
    }

    /// Whether it keeps the root of `previous`, and the wrap to it, as they
    /// are, which holds only for the same key while there is a root.
    fn keeps_root_of(&self, previous: &Wraps) -> bool {
        let same_key = self.key == previous.key || previous.root.is_none();
        same_key && self.root == previous.root && self.root_wrap() == previous.root_wrap()
    }

    /// The wrap to the recorded root, if there is one.
    fn root_wrap(&self) -> Option<&Wrap> {
        self.to
            .iter()
            .find(|wrap| matches!(wrap.to, Opener::Root(_)))
    }

    /// The list without its root and the wrap to it.
    fn without_root(mut self) -> Self {
        self.root = None;
        self.to.retain(|wrap| !matches!(wrap.to, Opener::Root(_)));
        self
    }

    fn well_formed(&self) -> Result<(), WrapsError> {
        let mut seen = std::collections::BTreeSet::new();
        let unique = self.to.iter().all(|wrap| seen.insert(wrap.to));
        let roots: Vec<u64> = self
            .to
            .iter()
            .filter_map(|wrap| match wrap.to {
                Opener::Root(number) => Some(number),
                Opener::Computer(_) => None,
            })
            .collect();
        let recorded: Vec<u64> = self.root.iter().map(|root| root.number).collect();
        let ok =
            self.version == VERSION && self.backup.len() <= MAX_NAME && unique && roots == recorded;
        ok.then_some(()).ok_or(WrapsError::Malformed)
    }
}

/// What a reader knows of the account: its key log, and which of the
/// computers in it are established (past probation).
#[derive(Clone, Copy)]
pub struct Account<'a> {
    pub state: &'a State,
    pub established: &'a dyn Fn(&PublicKey) -> bool,
}

impl Account<'_> {
    /// The list of the backup `backup` that `signed` holds, if a computer
    /// in the key log wrote it. Its root, and the wrap to it, are kept only
    /// if an established computer in the log recorded it, as one on
    /// probation never sets the root; otherwise both are dropped.
    ///
    /// # Errors
    ///
    /// [`WrapsError`] for a list that is not the account's, is another
    /// backup's or is not well formed.
    pub fn read(&self, signed: &Signed, backup: &str) -> Result<Wraps, WrapsError> {
        let writer = signed.signer();
        if signed.verify(WRAPS).is_err() || !self.is_member(writer) {
            return Err(WrapsError::NotTheAccounts);
        }
        let list: Wraps = from_cbor(signed.payload()).map_err(|_| WrapsError::Malformed)?;
        list.well_formed()?;
        if list.backup != backup {
            return Err(WrapsError::OtherBackup);
        }
        let kept = list.root.as_ref().is_some_and(|root| {
            root.holds(backup) && self.is_member(&root.by) && (self.established)(&root.by)
        });
        Ok(if kept { list } else { list.without_root() })
    }

    /// The list `signed` holds as the one that follows `previous`, which
    /// a service or a computer already kept for the same backup. It goes
    /// to a later generation, or is `previous` itself, never to an earlier
    /// key, and seals only to computers in the key log. A computer on
    /// probation may write it, but not add, change or drop the root or the
    /// wrap to it, nor, while there is a root, move to another key.
    ///
    /// # Errors
    ///
    /// As [`Account::read`]; [`WrapsError::Older`] for an earlier list,
    /// [`WrapsError::Outsider`] for one sealing to a computer outside the
    /// account, and [`WrapsError::RootChanged`] when a computer that is not
    /// established changed the root.
    pub fn read_after(&self, signed: &Signed, previous: &Wraps) -> Result<Wraps, WrapsError> {
        let list = self.read(signed, &previous.backup)?;
        if !list.follows(previous) {
            return Err(WrapsError::Older);
        }
        if !list.only_for(self.state) {
            return Err(WrapsError::Outsider);
        }
        if list.keeps_root_of(previous) || (self.established)(signed.signer()) {
            Ok(list)
        } else {
            Err(WrapsError::RootChanged)
        }
    }

    fn is_member(&self, key: &PublicKey) -> bool {
        self.state.keys.contains_key(key)
    }
}

/// The computers of a key log that have a P-256 encryption key.
#[must_use]
pub fn computers(state: &State) -> Vec<To<'_>> {
    state
        .keys
        .iter()
        .filter_map(|(key, encryption)| {
            let encryption = encryption.as_deref()?;
            Some(To { key, encryption })
        })
        .filter(|to| computer_key(*to).is_some())
        .collect()
}

/// Who a computer is, and the public key a wrap for it is sealed to.
fn computer_key(to: To<'_>) -> Option<(Opener, Vec<u8>)> {
    let point = match to.encryption.split_first() {
        Some((&P256_ENCRYPTION, point)) => p256::PublicKey::from_sec1_bytes(point).ok()?,
        _ => return None,
    };
    let public = point.to_encoded_point(false).as_bytes().to_vec();
    Some((Opener::Computer(to.key.fingerprint()), public))
}

/// `backup_key` sealed to each party, `None` for a party with no key.
fn seal_all(
    parties: impl Iterator<Item = Option<(Opener, Vec<u8>)>>,
    aad: &[u8],
    backup_key: &[u8],
) -> Result<Vec<Wrap>, WrapsError> {
    parties
        .map(|party| {
            let (opener, public) = party.ok_or(WrapsError::BadKey)?;
            let sealed = hpke::seal((opener.kem(), &public), (INFO, aad), backup_key);
            let sealed = sealed.ok_or(WrapsError::BadKey)?;
            Ok(Wrap {
                to: opener,
                enc: sealed.enc,
                ciphertext: sealed.ciphertext,
            })
        })
        .collect()
}

fn aad(backup: &str, key: u64) -> Result<Vec<u8>, WrapsError> {
    if backup.len() > MAX_NAME {
        return Err(WrapsError::Malformed);
    }
    let len = (backup.len() as u64).to_be_bytes();
    Ok([&len[..], backup.as_bytes(), &key.to_be_bytes()].concat())
}
