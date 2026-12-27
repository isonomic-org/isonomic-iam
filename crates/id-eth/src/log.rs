// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The key log of an account in version 2 of the format: the entries a
//! computer keeps and hands on, whose digests are the heads the account
//! contract holds, checked offline by the contract's own rules.
//!
//! **A draft, and not in use yet**, like the rest of version 2
//! ([`crate::admission`], [`crate::change`], [`crate::keys`]).
//!
//! The log starts from the account's first record ([`Genesis`]). Each
//! [`Entry`] is a [`Body`], what the keys are after it, and a [`Proof`],
//! who let it in: a rotation key's statement, the computer a wallet
//! admitted, or what the login asked for. [`replay`] checks every entry
//! through [`KeySets`], so a log the contract would refuse is refused here.
//! It also checks what the contract does not hold: that each entry follows
//! the one before it by its digest and date, and that every signing key it
//! adds comes with its encryption key.
//!
//! An entry that waits on the chain (a request without an approval) is
//! taken like the rest; [`Replayed::waits`] names it, and the reader takes
//! it only once the chain carried it out.

use crate::abi::{array, number, right, Word};
use crate::admission::{Admission, Commit, Contract, GenesisRecord, Key, RecordError};
use crate::change::{KeyChange, LoginChange};
use crate::keccak256;
use crate::keys::{ChangeError, KeySets, KeySignature, Timing};
use crate::Address;
use id_core::{PublicKey, Timestamp};
use p256::ecdsa::VerifyingKey;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// The domain an entry's digest is taken under.
pub const ENTRY_DOMAIN: &[u8] = b"isonomic-iam/v2/entry\0";

/// The domain under which the first computer signs its encryption key.
pub const FIRST_KEY_DOMAIN: &[u8] = b"isonomic-iam/v2/first-encryption-key\0";

/// The length of an encryption key: a scheme byte, then an uncompressed
/// P-256 point.
pub const ENCRYPTION_KEY_LEN: usize = 66;

/// The scheme byte of an encryption key.
pub const ENCRYPTION_SCHEME: u8 = 0x02;

type Id = [u8; 32];

/// Where an account's log starts: its first record, and the encryption key
/// of the computer that signed it with that computer's signature over it
/// ([`first_key_digest`]). A wallet that signed the record has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub record: GenesisRecord,
    pub encryption: Option<(Vec<u8>, Vec<u8>)>,
}

/// What the first computer signs to name its encryption key: the digest of
/// the account's genesis and the key.
#[must_use]
pub fn first_key_digest(genesis: &Id, key: &[u8]) -> Id {
    keccak256(&[FIRST_KEY_DOMAIN, genesis, &keccak256(&[key])])
}

/// What the keys are after an entry, and when it was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Body {
    /// The entry's position in the log, from 1.
    pub position: u64,
    /// The digest of the entry before it, or the account's genesis.
    pub prev: Id,
    /// When the author says it was written. Never goes backwards.
    pub at: Timestamp,
    /// The signing keys after it.
    pub signers: Vec<Key>,
    /// The commitments after it.
    pub next: Vec<Commit>,
    /// The encryption key of each signing key it adds, by key ID.
    pub encryption: Vec<(Id, Vec<u8>)>,
    /// The account's new code, which only a recovery key may name.
    pub new_implementation: Option<Address>,
}

impl Body {
    /// The entry's digest in the log of `account`: the head the account
    /// holds once it took the entry.
    #[must_use]
    pub fn head(&self, account: &Contract) -> Id {
        let signers = self.signers.iter().map(|key| {
            let (scheme, bytes) = key.parts();
            keccak256(&[&number(scheme.into()), &keccak256(&[bytes])])
        });
        let next = self
            .next
            .iter()
            .map(|c| keccak256(&[c.words().as_flattened()]));
        let encryption = self
            .encryption
            .iter()
            .map(|(id, key)| keccak256(&[id, &keccak256(&[key])]));
        let words: [Word; 9] = [
            number(account.chain_id),
            right(&account.address),
            number(self.position),
            self.prev,
            number(self.at),
            array(signers),
            array(next),
            array(encryption),
            right(&self.new_implementation.unwrap_or_default()),
        ];
        keccak256(&[ENTRY_DOMAIN, words.as_flattened()])
    }

    /// The statement the account takes for this entry.
    #[must_use]
    pub fn change(&self, account: &Contract) -> KeyChange {
        KeyChange {
            position: self.position,
            head: self.head(account),
            signers_after: self.signers.clone(),
            next_after: self.next.clone(),
            new_implementation: self.new_implementation,
        }
    }
}

/// A P-256 key's signature, `r` then `s`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub key: PublicKey,
    pub signature: Vec<u8>,
}

impl Signature {
    fn by(&self) -> KeySignature<'_> {
        KeySignature {
            key: &self.key,
            signature: &self.signature,
        }
    }
}

/// What the login asked for, but the change itself, which is the entry's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub counter: u64,
    pub deadline: Timestamp,
    pub at_once: bool,
    pub removed: Vec<Id>,
    pub added: Option<Id>,
    /// The email login's key or the wallet.
    pub login: Key,
    /// The login's signature over the request.
    pub signature: Vec<u8>,
    /// A computer's signature over the same request.
    pub approval: Option<Signature>,
}

impl Request {
    /// The request for `change`, as the login signs it.
    #[must_use]
    pub fn asks(&self, change: &KeyChange) -> LoginChange {
        LoginChange {
            counter: self.counter,
            deadline: self.deadline,
            at_once: self.at_once,
            removed: self.removed.clone(),
            added: self.added,
            change: change.clone(),
        }
    }
}

/// Who let an entry in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proof {
    /// A computer's rotation key, or a recovery key, signed its statement.
    Rotation(Signature),
    /// The account's wallet admitted a computer, and the computer's own key
    /// signed the statement that adds it.
    Admission {
        admission: Admission,
        wallet_signature: Vec<u8>,
        /// The contract the admission was signed for.
        admissions: Contract,
        computer: Signature,
        approval: Option<Signature>,
    },
    /// The account's login asked for it.
    Request(Request),
}

/// One entry of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub body: Body,
    pub proof: Proof,
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// It is not at the next position.
    NotNext,
    /// It does not name the digest of the entry before it.
    WrongPrev,
    /// It is dated before the entry before it.
    Backwards,
    /// A signing key it adds has no encryption key, or one that is not 66
    /// bytes of 0x02 and a P-256 point, or one that is not the admission's;
    /// or it names one for a key it does not add.
    Encryption,
    /// The account contract would refuse it.
    Change(ChangeError),
}

/// Why a log is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogError {
    /// The first record is none an account can start from, or the computer
    /// that signed it has not signed a good encryption key.
    Genesis(Option<RecordError>),
    /// The entry at this position is refused.
    Entry(u64, EntryError),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Genesis(Some(e)) => write!(f, "the first record: {e}"),
            LogError::Genesis(None) => write!(f, "the first computer's encryption key"),
            LogError::Entry(n, EntryError::Change(e)) => write!(f, "entry {n}: {e}"),
            LogError::Entry(n, e) => write!(f, "entry {n}: {e:?}"),
        }
    }
}

impl std::error::Error for LogError {}

/// A log replayed: the keys at its end, each signing key's encryption key,
/// the positions of the entries that wait on the chain, and its last date.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replayed {
    pub keys: KeySets,
    pub encryption: BTreeMap<Id, Vec<u8>>,
    pub waits: Vec<u64>,
    pub at: Timestamp,
}

/// Checks the log of `account` from its first record. `at_wallet` says
/// that the account is a wallet's own address.
///
/// # Errors
///
/// [`LogError`] for the first record or entry that is refused.
pub fn replay(
    genesis: &Genesis,
    account: Contract,
    at_wallet: bool,
    entries: &[Entry],
) -> Result<Replayed, LogError> {
    let keys = KeySets::start(&genesis.record, account, at_wallet)
        .map_err(|e| LogError::Genesis(Some(e)))?;
    let mut encryption = BTreeMap::new();
    match (&genesis.record.signer, &genesis.encryption) {
        (Key::Public(key), Some((enc, signature))) => {
            let by = KeySignature { key, signature };
            if !is_encryption_key(enc) || !by.signs(&first_key_digest(&keys.genesis(), enc)) {
                return Err(LogError::Genesis(None));
            }
            encryption.insert(genesis.record.signer.id(), enc.clone());
        }
        (Key::Wallet(_), None) => {}
        _ => return Err(LogError::Genesis(None)),
    }
    let mut log = Replayed {
        keys,
        encryption,
        waits: Vec::new(),
        at: 0,
    };
    for entry in entries {
        let position = entry.body.position;
        log = log.take(entry).map_err(|e| LogError::Entry(position, e))?;
    }
    Ok(log)
}

impl Replayed {
    /// The log with `entry` taken.
    fn take(mut self, entry: &Entry) -> Result<Self, EntryError> {
        let body = &entry.body;
        let (position, head) = self.keys.head();
        if body.position != position.saturating_add(1) {
            return Err(EntryError::NotNext);
        }
        if body.prev != head {
            return Err(EntryError::WrongPrev);
        }
        if body.at < self.at {
            return Err(EntryError::Backwards);
        }
        let added = self.added(body, entry)?;
        let change = body.change(self.keys.account());
        let (timing, keys) = self.apply(&change, &entry.proof)?;
        let signers: BTreeSet<Id> = keys.signers().iter().map(Key::id).collect();
        self.encryption.retain(|id, _| signers.contains(id));
        self.encryption.extend(added);
        if timing == Timing::AfterWait {
            self.waits.push(body.position);
        }
        self.keys = keys;
        self.at = body.at;
        Ok(self)
    }

    /// The encryption keys of the signing keys `body` adds, each good, with
    /// none for a key it does not add.
    fn added(&self, body: &Body, entry: &Entry) -> Result<BTreeMap<Id, Vec<u8>>, EntryError> {
        let before: BTreeSet<Id> = self.keys.signers().iter().map(Key::id).collect();
        let new: BTreeSet<Id> = body
            .signers
            .iter()
            .filter(|key| matches!(key, Key::Public(_)))
            .map(Key::id)
            .filter(|id| !before.contains(id))
            .collect();
        let named: BTreeMap<Id, Vec<u8>> = body.encryption.iter().cloned().collect();
        let fits = named.len() == body.encryption.len()
            && named.keys().eq(new.iter())
            && named.values().all(|k| is_encryption_key(k));
        let admitted = match &entry.proof {
            Proof::Admission { admission, .. } => {
                let id = Key::Public(admission.device_key.clone()).id();
                named.get(&id) == Some(&admission.encryption_key)
            }
            _ => true,
        };
        if fits && admitted {
            Ok(named)
        } else {
            Err(EntryError::Encryption)
        }
    }

    fn apply(&self, change: &KeyChange, proof: &Proof) -> Result<(Timing, KeySets), EntryError> {
        let keys = &self.keys;
        let result = match proof {
            Proof::Rotation(by) => keys.rotate(change, by.by()).map(|k| (Timing::AtOnce, k)),
            Proof::Admission {
                admission,
                wallet_signature,
                admissions,
                computer,
                approval,
            } => {
                let wallet = (admission, wallet_signature.as_slice());
                let approval = approval.as_ref().map(Signature::by);
                keys.join(change, computer.by(), wallet, admissions, approval)
            }
            Proof::Request(asked) => {
                // A request a computer objected to used its number and is
                // not in the log, so numbers may be skipped, never reused.
                let mut keys = keys.clone();
                keys.requests_from(asked.counter);
                let login = (&asked.login, asked.signature.as_slice());
                let approval = asked.approval.as_ref().map(Signature::by);
                keys.request(&asked.asks(change), login, approval)
            }
        };
        result.map_err(EntryError::Change)
    }
}

/// Whether `key` is an encryption key the format takes: 0x02, then an
/// uncompressed P-256 point on the curve.
#[must_use]
pub fn is_encryption_key(key: &[u8]) -> bool {
    match key.split_first() {
        Some((&ENCRYPTION_SCHEME, point)) => {
            key.len() == ENCRYPTION_KEY_LEN && VerifyingKey::from_sec1_bytes(point).is_ok()
        }
        _ => false,
    }
}
