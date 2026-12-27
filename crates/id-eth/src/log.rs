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
//! the one at the position before its own by its digest, and is not dated
//! before the last, and that every signing key it
//! adds comes with its encryption key.
//!
//! An entry the chain must vouch for is taken like the rest, but trusted
//! only once the chain took it ([`OnChain`]): one that waits (a request or
//! an admission without an approval) until the chain carried it out, and
//! one that rests on a deadline (any request or admission), as its date is
//! its author's own. [`Replayed::unconfirmed`] names them,
//! [`Replayed::settled`] holds the keys from before the first, and
//! [`Replayed::trusted`] the encryption keys to trust.

use crate::abi::{array, number, right, type_hash, Word};
use crate::admission::{Admission, Commit, Contract, GenesisRecord, Key, RecordError};
use crate::change::{KeyChange, LoginChange, DOMAIN_NAME, DOMAIN_VERSION};
use crate::keccak256;
use crate::keys::{ChangeError, KeySets, KeySignature, Timing};
use crate::Address;
use id_core::{PublicKey, Timestamp};
use p256::ecdsa::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

mod bytes;
mod chain;

use chain::branch;
pub use chain::{ChainView, OnChain, Seen};

/// The domain an entry's digest is taken under.
pub const ENTRY_DOMAIN: &[u8] = b"isonomic-iam/v2/entry\0";

const FIRST_KEY_TYPE: &str = "FirstKey(bytes32 genesis,bytes encryptionKey)";

/// The length of an encryption key: a scheme byte, then an uncompressed
/// P-256 point.
pub const ENCRYPTION_KEY_LEN: usize = 66;

/// The scheme byte of an encryption key.
pub const ENCRYPTION_SCHEME: u8 = 0x02;

type Id = [u8; 32];

/// Where an account's log starts: its first record, and the encryption key
/// of the computer that signed it with that computer's signature over it
/// ([`FirstKey`]). A wallet that signed the record has none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Genesis {
    pub record: GenesisRecord,
    #[serde(with = "bytes::pair")]
    pub encryption: Option<(Vec<u8>, Vec<u8>)>,
}

/// What the first computer signs, in the account's typed-data domain, to
/// name its encryption key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FirstKey<'a> {
    /// The account's genesis.
    pub genesis: Id,
    pub encryption_key: &'a [u8],
}

impl FirstKey<'_> {
    /// The struct hash it is signed by, as for [`KeyChange::struct_hash`].
    #[must_use]
    pub fn struct_hash(&self) -> Id {
        keccak256(&[
            &type_hash(&[FIRST_KEY_TYPE]),
            &self.genesis,
            &keccak256(&[self.encryption_key]),
        ])
    }

    /// What the computer signs for `account`.
    #[must_use]
    pub fn digest(&self, account: &Contract) -> Id {
        account.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &self.struct_hash())
    }
}

/// What the keys are after an entry, and when it was written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body {
    /// The entry's position in the log, from 1.
    pub position: u64,
    /// The digest of the entry before it, or the account's genesis.
    #[serde(with = "serde_bytes")]
    pub prev: Id,
    /// When the author says it was written. Never goes backwards.
    pub at: Timestamp,
    /// The signing keys after it.
    pub signers: Vec<Key>,
    /// The commitments after it.
    pub next: Vec<Commit>,
    /// The encryption key of each signing key it adds, by key ID.
    #[serde(with = "bytes::pairs")]
    pub encryption: Vec<(Id, Vec<u8>)>,
    /// The account's new code, which only a recovery key may name.
    #[serde(with = "serde_bytes")]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub key: PublicKey,
    #[serde(with = "serde_bytes")]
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub counter: u64,
    pub deadline: Timestamp,
    pub at_once: bool,
    #[serde(with = "bytes::each")]
    pub removed: Vec<Id>,
    #[serde(with = "serde_bytes")]
    pub added: Option<Id>,
    /// The email login's key or the wallet.
    pub login: Key,
    /// The login's signature over the request.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// A computer's signature over the same request.
    pub approval: Option<Signature>,
}

impl Proof {
    /// The last second at which the chain takes what it rests on.
    fn deadline(&self) -> Option<Timestamp> {
        match self {
            Proof::Rotation(_) => None,
            Proof::Admission { admission, .. } => Some(admission.deadline),
            Proof::Request(request) => Some(request.deadline),
        }
    }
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Proof {
    /// A computer's rotation key, or a recovery key, signed its statement.
    Rotation(Signature),
    /// The account's wallet admitted a computer, and the computer's own key
    /// signed the statement that adds it.
    Admission {
        admission: Admission,
        #[serde(with = "serde_bytes")]
        wallet_signature: Vec<u8>,
        computer: Signature,
        approval: Option<Signature>,
    },
    /// The account's login asked for it.
    Request(Request),
}

/// One entry of the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub body: Body,
    pub proof: Proof,
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// It is at no position the log has a head before.
    NotNext,
    /// It does not name the digest of the entry before it.
    WrongPrev,
    /// It is dated before the last entry.
    Backwards,
    /// It is dated after the deadline of the request or the admission it
    /// rests on.
    Expired,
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
    /// The entry at this index of the log, from 0, is refused.
    Entry(usize, EntryError),
    /// The log does not hold the head the account holds now: it is behind
    /// the chain, or on a branch a recovery set back.
    NotOnChain,
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Genesis(Some(e)) => write!(f, "the first record: {e}"),
            LogError::Genesis(None) => write!(f, "the first computer's encryption key"),
            LogError::Entry(n, EntryError::Change(e)) => write!(f, "log entry {n}: {e}"),
            LogError::Entry(n, e) => write!(f, "log entry {n}: {e:?}"),
            LogError::NotOnChain => write!(f, "the log is not the one the chain holds"),
        }
    }
}

impl std::error::Error for LogError {}

/// The keys at some point of a log, and each signing key's encryption key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub keys: KeySets,
    pub encryption: BTreeMap<Id, Vec<u8>>,
}

/// An account the log is of: its contract, whether it is a wallet's own
/// address, and the contract that takes its wallet's admissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub contract: Contract,
    pub at_wallet: bool,
    pub admissions: Contract,
}

/// A log replayed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replayed {
    /// The keys at the log's end.
    pub state: State,
    /// The keys before the first entry the chain has yet to vouch for.
    pub settled: State,
    /// The indexes, from 0, of the entries the chain has yet to vouch for.
    pub unconfirmed: Vec<usize>,
    /// Those of them that wait 48 hours, during which a computer may
    /// object, each with the number of the request it opens; not those
    /// the chain closed.
    pub waiting: Vec<(usize, u64)>,
    /// The date of the last entry.
    pub at: Timestamp,
    /// The state at each position of the log's branch, from the genesis on.
    branch: Vec<State>,
    /// The position of each entry taken.
    positions: Vec<u64>,
}

impl Replayed {
    /// The encryption keys to trust: of each computer the chain is sure of
    /// that no later entry took out.
    #[must_use]
    pub fn trusted(&self) -> BTreeMap<Id, Vec<u8>> {
        let mut keys = self.settled.encryption.clone();
        keys.retain(|id, _| self.state.encryption.contains_key(id));
        keys
    }
}

/// Checks the log of `account` from its first record, with what `chain`
/// says (`()` when it is read offline).
///
/// # Errors
///
/// [`LogError`] for the first record or entry that is refused.
pub fn replay(
    genesis: &Genesis,
    account: &Account,
    entries: &[Entry],
    chain: &impl OnChain,
) -> Result<Replayed, LogError> {
    let keys = KeySets::start(&genesis.record, account.contract, account.at_wallet)
        .map_err(|e| LogError::Genesis(Some(e)))?;
    let mut encryption = BTreeMap::new();
    match (&genesis.record.signer, &genesis.encryption) {
        (Key::Public(key), Some((enc, signature))) => {
            let by = KeySignature { key, signature };
            let first = FirstKey {
                genesis: keys.genesis(),
                encryption_key: enc,
            };
            if !is_encryption_key(enc) || !by.signs(&first.digest(&account.contract)) {
                return Err(LogError::Genesis(None));
            }
            encryption.insert(genesis.record.signer.id(), enc.clone());
        }
        (Key::Wallet(_), None) => {}
        _ => return Err(LogError::Genesis(None)),
    }
    let genesis = keys.genesis();
    let state = State { keys, encryption };
    let mut log = Replayed {
        settled: state.clone(),
        branch: vec![state.clone()],
        state,
        unconfirmed: Vec::new(),
        waiting: Vec::new(),
        at: 0,
        positions: Vec::new(),
    };
    let heads: Vec<Id> = entries
        .iter()
        .map(|entry| entry.body.head(&account.contract))
        .collect();
    let branch = branch(genesis, (entries, &heads), chain.head())?;
    for (index, entry) in entries.iter().enumerate() {
        let on_branch = branch.as_ref().is_none_or(|b| b.contains(&heads[index]));
        let seen = chain.seen(&heads[index]);
        log.take(
            entry,
            (index, seen.filter(|_| on_branch)),
            &account.admissions,
        )
        .map_err(|e| LogError::Entry(index, e))?;
        // A request the chain closed unapplied is off its branch, and waits
        // no more.
        if seen.is_some_and(|seen| seen.closed) {
            log.waiting.retain(|&(i, _)| i != index);
        }
    }
    Ok(log)
}

impl Replayed {
    /// Takes `entry`. A recovery key may set the log back, so an entry
    /// follows the one at the position before its own, which need not be
    /// the last; the account's rules say who may do that.
    /// `seen` is what the chain says of it, if it is on the chain's branch.
    fn take(
        &mut self,
        entry: &Entry,
        (index, seen): (usize, Option<Seen>),
        admissions: &Contract,
    ) -> Result<(), EntryError> {
        let body = &entry.body;
        let at = usize::try_from(body.position).map_err(|_| EntryError::NotNext)?;
        let base = at.checked_sub(1).and_then(|n| self.branch.get(n));
        let base = base.ok_or(EntryError::NotNext)?;
        if base.keys.head().1 != body.prev {
            return Err(EntryError::WrongPrev);
        }
        if body.at < self.at {
            return Err(EntryError::Backwards);
        }
        if entry
            .proof
            .deadline()
            .is_some_and(|deadline| deadline < body.at)
        {
            return Err(EntryError::Expired);
        }
        let added = self.state.added(body, &entry.proof)?;
        let mut keys = self.state.keys.clone();
        if let Some(next) = seen.and_then(|seen| seen.admissions_from) {
            keys.admissions_from(next);
        }
        let asked = seen.and_then(|seen| seen.requests_from);
        let (timing, keys) = apply(keys, body, &entry.proof, (asked, admissions))?;
        let vouched = match timing {
            Timing::AfterWait => seen.is_some_and(|seen| seen.carried_out),
            Timing::AtOnce => seen.is_some() || entry.proof.deadline().is_none(),
        };
        let signers: BTreeSet<Id> = keys.signers().iter().map(Key::id).collect();
        // The state the entry builds on: the end of the log, or, for a
        // recovery that sets it back, the state at the position before.
        let base = base.clone();
        self.state.keys = keys;
        self.state.encryption.retain(|id, _| signers.contains(id));
        self.state.encryption.extend(added);
        // A recovery that sets the log back replaces what it did not vouch
        // for after it.
        let kept = |&i: &usize| self.positions.get(i).is_some_and(|&p| p < body.position);
        self.unconfirmed.retain(kept);
        self.waiting.retain(|(i, _)| kept(i));
        self.positions.push(body.position);
        if !vouched {
            if self.unconfirmed.is_empty() {
                self.settled = base;
            }
            self.unconfirmed.push(index);
            if timing == Timing::AfterWait {
                let counter = self.state.keys.next_request().saturating_sub(1);
                self.waiting.push((index, counter));
            }
        } else if self.unconfirmed.is_empty() {
            self.settled = self.state.clone();
        }
        self.branch.truncate(at);
        self.branch.push(self.state.clone());
        self.at = body.at;
        Ok(())
    }
}

impl State {
    /// The encryption keys of the signing keys `body` adds, each good, with
    /// none for a key it does not add.
    fn added(&self, body: &Body, proof: &Proof) -> Result<BTreeMap<Id, Vec<u8>>, EntryError> {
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
        let admitted = match proof {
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
}

/// The keys after `body`, by `proof`, and when they apply. `asked` is the
/// chain's next request number, if known, and `admissions` the contract
/// that takes the account's admissions.
fn apply(
    mut keys: KeySets,
    body: &Body,
    proof: &Proof,
    (asked, admissions): (Option<u64>, &Contract),
) -> Result<(Timing, KeySets), EntryError> {
    let change = body.change(keys.account());
    let result = match proof {
        Proof::Rotation(by) => keys.rotate(&change, by.by()).map(|k| (Timing::AtOnce, k)),
        Proof::Admission {
            admission,
            wallet_signature,
            computer,
            approval,
        } => {
            // A join that waits takes the login's next request number.
            if let Some(next) = asked {
                keys.requests_from(next);
            }
            let wallet = (admission, wallet_signature.as_slice());
            let approval = approval.as_ref().map(Signature::by);
            keys.join(&change, computer.by(), wallet, admissions, approval)
        }
        Proof::Request(request) => {
            // Offline, a number may have been used by a request a computer
            // objected to: skipped, but never used twice.
            keys.requests_from(asked.unwrap_or(request.counter));
            let login = (&request.login, request.signature.as_slice());
            let approval = request.approval.as_ref().map(Signature::by);
            keys.request(&request.asks(&change), login, approval)
        }
    };
    result.map_err(EntryError::Change)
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
