// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! An account in version 2 of the format, as a computer holds it.
//!
//! **A draft, behind the feature `format-v2`, and not in use yet**: the
//! apps still read version 1. It rests on `id_eth`'s model of the account
//! contract: the log ([`id_eth::log`]), who may change which keys
//! ([`id_eth::keys`]) and what is signed ([`id_eth::change`]).
//!
//! A computer keeps the account's log ([`KeyLog`]) and reads it with what
//! the chain says ([`KeyLog::read`]): how the person signs in ([`SignIn`])
//! and the computers in the account ([`Computer`]), each trusted or still
//! waiting on the chain, and what waits 48 hours for a computer to object
//! to ([`Waiting`]). A computer joins on its wallet's admission
//! ([`KeyLog::join`]) or on what the email login asks for
//! ([`KeyLog::grant`], [`KeyLog::asked`]), and signs out
//! ([`KeyLog::sign_out`]). It approves what the login asks for
//! ([`KeyLog::approve`]) and objects to it ([`KeyLog::object`]).
//!
//! Every statement is typed data, which a key store signs without seeing a
//! bare digest ([`Signs`]). A computer stores the log as bytes
//! ([`KeyLog::save`]) and reads it back checked ([`KeyLog::load`]). Not
//! here yet: the calls to the email login.

use id_core::{PublicKey, Timestamp};
use id_eth::admission::{Commit, GenesisRecord, Key};
use id_eth::change::{Objection, DOMAIN_NAME, DOMAIN_VERSION};
use id_eth::keys::KeySets;
use id_eth::log::{
    replay, Account, Body, Entry, FirstKey, Genesis, LogError, OnChain, Proof, Replayed, Signature,
    State,
};
use id_eth::Address;
use std::fmt;

mod join;
mod saved;
mod waiting;

pub use saved::{LoadError, MAX_SAVED_BYTES, SAVED_VERSION};
pub use waiting::Waiting;

pub use join::Newcomer;

type Id = [u8; 32];

/// A key that signs typed data (EIP-712), as `id_keys::StoredKey` does:
/// the domain separator and the struct hash, never a bare digest.
pub trait Signs {
    /// The public half.
    fn public_key(&self) -> PublicKey;
    /// A signature, `r` then `s` with a low `s`.
    ///
    /// # Errors
    ///
    /// When the store does not sign.
    fn sign_typed(&self, separator: &Id, struct_hash: &Id) -> Result<Vec<u8>, id_core::Error>;
}

/// How the person signs in to the account: the login commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignIn {
    /// The wallet the account is at.
    Wallet(Address),
    /// The email login's key, or a wallet the account is not at, by its ID.
    Login(Id),
}

/// A computer in the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computer {
    /// Its signing key's ID.
    pub id: Id,
    /// The key the account's data is sealed to for it.
    pub encryption_key: Vec<u8>,
    /// Whether the chain vouched for every entry it rests on, so that it
    /// may read the account's data. One that is not waits on the chain.
    pub trusted: bool,
}

/// The account as its log and the chain say it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View {
    /// How the person signs in, as the chain vouched for, if the account
    /// has a login.
    pub sign_in: Option<SignIn>,
    /// How the person will sign in once the chain vouched for the rest of
    /// the log, where that differs: a change of the login that still waits,
    /// and that a computer may yet stop.
    pub sign_in_after: Option<Option<SignIn>>,
    /// Every computer in the account at the log's end.
    pub computers: Vec<Computer>,
    /// What waits 48 hours on the chain, oldest first.
    pub waiting: Vec<Waiting>,
    /// The log as it was read.
    pub replayed: Replayed,
}

/// Why a step is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepError {
    /// The log, or the log with the entry, is refused.
    Log(LogError),
    /// A key store did not sign.
    Signing(String),
    /// The computer is not in the account, or is already.
    NotInAccount,
    /// The admission or the request is for another computer, encryption
    /// key or login.
    NotThisJoin,
    /// There is nothing to approve, or to object to, in the entry: it is
    /// no request or admission, or a request that does not ask to apply at
    /// once.
    NothingToApprove,
}

impl fmt::Display for StepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StepError::Log(e) => write!(f, "{e}"),
            StepError::Signing(why) => write!(f, "signing failed: {why}"),
            StepError::NotInAccount => write!(f, "the computer is not as the account needs"),
            StepError::NotThisJoin => write!(f, "the join is not this computer's"),
            StepError::NothingToApprove => write!(f, "nothing in the entry to approve"),
        }
    }
}

impl std::error::Error for StepError {}

/// An account's log in version 2, from its first record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLog {
    /// The ID of the genesis.
    id: [u8; 32],
    genesis: Genesis,
    account: Account,
    entries: Vec<Entry>,
}

impl KeyLog {
    /// The log of a new account that the computer `device`, which signed
    /// `record`, opens with its encryption key.
    ///
    /// # Errors
    ///
    /// [`StepError::Log`] when the record is none an account starts from,
    /// or the key is no encryption key, and [`StepError::Signing`] when the
    /// key store does not sign.
    pub fn open(
        record: GenesisRecord,
        account: Account,
        (device, encryption_key): (&dyn Signs, Vec<u8>),
    ) -> Result<Self, StepError> {
        let keys = KeySets::start(&record, account.contract, account.at_wallet)
            .map_err(|e| StepError::Log(LogError::Genesis(Some(e))))?;
        let first = FirstKey {
            genesis: keys.genesis(),
            encryption_key: &encryption_key,
        };
        let signature = signed(&account, &first.struct_hash(), device)?.signature;
        let genesis = Genesis {
            record,
            encryption: Some((encryption_key, signature)),
        };
        KeyLog::new(genesis, account, Vec::new()).map_err(StepError::Log)
    }

    /// The log of `account` with `entries`, read offline.
    ///
    /// # Errors
    ///
    /// When the log is refused.
    pub fn new(genesis: Genesis, account: Account, entries: Vec<Entry>) -> Result<Self, LogError> {
        let keys = KeySets::start(&genesis.record, account.contract, account.at_wallet);
        let log = KeyLog {
            id: keys.map_err(|e| LogError::Genesis(Some(e)))?.genesis(),
            genesis,
            account,
            entries,
        };
        log.replay(&())?;
        Ok(log)
    }

    /// Where the log starts.
    #[must_use]
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    /// The ID of the account's genesis, which no entry changes.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        self.id
    }

    /// The entries, from the first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The account the log is of.
    #[must_use]
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// The log with `entry` at its end.
    ///
    /// # Errors
    ///
    /// When the log with it is refused; the log is then unchanged.
    pub fn push(&mut self, entry: Entry) -> Result<&mut Self, LogError> {
        self.entries.push(entry);
        if let Err(e) = self.replay(&()) {
            self.entries.pop();
            return Err(e);
        }
        Ok(self)
    }

    /// The log without the first entry `chain` closed unapplied, as a
    /// computer objected or it lapsed, nor any later entry that does not
    /// follow a position that stays, so that its keys leave the log's end.
    /// An entry that follows an earlier position, as a recovery that sets
    /// the log back does, stays.
    /// How many entries it dropped: none where the chain took one that
    /// rests on it and did not close it.
    ///
    /// # Errors
    ///
    /// When the shorter log is not the one the chain holds; the log is
    /// then unchanged.
    pub fn drop_closed(&mut self, chain: &impl OnChain) -> Result<usize, LogError> {
        let contract = &self.account.contract;
        let seen = |entry: &Entry| chain.seen(&entry.body.head(contract));
        let closed = |entry: &Entry| seen(entry).is_some_and(|seen| seen.closed);
        let Some(first) = self.entries.iter().position(closed) else {
            return Ok(0);
        };
        // The closed entry goes, and each later one that does not follow
        // the genesis or an entry that stays.
        let mut kept = std::collections::BTreeSet::from([self.id]);
        let rests: Vec<bool> = (self.entries.iter().enumerate())
            .map(|(index, entry)| {
                let rests = index == first || (index > first && !kept.contains(&entry.body.prev));
                if !rests {
                    kept.insert(entry.body.head(contract));
                }
                rests
            })
            .collect();
        let taken = |(entry, rests): (&Entry, &bool)| {
            *rests && seen(entry).is_some_and(|seen| !seen.closed)
        };
        if self.entries.iter().zip(&rests).any(taken) {
            return Ok(0);
        }
        let before = self.entries.clone();
        let mut rests = rests.into_iter();
        self.entries.retain(|_| !rests.next().unwrap_or(false));
        if let Err(e) = self.replay(chain) {
            self.entries = before;
            return Err(e);
        }
        Ok(before.len() - self.entries.len())
    }

    /// The account as the log and `chain` say (`()` offline).
    ///
    /// # Errors
    ///
    /// When the log is refused, or is not the one the chain holds.
    pub fn read(&self, chain: &impl OnChain) -> Result<View, LogError> {
        let replayed = self.replay(chain)?;
        let trusted = replayed.trusted();
        let computers = replayed
            .state
            .encryption
            .iter()
            .map(|(id, key)| Computer {
                id: *id,
                encryption_key: key.clone(),
                trusted: trusted.contains_key(id),
            })
            .collect();
        let sign_in = self.sign_in(&replayed.settled);
        let after = self.sign_in(&replayed.state);
        Ok(View {
            sign_in,
            sign_in_after: (after != sign_in).then_some(after),
            computers,
            waiting: Waiting::all((&self.entries, &self.account.contract), &replayed, chain),
            replayed,
        })
    }

    /// The entry by which the computer `device` leaves the account, signed
    /// by its rotation key.
    ///
    /// # Errors
    ///
    /// [`StepError::NotInAccount`] when it is not in the account, and
    /// [`StepError::Log`] when the log would refuse the entry, for instance
    /// as `rotation` is not its committed key.
    pub fn sign_out(
        &self,
        device: &Id,
        rotation: &dyn Signs,
        at: Timestamp,
    ) -> Result<Entry, StepError> {
        let state = self.end()?;
        if !state.encryption.contains_key(device) {
            return Err(StepError::NotInAccount);
        }
        let mut body = self.next(&state, at);
        body.signers.retain(|key| key.id() != *device);
        body.next
            .retain(|c| !matches!(c, Commit::Device { device: d, .. } if d == device));
        let by = self.sign_change(&body, rotation)?;
        self.checked(Entry {
            body,
            proof: Proof::Rotation(by),
        })
    }

    /// `entry`, an admission or a request to apply at once, with the
    /// approval of the computer `by`, so that it does not wait.
    ///
    /// # Errors
    ///
    /// [`StepError::NothingToApprove`] for any other entry,
    /// [`StepError::Signing`] when the key store does not sign, and
    /// [`StepError::Log`] when the log would refuse the approved entry, for
    /// instance as `by` is no computer that stays in the account.
    pub fn approve(&self, mut entry: Entry, by: &dyn Signs) -> Result<Entry, StepError> {
        let change = entry.body.change(&self.account.contract);
        let (struct_hash, approval) = match &mut entry.proof {
            Proof::Admission { approval, .. } => (change.struct_hash(), approval),
            Proof::Request(request) if request.at_once => {
                (request.asks(&change).struct_hash(), &mut request.approval)
            }
            _ => return Err(StepError::NothingToApprove),
        };
        *approval = Some(signed(&self.account, &struct_hash, by)?);
        self.checked(entry)
    }

    /// The computer `by`'s no to `waiting`, for the chain: what it signs,
    /// and its signature. `waiting` must be the request the chain holds
    /// open now, as the log and `chain` say ([`View::waiting`]).
    ///
    /// # Errors
    ///
    /// [`StepError::NothingToApprove`] when it is not, [`StepError::Log`]
    /// when the log is refused, and [`StepError::Signing`] when the key
    /// store does not sign.
    pub fn object(
        &self,
        waiting: &Waiting,
        chain: &impl OnChain,
        by: &dyn Signs,
    ) -> Result<(Objection, Vec<u8>), StepError> {
        let now = self.read(chain).map_err(StepError::Log)?.waiting;
        let counter = waiting.open.filter(|_| now.contains(waiting));
        let counter = counter.ok_or(StepError::NothingToApprove)?;
        let entry = &self.entries[waiting.index];
        let contract = &self.account.contract;
        let objection = Objection {
            counter,
            change_digest: entry.body.change(contract).digest(contract),
        };
        let signature = signed(&self.account, &objection.struct_hash(), by)?.signature;
        Ok((objection, signature))
    }

    fn replay(&self, chain: &impl OnChain) -> Result<Replayed, LogError> {
        replay(&self.genesis, &self.account, &self.entries, chain)
    }

    /// The keys at the log's end, read offline.
    fn end(&self) -> Result<State, StepError> {
        self.replay(&()).map(|r| r.state).map_err(StepError::Log)
    }

    /// The next entry's body, with the keys as they are.
    fn next(&self, state: &State, at: Timestamp) -> Body {
        let (position, prev) = state.keys.head();
        Body {
            position: position.saturating_add(1),
            prev,
            at,
            signers: state.keys.signers().to_vec(),
            next: state.keys.next().to_vec(),
            encryption: Vec::new(),
            new_implementation: None,
        }
    }

    /// `entry`, once the log takes it.
    fn checked(&self, entry: Entry) -> Result<Entry, StepError> {
        let mut log = self.clone();
        log.push(entry).map_err(StepError::Log)?;
        Ok(log.entries.pop().expect("just pushed"))
    }

    fn sign_change(&self, body: &Body, by: &dyn Signs) -> Result<Signature, StepError> {
        let change = body.change(&self.account.contract);
        signed(&self.account, &change.struct_hash(), by)
    }

    fn sign_in(&self, state: &State) -> Option<SignIn> {
        let login = login_of(state)?;
        let wallet = self.account.contract.address;
        let at_wallet = self.account.at_wallet && Key::Wallet(wallet).id() == login;
        Some(if at_wallet {
            SignIn::Wallet(wallet)
        } else {
            SignIn::Login(login)
        })
    }
}

/// `by`'s signature over a statement of `account` with `struct_hash`.
fn signed(account: &Account, struct_hash: &Id, by: &dyn Signs) -> Result<Signature, StepError> {
    let separator = account.contract.separator(DOMAIN_NAME, DOMAIN_VERSION);
    let signature = by
        .sign_typed(&separator, struct_hash)
        .map_err(|e| StepError::Signing(e.to_string()))?;
    Ok(Signature {
        key: by.public_key(),
        signature,
    })
}

/// The ID of the login that `state` commits to.
fn login_of(state: &State) -> Option<Id> {
    state.keys.next().iter().find_map(|c| match c {
        Commit::Login(id) => Some(*id),
        _ => None,
    })
}
