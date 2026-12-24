// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A wallet's own account: at the wallet's address, with its computers in
//! the contract `AccountAdmissions`.
//!
//! **A draft, for test accounts only**, like [`crate::admission`].
//!
//! The wallet signs one [`Admission`] for each computer, and anyone can send
//! it to the contract. Once the chain has it the computer is in: there is no
//! wait, and no other computer is asked. Nothing here takes a computer out
//! again. The rules of [`crate::keys`] start only when an address is set up
//! with the account contract's code, which a wallet's address is not by
//! itself. From then on that code holds the account's computers and the
//! contract's list does not, so such an account is refused here, also when it
//! dropped the code again.
//!
//! Nothing in this crate talks to a chain. The caller asks a node and hands
//! its [`Answers`] to [`WalletAccount::read`], which checks the wallet's
//! signature under every computer. So a node cannot show a computer the
//! wallet never signed for. It can hide one, or show one whose admission the
//! wallet signed and the chain never took: ask a node that you trust.
//!
//! Signatures are checked against the wallet's own key, in whichever form
//! they were sent: a wallet with code can take more forms than the contract
//! itself, and anyone can bring a signature in another one. Where only a
//! wallet's code vouches for a signature, the chain alone can check it. Such
//! an admission's computer is in [`WalletAccount::unverified`] only.

use crate::admission::{
    number, right, scheme, Admission, Commit, Contract, GenesisRecord, Key, Word,
};
use crate::{keccak256, recover_hash, Address};
use id_core::{KeyAlg, PublicKey, Timestamp};
use k256::ecdsa::Signature;
use std::fmt;

const ADMITTED: &str = "Admitted(address,address,bytes32,uint64,bytes32,bytes,bytes,uint64,bytes)";
const ADMIT: &str = "admit((address,address,bytes32,bytes,bytes,uint64,uint64),bytes)";
const KEYS_CHANGED: &str = "KeysChanged(uint64,bytes32,uint8)";
const NEXT_SEQUENCE: &str = "nextSequence(address)";

/// Why a wallet's account could not be read, or a computer not be added.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletError {
    /// Not a log of the contract, or one of another account.
    BadLog,
    /// The logs do not hold every admission the contract counted. A node can
    /// be a block behind itself, so ask again.
    Incomplete,
    /// The wallet's own key did not sign the admission.
    NotSigned,
    /// An admission for another account of the wallet than the first one.
    OtherGenesis,
    /// The computer is there with another encryption key.
    OtherEncryptionKey,
    /// The first record is none an account at the wallet's address can start
    /// from, or does not name the wallet as its login.
    BadRecord,
    /// A device key or an encryption key the contract does not take.
    BadKeys,
    /// The wallet has an account, so it cannot start one.
    HasAccount,
    /// The account was set up with the account contract's code and holds its
    /// computers itself, or did once.
    KeepsOwnKeys,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WalletError::BadLog => "not an admission to this account",
            WalletError::Incomplete => "an admission to the account is missing",
            WalletError::NotSigned => "the wallet did not sign the admission",
            WalletError::OtherGenesis => "an admission is for another account",
            WalletError::OtherEncryptionKey => "the computer has another encryption key",
            WalletError::BadRecord => "the wallet's account cannot start from this record",
            WalletError::BadKeys => "the contract does not take the computer's keys",
            WalletError::HasAccount => "the wallet has an account already",
            WalletError::KeepsOwnKeys => "the account holds its computers itself",
        })
    }
}

impl std::error::Error for WalletError {}

/// A log as a node gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// What a node answered about a wallet's account, all at one block.
#[derive(Clone, Copy, Debug)]
pub struct Answers<'a> {
    /// All logs of the wallet's own address for [`key_change_topic`].
    pub key_changes: &'a [Log],
    /// The contract's answer to [`next_sequence_call`].
    pub next_sequence: &'a [u8],
    /// All the contract's logs for [`log_topics`], in the chain's order.
    pub logs: &'a [Log],
}

/// A computer of a wallet's account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computer {
    pub device_key: PublicKey,
    /// What others seal to for this computer: a scheme byte, then the key.
    pub encryption_key: Vec<u8>,
}

/// A wallet's own account, as the chain has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletAccount {
    wallet: Address,
    genesis: Option<[u8; 32]>,
    computers: Vec<Computer>,
    unverified: Vec<Computer>,
    next: u64,
}

impl WalletAccount {
    /// Reads the account of `wallet` from the contract `admissions`.
    ///
    /// # Errors
    ///
    /// [`WalletError`] unless the logs are exactly the admissions counted,
    /// and nothing else holds its computers.
    pub fn read(
        wallet: Address,
        admissions: &Contract,
        answers: &Answers<'_>,
    ) -> Result<Self, WalletError> {
        if !answers.key_changes.is_empty() {
            return Err(WalletError::KeepsOwnKeys);
        }
        let next = answers.next_sequence.try_into().ok();
        let next = next.and_then(small).ok_or(WalletError::Incomplete)?;
        let mut account = WalletAccount {
            wallet,
            genesis: None,
            computers: Vec::new(),
            unverified: Vec::new(),
            next: 0,
        };
        for log in answers.logs {
            let (admission, signature) = parse(log, &wallet).ok_or(WalletError::BadLog)?;
            if admission.sequence != account.next {
                return Err(WalletError::Incomplete);
            }
            if !admission.is_well_formed() {
                return Err(WalletError::BadLog);
            }
            let digest = admission.digest(admissions);
            let signed = signer(&digest, &signature) == Some(wallet);
            account.add(admission, signed)?;
        }
        if account.next != next {
            return Err(WalletError::Incomplete);
        }
        Ok(account)
    }

    fn add(&mut self, admission: Admission, verified: bool) -> Result<(), WalletError> {
        if *self.genesis.get_or_insert(admission.genesis) != admission.genesis {
            return Err(WalletError::OtherGenesis);
        }
        let computer = Computer {
            device_key: admission.device_key,
            encryption_key: admission.encryption_key,
        };
        if self.has_other_encryption_key(&computer) {
            return Err(WalletError::OtherEncryptionKey);
        }
        let known = self.computers.contains(&computer);
        if verified && !known {
            self.unverified.retain(|c| *c != computer);
            self.computers.push(computer);
        } else if !known && !self.unverified.contains(&computer) {
            self.unverified.push(computer);
        }
        self.next = admission.sequence.saturating_add(1);
        Ok(())
    }

    /// Whether the contract has the computer with another encryption key.
    fn has_other_encryption_key(&self, computer: &Computer) -> bool {
        let mut all = self.computers.iter().chain(&self.unverified);
        all.any(|c| c.device_key == computer.device_key && c != computer)
    }

    /// The hash of the account's first record, or `None` when the wallet has
    /// no account yet. The wallet signed for it if [`Self::computers`] has
    /// one; else it is the node's word. That is enough for the next
    /// admission: its number is then above 0, and with one of those no
    /// account can start from a wrong record.
    #[must_use]
    pub fn genesis(&self) -> Option<[u8; 32]> {
        self.genesis
    }

    /// The number the wallet's next admission has. The contract takes none
    /// with a lower one any more.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.next
    }

    /// The account's computers, the first one first.
    #[must_use]
    pub fn computers(&self) -> &[Computer] {
        &self.computers
    }

    /// Computers the wallet's own key did not sign for, as far as can be told
    /// here. A node could have made them up: seal nothing to them.
    #[must_use]
    pub fn unverified(&self) -> &[Computer] {
        &self.unverified
    }

    /// The computer with this device key, if it is in the account.
    #[must_use]
    pub fn computer(&self, device_key: &PublicKey) -> Option<&Computer> {
        self.computers.iter().find(|c| c.device_key == *device_key)
    }

    /// What the wallet signs to start its account with the computer that
    /// made `record`.
    ///
    /// The wallet can never sign for another record: keep it, because the
    /// address takes the account contract's code later only with this one.
    /// So it has to come from the person's own computer, not from a service.
    ///
    /// # Errors
    ///
    /// [`WalletError::HasAccount`], or [`WalletError::BadRecord`] for a
    /// record the account contract would refuse, or in which the wallet is
    /// not the login or the signer is no computer. [`WalletError::BadKeys`]
    /// for an encryption key the contract does not take.
    pub fn start(
        &self,
        record: &GenesisRecord,
        encryption_key: Vec<u8>,
        deadline: Timestamp,
    ) -> Result<Admission, WalletError> {
        if self.genesis.is_some() {
            return Err(WalletError::HasAccount);
        }
        let login = Commit::Login(Key::Wallet(self.wallet).id());
        let genesis = record.genesis(Some(&self.wallet));
        match (genesis, &record.signer) {
            (Ok(genesis), Key::Public(key)) if record.next.contains(&login) => {
                self.admission(genesis, key.clone(), encryption_key, deadline)
            }
            _ => Err(WalletError::BadRecord),
        }
    }

    /// What the wallet signs to let one more computer in, or `None` when it
    /// has no account yet.
    ///
    /// # Errors
    ///
    /// [`WalletError::OtherEncryptionKey`] for a computer that is there with
    /// another one, and [`WalletError::BadKeys`] for keys of a wrong shape,
    /// which the contract refuses.
    pub fn admit(
        &self,
        device_key: PublicKey,
        encryption_key: Vec<u8>,
        deadline: Timestamp,
    ) -> Result<Option<Admission>, WalletError> {
        let computer = Computer {
            device_key,
            encryption_key,
        };
        if self.has_other_encryption_key(&computer) {
            return Err(WalletError::OtherEncryptionKey);
        }
        let Computer {
            device_key,
            encryption_key,
        } = computer;
        let admission = |genesis| self.admission(genesis, device_key, encryption_key, deadline);
        self.genesis.map(admission).transpose()
    }

    fn admission(
        &self,
        genesis: [u8; 32],
        device_key: PublicKey,
        encryption_key: Vec<u8>,
        deadline: Timestamp,
    ) -> Result<Admission, WalletError> {
        let admission = Admission {
            account: self.wallet,
            wallet: self.wallet,
            genesis,
            device_key,
            encryption_key,
            sequence: self.next,
            deadline,
        };
        let taken = admission.is_well_formed();
        taken.then_some(admission).ok_or(WalletError::BadKeys)
    }
}

/// The first two topics of the logs to ask the contract for, from its first
/// block on.
#[must_use]
pub fn log_topics(wallet: &Address) -> [[u8; 32]; 2] {
    [keccak256(&[ADMITTED.as_bytes()]), right(wallet)]
}

/// The data of the call that asks the contract how many admissions it
/// counted for the wallet's account. The answer is one word.
#[must_use]
pub fn next_sequence_call(wallet: &Address) -> Vec<u8> {
    [&selector(NEXT_SEQUENCE)[..], &right(wallet)].concat()
}

/// The first topic of the logs to ask the wallet's own address for. The
/// account contract's code writes one when it is set up and with each change
/// of the account's keys.
#[must_use]
pub fn key_change_topic() -> [u8; 32] {
    keccak256(&[KEYS_CHANGED.as_bytes()])
}

/// The data of the transaction that brings an admission to the contract.
/// Anyone can send it.
#[must_use]
pub fn admit_call(admission: &Admission, signature: &[u8]) -> Vec<u8> {
    let key = padded(&admission.device_key_bytes());
    let encryption_key = padded(&admission.encryption_key);
    let fields = [
        right(&admission.account),
        right(&admission.wallet),
        admission.genesis,
        offset(7 * 32),
        offset(7 * 32 + key.len()),
        number(admission.sequence),
        number(admission.deadline),
    ];
    let body = [&fields.concat()[..], &key, &encryption_key].concat();
    [
        &selector(ADMIT)[..],
        &offset(64),
        &offset(64 + body.len()),
        &body,
        &padded(signature),
    ]
    .concat()
}

/// The address whose key signed `digest`, from a signature of 65 bytes with
/// either `s`, or of 64 bytes (EIP-2098).
fn signer(digest: &[u8; 32], signature: &[u8]) -> Option<Address> {
    let mut whole = signature.to_vec();
    if whole.len() == 64 {
        whole.push(27 + (whole[32] >> 7));
        whole[32] &= 0x7f;
    }
    let parsed = Signature::from_slice(whole.get(..64)?).ok()?;
    if let Some(low) = parsed.normalize_s() {
        whole[..64].copy_from_slice(&low.to_bytes());
        // The other `s` goes with the other of the two keys.
        *whole.get_mut(64)? ^= if whole[64] >= 27 { 7 } else { 1 };
    }
    recover_hash(digest, &whole)
}

fn selector(function: &str) -> [u8; 4] {
    let [a, b, c, d, ..] = keccak256(&[function.as_bytes()]);
    [a, b, c, d]
}

fn offset(n: usize) -> Word {
    number(n as u64)
}

/// Bytes the way a call or a log holds them: their length, then whole words.
fn padded(bytes: &[u8]) -> Vec<u8> {
    let mut out = [&offset(bytes.len())[..], bytes].concat();
    out.resize(out.len().next_multiple_of(32), 0);
    out
}

/// The number in a word, if it fits 64 bits.
fn small(word: &Word) -> Option<u64> {
    let (high, low) = word.split_at(24);
    let low = low.try_into().ok()?;
    high.iter()
        .all(|b| *b == 0)
        .then(|| u64::from_be_bytes(low))
}

fn word(data: &[u8], at: usize) -> Option<&Word> {
    data.get(at..at.checked_add(32)?)?.try_into().ok()
}

fn size(data: &[u8], at: usize) -> Option<usize> {
    usize::try_from(small(word(data, at)?)?).ok()
}

/// The bytes whose offset is in the word at `at`.
fn bytes(data: &[u8], at: usize) -> Option<&[u8]> {
    let start = size(data, at)?;
    let len = size(data, start)?;
    let start = start.checked_add(32)?;
    data.get(start..start.checked_add(len)?)
}

/// The admission in a log, and the wallet's signature.
fn parse(log: &Log, account: &Address) -> Option<(Admission, Vec<u8>)> {
    let [event, of] = log_topics(account);
    let [log_event, log_account, log_wallet, id] = log.topics.as_slice() else {
        return None;
    };
    if *log_event != event || *log_account != of || *log_wallet != of {
        return None;
    }
    let data = &log.data;
    let (first, key) = bytes(data, 2 * 32)?.split_first()?;
    let alg = [KeyAlg::Ed25519, KeyAlg::P256]
        .into_iter()
        .find(|alg| scheme(*alg) == *first)?;
    let device_key = PublicKey::new(alg, key.to_vec()).ok()?;
    if Key::Public(device_key.clone()).id() != *id {
        return None;
    }
    let admission = Admission {
        account: *account,
        wallet: *account,
        genesis: *word(data, 32)?,
        device_key,
        encryption_key: bytes(data, 3 * 32)?.to_vec(),
        sequence: small(word(data, 0)?)?,
        deadline: small(word(data, 4 * 32)?)?,
    };
    Some((admission, bytes(data, 5 * 32)?.to_vec()))
}
