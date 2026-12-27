// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a wallet signs to let a computer in, as the contract
//! `AccountAdmissions` takes it, and the first record of an account, whose
//! hash the wallet's signature names.
//!
//! **A draft, and not in use yet.** This is version 2 of the account
//! format. The key log here is version 1 and takes [`crate::WalletJoin`]; no
//! entry of it takes an [`Admission`]. Both formats are the contracts' to
//! change until they are deployed. Every value is checked against examples
//! the contracts gave out (`tests/vectors/admissions.txt`).

use crate::abi::{number, right, Word, DOMAIN_TYPE};
use crate::change::is_signed_by_wallet;
use crate::{keccak256, Address, EthKey};
use id_core::{KeyAlg, PublicKey, Timestamp};
use ring::rand::SystemRandom;
use ring::{agreement, digest};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The name in the typed-data domain.
pub const DOMAIN_NAME: &str = "IsonomicAccountAdmissions";
/// The version in the typed-data domain.
pub const DOMAIN_VERSION: &str = "2";
/// The typed-data type a wallet signs.
pub const ADMISSION_TYPE: &str = "Admission(address account,address wallet,bytes32 genesis,\
     bytes key,bytes encryptionKey,uint64 sequence,uint64 deadline)";
/// The typed-data type a wallet signs to move its account to a new key log.
pub const MOVE_TYPE: &str = "Move(address account,address wallet,bytes32 genesis,\
     bytes32 newGenesis,uint64 sequence,uint64 deadline)";
/// The most commitments a contract takes.
pub(crate) const MAX_COMMITS: usize = 16;
/// The longest encryption key a contract takes.
const MAX_ENCRYPTION_KEY: usize = 2048;
/// What a key's bytes follow when its ID is made.
const KEY_DOMAIN: &[u8] = b"isonomic-iam/v2/key\0";

/// The byte before a public key's own bytes.
pub(crate) const fn scheme(alg: KeyAlg) -> u8 {
    match alg {
        KeyAlg::Ed25519 => 1,
        KeyAlg::P256 => 2,
    }
}

/// Whether `key` is an uncompressed point on the P-256 curve.
pub(crate) fn is_p256(key: &PublicKey) -> bool {
    let x962 = &agreement::ECDH_P256;
    let own = agreement::EphemeralPrivateKey::generate(x962, &SystemRandom::new());
    let key_ok = key.alg == KeyAlg::P256 && key.has_valid_len();
    // An agreement is refused with anything that is not such a point.
    let peer = agreement::UnparsedPublicKey::new(x962, &key.bytes);
    key_ok && own.is_ok_and(|own| agreement::agree_ephemeral(own, &peer, |_| ()).is_ok())
}

/// A key as version 2 of the format writes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Key {
    /// A computer's key or a recovery key.
    Public(PublicKey),
    /// A wallet's, known by its address.
    Wallet(#[serde(with = "serde_bytes")] Address),
}

impl Key {
    /// The scheme byte, and the key's own bytes.
    pub(crate) fn parts(&self) -> (u8, &[u8]) {
        match self {
            Key::Public(key) => (scheme(key.alg), &key.bytes),
            Key::Wallet(address) => (3, address),
        }
    }

    /// The key's ID, which is also the fingerprint a [`Commit`] holds.
    #[must_use]
    pub fn id(&self) -> [u8; 32] {
        let (scheme, bytes) = self.parts();
        let hash = digest::digest(
            &digest::SHA256,
            &[KEY_DOMAIN, &[scheme][..], bytes].concat(),
        );
        let mut out = [0; 32];
        out.copy_from_slice(hash.as_ref());
        out
    }
}

/// A contract, and the chain it is on: the one that takes admissions, or an
/// account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Contract {
    pub chain_id: u64,
    #[serde(with = "serde_bytes")]
    pub address: Address,
}

impl Contract {
    /// This contract's typed-data domain separator (EIP-712) for a domain
    /// `name` and `version`: what a key that signs for it, such as
    /// `id_keys::TypedData`, takes with the struct hash.
    #[must_use]
    pub fn separator(&self, name: &str, version: &str) -> [u8; 32] {
        keccak256(&[
            &keccak256(&[DOMAIN_TYPE.as_bytes()]),
            &keccak256(&[name.as_bytes()]),
            &keccak256(&[version.as_bytes()]),
            &number(self.chain_id),
            &right(&self.address),
        ])
    }

    /// The digest a signature is over, by EIP-712, for typed data with the
    /// struct hash `body` that this contract reads under a domain `name`.
    pub(crate) fn typed_data(&self, name: &str, version: &str, body: &Word) -> [u8; 32] {
        keccak256(&[b"\x19\x01", &self.separator(name, version), body])
    }
}

/// What a wallet signs to let one computer into one account.
///
/// It does not name the rotation key the computer brings: the computer's own
/// key signs for that.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Admission {
    /// The account's address. A wallet account is at its wallet's address
    /// today, but the two are separate fields so that they can part.
    #[serde(with = "serde_bytes")]
    pub account: Address,
    /// The wallet that signs.
    #[serde(with = "serde_bytes")]
    pub wallet: Address,
    /// The account's [`GenesisRecord::genesis`].
    #[serde(with = "serde_bytes")]
    pub genesis: [u8; 32],
    /// The computer's device key.
    pub device_key: PublicKey,
    /// The computer's encryption key: a scheme byte, then the key.
    #[serde(with = "serde_bytes")]
    pub encryption_key: Vec<u8>,
    /// The account's next admission number, from 0 without a gap.
    pub sequence: u64,
    /// The last second, in Unix time, at which the contract takes it.
    pub deadline: Timestamp,
}

impl Admission {
    /// The 32 bytes the wallet signs, by EIP-712.
    #[must_use]
    pub fn digest(&self, contract: &Contract) -> [u8; 32] {
        let body = keccak256(&[
            &keccak256(&[ADMISSION_TYPE.as_bytes()]),
            &right(&self.account),
            &right(&self.wallet),
            &self.genesis,
            &keccak256(&[&self.device_key_bytes()]),
            &keccak256(&[&self.encryption_key]),
            &number(self.sequence),
            &number(self.deadline),
        ]);
        contract.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &body)
    }

    /// The device key as the contract takes it: a scheme byte, then the key.
    #[must_use]
    pub fn device_key_bytes(&self) -> Vec<u8> {
        [&[scheme(self.device_key.alg)], &self.device_key.bytes[..]].concat()
    }

    /// Whether the contract can take the two addresses, the keys and the
    /// genesis. It opens an account only at its wallet's own address.
    pub(crate) fn is_well_formed(&self) -> bool {
        let key = match self.device_key.alg {
            KeyAlg::Ed25519 => self.device_key.has_valid_len(),
            KeyAlg::P256 => is_p256(&self.device_key),
        };
        key && self.account == self.wallet
            && self.genesis != [0; 32]
            && (1..=MAX_ENCRYPTION_KEY).contains(&self.encryption_key.len())
    }

    /// Whether the contract can take the admission with `signature`, one by
    /// the wallet's own key: 65 bytes, a low `s`, and 27 or 28 at the end.
    /// The number and the deadline are not looked at, nor whether the
    /// account was opened with another genesis. A wallet that is
    /// itself a contract is asked on the chain, not here, so its signature
    /// is refused.
    #[must_use]
    pub fn is_signed(&self, contract: &Contract, signature: &[u8]) -> bool {
        self.is_well_formed()
            && is_signed_by_wallet(&self.digest(contract), &self.wallet, signature)
    }
}

/// What a wallet signs to move its account to a new key log: the account's
/// genesis becomes `new_genesis`, and every admission before it ends. It
/// takes the account's next admission number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Move {
    /// The account's address.
    pub account: Address,
    /// The wallet that signs.
    pub wallet: Address,
    /// The account's genesis now.
    pub genesis: [u8; 32],
    /// The genesis it moves to.
    pub new_genesis: [u8; 32],
    /// The account's next admission number.
    pub sequence: u64,
    /// The last second, in Unix time, at which the contract takes it.
    pub deadline: Timestamp,
}

impl Move {
    /// The 32 bytes the wallet signs, by EIP-712.
    #[must_use]
    pub fn digest(&self, contract: &Contract) -> [u8; 32] {
        let body = keccak256(&[
            &keccak256(&[MOVE_TYPE.as_bytes()]),
            &right(&self.account),
            &right(&self.wallet),
            &self.genesis,
            &self.new_genesis,
            &number(self.sequence),
            &number(self.deadline),
        ]);
        contract.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &body)
    }

    /// Whether the contract can take the move with `signature`, as for
    /// [`Admission::is_signed`]: an account at its wallet's own address (the
    /// only kind the contract opens), two genesis values that are not zero
    /// and differ, and the wallet's own signature. The number, the deadline
    /// and the account's genesis now are the chain's to check.
    #[must_use]
    pub fn is_signed(&self, contract: &Contract, signature: &[u8]) -> bool {
        self.wallet != [0; 20]
            && self.account == self.wallet
            && ![self.genesis, self.new_genesis].contains(&[0; 32])
            && self.genesis != self.new_genesis
            && is_signed_by_wallet(&self.digest(contract), &self.wallet, signature)
    }
}

impl EthKey {
    /// Signs an admission as a wallet does.
    #[must_use]
    pub fn sign_admission(&self, admission: &Admission, contract: &Contract) -> Vec<u8> {
        self.sign_hash(&admission.digest(contract))
    }

    /// Signs a move to a new key log as a wallet does.
    #[must_use]
    pub fn sign_move(&self, to: &Move, contract: &Contract) -> Vec<u8> {
        self.sign_hash(&to.digest(contract))
    }
}

/// Whose account it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Kind {
    Person,
    /// An agent, and the account that owns it.
    Agent(#[serde(with = "serde_bytes")] Address),
    /// An app, and the account that owns it.
    App(#[serde(with = "serde_bytes")] Address),
}

/// A key an account commits to before it is used, by its [`Key::id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Commit {
    /// The next rotation key of the computer whose device key has the ID
    /// `device`.
    Device {
        #[serde(with = "serde_bytes")]
        fingerprint: [u8; 32],
        #[serde(with = "serde_bytes")]
        device: [u8; 32],
    },
    Recovery(#[serde(with = "serde_bytes")] [u8; 32]),
    /// A wallet or the email login: it can bring a computer in.
    Login(#[serde(with = "serde_bytes")] [u8; 32]),
}

impl Commit {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        match *self {
            Commit::Device { fingerprint, .. }
            | Commit::Recovery(fingerprint)
            | Commit::Login(fingerprint) => fingerprint,
        }
    }

    pub(crate) fn words(&self) -> [Word; 3] {
        match *self {
            Commit::Device {
                fingerprint,
                device,
            } => [fingerprint, number(1), device],
            Commit::Recovery(fingerprint) => [fingerprint, number(2), [0; 32]],
            Commit::Login(fingerprint) => [fingerprint, number(3), [0; 32]],
        }
    }
}

/// Why a [`GenesisRecord`] is none an account can start from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordError {
    /// The signer is not a P-256 key on its curve or a wallet, or it is the
    /// wallet the account is at.
    BadSigner,
    /// An agent or app without an owner.
    NoOwner,
    /// Over 16 commitments, or one with nothing in it.
    BadCommits,
    /// A key is committed that signs already.
    SignerCommitted,
    /// A computer has two commitments, or two have the same one.
    DeviceTwice,
    /// A device commitment names a computer other than the signer.
    OtherDevice,
    /// Two logins, or a login committed as something else as well.
    BadLogin,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RecordError::BadSigner => "an account cannot start with this signing key",
            RecordError::NoOwner => "an agent or app needs an owner",
            RecordError::BadCommits => "too many commitments, or an empty one",
            RecordError::SignerCommitted => "the signing key is also committed",
            RecordError::DeviceTwice => "a computer is committed twice",
            RecordError::OtherDevice => "a commitment names another computer",
            RecordError::BadLogin => "an account has one login key at most",
        })
    }
}

impl std::error::Error for RecordError {}

/// The first record of an account. Its hash is the account's identity on
/// the chain.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GenesisRecord {
    pub kind: Kind,
    /// The key that signs the record.
    pub signer: Key,
    pub next: Vec<Commit>,
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; 16],
}

impl GenesisRecord {
    /// The record in the contracts' ABI encoding.
    fn encode(&self) -> Vec<u8> {
        let (kind, owner) = match self.kind {
            Kind::Person => (1, [0; 20]),
            Kind::Agent(owner) => (2, owner),
            Kind::App(owner) => (3, owner),
        };
        let (scheme, key) = self.signer.parts();
        let mut nonce = [0; 32];
        nonce[..16].copy_from_slice(&self.nonce);
        let padded = key.len().next_multiple_of(32);
        // Where the signer starts, counted from the record's own start: the
        // five words before it. It has three words before its bytes.
        let signer = 5 * 32;
        let next = signer + 3 * 32 + padded;
        let mut out = Vec::new();
        for word in [
            number(32),
            number(kind),
            right(&owner),
            number(signer as u64),
            number(next as u64),
            nonce,
            number(u64::from(scheme)),
            number(64),
            number(key.len() as u64),
        ] {
            out.extend_from_slice(&word);
        }
        out.extend_from_slice(key);
        out.resize(out.len() + padded - key.len(), 0);
        out.extend_from_slice(&number(self.next.len() as u64));
        out.extend(self.next.iter().flat_map(Commit::words).flatten());
        out
    }

    /// Checks the record the way the account contract does when it is set up
    /// with it. A wallet can sign for a genesis before that, and the
    /// contract then never takes another for it: with a record it refuses,
    /// the wallet could have no account any more.
    fn check(&self, at: Option<&Address>) -> Result<(), RecordError> {
        if matches!(self.kind, Kind::Agent(owner) | Kind::App(owner) if owner == [0; 20]) {
            return Err(RecordError::NoOwner);
        }
        let signs = match &self.signer {
            Key::Public(key) => is_p256(key),
            Key::Wallet(wallet) => *wallet != [0; 20] && Some(wallet) != at,
        };
        if !signs {
            return Err(RecordError::BadSigner);
        }
        let empty = |commit: &Commit| {
            let device = matches!(commit, Commit::Device { device, .. } if *device == [0; 32]);
            device || commit.fingerprint() == [0; 32]
        };
        if self.next.len() > MAX_COMMITS || self.next.iter().any(empty) {
            return Err(RecordError::BadCommits);
        }
        let signer = self.signer.id();
        if self.next.iter().any(|c| c.fingerprint() == signer) {
            return Err(RecordError::SignerCommitted);
        }
        let own = at.map(|wallet| Key::Wallet(*wallet).id());
        let is_recovery = |f| self.next.contains(&Commit::Recovery(f));
        let (mut fingerprints, mut computers) = (Vec::new(), Vec::new());
        let mut login = None;
        for commit in &self.next {
            match *commit {
                Commit::Login(f) if login.replace(f).is_some() => {
                    return Err(RecordError::BadLogin);
                }
                // A key that is a recovery key too counts as that alone.
                Commit::Device { fingerprint, .. } if is_recovery(fingerprint) => {}
                Commit::Device {
                    fingerprint,
                    device,
                } => {
                    if fingerprints.contains(&fingerprint) || computers.contains(&device) {
                        return Err(RecordError::DeviceTwice);
                    }
                    if device != signer && Some(device) != own {
                        return Err(RecordError::OtherDevice);
                    }
                    fingerprints.push(fingerprint);
                    computers.push(device);
                }
                Commit::Login(_) | Commit::Recovery(_) => {}
            }
        }
        if login.is_some_and(|f| is_recovery(f) || fingerprints.contains(&f)) {
            return Err(RecordError::BadLogin);
        }
        Ok(())
    }

    /// The account's identity on the chain. `at` is the wallet whose address
    /// the account is at, if it is a wallet's.
    ///
    /// # Errors
    ///
    /// [`RecordError`] for a record the account contract does not take.
    pub fn genesis(&self, at: Option<&Address>) -> Result<[u8; 32], RecordError> {
        self.check(at)?;
        Ok(keccak256(&[&self.encode()]))
    }
}
