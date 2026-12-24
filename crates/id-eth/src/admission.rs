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

use crate::{keccak256, recover_hash_strict, Address, EthKey};
use id_core::{KeyAlg, PublicKey, Timestamp};
use ring::digest;

/// The name in the typed-data domain.
pub const DOMAIN_NAME: &str = "IsonomicAccountAdmissions";
/// The version in the typed-data domain.
pub const DOMAIN_VERSION: &str = "2";
/// The typed-data type a wallet signs.
pub const ADMISSION_TYPE: &str = "Admission(address account,address wallet,bytes32 genesis,\
     bytes key,bytes encryptionKey,uint64 sequence,uint64 deadline)";
const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
/// What a key's bytes follow when its ID is made.
const KEY_DOMAIN: &[u8] = b"isonomic-iam/v2/key\0";

type Word = [u8; 32];

/// A word holding `bytes`, 32 at most, at its end.
fn right(bytes: &[u8]) -> Word {
    let mut out = [0; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    out
}

fn number(n: u64) -> Word {
    right(&n.to_be_bytes())
}

/// The byte before a public key's own bytes.
const fn scheme(alg: KeyAlg) -> u8 {
    match alg {
        KeyAlg::Ed25519 => 1,
        KeyAlg::P256 => 2,
    }
}

/// A key as version 2 of the format writes it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Key {
    /// A computer's key or a recovery key.
    Public(PublicKey),
    /// A wallet's, known by its address.
    Wallet(Address),
}

impl Key {
    /// The scheme byte, and the key's own bytes.
    fn parts(&self) -> (u8, &[u8]) {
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

/// The contract that takes admissions, and the chain it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Contract {
    pub chain_id: u64,
    pub address: Address,
}

impl Contract {
    fn separator(&self) -> Word {
        keccak256(&[
            &keccak256(&[DOMAIN_TYPE.as_bytes()]),
            &keccak256(&[DOMAIN_NAME.as_bytes()]),
            &keccak256(&[DOMAIN_VERSION.as_bytes()]),
            &number(self.chain_id),
            &right(&self.address),
        ])
    }
}

/// What a wallet signs to let one computer into one account.
///
/// It does not name the rotation key the computer brings: the computer's own
/// key signs for that.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Admission {
    /// The account's address. A wallet account is at its wallet's address
    /// today, but the two are separate fields so that they can part.
    pub account: Address,
    /// The wallet that signs.
    pub wallet: Address,
    /// The account's [`GenesisRecord::genesis`].
    pub genesis: [u8; 32],
    /// The computer's device key.
    pub device_key: PublicKey,
    /// The computer's encryption key: a scheme byte, then the key.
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
            &keccak256(&[&[scheme(self.device_key.alg)], &self.device_key.bytes]),
            &keccak256(&[&self.encryption_key]),
            &number(self.sequence),
            &number(self.deadline),
        ]);
        keccak256(&[b"\x19\x01", &contract.separator(), &body])
    }

    /// Whether `signature` is one by the wallet's own key that the contract
    /// takes: 65 bytes, a low `s`, and 27 or 28 at the end. A wallet that is
    /// itself a contract is asked on the chain, not here, so its signature
    /// is refused.
    #[must_use]
    pub fn is_signed(&self, contract: &Contract, signature: &[u8]) -> bool {
        matches!(signature.last(), Some(27 | 28))
            && recover_hash_strict(&self.digest(contract), signature) == Ok(self.wallet)
    }
}

impl EthKey {
    /// Signs an admission as a wallet does.
    #[must_use]
    pub fn sign_admission(&self, admission: &Admission, contract: &Contract) -> Vec<u8> {
        self.sign_hash(&admission.digest(contract))
    }
}

/// Whose account it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Person,
    /// An agent, and the account that owns it.
    Agent(Address),
    /// An app, and the account that owns it.
    App(Address),
}

/// A key an account commits to before it is used, by its [`Key::id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Commit {
    /// The next rotation key of the computer whose device key has the ID
    /// `device`.
    Device {
        fingerprint: [u8; 32],
        device: [u8; 32],
    },
    Recovery([u8; 32]),
    /// A wallet or the email login: it can bring a computer in.
    Login([u8; 32]),
}

impl Commit {
    fn words(&self) -> [Word; 3] {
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

/// The first record of an account. Its hash is the account's identity on
/// the chain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GenesisRecord {
    pub kind: Kind,
    /// The key that signs the record.
    pub signer: Key,
    pub next: Vec<Commit>,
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

    /// The account's identity on the chain.
    #[must_use]
    pub fn genesis(&self) -> [u8; 32] {
        keccak256(&[&self.encode()])
    }
}
