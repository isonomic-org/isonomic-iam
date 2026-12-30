// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How the keys of an account change in version 2 of the format: what a
//! computer, a recovery key, an email login or a wallet signs, as the
//! account contract takes it.
//!
//! **A draft, and not in use yet**, like [`crate::admission`]. Every value
//! is checked against examples the contracts gave out
//! (`tests/vectors/key-changes.txt` and `login-changes.txt`), down to a
//! [`Hold`]. What a change
//! may do is the contract's to check, and nothing here does.

use crate::abi::{array, number, right, type_hash};
use crate::admission::{Commit, Contract, Key};
use crate::{keccak256, recover_hash_strict, Address, EthKey};
use id_core::{KeyAlg, PublicKey, Timestamp};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};

/// The name in an account's typed-data domain.
pub const DOMAIN_NAME: &str = "IsonomicAccount";
/// The version in an account's typed-data domain.
pub const DOMAIN_VERSION: &str = "1";

const KEY_TYPE: &str = "Key(uint8 scheme,bytes publicKey)";
const COMMIT_TYPE: &str = "Commit(bytes32 fingerprint,uint8 role,bytes32 device)";
const KEY_CHANGE_TYPE: &str = "KeyChange(uint64 position,bytes32 head,Key[] signersAfter,\
     Commit[] nextAfter,address newImplementation)";
const LOGIN_CHANGE_TYPE: &str = "LoginChange(uint64 counter,uint64 deadline,bool atOnce,\
     bytes32[] removed,bytes32 added,KeyChange change)";
const OBJECTION_TYPE: &str = "Objection(uint64 counter,bytes32 changeDigest)";
const HOLD_TYPE: &str = "Hold(uint64 counter,uint64 deadline)";

/// One change of an account's keys: an entry of its log, and both sets of
/// keys whole, as they are after it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyChange {
    /// The entry's position in the log.
    pub position: u64,
    /// The entry's digest.
    pub head: [u8; 32],
    /// The signing keys after it.
    pub signers_after: Vec<Key>,
    /// The commitments after it.
    pub next_after: Vec<Commit>,
    /// An absent value and the zero address both sign as unchanged code.
    pub new_implementation: Option<Address>,
}

impl KeyChange {
    /// Match the address word in the signed statement without rewriting the entry.
    pub(crate) fn changes_code(&self) -> bool {
        self.new_implementation.unwrap_or_default() != [0; 20]
    }

    /// The struct hash it is signed by, under the account's domain
    /// (`Contract::separator` with [`DOMAIN_NAME`] and [`DOMAIN_VERSION`]).
    #[must_use]
    pub fn struct_hash(&self) -> [u8; 32] {
        let key_type = type_hash(&[KEY_TYPE]);
        let keys = self.signers_after.iter().map(|key| {
            let (scheme, bytes) = key.parts();
            keccak256(&[&key_type, &number(scheme.into()), &keccak256(&[bytes])])
        });
        let commit_type = type_hash(&[COMMIT_TYPE]);
        let commits = self.next_after.iter().map(|commit| {
            let words = commit.words();
            keccak256(&[&commit_type, words.as_flattened()])
        });
        keccak256(&[
            &type_hash(&[KEY_CHANGE_TYPE, COMMIT_TYPE, KEY_TYPE]),
            &number(self.position),
            &self.head,
            &array(keys),
            &array(commits),
            &right(&self.new_implementation.unwrap_or_default()),
        ])
    }

    /// What a rotation key signs for this change of `account`, or the
    /// computer a wallet admitted. An open request is known by it too.
    #[must_use]
    pub fn digest(&self, account: &Contract) -> [u8; 32] {
        account.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &self.struct_hash())
    }
}

/// What an account's login asks for: the email login or a wallet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LoginChange {
    /// The account's next request number.
    pub counter: u64,
    /// The last second, in Unix time, at which the contract takes it.
    pub deadline: Timestamp,
    /// Whether a computer approves, so that nothing waits.
    pub at_once: bool,
    /// The IDs of the signing keys that leave, in ascending order.
    pub removed: Vec<[u8; 32]>,
    /// The ID of the signing key that joins.
    pub added: Option<[u8; 32]>,
    pub change: KeyChange,
}

impl LoginChange {
    /// What the login signs, and a computer that approves.
    #[must_use]
    pub fn digest(&self, account: &Contract) -> [u8; 32] {
        account.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &self.struct_hash())
    }

    /// The struct hash it is signed by, as for [`KeyChange::struct_hash`].
    #[must_use]
    pub fn struct_hash(&self) -> [u8; 32] {
        let types = [LOGIN_CHANGE_TYPE, COMMIT_TYPE, KEY_TYPE, KEY_CHANGE_TYPE];
        keccak256(&[
            &type_hash(&types),
            &number(self.counter),
            &number(self.deadline),
            &number(self.at_once.into()),
            &array(self.removed.iter().copied()),
            &self.added.unwrap_or_default(),
            &self.change.struct_hash(),
        ])
    }
}

/// A computer's no to the open request of an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Objection {
    /// The request's number.
    pub counter: u64,
    /// The [`KeyChange::digest`] of the change it asks for.
    pub change_digest: [u8; 32],
}

impl Objection {
    /// What the computer signs.
    #[must_use]
    pub fn digest(&self, account: &Contract) -> [u8; 32] {
        account.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &self.struct_hash())
    }

    /// The struct hash it is signed by, as for [`KeyChange::struct_hash`].
    #[must_use]
    pub fn struct_hash(&self) -> [u8; 32] {
        keccak256(&[
            &type_hash(&[OBJECTION_TYPE]),
            &number(self.counter),
            &self.change_digest,
        ])
    }
}

/// What the login and a computer that may approve both sign to hold an
/// account's device keys for an hour, so that a computer about to be
/// removed cannot change its key first. It takes the next request number
/// (tell [`crate::keys::KeySets::requests_from`] once the chain has it) and
/// changes no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hold {
    /// The account's next request number.
    pub counter: u64,
    /// The last second, in Unix time, at which the contract takes it.
    pub deadline: Timestamp,
}

impl Hold {
    /// What the login and the computer sign.
    #[must_use]
    pub fn digest(&self, account: &Contract) -> [u8; 32] {
        let body = keccak256(&[
            &type_hash(&[HOLD_TYPE]),
            &number(self.counter),
            &number(self.deadline),
        ]);
        account.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &body)
    }
}

/// Whether `signature`, `r` then `s`, is by the P-256 key `key` over
/// `digest`, in the one form the contract takes: a low `s`.
#[must_use]
pub fn is_signed_by_key(digest: &[u8; 32], key: &PublicKey, signature: &[u8]) -> bool {
    if key.alg != KeyAlg::P256 || !key.has_valid_len() {
        return false;
    }
    let key = VerifyingKey::from_sec1_bytes(&key.bytes);
    let signature = Signature::from_slice(signature);
    key.is_ok_and(|key| {
        signature.is_ok_and(|s| s.normalize_s().is_none() && key.verify_prehash(digest, &s).is_ok())
    })
}

/// Whether `signature` is by the wallet's own key over `digest`, in the one
/// form the contract takes: 65 bytes, a low `s`, and 27 or 28 at the end. A
/// wallet that is itself a contract is asked on the chain, not here.
#[must_use]
pub fn is_signed_by_wallet(digest: &[u8; 32], wallet: &Address, signature: &[u8]) -> bool {
    matches!(signature.last(), Some(27 | 28))
        && recover_hash_strict(digest, signature) == Ok(*wallet)
}

impl EthKey {
    /// Signs what the login of an account asks for as a wallet does.
    #[must_use]
    pub fn sign_login_change(&self, request: &LoginChange, account: &Contract) -> Vec<u8> {
        self.sign_hash(&request.digest(account))
    }
}
