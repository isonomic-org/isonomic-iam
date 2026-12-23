// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What an owner wallet signs to let a new computer in, and the check the
//! key log makes of it. The account contract checks the same signature.

use crate::{keccak256, recover_hash_strict, Address, EthKey, SCHEME};
use id_core::log::{Binding, Newcomer};
use id_core::{Digest, KeyAlg, PrincipalId, PublicKey, Timestamp};

/// The name in the typed-data domain. **Not final**, as
/// [`ADMISSION_DOMAIN_VERSION`]: both are the contract's to choose.
pub const ADMISSION_DOMAIN_NAME: &str = "IsonomicAccountAdmissions";
/// The version in the typed-data domain.
pub const ADMISSION_DOMAIN_VERSION: &str = "1";
/// The typed-data type a wallet signs.
pub const ADMISSION_TYPE: &str = "Admission(address account,address wallet,bytes32 genesis,\
     bytes key,bytes encryptionKey,uint64 sequence,uint64 deadline)";
const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

/// The scheme byte before a public key's own bytes.
const fn scheme_byte(alg: KeyAlg) -> u8 {
    match alg {
        KeyAlg::Ed25519 => 1,
        KeyAlg::P256 => 2,
    }
}

/// The contract that takes admissions, and the chain it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AdmissionContract {
    pub chain_id: u64,
    pub address: Address,
}

/// What an owner wallet signs to let one new computer in.
///
/// It does not name the rotation key the computer brings: the new device key
/// signs the log entry, which holds it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletJoin {
    /// The account's address. Today a wallet account lives at its wallet's
    /// address, so this equals [`WalletJoin::wallet`]; it is a field of its
    /// own so that the two can part later.
    pub account: Address,
    /// The address of the wallet that signs.
    pub wallet: Address,
    /// The digest of the key log's first entry, which is the identity
    /// ([`PrincipalId::genesis`]). One wallet can own two identities, and
    /// its word for one is worth nothing for the other.
    pub genesis: Digest,
    /// The new computer's device key.
    pub device_key: PublicKey,
    /// The new computer's encryption key, to which others seal keys for it:
    /// a scheme byte, then the key, as the entry carries it.
    pub encryption_key: Vec<u8>,
    /// The account's number for this admission, above every one before.
    pub sequence: u64,
    /// The last second, in Unix time, at which the signature counts.
    pub deadline: Timestamp,
    /// The contract the admission is for.
    pub contract: AdmissionContract,
}

/// A 32-byte word holding `bytes` at its end.
fn word(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    out
}

impl AdmissionContract {
    fn separator(&self) -> [u8; 32] {
        keccak256(&[
            &keccak256(&[DOMAIN_TYPE.as_bytes()]),
            &keccak256(&[ADMISSION_DOMAIN_NAME.as_bytes()]),
            &keccak256(&[ADMISSION_DOMAIN_VERSION.as_bytes()]),
            &word(&self.chain_id.to_be_bytes()),
            &word(&self.address),
        ])
    }
}

impl WalletJoin {
    /// The 32 bytes the wallet signs, by EIP-712.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let scheme = [scheme_byte(self.device_key.alg)];
        let body = keccak256(&[
            &keccak256(&[ADMISSION_TYPE.as_bytes()]),
            &word(&self.account),
            &word(&self.wallet),
            self.genesis.as_bytes(),
            &keccak256(&[&scheme, &self.device_key.bytes]),
            &keccak256(&[&self.encryption_key]),
            &word(&self.sequence.to_be_bytes()),
            &word(&self.deadline.to_be_bytes()),
        ]);
        keccak256(&[b"\x19\x01", &self.contract.separator(), &body])
    }

    /// Whether the encryption key is of the one kind computers make today:
    /// P-256, as the byte 2 and then the 65-byte uncompressed point, and not
    /// the device key itself. Whether the point is on the curve shows when
    /// something is sealed to it.
    #[must_use]
    pub fn has_valid_encryption_key(&self) -> bool {
        let [2, point @ ..] = self.encryption_key.as_slice() else {
            return false;
        };
        point.len() == 65 && point[0] == 4 && point != self.device_key.bytes
    }
}

impl EthKey {
    /// Signs `join` as a wallet does: 65 bytes, ending in 27 or 28.
    #[must_use]
    pub fn sign_join(&self, join: &WalletJoin) -> Vec<u8> {
        self.sign_hash(&join.digest())
    }
}

/// True when the wallet of `binding` signed for exactly this newcomer to the
/// identity `id`.
pub(crate) fn signed_for(id: &PrincipalId, binding: &Binding, new: &Newcomer<'_>) -> bool {
    let vouch = new.vouch;
    let (Some(genesis), Ok(account), Ok(wallet), Ok(address)) = (
        id.genesis(),
        Address::try_from(vouch.account.as_slice()),
        Address::try_from(binding.subject.as_slice()),
        Address::try_from(vouch.contract.as_slice()),
    ) else {
        return false;
    };
    let join = WalletJoin {
        account,
        wallet,
        genesis,
        device_key: new.key.clone(),
        encryption_key: new.enc.to_vec(),
        sequence: vouch.sequence,
        deadline: vouch.deadline,
        contract: AdmissionContract {
            chain_id: vouch.chain_id,
            address,
        },
    };
    vouch.scheme == SCHEME && recover_hash_strict(&join.digest(), &vouch.proof) == Ok(wallet)
}
