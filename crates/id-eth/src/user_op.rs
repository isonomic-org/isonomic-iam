// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! User operations for the ERC-4337 entry point 0.8: what an account's key
//! signs to have the account make a call, and how its signature is written.
//!
//! The hash is typed data in the entry point's domain (name `ERC4337`,
//! version `1`, the chain, the entry point's address) of the operation
//! without its signature. An account contract takes the signature as
//! `abi.encode(Key key, bytes sig)`: the key that signs, then `r ‖ s` for a
//! P-256 key. Every hash here is checked against the hash the entry point
//! itself gave for the contracts' examples
//! (`tests/vectors/user-operations.txt`). Nothing here talks to a chain.

use crate::abi::{offset, padded, right, type_hash, Word};
use crate::admission::{Contract, Key};
use crate::{keccak256, Address};

/// The name in the entry point's typed-data domain.
pub const DOMAIN_NAME: &str = "ERC4337";
/// The version in the entry point's typed-data domain.
pub const DOMAIN_VERSION: &str = "1";

const USER_OP_TYPE: &str = "PackedUserOperation(address sender,uint256 nonce,bytes initCode,\
     bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,\
     bytes paymasterAndData)";

/// What starts the `init_code` of an operation from an EIP-7702 account:
/// `0x7702`, read as 20 bytes with zeros after it.
const EIP7702: [u8; 2] = [0x77, 0x02];

/// One user operation as the entry point packs it, without its signature.
/// The numbers of 256 bits are big-endian words.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct UserOperation {
    /// The account that makes the call.
    pub sender: Address,
    /// The account's nonce: a 192-bit key, then a 64-bit sequence.
    pub nonce: Word,
    /// Empty, or the factory's address and the call that makes the account.
    pub init_code: Vec<u8>,
    /// The call the entry point makes to the account.
    pub call_data: Vec<u8>,
    /// The verification gas limit, then the call gas limit ([`pack`]).
    pub account_gas_limits: Word,
    pub pre_verification_gas: Word,
    /// The highest priority fee, then the highest fee ([`pack`]).
    pub gas_fees: Word,
    /// Empty, or the paymaster's address, its two gas limits and its data.
    pub paymaster_and_data: Vec<u8>,
}

impl UserOperation {
    /// Whether the operation comes from an EIP-7702 account: its `init_code`
    /// is at least 2 bytes, and its first 20, with zeros past its end, are
    /// `0x7702` and zeros.
    #[must_use]
    pub fn is_eip7702(&self) -> bool {
        let start = &self.init_code[..self.init_code.len().min(20)];
        start.len() >= 2 && start[..2] == EIP7702 && start[2..].iter().all(|b| *b == 0)
    }

    /// The operation's struct hash, without its signature. `delegate` is
    /// where an EIP-7702 account's code points, and counts only for such an
    /// operation ([`Self::is_eip7702`]).
    #[must_use]
    pub fn struct_hash(&self, delegate: &Address) -> [u8; 32] {
        let init_code = if self.is_eip7702() {
            let rest = self.init_code.get(20..).unwrap_or_default();
            keccak256(&[&delegate[..], rest])
        } else {
            keccak256(&[&self.init_code])
        };
        keccak256(&[
            &type_hash(&[USER_OP_TYPE]),
            &right(&self.sender),
            &self.nonce,
            &init_code,
            &keccak256(&[&self.call_data]),
            &self.account_gas_limits,
            &self.pre_verification_gas,
            &self.gas_fees,
            &keccak256(&[&self.paymaster_and_data]),
        ])
    }

    /// The hash the account checks the signature against, as the entry
    /// point `entry_point` computes it: its separator
    /// (`entry_point.separator(DOMAIN_NAME, DOMAIN_VERSION)`) with
    /// [`Self::struct_hash`], by EIP-712. A bundler answers with it too.
    #[must_use]
    pub fn hash(&self, entry_point: &Contract, delegate: &Address) -> [u8; 32] {
        entry_point.typed_data(DOMAIN_NAME, DOMAIN_VERSION, &self.struct_hash(delegate))
    }
}

/// Two 128-bit numbers in one word, `high` first, as `account_gas_limits`
/// and `gas_fees` hold them.
#[must_use]
pub fn pack(high: u128, low: u128) -> Word {
    let mut out = [0; 32];
    out[..16].copy_from_slice(&high.to_be_bytes());
    out[16..].copy_from_slice(&low.to_be_bytes());
    out
}

/// An operation's signature as an account contract reads it:
/// `abi.encode(Key key, bytes sig)`, `key` being the account's key that made
/// `sig`.
#[must_use]
pub fn signature(key: &Key, sig: &[u8]) -> Vec<u8> {
    let (scheme, public) = key.parts();
    // The key: its scheme, then where its bytes start, counted from it.
    let key = [&right(&[scheme])[..], &offset(64), &padded(public)].concat();
    [&offset(64)[..], &offset(64 + key.len()), &key, &padded(sig)].concat()
}
