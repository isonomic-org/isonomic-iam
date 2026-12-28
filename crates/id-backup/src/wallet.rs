// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The owner wallet's root: one fixed message the wallet signs, the same
//! way each time, for key number `n` of an account.
//!
//! The signature is the secret, so it is kept to `r ‖ s` with `s` in its
//! low form, which is the same however the wallet wrote it; `v` is dropped
//! (wallets write it as 0/1 or 27/28). Then
//! `root = HKDF-SHA256(ikm = r ‖ s, salt = "isonomic-backup-root",
//! info = "wallet-v1" ‖ chain id ‖ account ‖ n)`, chain id and `n` as
//! 8 bytes big-endian. Anyone who gets the wallet to sign the message can
//! open the backups, which the message says.
//!
//! Only a wallet whose key signs can do this: a contract wallet's answer is
//! no 65-byte signature, and is refused. A wallet that does not sign the
//! same message the same way twice cannot either; [`same_signature`]
//! checks that once, when the wallet is linked.

use crate::root::{hkdf32, Root};
use id_eth::call::checksummed;
use id_eth::Address;
use k256::ecdsa::Signature;
use std::fmt;

const ROOT_SALT: &[u8] = b"isonomic-backup-root";
const ROOT_INFO: &[u8] = b"wallet-v1";

/// Which root: key number `number` of `account` on the chain `chain_id`.
/// Always 1 for now; it goes up when the owner wallet is replaced or the
/// person rotates the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyOf {
    pub account: Address,
    pub chain_id: u64,
    pub number: u64,
}

impl KeyOf {
    /// The exact bytes the wallet signs as a personal message.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        format!(
            "Isonomic backup key\n\
             \n\
             Signing this lets this computer open your Isonomic backups.\n\
             Sign it only inside Isonomic Desktop. Anyone who has this\n\
             signature can open your backups.\n\
             \n\
             Account: {}\n\
             Chain: {}\n\
             Key number: {}",
            checksummed(&self.account),
            self.chain_id,
            self.number,
        )
        .into_bytes()
    }
}

/// Why a wallet's signature brings no root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletError {
    /// Not a 65-byte signature: a contract wallet's, which cannot open
    /// backups.
    Unsupported,
    /// 65 bytes that are no signature.
    Malformed,
    /// Another wallet signed, or another message.
    NotOwner,
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WalletError::Unsupported => "this wallet can't open backups",
            WalletError::Malformed => "the signature is malformed",
            WalletError::NotOwner => "the signature is not the owner wallet's",
        })
    }
}

impl std::error::Error for WalletError {}

/// `r ‖ s` of a 65-byte signature with `s` low, and its recovery byte for
/// that form.
fn normalised(signature: &[u8]) -> Result<([u8; 64], u8), WalletError> {
    if signature.len() != 65 {
        return Err(WalletError::Unsupported);
    }
    let (rs, v) = signature.split_at(64);
    let v = match v.first().copied() {
        Some(v @ (0 | 1)) => v,
        Some(v @ (27 | 28)) => v - 27,
        _ => return Err(WalletError::Malformed),
    };
    let parsed = Signature::from_slice(rs).map_err(|_| WalletError::Malformed)?;
    // The other form has the other recovery byte.
    let (low, v) = parsed.normalize_s().map_or((parsed, v), |low| (low, v ^ 1));
    let mut out = [0u8; 64];
    out.copy_from_slice(&low.to_bytes());
    Ok((out, v))
}

/// The root that `signature` by the wallet `owner` over
/// [`KeyOf::message`] brings.
///
/// # Errors
///
/// [`WalletError`] when it is no signature by `owner` over that message.
pub fn root(key: &KeyOf, owner: &Address, signature: &[u8]) -> Result<Root, WalletError> {
    let (rs, v) = normalised(signature)?;
    let signed = [&rs[..], &[v]].concat();
    let signer = id_eth::recover(&key.message(), &signed).ok_or(WalletError::Malformed)?;
    if signer != *owner {
        return Err(WalletError::NotOwner);
    }
    let info: [&[u8]; 4] = [
        ROOT_INFO,
        &key.chain_id.to_be_bytes(),
        &key.account,
        &key.number.to_be_bytes(),
    ];
    Ok(Root::new(hkdf32(ROOT_SALT, &rs, &info)))
}

/// Whether two signatures of the same message bring the same root: a
/// wallet that signs one way each time. Asked when the wallet is linked.
#[must_use]
pub fn same_signature(first: &[u8], second: &[u8]) -> bool {
    match (normalised(first), normalised(second)) {
        (Ok((a, _)), Ok((b, _))) => a == b,
        _ => false,
    }
}
