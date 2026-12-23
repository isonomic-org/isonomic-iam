// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What an owner wallet signs to let a new computer in, and the check the
//! key log makes of it.

use crate::{recover_strict, Address, SCHEME};
use id_core::log::{Binding, Newcomer};
use id_core::{hex, Digest, PrincipalId, PublicKey, Timestamp};

/// The first two lines of every message. The second marks the format as a
/// draft.
pub const WALLET_JOIN_HEADER: &str =
    "Add a computer to your Isonomic Account\nFormat: draft 1, not final";

/// What an owner wallet signs to let one new computer in.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WalletJoin {
    /// The account's address. Today a wallet account lives at its wallet's
    /// address, so this equals [`WalletJoin::wallet`]; it is a field of its
    /// own so that the two can part later.
    pub account: Address,
    /// The address of the wallet that signs.
    pub wallet: Address,
    /// The identity whose key log the computer joins.
    pub identity: PrincipalId,
    /// The new computer's device key.
    pub device_key: PublicKey,
    /// The fingerprint of the rotation key the new computer brings, which
    /// the entry commits to under the device role.
    pub rotation_key: Digest,
    /// The new computer's encryption key, to which others seal keys for it,
    /// as the entry carries it beside the device key. Empty when it brings
    /// none.
    pub encryption_key: Vec<u8>,
    /// The position the entry that adds the computer will have: the length
    /// of the key log when the wallet signs. Once any entry takes that
    /// position, the signature is spent.
    pub seq: u64,
    /// The last second, in Unix time, at which the signature counts.
    pub deadline: Timestamp,
    /// The chain the account is on.
    pub chain_id: u64,
}

fn address_text(address: &Address) -> String {
    format!("0x{}", hex(address))
}

impl WalletJoin {
    /// The exact bytes the wallet signs as a personal message: plain text,
    /// one field a line, so the wallet shows the person what they agree to.
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let alg = match self.device_key.alg {
            id_core::KeyAlg::Ed25519 => "ed25519",
            id_core::KeyAlg::P256 => "p256",
        };
        let enc = match self.encryption_key.as_slice() {
            [] => "none".to_string(),
            key => hex(key),
        };
        format!(
            "{WALLET_JOIN_HEADER}\nAccount: {}\nWallet: {}\nIdentity: {}\n\
             Computer key: {alg} {}\nRotation key: {}\n\
             Encryption key: {enc}\nPosition: {}\n\
             Valid until: {}\nChain: {}",
            address_text(&self.account),
            address_text(&self.wallet),
            self.identity,
            hex(&self.device_key.bytes),
            self.rotation_key,
            self.seq,
            self.deadline,
            self.chain_id,
        )
        .into_bytes()
    }
}

/// True when the wallet of `binding` signed for exactly this newcomer to
/// the identity `id`.
pub(crate) fn signed_for(id: &PrincipalId, binding: &Binding, new: &Newcomer<'_>) -> bool {
    let vouch = new.vouch;
    let (Ok(account), Ok(wallet)) = (
        Address::try_from(vouch.account.as_slice()),
        Address::try_from(binding.subject.as_slice()),
    ) else {
        return false;
    };
    let join = WalletJoin {
        account,
        wallet,
        identity: id.clone(),
        device_key: new.key.clone(),
        rotation_key: *new.rotation,
        encryption_key: new.enc.unwrap_or_default().to_vec(),
        seq: new.seq,
        deadline: vouch.deadline,
        chain_id: vouch.chain_id,
    };
    vouch.scheme == SCHEME && recover_strict(&join.message(), &vouch.proof) == Ok(wallet)
}
