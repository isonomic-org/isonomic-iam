// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A new computer let into a wallet account by the owner wallet's
//! signature, checked offline.
//!
//! The wallet signs a plain-text message ([`WalletJoin::message`]) that
//! names the account's address, the wallet's address, the identity, the new
//! computer's device key and the rotation key it brings, the position of
//! the entry that will add it, a deadline and the chain. A signature for
//! one account, computer, position, chain or time is worth nothing for
//! another. [`Account::admit_by_wallet`] checks it.
//!
//! **The message format is a draft and not frozen.** Its first lines say
//! so, and it may change before any wallet account relies on it.
//!
//! Only a wallet whose key signs, an externally owned account, can be
//! checked offline. A contract wallet answers on the chain whether a
//! signature is its own, so it is refused ([`WalletRefusal::ContractWallet`]).
//!
//! The key log does not yet take an entry on the wallet's signature: every
//! entry after the first is signed by a rotation key the entry before
//! committed to, and a wallet holds none. `docs/wallet-join.md` in the
//! repository says how the entry is to be signed.

use crate::{Account, AccountError, Admission, JoinWay};
use id_core::log::{Entry, Log, Op};
use id_core::{from_cbor, hex, Digest, PrincipalId, PublicKey, Timestamp};
use id_eth::{Address, SigError};
use std::fmt;

/// The first two lines of every message. The second marks the format as a
/// draft.
pub const WALLET_JOIN_HEADER: &str =
    "Add a computer to your Isonomic Account\nFormat: draft 1, not final";

/// The 32 bytes that end a signature wrapped for a contract wallet not yet
/// deployed (ERC-6492).
const WRAPPED_SUFFIX: [u8; 32] = {
    let mut out = [0x64u8; 32];
    let mut i = 1;
    while i < 32 {
        out[i] = 0x92;
        i += 2;
    }
    out
};

/// What the owner wallet signs to let one new computer in.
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
        format!(
            "{WALLET_JOIN_HEADER}\nAccount: {}\nWallet: {}\nIdentity: {}\n\
             Computer key: {alg} {}\nRotation key: {}\nPosition: {}\n\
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

/// Why the owner wallet's signature did not let a computer in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletRefusal {
    /// The message names another account or identity.
    WrongAccount,
    /// The message names a wallet other than the account's, or the key log
    /// does not bind the account's wallet.
    WrongWallet,
    /// The message is for another chain.
    WrongChain,
    /// The deadline has passed.
    Expired,
    /// The position is taken already, or is not the next one.
    WrongSequence,
    /// The device key is one of the account's already.
    AlreadyIn,
    /// The device key was in the account and was removed. Only the
    /// recovery kit or an approval brings it back.
    RemovedComputer,
    /// The device key does not have its scheme's length.
    BadDeviceKey,
    /// The signature is the kind a contract wallet makes, which only the
    /// chain can check.
    ContractWallet,
    /// The signature is not 65 well-formed bytes.
    MalformedSignature,
    /// The signature is in its second, high-`s` form.
    MalleableSignature,
    /// The signature is well formed but not the wallet's over this message.
    NotTheWallet,
}

impl WalletRefusal {
    /// A short name that never changes, as [`AccountError::code`].
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            WalletRefusal::WrongAccount => "wallet_join_wrong_account",
            WalletRefusal::WrongWallet => "wallet_join_wrong_wallet",
            WalletRefusal::WrongChain => "wallet_join_wrong_chain",
            WalletRefusal::Expired => "wallet_join_expired",
            WalletRefusal::WrongSequence => "wallet_join_wrong_sequence",
            WalletRefusal::AlreadyIn => "wallet_join_already_in",
            WalletRefusal::RemovedComputer => "wallet_join_removed_computer",
            WalletRefusal::BadDeviceKey => "wallet_join_bad_device_key",
            WalletRefusal::ContractWallet => "wallet_join_contract_wallet",
            WalletRefusal::MalformedSignature => "wallet_join_malformed_signature",
            WalletRefusal::MalleableSignature => "wallet_join_malleable_signature",
            WalletRefusal::NotTheWallet => "wallet_join_not_the_wallet",
        }
    }
}

impl fmt::Display for WalletRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WalletRefusal::WrongAccount => "the wallet signed for another account",
            WalletRefusal::WrongWallet => "not the account's wallet",
            WalletRefusal::WrongChain => "the wallet signed for another chain",
            WalletRefusal::Expired => "the wallet's signature has expired",
            WalletRefusal::WrongSequence => "the wallet's signature is spent or out of turn",
            WalletRefusal::AlreadyIn => "the computer is in the account already",
            WalletRefusal::RemovedComputer => {
                "the computer was removed; the recovery kit or an approval is needed"
            }
            WalletRefusal::BadDeviceKey => "the computer's key is malformed",
            WalletRefusal::ContractWallet => "a contract wallet cannot be checked offline",
            WalletRefusal::MalformedSignature => "the wallet's signature is malformed",
            WalletRefusal::MalleableSignature => "the wallet's signature is not in its one form",
            WalletRefusal::NotTheWallet => "the signature is not the wallet's",
        })
    }
}

/// True when `key` was a device key of `log` once and is not now.
fn was_removed(log: &Log, key: &PublicKey) -> bool {
    let mut held = false;
    for signed in log.entries() {
        // The log was verified when it was opened, so every entry decodes.
        let Ok(entry) = from_cbor::<Entry>(signed.payload()) else {
            continue;
        };
        held |= entry
            .ops
            .iter()
            .any(|op| matches!(op, Op::RemoveKey(k) if k == key));
    }
    held && !log.state().keys.contains_key(key)
}

impl Account {
    /// Whether the owner wallet's `signature` over `join` lets the new
    /// computer into this wallet account, checked offline against `log`,
    /// this account's verified key log, on chain `chain_id` at `now`.
    ///
    /// The wallet is the one the log binds, and its signature is recovered
    /// with no call to the chain. The computer comes in as a device, so the
    /// recovery kit can remove it again, as any other. Nothing is written:
    /// `docs/wallet-join.md` says how the entry is to be signed.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity,
    /// [`AccountError::WrongKind`] for an email account, strict sign-in on
    /// or off, [`AccountError::OtherIdentity`] when `log` is another
    /// identity's, and [`AccountError::WalletJoin`] with the reason
    /// otherwise. The checks run in the order of [`WalletRefusal`]'s
    /// variants.
    pub fn admit_by_wallet(
        &self,
        log: &Log,
        join: &WalletJoin,
        signature: &[u8],
        chain_id: u64,
        now: Timestamp,
    ) -> Result<Admission, AccountError> {
        let admission = self.admit(JoinWay::Wallet)?;
        self.same_identity(log.state())?;
        let refuse = |r| Err(AccountError::WalletJoin(r));
        let Some(wallet) = self.wallet_address() else {
            return Err(AccountError::WrongKind(self.kind()));
        };
        // A wallet account lives at its wallet's address today. The two are
        // compared one by one, so that they can part later.
        let account = wallet;
        if join.account != account || &join.identity != self.id() {
            return refuse(WalletRefusal::WrongAccount);
        }
        if join.wallet != wallet || id_eth::bound_address(log.state()) != Some(wallet) {
            return refuse(WalletRefusal::WrongWallet);
        }
        if join.chain_id != chain_id {
            return refuse(WalletRefusal::WrongChain);
        }
        if now > join.deadline {
            return refuse(WalletRefusal::Expired);
        }
        if join.seq != log.state().seq.saturating_add(1) {
            return refuse(WalletRefusal::WrongSequence);
        }
        if log.state().keys.contains_key(&join.device_key) {
            return refuse(WalletRefusal::AlreadyIn);
        }
        if was_removed(log, &join.device_key) {
            return refuse(WalletRefusal::RemovedComputer);
        }
        if !join.device_key.has_valid_len() {
            return refuse(WalletRefusal::BadDeviceKey);
        }
        if signature.len() > 65 || signature.ends_with(&WRAPPED_SUFFIX) {
            return refuse(WalletRefusal::ContractWallet);
        }
        match id_eth::recover_strict(&join.message(), signature) {
            Ok(signer) if signer == wallet => Ok(admission),
            Ok(_) => refuse(WalletRefusal::NotTheWallet),
            Err(SigError::HighS) => refuse(WalletRefusal::MalleableSignature),
            Err(SigError::Malformed) => refuse(WalletRefusal::MalformedSignature),
        }
    }
}
