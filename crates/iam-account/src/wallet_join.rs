// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A new computer let into a wallet account by the owner wallet's
//! signature, checked offline.
//!
//! The wallet signs typed data ([`WalletJoin::digest`]), the same that the
//! account contract checks, so one signature serves the key log and the
//! chain. It names the account's address, the wallet's address, the
//! digest of the key log's first entry, the new computer's device key and encryption key, a number that only goes up, a
//! deadline, the chain and the contract. A signature for one account,
//! computer, chain, contract or time is worth nothing for another.
//! [`Account::admit_by_wallet`] checks it.
//!
//! **The format is a draft and not frozen.** The domain's name and version
//! are the contract's to choose and may change before any wallet account
//! relies on them.
//!
//! Only a wallet whose key signs, an externally owned account, can be
//! checked offline. A contract wallet answers on the chain whether a
//! signature is its own, so it is refused ([`WalletRefusal::ContractWallet`]).
//!
//! [`Account::join_by_wallet`] also writes the entry that adds the computer.
//! The new device key signs it, with the rotation key the computer brings
//! in it, and it carries the wallet's signature, which
//! key log rule 2 takes in place of a rotation key.

use crate::{Account, AccountError, Admission, JoinWay, SignOutGuard};
use id_core::log::{Log, Vouch, MAX_ENTRIES, RECOVERY_ENTRIES};
use id_core::{Digest, Signer, Timestamp};
pub use id_eth::{AdmissionContract, WalletJoin};
use id_eth::{EthBinding, SigError};
use std::fmt;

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

/// Why the owner wallet's signature did not let a computer in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WalletRefusal {
    /// The wallet signed for another account.
    WrongAccount,
    /// The wallet signed for another identity, one with another key log.
    WrongGenesis,
    /// The admission names a wallet other than the account's, or the key log
    /// does not bind the account's wallet as its owner.
    WrongWallet,
    /// The admission is for another chain.
    WrongChain,
    /// The admission is for another contract on this chain.
    WrongContract,
    /// The deadline has passed, or is before the log's last entry.
    Expired,
    /// The number is not above the last one the log took, or is too far
    /// above it ([`id_core::log::MAX_NUMBER_STEP`]).
    WrongSequence,
    /// The device key is one of the account's already.
    AlreadyIn,
    /// The device key was in the account and was taken out, by whom the log
    /// does not say. Only the recovery kit or an approval brings that key
    /// back; a computer that signed itself out joins with new keys, as
    /// after [`crate::sign_out_entry`] it has.
    RemovedComputer,
    /// The device key does not have its scheme's length.
    BadDeviceKey,
    /// The encryption key is missing, of an unknown kind, malformed or the
    /// device key itself.
    BadEncryptionKey,
    /// The key at hand is not the device key the wallet let in.
    OtherComputer,
    /// The signature is the kind a contract wallet makes, which only the
    /// chain can check.
    ContractWallet,
    /// The signature is not 65 well-formed bytes.
    MalformedSignature,
    /// The signature is in its second, high-`s` form.
    MalleableSignature,
    /// The signature is well formed but not the wallet's over this admission.
    NotTheWallet,
}

impl WalletRefusal {
    /// A short name that never changes, as [`AccountError::code`].
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            WalletRefusal::WrongAccount => "wallet_join_wrong_account",
            WalletRefusal::WrongGenesis => "wallet_join_wrong_genesis",
            WalletRefusal::WrongWallet => "wallet_join_wrong_wallet",
            WalletRefusal::WrongChain => "wallet_join_wrong_chain",
            WalletRefusal::WrongContract => "wallet_join_wrong_contract",
            WalletRefusal::Expired => "wallet_join_expired",
            WalletRefusal::WrongSequence => "wallet_join_wrong_sequence",
            WalletRefusal::AlreadyIn => "wallet_join_already_in",
            WalletRefusal::RemovedComputer => "wallet_join_removed_computer",
            WalletRefusal::BadDeviceKey => "wallet_join_bad_device_key",
            WalletRefusal::BadEncryptionKey => "wallet_join_bad_encryption_key",
            WalletRefusal::OtherComputer => "wallet_join_other_computer",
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
            WalletRefusal::WrongGenesis => "the wallet signed for another identity",
            WalletRefusal::WrongWallet => "not the account's wallet",
            WalletRefusal::WrongChain => "the wallet signed for another chain",
            WalletRefusal::WrongContract => "the wallet signed for another contract",
            WalletRefusal::Expired => "the wallet's signature has expired",
            WalletRefusal::WrongSequence => "the wallet's signature is spent or its number is out of range",
            WalletRefusal::AlreadyIn => "the computer is in the account already",
            WalletRefusal::RemovedComputer => {
                "the computer's key was taken out; new keys, the recovery kit or an approval are needed"
            }
            WalletRefusal::BadDeviceKey => "the computer's key is malformed",
            WalletRefusal::BadEncryptionKey => "the computer's encryption key is malformed",
            WalletRefusal::OtherComputer => "the wallet let in another computer",
            WalletRefusal::ContractWallet => "a contract wallet cannot be checked offline",
            WalletRefusal::MalformedSignature => "the wallet's signature is malformed",
            WalletRefusal::MalleableSignature => "the wallet's signature is not in its one form",
            WalletRefusal::NotTheWallet => "the signature is not the wallet's",
        })
    }
}

/// What a computer brings to join on the wallet's word.
#[derive(Clone, Copy)]
pub struct JoiningKeys<'a> {
    /// Its device key, which signs the entry.
    pub device: &'a dyn Signer,
    /// The fingerprint of the rotation key it will sign its next entry with.
    pub rotation: Digest,
}

impl Account {
    /// As [`Account::sign_out_guard`], with the computers counted in `log`
    /// and, for a wallet account, a look at whether its wallet can bring it
    /// back: where the log no longer has it as the owner, nothing but the
    /// recovery kit does, so the kit is to be saved first. The same holds
    /// for either kind once the log is so long that, after this computer's
    /// sign-out, the next entry is one of the last, which only the recovery
    /// kit may sign.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity, and
    /// [`AccountError::OtherIdentity`] when `log` is another identity's.
    pub fn sign_out_guard_checked(
        &self,
        log: &Log,
        kit_saved: bool,
    ) -> Result<SignOutGuard, AccountError> {
        let state = log.state();
        let guard = self.sign_out_guard(state.keys.len(), kit_saved)?;
        self.same_identity(state)?;
        let owner = id_eth::owner_address(state);
        let back = owner.is_some() && owner == self.wallet_address();
        // The sign-out takes the next position and the way back the one after.
        let kits = (MAX_ENTRIES - RECOVERY_ENTRIES) as u64;
        let room = state.seq.saturating_add(2) < kits;
        Ok(match guard {
            SignOutGuard::WarnWalletBringsBack if !back || !room => SignOutGuard::SaveKitFirst,
            SignOutGuard::WarnEmailBringsBack if !room => SignOutGuard::SaveKitFirst,
            other => other,
        })
    }

    /// Whether the owner wallet's `signature` over `join` lets the new
    /// computer into this wallet account, checked offline against `log`,
    /// this account's verified key log, for the `contract` in use at `now`.
    ///
    /// Where the contract has taken the admission already, `now` is the time
    /// of the block that took it, so a slow answer from the chain does not
    /// make the wallet sign again.
    ///
    /// The wallet is the one the log binds, and its signature is recovered
    /// with no call to the chain. The computer comes in as a device, so the
    /// recovery kit can remove it again, as any other. Nothing is written;
    /// [`Account::join_by_wallet`] writes the entry too.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity,
    /// [`AccountError::WrongKind`] for an email account, strict sign-in on
    /// or off, [`AccountError::OtherIdentity`] when `log` is another
    /// identity's, and [`AccountError::WalletJoin`] with the reason
    /// otherwise. The checks run in the order of [`WalletRefusal`]'s
    /// variants; [`WalletRefusal::OtherComputer`] is only given by
    /// [`Account::join_by_wallet`].
    pub fn admit_by_wallet(
        &self,
        log: &Log,
        join: &WalletJoin,
        signature: &[u8],
        contract: &AdmissionContract,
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
        if join.account != account {
            return refuse(WalletRefusal::WrongAccount);
        }
        if self.id().genesis() != Some(join.genesis) {
            return refuse(WalletRefusal::WrongGenesis);
        }
        if join.wallet != wallet || id_eth::owner_address(log.state()) != Some(wallet) {
            return refuse(WalletRefusal::WrongWallet);
        }
        if join.contract.chain_id != contract.chain_id {
            return refuse(WalletRefusal::WrongChain);
        }
        if join.contract.address != contract.address {
            return refuse(WalletRefusal::WrongContract);
        }
        // The entry's time is never before the log's last, so that counts too.
        if now.max(log.state().at) > join.deadline {
            return refuse(WalletRefusal::Expired);
        }
        if !log.state().takes_number(join.sequence) {
            return refuse(WalletRefusal::WrongSequence);
        }
        if log.state().keys.contains_key(&join.device_key) {
            return refuse(WalletRefusal::AlreadyIn);
        }
        if log.state().removed.contains(&join.device_key) {
            return refuse(WalletRefusal::RemovedComputer);
        }
        if !join.device_key.has_valid_len() {
            return refuse(WalletRefusal::BadDeviceKey);
        }
        if !join.has_valid_encryption_key() {
            return refuse(WalletRefusal::BadEncryptionKey);
        }
        if signature.len() > 65 || signature.ends_with(&WRAPPED_SUFFIX) {
            return refuse(WalletRefusal::ContractWallet);
        }
        match id_eth::recover_hash_strict(&join.digest(), signature) {
            Ok(signer) if signer == wallet => Ok(admission),
            Ok(_) => refuse(WalletRefusal::NotTheWallet),
            Err(SigError::HighS) => refuse(WalletRefusal::MalleableSignature),
            Err(SigError::Malformed) => refuse(WalletRefusal::MalformedSignature),
        }
    }

    /// Lets the new computer into this wallet account on the owner wallet's
    /// `signature` over `join`, and writes the entry that adds it to `log`.
    /// `keys` are the new computer's own; its device key signs the entry. No
    /// recovery kit and no other computer takes part.
    ///
    /// The entry keeps every rotation key committed before, the recovery
    /// kit's included, and adds the new computer's. Every other computer in
    /// the account reads of the join in the log. Nothing changes when a
    /// step is refused.
    ///
    /// # Errors
    ///
    /// Those of [`Account::admit_by_wallet`],
    /// [`WalletRefusal::OtherComputer`] when the device key is not the one
    /// the wallet let in, and [`AccountError::Log`] when the key log
    /// refuses the entry, as it does among the last entries, which are kept
    /// for the recovery kit.
    pub fn join_by_wallet(
        &self,
        log: &mut Log,
        join: &WalletJoin,
        signature: &[u8],
        contract: &AdmissionContract,
        now: Timestamp,
        keys: &JoiningKeys<'_>,
    ) -> Result<Admission, AccountError> {
        let admission = self.admit_by_wallet(log, join, signature, contract, now)?;
        if keys.device.public_key() != join.device_key {
            return Err(AccountError::WalletJoin(WalletRefusal::OtherComputer));
        }
        let vouch = Vouch {
            scheme: id_eth::SCHEME.to_string(),
            account: join.account.to_vec(),
            sequence: join.sequence,
            deadline: join.deadline,
            chain_id: join.contract.chain_id,
            contract: join.contract.address.to_vec(),
            proof: signature.to_vec(),
        };
        // The log's time never goes backwards, even where this clock is slow.
        let at = now.max(log.state().at);
        let enc = join.encryption_key.clone();
        log.append_vouched(keys.rotation, enc, vouch, at, keys.device, &[&EthBinding])
            .map_err(AccountError::Log)?;
        Ok(admission)
    }
}
