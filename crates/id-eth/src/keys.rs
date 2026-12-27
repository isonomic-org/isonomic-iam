// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys of an account in version 2 of the format, and who may change
//! which of them.
//!
//! **A draft, and not in use yet**, like [`crate::admission`]. The rules are
//! the account contract's, so they hold for an address that runs its code. A
//! wallet's own account does not ([`crate::wallet`]). A change the contract
//! refuses is refused here before anybody waits for it, and nobody is shown a
//! computer the account does not have.
//!
//! What only the chain can answer is left to it: the time a computer joined
//! and the 48 hours a change can have to wait ([`Timing`]), whether a request
//! is open, its number and its deadline. A change gives the keys an account
//! has once the chain carried it out, and leaves the ones it has now as they
//! are, so that nothing is lost when a computer objects. The caller moves on
//! to the new ones when the chain says so.
//!
//! A wallet that is a contract checks its own signatures, on the chain. This
//! code knows a wallet by its key only, so it takes such a wallet's signature
//! for none ([`ChangeError::NotSigned`], [`ChangeError::NotAdmitted`]).

mod sets;

use crate::admission::{Admission, Commit, Contract, GenesisRecord, Key, RecordError};
use crate::change::{is_signed_by_key, is_signed_by_wallet, KeyChange, LoginChange};
use crate::{create2, keccak256, Address};
use id_core::PublicKey;
use std::collections::BTreeSet;
use std::fmt;

type Id = [u8; 32];

/// The address an account factory gives the account whose first record has
/// the hash `genesis`. `init_code_hash` is that of the factory's proxies.
#[must_use]
pub fn factory_address(factory: &Address, genesis: &Id, init_code_hash: &[u8; 32]) -> Address {
    let salt = keccak256(&[b"isonomic-iam/v2/account\0", genesis]);
    create2(factory, &salt, init_code_hash)
}

/// A signature by one of an account's P-256 keys, `r` then `s`.
#[derive(Clone, Copy, Debug)]
pub struct KeySignature<'a> {
    pub key: &'a PublicKey,
    pub signature: &'a [u8],
}

impl KeySignature<'_> {
    pub(crate) fn signs(&self, digest: &[u8; 32]) -> bool {
        is_signed_by_key(digest, self.key, self.signature)
    }

    fn id(&self) -> Id {
        Key::Public(self.key.clone()).id()
    }
}

/// When a change its login asked for applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Timing {
    /// With the transaction that brings it.
    AtOnce,
    /// 48 hours after that transaction, unless a computer objects.
    AfterWait,
}

/// Why an account does not take a change of its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeError {
    /// Not signed by a key that may sign it.
    NotSigned,
    /// The rotation key signed a change before.
    SignerUsed,
    /// Not the next position in the log, or, for a recovery key, not one from
    /// 1 up to it.
    NotNext,
    /// Over 16 signing keys or commitments.
    TooMany,
    /// A signing key a contract cannot check.
    BadKey,
    /// A commitment with nothing in it.
    BadCommit,
    /// A signing key twice, or the account's own address as one.
    KeyTwice,
    /// A signing key that was in the account and left.
    KeyLeft,
    /// A rotation key that signed a change already.
    KeyUsed,
    /// A signing key that is also committed.
    SignerCommitted,
    /// A computer has two commitments, or two have the same one.
    DeviceTwice,
    /// A commitment for a computer that is not in the account.
    OtherDevice,
    /// Two logins, a login committed as something else as well, or an
    /// account that is its own login.
    BadLogin,
    /// Only a recovery key changes the recovery keys or the account's code.
    RecoveryOnly,
    /// A computer may change its own keys and add one computer, no more.
    DeviceLimit,
    /// A login may add one computer and remove some, no more, and says which.
    LoginLimit,
    /// A wallet's own account has no code to replace.
    NotUpgradeable,
    /// The wallet is not the account's login.
    NotLogin,
    /// The admission is for another account or computer, or not signed.
    NotAdmitted,
    /// A later admission, or this one, was used before.
    AdmissionSpent,
    /// Not approved by a computer that is in the account and stays.
    NotApproved,
    /// Not the login's next request: one is used once.
    RequestCounter,
}

impl fmt::Display for ChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ChangeError::NotSigned => "no key that may sign the change signed it",
            ChangeError::SignerUsed => "the key that signed has signed a change before",
            ChangeError::NotNext => "the change is not the next one",
            ChangeError::TooMany => "too many keys",
            ChangeError::BadKey => "an account cannot have this signing key",
            ChangeError::BadCommit => "a commitment is empty",
            ChangeError::KeyTwice => "a signing key is listed twice",
            ChangeError::KeyLeft => "a signing key that left cannot come back",
            ChangeError::KeyUsed => "a used rotation key cannot come back",
            ChangeError::SignerCommitted => "a signing key is also committed",
            ChangeError::DeviceTwice => "a computer is committed twice",
            ChangeError::OtherDevice => "a commitment names a computer that is not there",
            ChangeError::BadLogin => "an account has one login key at most",
            ChangeError::RecoveryOnly => "only a recovery key can change this",
            ChangeError::DeviceLimit => "a computer can change its own keys and add one computer",
            ChangeError::LoginLimit => "a sign-in can add one computer and remove others",
            ChangeError::NotUpgradeable => "a wallet's own account has no code to replace",
            ChangeError::NotLogin => "this wallet is not the account's sign-in",
            ChangeError::NotAdmitted => "the wallet did not let this computer in",
            ChangeError::AdmissionSpent => "the wallet's admission was used up",
            ChangeError::NotApproved => "no computer of the account approved",
            ChangeError::RequestCounter => "the login's request is not the next one",
        })
    }
}

impl std::error::Error for ChangeError {}

/// The keys of one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySets {
    account: Contract,
    /// The account is a wallet's own address, not one a factory made.
    at_wallet: bool,
    genesis: Id,
    position: u64,
    head: Id,
    signers: Vec<Key>,
    next: Vec<Commit>,
    /// Rotation keys that signed a change.
    used: BTreeSet<Id>,
    /// Signing keys that left.
    left: BTreeSet<Id>,
    /// The lowest number an admission can have, as far as is known here.
    next_admission: u64,
    /// The number the login's next request has.
    next_request: u64,
}

impl KeySets {
    /// The keys an account starts with. `at_wallet` says that `account` is a
    /// wallet's own address. For an account a factory made, the caller
    /// checks that the address is the one its genesis gives
    /// ([`factory_address`]).
    ///
    /// # Errors
    ///
    /// [`RecordError`] for a record the account contract does not take.
    pub fn start(
        record: &GenesisRecord,
        account: Contract,
        at_wallet: bool,
    ) -> Result<Self, RecordError> {
        let genesis = record.genesis(at_wallet.then_some(&account.address))?;
        Ok(KeySets {
            account,
            at_wallet,
            genesis,
            position: 0,
            head: genesis,
            signers: vec![record.signer.clone()],
            next: sets::settle(&record.next).map_err(|_| RecordError::BadCommits)?,
            used: BTreeSet::new(),
            left: BTreeSet::new(),
            next_admission: 0,
            next_request: 0,
        })
    }

    /// The account and its chain.
    #[must_use]
    pub fn account(&self) -> &Contract {
        &self.account
    }

    /// The hash of the account's first record.
    #[must_use]
    pub fn genesis(&self) -> Id {
        self.genesis
    }

    /// The position and the digest of the latest entry.
    #[must_use]
    pub fn head(&self) -> (u64, Id) {
        (self.position, self.head)
    }

    /// The signing keys, one for each computer.
    #[must_use]
    pub fn signers(&self) -> &[Key] {
        &self.signers
    }

    /// The keys that may change the account's keys next.
    #[must_use]
    pub fn next(&self) -> &[Commit] {
        &self.next
    }

    /// Tells the number of the next admission the chain takes. A removal or
    /// a recovery ends the admissions before it, which only the chain can
    /// count, so call this before [`KeySets::join`].
    pub fn admissions_from(&mut self, next: u64) {
        self.next_admission = self.next_admission.max(next);
    }

    /// Tells the number of the login's next request. A request that waits
    /// uses its number even if a computer objects and its keys never apply,
    /// which only the chain sees, so call this before [`KeySets::request`].
    pub fn requests_from(&mut self, next: u64) {
        self.next_request = self.next_request.max(next);
    }

    /// The number the login's next request takes, or an admission that
    /// waits: the one a computer objects to it by.
    #[must_use]
    pub fn next_request(&self) -> u64 {
        self.next_request
    }

    /// The keys after a change that a computer's rotation key or a recovery
    /// key signed. The key is used up by it.
    ///
    /// # Errors
    ///
    /// [`ChangeError`] when the account contract would refuse it.
    pub fn rotate(&self, change: &KeyChange, by: KeySignature<'_>) -> Result<Self, ChangeError> {
        let signer = by.id();
        if self.used.contains(&signer) {
            return Err(ChangeError::SignerUsed);
        }
        let committed = self.next.iter().find(|c| c.fingerprint() == signer);
        let own = match committed {
            Some(Commit::Device { device, .. }) => Some(*device),
            Some(Commit::Recovery(_)) => None,
            Some(Commit::Login(_)) | None => return Err(ChangeError::NotSigned),
        };
        if !by.signs(&change.digest(&self.account)) {
            return Err(ChangeError::NotSigned);
        }
        let after = self.check_sets(change, Some(signer))?;
        match own {
            Some(own) => self.check_device(change, &after, signer, own)?,
            None => self.check_back(change)?,
        }
        if change.new_implementation.is_some() && self.at_wallet {
            return Err(ChangeError::NotUpgradeable);
        }
        let mut keys = self.with(change, after);
        keys.used.insert(signer);
        Ok(keys)
    }

    /// The keys after the change by which a computer that the account's wallet
    /// admitted adds itself, and when it applies. `admissions` is the contract the admission was
    /// signed for, and `wallet_signature` the wallet's. The admission is used up
    /// even if a computer objects ([`KeySets::admissions_from`]).
    ///
    /// # Errors
    ///
    /// As for [`KeySets::rotate`].
    pub fn join(
        &self,
        change: &KeyChange,
        by: KeySignature<'_>,
        (admission, wallet_signature): (&Admission, &[u8]),
        admissions: &Contract,
        approval: Option<KeySignature<'_>>,
    ) -> Result<(Timing, Self), ChangeError> {
        if self.login() != Some(Key::Wallet(admission.wallet).id()) {
            return Err(ChangeError::NotLogin);
        }
        if admission.account != self.account.address
            || admission.genesis != self.genesis
            || admission.device_key != *by.key
            || admissions.chain_id != self.account.chain_id
            || !admission.is_signed(admissions, wallet_signature)
        {
            return Err(ChangeError::NotAdmitted);
        }
        if admission.sequence < self.next_admission {
            return Err(ChangeError::AdmissionSpent);
        }
        let digest = change.digest(&self.account);
        let computer = by.id();
        if !by.signs(&digest) || self.has(&computer) {
            return Err(ChangeError::NotSigned);
        }
        let after = self.check_sets(change, None)?;
        let (removed, added) = self.check_login(change, &after, false)?;
        if added != Some(computer) || !removed.is_empty() {
            return Err(ChangeError::LoginLimit);
        }
        let timing = self.timing(&digest, approval)?;
        let mut keys = self.with(change, after);
        keys.next_admission = admission.sequence.saturating_add(1);
        // An admission that waits opens a request, which takes a number.
        if timing == Timing::AfterWait {
            keys.next_request = self.next_request.saturating_add(1);
        }
        Ok((timing, keys))
    }

    /// The keys after what the account's login asks for, and when it applies.
    /// `login` is the email
    /// login's key or the wallet, and `signature` is by it. `approval` is a
    /// computer's signature over the same request. A request for
    /// [`LoginChange::at_once`] needs one, and any other has none, unless no
    /// computer is in the account.
    ///
    /// # Errors
    ///
    /// As for [`KeySets::rotate`].
    pub fn request(
        &self,
        request: &LoginChange,
        (login, signature): (&Key, &[u8]),
        approval: Option<KeySignature<'_>>,
    ) -> Result<(Timing, Self), ChangeError> {
        // Counted apart from the log, so that a request is used once even
        // where a recovery set the log back.
        if request.counter != self.next_request {
            return Err(ChangeError::RequestCounter);
        }
        let digest = request.digest(&self.account);
        let signed = match login {
            Key::Public(key) => is_signed_by_key(&digest, key, signature),
            Key::Wallet(wallet) => is_signed_by_wallet(&digest, wallet, signature),
        };
        let id = login.id();
        if !signed || self.login() != Some(id) {
            return Err(ChangeError::NotSigned);
        }
        let is_email = matches!(login, Key::Public(_));
        let after = self.check_sets(&request.change, is_email.then_some(id))?;
        let (removed, added) = self.check_login(&request.change, &after, is_email)?;
        let named = added == request.added && removed == request.removed;
        // The wallet the account is at adds a computer by an admission.
        if !named || (removed.is_empty() && id == self.own_id()) {
            return Err(ChangeError::LoginLimit);
        }
        if self.has_computer() && request.at_once != approval.is_some() {
            return Err(ChangeError::NotApproved);
        }
        let stays = |by: &KeySignature<'_>| after.has(&by.id());
        if self.has_computer() && !approval.as_ref().is_none_or(stays) {
            return Err(ChangeError::NotApproved);
        }
        let timing = self.timing(&digest, approval)?;
        let mut keys = self.with(&request.change, after);
        if is_email {
            keys.used.insert(id);
        }
        keys.next_request = request.counter.saturating_add(1);
        Ok((timing, keys))
    }

    /// Whether what the login asks for waits. A computer's approval counts
    /// on the chain only if it joined 48 hours before or is the oldest.
    fn timing(
        &self,
        digest: &[u8; 32],
        approval: Option<KeySignature<'_>>,
    ) -> Result<Timing, ChangeError> {
        if !self.has_computer() {
            return Ok(Timing::AtOnce);
        }
        match approval {
            None => Ok(Timing::AfterWait),
            Some(by) if self.has(&by.id()) && by.signs(digest) => Ok(Timing::AtOnce),
            Some(_) => Err(ChangeError::NotApproved),
        }
    }
}
