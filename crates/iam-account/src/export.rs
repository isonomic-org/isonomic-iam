// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Export and import of the account state a computer holds.
//!
//! An export is one CBOR map: the format's name and version, the
//! identity, the account's kind and settings, and the key log, entry by
//! entry, exactly as it was signed. `docs/account-export.md` is the
//! format's description.
//!
//! It holds no secret. A private key never leaves its key store, and the
//! recovery kit's words are not account state; nothing here can read
//! either. So an export moves what a computer *knows* about the account,
//! not the power to sign for it: the computer that imports it still joins
//! the account in one of the ordinary ways.
//!
//! An import trusts nothing in the file. The log is verified from its
//! first entry, and the settings are replayed through the same steps that
//! make an account ([`Account::sign_in_with_email`],
//! [`Account::link_wallet`] and the rest), so a file can only bring
//! back a state those steps can reach for that log.

use crate::managed::has_managed;
use crate::owner::bound_ever;
use crate::{Account, AccountError, AccountKind, Email, Reach};
use id_core::log::{BindingCheck, Log, LogError, MAX_ENTRIES};
use id_core::{Digest, PrincipalId, Signed};
use id_eth::Address;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::fmt;

/// The format's name, the value of the field `f`.
pub const EXPORT_FORMAT: &str = "iam-account";

/// The version this crate writes and reads, the value of the field `v`.
pub const EXPORT_VERSION: u64 = 1;

/// The largest export written or read, in bytes.
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// How deep the encoding may nest, as everywhere else in the library.
const MAX_DEPTH: usize = 32;

/// The major type of a CBOR map, the top three bits of its first byte.
const CBOR_MAP: u8 = 5;

/// Why an export was not written, or an import was refused. Nothing is
/// returned and nothing changes when one is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportError {
    /// Larger than [`MAX_EXPORT_BYTES`].
    TooLarge,
    /// Not CBOR, bytes left over, a field missing, unknown or of the
    /// wrong type, or a log entry that is not a signed envelope.
    Malformed,
    /// Well-formed, and not an account export: the field `f` says so.
    NotAnExport,
    /// An account export of a version this crate does not read.
    UnsupportedVersion(u64),
    /// The key log does not verify.
    Log(LogError),
    /// The identity named is not the one the key log makes.
    OtherIdentity,
    /// The settings are not ones the account's own steps allow; the step
    /// that refused says why.
    Settings(AccountError),
    /// The settings say more than the account's steps would have set:
    /// an email address not in its kept form, a wallet other than the one
    /// the log binds, strict sign-in or a managed key on an account that
    /// has none.
    Inconsistent,
    /// The managed key named is not a device commitment of the log's
    /// last entry, or the account is not an email account.
    ManagedKey,
}

impl ExportError {
    /// A short name for the kind of refusal that never changes, for callers
    /// that tell refusals apart or send them over the wire. A refusal by the
    /// key log or by an account step has that one's own code. The words of
    /// [`fmt::Display`] are for people and may be improved; this is not.
    pub fn code(&self) -> &'static str {
        match self {
            ExportError::TooLarge => "export_too_large",
            ExportError::Malformed => "malformed_export",
            ExportError::NotAnExport => "not_an_export",
            ExportError::UnsupportedVersion(_) => "unsupported_export_version",
            ExportError::Log(e) => e.code(),
            ExportError::OtherIdentity => "other_identity",
            ExportError::Settings(e) => e.code(),
            ExportError::Inconsistent => "export_inconsistent",
            ExportError::ManagedKey => "not_managed_key",
        }
    }
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExportError::TooLarge => write!(f, "the export is too large"),
            ExportError::Malformed => write!(f, "malformed export"),
            ExportError::NotAnExport => write!(f, "not an account export"),
            ExportError::UnsupportedVersion(v) => write!(f, "export version {v} is not read"),
            ExportError::Log(e) => write!(f, "key log: {e}"),
            ExportError::OtherIdentity => write!(f, "the key log is another identity's"),
            ExportError::Settings(e) => write!(f, "settings: {e}"),
            ExportError::Inconsistent => write!(f, "the settings do not fit the key log"),
            ExportError::ManagedKey => write!(f, "not the account's managed key"),
        }
    }
}

impl std::error::Error for ExportError {}

/// Everything a computer keeps about its account that is not a secret.
#[derive(Clone, Debug)]
pub struct AccountState {
    /// The account's kind, sign-in methods and strict sign-in.
    pub account: Account,
    /// The identity's verified key log.
    pub log: Log,
    /// "Only this device".
    pub reach: Reach,
    /// The fingerprint of the email login's managed key, as the email
    /// login last reported it. Only an email account has one.
    pub managed_key: Option<Digest>,
}

/// The first two fields, read before anything else so that a later
/// version is named as such and not as a malformed file.
#[derive(Deserialize)]
struct Header {
    f: String,
    v: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    f: String,
    v: u64,
    id: PrincipalId,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wallet: Option<ByteBuf>,
    managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mk: Option<Digest>,
    strict: bool,
    only: bool,
    log: Vec<ByteBuf>,
}

fn kind_name(kind: AccountKind) -> &'static str {
    match kind {
        AccountKind::Local => "local",
        AccountKind::Email => "email",
        AccountKind::Wallet => "wallet",
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ExportError> {
    let mut rest = bytes;
    let value = ciborium::de::from_reader_with_recursion_limit(&mut rest, MAX_DEPTH)
        .map_err(|_| ExportError::Malformed)?;
    if !rest.is_empty() {
        return Err(ExportError::Malformed);
    }
    Ok(value)
}

impl Wire {
    /// The account these settings describe, made from a local identity by
    /// the account's own steps over the verified log. Refuses settings no
    /// such steps would have left.
    fn account(&self, log: &Log) -> Result<Account, ExportError> {
        let state = log.state();
        if self.id != state.id {
            return Err(ExportError::OtherIdentity);
        }
        let email = self.email.as_deref().map(Email::parse).transpose();
        let email = email.map_err(ExportError::Settings)?;
        let local = Account::local(state.id.clone());
        let made = match self.kind.as_str() {
            "local" => Ok(local),
            "email" => self.email_account(&local, email.clone(), log),
            // At a wallet the log has proved, bound now or not: another
            // computer can unbind it or bind one of its own in its place,
            // and the account stays at its address.
            "wallet" => self.wallet_in(&local, log, true).and_then(|w| {
                let at = local.at_wallet(w);
                match &email {
                    Some(email) => at.add_email(email.clone()),
                    None => Ok(at),
                }
            }),
            _ => return Err(ExportError::Malformed),
        };
        let account = made.map_err(ExportError::Settings)?;
        let methods = account.methods();
        let same = methods.email.as_ref().map(Email::as_str) == self.email.as_deref()
            && methods.wallet.as_ref().map(|w| w.as_slice())
                == self.wallet.as_ref().map(|w| w.as_slice())
            && methods.managed_key == self.managed
            && account.strict_sign_in() == self.strict;
        if !same {
            return Err(ExportError::Inconsistent);
        }
        if let Some(key) = &self.mk {
            if !methods.managed_key || !has_managed(state, key) {
                return Err(ExportError::ManagedKey);
            }
        }
        Ok(account)
    }

    fn email_account(
        &self,
        local: &Account,
        email: Option<Email>,
        log: &Log,
    ) -> Result<Account, AccountError> {
        let mut account = local.sign_in_with_email(email.ok_or(AccountError::NoEmail)?)?;
        if self.wallet.is_some() {
            // Bound as an owner too, or with an owner in its place: another
            // computer can do both, and `Account::wrong_owner` reports it.
            let replaced = id_eth::owner_address(log.state()).is_some();
            account = account.with_linked(self.wallet_in(local, log, replaced)?);
        }
        account.with_strict_sign_in(self.strict)
    }

    /// The wallet these settings name, where the log has bound it at any
    /// time and `earlier` says that counts. Otherwise the one it binds now,
    /// which the settings are then compared with.
    fn wallet_in(
        &self,
        local: &Account,
        log: &Log,
        earlier: bool,
    ) -> Result<Address, AccountError> {
        let named = self.wallet.as_ref();
        let named = named.and_then(|w| Address::try_from(w.as_slice()).ok());
        match named.filter(|n| earlier && bound_ever(log).iter().any(|(w, _)| w == n)) {
            Some(wallet) => Ok(wallet),
            None => local.bound_wallet(log.state()),
        }
    }
}

impl AccountState {
    /// Writes the state as one export. The bytes are the same every time
    /// for the same state.
    ///
    /// Refused when the settings and the log do not belong together: the
    /// log is another identity's, an email account's linked wallet is not
    /// the one the log binds (finish unlinking it first), or the managed key
    /// is not committed in the log's last entry. A wallet that is not the
    /// account's, bound as the owner in place of its own, holds nothing up.
    /// What is written is what [`AccountState::import`] accepts.
    pub fn export(&self) -> Result<Vec<u8>, ExportError> {
        let methods = self.account.methods();
        let mut log = Vec::with_capacity(self.log.entries().len());
        for entry in self.log.entries() {
            let bytes = entry.to_bytes().map_err(|_| ExportError::TooLarge)?;
            log.push(ByteBuf::from(bytes));
        }
        let wire = Wire {
            f: EXPORT_FORMAT.to_string(),
            v: EXPORT_VERSION,
            id: self.account.id().clone(),
            kind: kind_name(self.account.kind()).to_string(),
            email: methods.email.as_ref().map(|e| e.as_str().to_string()),
            wallet: methods.wallet.map(|w| ByteBuf::from(w.to_vec())),
            managed: methods.managed_key,
            mk: self.managed_key,
            strict: self.account.strict_sign_in(),
            only: self.reach.only_this_device,
            log,
        };
        if wire.account(&self.log)? != self.account {
            return Err(ExportError::Inconsistent);
        }
        let mut out = Vec::new();
        ciborium::ser::into_writer(&wire, &mut out).map_err(|_| ExportError::Malformed)?;
        if out.len() > MAX_EXPORT_BYTES {
            return Err(ExportError::TooLarge);
        }
        Ok(out)
    }

    /// Reads an export. The key log is verified from its first entry with
    /// `checks` (pass [`id_eth::EthBinding`] for a log that binds a
    /// wallet), and the settings are held to it.
    ///
    /// The file may come from anywhere: nothing in it is believed that
    /// the log does not prove or the account's own steps would not allow.
    /// What it cannot prove is that the email address is the one the
    /// email login keeps; the email login says so when it is next asked.
    ///
    /// The log may have an owner wallet that is not the account's. That is
    /// a state a real account can be in, so it is read, and the caller asks
    /// [`Account::wrong_owner`] after an import as after any other read.
    /// Which of a log's owners a wallet account lives at is the file's word:
    /// where [`Account::other_owners`] names another, the person is shown
    /// the account's address and asked.
    pub fn import(bytes: &[u8], checks: &[&dyn BindingCheck]) -> Result<Self, ExportError> {
        if bytes.len() > MAX_EXPORT_BYTES {
            return Err(ExportError::TooLarge);
        }
        // A map and nothing else: the fields are read by name.
        if bytes.first().map(|b| b >> 5) != Some(CBOR_MAP) {
            return Err(ExportError::Malformed);
        }
        let header: Header = decode(bytes)?;
        if header.f != EXPORT_FORMAT {
            return Err(ExportError::NotAnExport);
        }
        if header.v != EXPORT_VERSION {
            return Err(ExportError::UnsupportedVersion(header.v));
        }
        let wire: Wire = decode(bytes)?;
        if wire.log.len() > MAX_ENTRIES {
            return Err(ExportError::Log(LogError::TooLong));
        }
        let mut entries = Vec::with_capacity(wire.log.len());
        for bytes in &wire.log {
            entries.push(Signed::from_bytes(bytes).map_err(|_| ExportError::Malformed)?);
        }
        let log = Log::open(entries, checks).map_err(ExportError::Log)?;
        let account = wire.account(&log)?;
        Ok(AccountState {
            account,
            log,
            reach: Reach {
                only_this_device: wire.only,
            },
            managed_key: wire.mk,
        })
    }
}
