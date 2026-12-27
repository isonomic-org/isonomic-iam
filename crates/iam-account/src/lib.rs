// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Isonomic Account, as a computer holds it.
//!
//! A person is either **local**, with no account at all, or has an
//! **Isonomic Account** on the chain, signed in one of two ways: with an
//! email address, through the managed email login, or by connecting a
//! wallet they hold. Nothing else creates an account. In particular no
//! passkey creates one or signs in to one, and there is no password.
//!
//! This crate is pure. It holds the account's kind and sign-in methods
//! ([`Account`]), what the account page says about the chain
//! ([`ChainStatus`]), how the log a computer holds compares with the head
//! stored on the chain ([`anchor_status`]), the computers in the account
//! ([`devices`]) and signing out ([`sign_out_entry`], [`Account::sign_out_guard`]).
//!
//! A new computer gets into an email account with the email code alone,
//! and every other computer of the account is told ([`Account::admit`],
//! [`notice`]). With strict sign-in on, and always for a wallet
//! account, it needs the recovery kit or an approval from a computer
//! already in the account: that computer shows a code, the new one sends a
//! signed request with it, and the person approves or refuses ([`Offer`],
//! [`JoinRequest`], [`approval_entry`]). A wallet account also takes its own
//! wallet's signature, checked offline ([`Account::admit_by_wallet`]). The
//! email login's key is one of the account's device keys, held in a secure
//! enclave, so the recovery kit outranks it ([`KeyHolder`], [`managed`]).
//! "Only this device" pauses the chain checks and every call to the email
//! login ([`Reach`]).
//!
//! What a computer keeps about its account, the key log and the settings
//! and never a secret, is written to one versioned file and read back
//! ([`AccountState`]); reading verifies the log and holds the settings to
//! it.
//!
//! A computer can also be sent a signed notice of a join before it reads
//! the log. It is checked against the log, and each join is shown once
//! ([`notice`]).
//!
//! The log lets the email login's key, or a computer's, sign entries
//! larger than any step here writes. A computer reading entries written
//! elsewhere checks them against those steps and shows the person what
//! goes further ([`review`]), so the recovery kit can undo it.
//!
//! It opens no connection: the engine reads the chain and talks to the
//! email login, and hands the answers in.
//!
//! Not here yet: the account's address on the chain, the operations that
//! create it and the key-change statements, which are computed from the
//! contracts' own bindings.
//!
//! `docs/accounts.md` in the repository says the same in product terms.
//!
//! # Where to look
//!
//! | For | See |
//! | --- | --- |
//! | The account, its kind and its sign-in methods | [`Account`], [`AccountKind`], [`SignInMethods`], [`Method`], [`Email`] |
//! | Letting a new computer in | [`Account::admit`], [`JoinRule`], [`JoinWay`], [`Admission`] |
//! | The owner wallet's signature | [`Account::join_by_wallet`], [`Account::admit_by_wallet`], [`WalletJoin`], [`WalletRefusal`] |
//! | An owner wallet that is not the account's | [`Account::wrong_owner`], [`Account::remove_computer`], [`WRONG_OWNER_NOTICE`] |
//! | Who outranks whom | [`KeyHolder`] |
//! | The email login's key in the log | [`managed`] |
//! | The computers in the account and the notice | [`devices`], [`Device`], [`NEW_COMPUTER_NOTICE`], [`notice::Shown`] |
//! | Signing out | [`Account::sign_out_guard`], [`SignOutGuard`], [`sign_out_entry`] |
//! | "Only this device" | [`Reach`], [`Step`], [`Gate`] |
//! | The chain line on the account page | [`ChainStatus`], [`Network`], [`anchor_status`], [`AnchorStatus`], [`Anchor`], [`confirmed_len`] |
//! | Why a change was refused | [`AccountError`] |
//!
//! # Example
//!
//! A computer starts local, signs in with email, and the account then
//! says what a new computer needs:
//!
//! ```
//! use iam_account::{Account, AccountKind, Email, JoinWay, KeyHolder};
//! use id_core::PrincipalId;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let local = Account::local(PrincipalId::new("did:iso:example")?);
//! assert_eq!(local.kind(), AccountKind::Local);
//!
//! // The email login checked a code and its key was committed in the log.
//! let account = local.sign_in_with_email(Email::parse("ada@example.com")?)?;
//! assert_eq!(account.kind().label(), "Email account");
//! assert_eq!(account.id(), local.id());
//!
//! // Strict sign-in is off, so the email code alone lets a computer in.
//! let admission = account.admit(JoinWay::EmailCode)?;
//! assert_eq!(admission.signer, KeyHolder::EmailLogin);
//!
//! // With it on, the code is not enough; the recovery kit still is.
//! let strict = account.with_strict_sign_in(true)?;
//! assert!(strict.admit(JoinWay::EmailCode).is_err());
//! assert_eq!(strict.admit(JoinWay::RecoveryKit)?.signer, KeyHolder::RecoveryKit);
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod account;
mod approve;
mod devices;
mod export;
mod from_local;
mod join;
pub mod managed;
pub mod notice;
mod owner;
mod reach;
mod request;
mod review;
mod status;
#[cfg(feature = "format-v2")]
pub mod v2;
mod wallet_join;

pub use account::{Account, AccountKind, Email, Method, SignInMethods, SignOutGuard};
pub use approve::{approval_entry, approval_next, JoinRefused, Offer, Pending, CODE_TRIES};
pub use devices::{devices, sign_out_entry, sign_out_next, Device, NEW_COMPUTER_NOTICE};
pub use export::{AccountState, ExportError, EXPORT_FORMAT, EXPORT_VERSION, MAX_EXPORT_BYTES};
pub use from_local::JoinedFromLocal;
pub use join::{Admission, JoinRule, JoinWay, KeyHolder};
pub use owner::WRONG_OWNER_NOTICE;
pub use reach::{Gate, Reach, Step};
pub use request::{
    JoinCode, JoinRequest, SignedJoinRequest, CODE_DIGITS, CODE_SECONDS, JOIN_REQUEST_DOMAIN,
    JOIN_REQUEST_VERSION,
};
pub use review::{review, Concern, CLOCK_SLACK, ROOM_WARNING};
pub use status::{anchor_status, confirmed_len, Anchor, AnchorStatus, ChainStatus, Network};
pub use wallet_join::{WalletJoin, WalletRefusal, WALLET_JOIN_HEADER};

use std::fmt;

/// Why an account change was refused. Nothing changes when one is.
///
/// [`fmt::Display`] gives a short phrase in lower case for logs; the words
/// a person sees are the engine's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// The change needs a local identity, and this one is already an account.
    NotLocal,
    /// The change needs an account, and this computer is local.
    NotSignedIn,
    /// The change is not available for this kind of account.
    WrongKind(AccountKind),
    /// The text is not an email address.
    BadEmail,
    /// The account has no email address to change or remove.
    NoEmail,
    /// The key log binds no wallet, so no wallet is proved.
    NoWallet,
    /// The key log binds the wallet, but not as the owner, so the wallet did
    /// not agree to let computers in.
    NotOwnerWallet,
    /// The key log binds the wallet as the owner, whose signature could add
    /// a computer; an email account's linked wallet cannot be one.
    OwnerWallet,
    /// The key log still binds the wallet being unlinked.
    StillBound,
    /// A wallet account's wallet is its address and cannot be unlinked.
    WalletIsAccount,
    /// The key log belongs to another identity.
    OtherIdentity,
    /// The account is this local identity itself, which signs in instead
    /// of joining.
    SameIdentity,
    /// The account and the local identity beside it have a key in common.
    SharedWithLocal,
    /// The key is not one of the account's current device keys.
    NotADevice,
    /// The account asks for the recovery kit or an approval from one of its
    /// computers, not only the email code.
    NeedsKitOrApproval,
    /// The key is not the email login's managed key.
    NotManaged,
    /// The change needs a recovery key.
    NotRecovery,
    /// The entry does not do what the step says, and only that.
    BadEntry,
    /// The text is not a six-digit code.
    BadCode,
    /// A new computer was not let in by another computer's approval.
    Join(JoinRefused),
    /// "Only this device" is on; it is to be turned off first.
    OnlyThisDevice,
    /// The owner wallet's signature did not let a computer in.
    WalletJoin(WalletRefusal),
    /// The key log refused the entry.
    Log(id_core::log::LogError),
}

impl AccountError {
    /// A short name for the kind of refusal that never changes, for callers
    /// that tell refusals apart or send them over the wire. A refusal by the
    /// key log has the key log's own code. The words of [`fmt::Display`] are
    /// for people and may be improved; this is not.
    pub fn code(&self) -> &'static str {
        match self {
            AccountError::NotLocal => "already_signed_in",
            AccountError::NotSignedIn => "not_signed_in",
            AccountError::WrongKind(_) => "wrong_account_kind",
            AccountError::BadEmail => "bad_email",
            AccountError::NoEmail => "no_email",
            AccountError::NoWallet => "no_wallet",
            AccountError::NotOwnerWallet => "not_owner_wallet",
            AccountError::OwnerWallet => "owner_wallet",
            AccountError::StillBound => "wallet_still_bound",
            AccountError::WalletIsAccount => "wallet_is_account",
            AccountError::OtherIdentity => "other_identity",
            AccountError::SameIdentity => "same_identity",
            AccountError::SharedWithLocal => "key_shared_with_local",
            AccountError::NotADevice => "not_a_device",
            AccountError::NeedsKitOrApproval => "needs_kit_or_approval",
            AccountError::NotManaged => "not_managed_key",
            AccountError::NotRecovery => "needs_recovery_key",
            AccountError::BadEntry => "bad_entry",
            AccountError::BadCode => "bad_join_code",
            AccountError::Join(why) => why.code(),
            AccountError::OnlyThisDevice => "only_this_device",
            AccountError::WalletJoin(r) => r.code(),
            AccountError::Log(e) => e.code(),
        }
    }
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountError::NotLocal => write!(f, "already signed in to an account"),
            AccountError::NotSignedIn => write!(f, "not signed in to an account"),
            AccountError::WrongKind(kind) => {
                let whom = match kind {
                    AccountKind::Local => "a local identity",
                    AccountKind::Email => "an email account",
                    AccountKind::Wallet => "a wallet account",
                };
                write!(f, "not available for {whom}")
            }
            AccountError::BadEmail => write!(f, "not an email address"),
            AccountError::NoEmail => write!(f, "the account has no email address"),
            AccountError::NoWallet => write!(f, "the key log binds no wallet"),
            AccountError::NotOwnerWallet => {
                write!(f, "the wallet did not agree to let computers in")
            }
            AccountError::OwnerWallet => {
                write!(f, "the wallet is bound as an owner, not as one more key")
            }
            AccountError::StillBound => write!(f, "the key log still binds the wallet"),
            AccountError::WalletIsAccount => {
                write!(f, "a wallet account cannot unlink its own wallet")
            }
            AccountError::OtherIdentity => write!(f, "the key log belongs to another identity"),
            AccountError::SameIdentity => {
                write!(f, "the account is this identity, which signs in instead")
            }
            AccountError::SharedWithLocal => {
                write!(f, "the account has a key of the local identity beside it")
            }
            AccountError::NotADevice => write!(f, "not a device key of the account"),
            AccountError::NeedsKitOrApproval => write!(
                f,
                "the recovery kit or an approval from another computer is needed"
            ),
            AccountError::NotManaged => write!(f, "not the email login's key"),
            AccountError::NotRecovery => write!(f, "a recovery key is needed"),
            AccountError::BadEntry => {
                write!(f, "the entry does not do exactly what the step asks")
            }
            AccountError::BadCode => write!(f, "not a six-digit code"),
            AccountError::Join(why) => {
                // `words` start a sentence for the screen; inside a message
                // they follow the same rule as every other refusal.
                let words = why.words();
                let mut chars = words.chars();
                if let Some(first) = chars.next() {
                    write!(f, "{}{}", first.to_lowercase(), chars.as_str())
                } else {
                    Ok(())
                }
            }
            AccountError::OnlyThisDevice => write!(f, "turn off \"Only this device\" first"),
            AccountError::WalletJoin(r) => write!(f, "{r}"),
            AccountError::Log(e) => write!(f, "{e}"),
        }
    }
}

// A key log refusal is shown as itself, so it is not also given as a source:
// printing the chain of causes would say it twice.
impl std::error::Error for AccountError {}

/// A refusal by the key log, so `?` carries it out of a step.
impl From<id_core::log::LogError> for AccountError {
    fn from(e: id_core::log::LogError) -> Self {
        AccountError::Log(e)
    }
}
