// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How a new computer gets into an account, and who outranks whom.

#[cfg(doc)]
use crate::WalletJoin;
use crate::{Account, AccountError, AccountKind};
use id_core::log::Role;
use id_core::WALLET_JOIN_DRAFT;

/// Who can change the account: a holder of one of its rotation keys, or a
/// wallet account's own wallet, whose signature lets a computer in.
///
/// The recovery kit comes first: it outranks the computers, the email
/// login and the owner wallet, and nothing outranks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyHolder {
    /// One of the person's computers, in its own secure chip.
    Computer,
    /// The managed email login, inside a secure enclave. Its key is one of
    /// the account's device keys, no more.
    EmailLogin,
    /// The recovery kit the person saved.
    RecoveryKit,
    /// A wallet account's own wallet. It holds no rotation key; its
    /// signature lets one computer in and counts as a device's, no more.
    Wallet,
}

impl KeyHolder {
    /// The role it acts with: the role its rotation keys are committed
    /// under, and for the wallet the role its signature counts as.
    #[must_use]
    pub fn role(self) -> Role {
        match self {
            KeyHolder::Computer | KeyHolder::EmailLogin | KeyHolder::Wallet => Role::Device,
            KeyHolder::RecoveryKit => Role::Recovery,
        }
    }

    /// True when this holder can undo what `other` does: only the recovery
    /// kit outranks anyone, and it outranks the computers, the email login
    /// and the wallet. Those three are equals.
    #[must_use]
    pub fn outranks(self, other: KeyHolder) -> bool {
        self.role() == Role::Recovery && other.role() == Role::Device
    }

    /// True for the one holder that may replace the recovery commitments or
    /// remove the email login's key.
    #[must_use]
    pub fn can_replace_recovery(self) -> bool {
        self.role() == Role::Recovery
    }
}

/// What a new computer brings to get into an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JoinWay {
    /// The one-time code sent to the account's email address.
    EmailCode,
    /// The recovery kit.
    RecoveryKit,
    /// An approval signed by a computer already in the account.
    Approval,
    /// The signature of a wallet account's own wallet
    /// ([`Account::admit_by_wallet`]).
    Wallet,
}

/// What the account asks of a new computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JoinRule {
    /// An email account with strict sign-in off: the email code alone is
    /// enough. The kit and an approval also work.
    EmailCodeAlone,
    /// An email account with strict sign-in on: the recovery kit or an
    /// approval from a computer already in the account.
    KitOrApproval,
    /// A wallet account: the owner wallet's signature, the recovery kit or
    /// an approval. Never the email code.
    WalletKitOrApproval,
}

impl JoinRule {
    /// The rule for an account of this kind. A local identity has no other
    /// computers to join.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for [`AccountKind::Local`].
    pub fn of(kind: AccountKind, strict: bool) -> Result<Self, AccountError> {
        match kind {
            AccountKind::Local => Err(AccountError::NotSignedIn),
            AccountKind::Email if !strict => Ok(JoinRule::EmailCodeAlone),
            AccountKind::Email => Ok(JoinRule::KitOrApproval),
            AccountKind::Wallet => Ok(JoinRule::WalletKitOrApproval),
        }
    }

    /// True when `way` gets a new computer in under this rule. The wallet
    /// does in test builds only ([`WALLET_JOIN_DRAFT`]).
    #[must_use]
    pub fn admits(self, way: JoinWay) -> bool {
        match way {
            JoinWay::RecoveryKit | JoinWay::Approval => true,
            JoinWay::EmailCode => self == JoinRule::EmailCodeAlone,
            JoinWay::Wallet => WALLET_JOIN_DRAFT && self == JoinRule::WalletKitOrApproval,
        }
    }

    /// The words the sign-in step shows when the email code is not enough,
    /// `None` under the rule where it is.
    #[must_use]
    pub fn refusal(self) -> Option<&'static str> {
        match self {
            JoinRule::EmailCodeAlone => None,
            JoinRule::KitOrApproval => Some("This account asks for more than the email code"),
            JoinRule::WalletKitOrApproval => {
                Some("This account signs in with its wallet, not the email code")
            }
        }
    }
}

/// A new computer let in: who signs the entry that adds it, and who is told.
/// [`Account::admit`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Admission {
    /// The holder whose signature lets the computer in: for the kit, a
    /// computer and the email login, the rotation key that signs the entry
    /// that adds it; for the wallet, its signature over a [`WalletJoin`].
    pub signer: KeyHolder,
    /// Every computer already in the account shows "A new computer signed
    /// in to your account" once it reads the entry. Always true.
    pub notify_computers: bool,
    /// The email login also sends an email saying a computer signed in.
    pub send_email: bool,
}

impl Account {
    /// What this account asks of a new computer.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity.
    pub fn join_rule(&self) -> Result<JoinRule, AccountError> {
        JoinRule::of(self.kind(), self.strict_sign_in())
    }

    /// Whether `way` lets a new computer into this account, and if so who
    /// signs it in. The email login acts on the code alone only for an
    /// email account with strict sign-in off; a wallet account never uses
    /// the email code, even when it has an email address, and only a wallet
    /// account takes its wallet's signature. This says whether the way is
    /// accepted; [`Account::admit_by_wallet`] also checks the signature.
    ///
    /// # Errors
    ///
    /// [`AccountError::NotSignedIn`] for a local identity. For the email
    /// code where it is not enough: [`AccountError::NeedsKitOrApproval`]
    /// from an email account with strict sign-in on, and
    /// [`AccountError::WrongKind`] from a wallet account. For the wallet's
    /// signature, [`AccountError::WrongKind`] from an email account, and
    /// [`AccountError::NeedsKitOrApproval`] from a wallet account in a
    /// normal build ([`WALLET_JOIN_DRAFT`]).
    pub fn admit(&self, way: JoinWay) -> Result<Admission, AccountError> {
        let rule = self.join_rule()?;
        if !rule.admits(way) {
            return Err(match (self.kind(), way) {
                (AccountKind::Email, JoinWay::EmailCode)
                | (AccountKind::Wallet, JoinWay::Wallet) => AccountError::NeedsKitOrApproval,
                (kind, _) => AccountError::WrongKind(kind),
            });
        }
        let signer = match way {
            JoinWay::EmailCode => KeyHolder::EmailLogin,
            JoinWay::RecoveryKit => KeyHolder::RecoveryKit,
            JoinWay::Approval => KeyHolder::Computer,
            JoinWay::Wallet => KeyHolder::Wallet,
        };
        Ok(Admission {
            signer,
            notify_computers: true,
            send_email: signer == KeyHolder::EmailLogin,
        })
    }
}
