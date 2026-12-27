// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The words and codes of every account refusal, and the fixed words the account shows.

use iam_account::{AccountError, AccountKind, JoinRefused, WalletRefusal};
use id_core::log::LogError;
use std::collections::BTreeMap;
use std::error::Error as _;
use std::mem::discriminant;

/// Every refusal with its exact words and code. A refusal by the key log
/// is listed once here; [`log_errors`] lists them all.
fn errors() -> Vec<(AccountError, &'static str, &'static str)> {
    vec![
        (
            AccountError::NotLocal,
            "already signed in to an account",
            "already_signed_in",
        ),
        (
            AccountError::NotSignedIn,
            "not signed in to an account",
            "not_signed_in",
        ),
        (
            AccountError::WrongKind(AccountKind::Local),
            "not available for a local identity",
            "wrong_account_kind",
        ),
        (
            AccountError::WrongKind(AccountKind::Email),
            "not available for an email account",
            "wrong_account_kind",
        ),
        (
            AccountError::WrongKind(AccountKind::Wallet),
            "not available for a wallet account",
            "wrong_account_kind",
        ),
        (AccountError::BadEmail, "not an email address", "bad_email"),
        (
            AccountError::NoEmail,
            "the account has no email address",
            "no_email",
        ),
        (
            AccountError::NoWallet,
            "the key log binds no wallet",
            "no_wallet",
        ),
        (
            AccountError::StillBound,
            "the key log still binds the wallet",
            "wallet_still_bound",
        ),
        (
            AccountError::WalletIsAccount,
            "a wallet account cannot unlink its own wallet",
            "wallet_is_account",
        ),
        (
            AccountError::OtherIdentity,
            "the key log belongs to another identity",
            "other_identity",
        ),
        (
            AccountError::SameIdentity,
            "the account is this identity, which signs in instead",
            "same_identity",
        ),
        (
            AccountError::SharedWithLocal,
            "the account has a key of the local identity beside it",
            "key_shared_with_local",
        ),
        (
            AccountError::NotADevice,
            "not a device key of the account",
            "not_a_device",
        ),
        (
            AccountError::NeedsKitOrApproval,
            "the recovery kit or an approval from another computer is needed",
            "needs_kit_or_approval",
        ),
        (
            AccountError::NotManaged,
            "not the email login's key",
            "not_managed_key",
        ),
        (
            AccountError::NotRecovery,
            "a recovery key is needed",
            "needs_recovery_key",
        ),
        (
            AccountError::BadEntry,
            "the entry does not do exactly what the step asks",
            "bad_entry",
        ),
        (
            AccountError::BadCode,
            "not a six-digit code",
            "bad_join_code",
        ),
        (
            AccountError::Join(JoinRefused::Expired),
            "that code has expired",
            "join_expired",
        ),
        (
            AccountError::Join(JoinRefused::WrongCode),
            "that code is not right",
            "join_wrong_code",
        ),
        (
            AccountError::Join(JoinRefused::NoTriesLeft),
            "too many wrong codes. Show a new code on your other computer",
            "join_no_tries_left",
        ),
        (
            AccountError::Join(JoinRefused::Closed),
            "that code was already used",
            "join_closed",
        ),
        (
            AccountError::Join(JoinRefused::StillWaiting),
            "your other computer has not answered yet",
            "join_still_waiting",
        ),
        (
            AccountError::Join(JoinRefused::OtherAccount),
            "that request is for another account",
            "join_other_account",
        ),
        (
            AccountError::Join(JoinRefused::AlreadyIn),
            "this computer is already in the account",
            "join_already_in",
        ),
        (
            AccountError::Join(JoinRefused::BadRequest),
            "the request could not be checked",
            "join_bad_request",
        ),
        (
            AccountError::Join(JoinRefused::Declined),
            "your other computer did not approve",
            "join_declined",
        ),
        (
            AccountError::OnlyThisDevice,
            "turn off \"Only this device\" first",
            "only_this_device",
        ),
        (
            AccountError::NotOwnerWallet,
            "the wallet did not agree to let computers in",
            "not_owner_wallet",
        ),
        (
            AccountError::OwnerWallet,
            "the wallet is bound as an owner, not as one more key",
            "owner_wallet",
        ),
        // Each reason has its own code; tests/wallet_join.rs lists them all.
        (
            AccountError::WalletJoin(WalletRefusal::ContractWallet),
            "a contract wallet cannot be checked offline",
            "wallet_join_contract_wallet",
        ),
        (
            AccountError::Log(LogError::NotCommitted(4)),
            "entry 4 is signed by a key the entry before it did not commit to",
            "log_not_committed",
        ),
    ]
}

/// One of every key log refusal, as an account change can pass it on.
fn log_errors() -> Vec<LogError> {
    vec![
        LogError::Empty,
        LogError::TooLong,
        LogError::Malformed(17),
        LogError::BadSignature(23),
        LogError::BrokenChain(31),
        LogError::GenesisSigner,
        LogError::NotCommitted(43),
        LogError::NotVouched(47),
        LogError::Reused(57),
        LogError::RecoveryChanged(61),
        LogError::KeptForRecovery(67),
        LogError::Binding(79),
        LogError::Signing,
        LogError::Fork {
            at: 83,
            by_recovery: false,
        },
        LogError::Fork {
            at: 97,
            by_recovery: true,
        },
    ]
}

/// The variant's name, and the entry position it carries if any. There is
/// no catch-all arm: a new variant does not compile until it is named here,
/// and [`VARIANTS`] and the table above are extended with it.
fn variant(e: &AccountError) -> (&'static str, Option<u64>) {
    match e {
        AccountError::NotLocal => ("NotLocal", None),
        AccountError::NotSignedIn => ("NotSignedIn", None),
        AccountError::WrongKind(_) => ("WrongKind", None),
        AccountError::BadEmail => ("BadEmail", None),
        AccountError::NoEmail => ("NoEmail", None),
        AccountError::NoWallet => ("NoWallet", None),
        AccountError::NotOwnerWallet => ("NotOwnerWallet", None),
        AccountError::OwnerWallet => ("OwnerWallet", None),
        AccountError::StillBound => ("StillBound", None),
        AccountError::WalletIsAccount => ("WalletIsAccount", None),
        AccountError::OtherIdentity => ("OtherIdentity", None),
        AccountError::SameIdentity => ("SameIdentity", None),
        AccountError::SharedWithLocal => ("SharedWithLocal", None),
        AccountError::NotADevice => ("NotADevice", None),
        AccountError::NeedsKitOrApproval => ("NeedsKitOrApproval", None),
        AccountError::NotManaged => ("NotManaged", None),
        AccountError::NotRecovery => ("NotRecovery", None),
        AccountError::BadEntry => ("BadEntry", None),
        AccountError::BadCode => ("BadCode", None),
        AccountError::Join(_) => ("Join", None),
        AccountError::OnlyThisDevice => ("OnlyThisDevice", None),
        AccountError::WalletJoin(_) => ("WalletJoin", None),
        AccountError::Log(e) => ("Log", position(e)),
    }
}

const VARIANTS: usize = 23;

fn position(e: &LogError) -> Option<u64> {
    match e {
        LogError::Malformed(n)
        | LogError::BadSignature(n)
        | LogError::BrokenChain(n)
        | LogError::NotCommitted(n)
        | LogError::NotVouched(n)
        | LogError::Reused(n)
        | LogError::RecoveryChanged(n)
        | LogError::KeptForRecovery(n)
        | LogError::Binding(n) => Some(*n),
        LogError::Fork { at, .. } => Some(*at),
        LogError::Empty | LogError::TooLong | LogError::GenesisSigner | LogError::Signing => None,
    }
}

fn is_snake_case(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

#[test]
fn every_refusal_has_its_words_and_code() {
    for (e, message, code) in errors() {
        assert_eq!(e.to_string(), message, "{e:?}");
        assert_eq!(e.code(), code, "{e:?}");
    }
    let mut names: Vec<&str> = errors().iter().map(|(e, ..)| variant(e).0).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), VARIANTS, "a variant is missing: {names:?}");
    let kinds: Vec<AccountKind> = errors()
        .iter()
        .filter_map(|(e, ..)| match e {
            AccountError::WrongKind(kind) => Some(*kind),
            _ => None,
        })
        .collect();
    assert_eq!(
        kinds,
        [AccountKind::Local, AccountKind::Email, AccountKind::Wallet]
    );
}

#[test]
fn a_key_log_refusal_keeps_its_own_words_and_code() {
    for inner in log_errors() {
        let e = AccountError::Log(inner.clone());
        assert_eq!(e.to_string(), inner.to_string(), "{e:?}");
        assert_eq!(e.code(), inner.code(), "{e:?}");
        // Shown as itself, so not also a cause: the words are said once.
        assert!(e.source().is_none(), "{e:?}");
    }
    for (e, ..) in errors() {
        assert!(e.source().is_none(), "{e:?} has no source");
    }
}

#[test]
fn codes_are_stable_names_apart_from_the_key_log_codes() {
    let log_codes: Vec<&str> = log_errors().iter().map(LogError::code).collect();
    let mut by_code: BTreeMap<&str, _> = BTreeMap::new();
    for (e, _, code) in errors() {
        assert!(is_snake_case(code), "{e:?}: {code:?}");
        if matches!(e, AccountError::Log(_)) {
            continue;
        }
        assert!(!code.starts_with("log_"), "{e:?}: {code:?}");
        assert!(!log_codes.contains(&code), "{e:?}: {code:?}");
        let kind = discriminant(&e);
        assert_eq!(
            *by_code.entry(code).or_insert(kind),
            kind,
            "{code} is shared"
        );
    }
    // One code per variant, except the key log's (passed on) and the join
    // refusals, which have one each (`JoinRefused::ALL` kinds).
    let mut named: Vec<&str> = errors()
        .iter()
        .filter(|(e, ..)| !matches!(e, AccountError::Log(_)))
        .map(|(e, ..)| variant(e).0)
        .collect();
    named.sort_unstable();
    named.dedup();
    assert_eq!(named.len(), VARIANTS - 1);
    assert_eq!(by_code.len(), VARIANTS - 2 + 9);
}

#[test]
fn messages_are_plain_words_with_their_entry_position() {
    let passed_on = log_errors().into_iter().map(AccountError::Log);
    let all = errors()
        .into_iter()
        .map(|(e, ..)| e)
        .chain(passed_on)
        .collect::<Vec<_>>();
    for e in all {
        let (message, debug) = (e.to_string(), format!("{e:?}"));
        assert!(!message.is_empty(), "{debug}: empty message");
        assert!(
            !message.starts_with(|c: char| c.is_uppercase()),
            "{debug}: {message:?} starts with a capital"
        );
        assert!(
            !message.ends_with('.'),
            "{debug}: {message:?} ends with '.'"
        );
        assert!(
            !message.contains('\n'),
            "{debug}: {message:?} has a newline"
        );
        assert_ne!(message, debug, "the message is the debug form");
        if let Some(n) = variant(&e).1 {
            assert!(
                message.contains(&n.to_string()),
                "{debug}: {message:?} leaves out entry {n}"
            );
        }
    }
}

#[test]
fn account_kinds_have_their_words() {
    assert_eq!(AccountKind::Local.label(), "Local");
    assert_eq!(AccountKind::Email.label(), "Email account");
    assert_eq!(AccountKind::Wallet.label(), "Wallet account");
}
