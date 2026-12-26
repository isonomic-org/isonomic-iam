// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Why the email login says no to a request.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Why the email login said no. Nothing changed, except that a wrong code
/// uses up a try.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// The request does not decode, is not signed by the key it names, or
    /// is of another version.
    #[serde(rename = "bad-request")]
    BadRequest,
    /// The request's time is too far from the email login's clock.
    #[serde(rename = "clock")]
    Clock,
    /// The text is not an email address.
    #[serde(rename = "bad-email")]
    BadEmail,
    /// This email login is for tests and takes only addresses that can be
    /// nobody's. Only the stand-in answers this.
    #[serde(rename = "test-address-only")]
    TestAddressOnly,
    /// A code was sent a moment ago; another can be sent after this
    /// many seconds.
    #[serde(rename = "too-soon")]
    TooSoon(u64),
    /// Too many codes were sent to this address. Try again later.
    #[serde(rename = "too-many-codes")]
    TooManyCodes,
    /// No such request for a code, or it is used up or too old.
    #[serde(rename = "no-challenge")]
    NoChallenge,
    /// The code was asked for from another computer.
    #[serde(rename = "other-computer")]
    OtherComputer,
    /// The code is wrong. This many tries are left.
    #[serde(rename = "wrong-code")]
    WrongCode(u8),
    /// Too many wrong codes; a new code is needed.
    #[serde(rename = "no-tries-left")]
    NoTriesLeft,
    /// The code has not been checked yet.
    #[serde(rename = "not-verified")]
    NotVerified,
    /// The address already signs in to an account, or the identity already
    /// has one.
    #[serde(rename = "has-account")]
    HasAccount,
    /// No account for this address or identity.
    #[serde(rename = "no-account")]
    NoAccount,
    /// The key log does not verify, is another identity's, or does not
    /// commit the managed key.
    #[serde(rename = "bad-log")]
    BadLog,
    /// The key log shown does not continue the one held, or the log moved
    /// on since the computer read it. Read it again first.
    #[serde(rename = "not-a-continuation")]
    NotAContinuation,
    /// The account has strict sign-in on: an approval from a computer in
    /// the account is needed, or the recovery kit.
    #[serde(rename = "needs-approval")]
    NeedsApproval,
    /// The approval does not verify, is too old, or is for another
    /// computer or account.
    #[serde(rename = "bad-approval")]
    BadApproval,
    /// Too many computers signed in to this account today. An approval
    /// from a computer in the account lets one more in.
    #[serde(rename = "too-many-computers")]
    TooManyComputers,
    /// The request is not signed by a computer in the account.
    #[serde(rename = "not-a-computer")]
    NotAComputer,
    /// The computer is already in the account, or its keys are.
    #[serde(rename = "already-in")]
    AlreadyIn,
    /// This computer's device key left the account before, or its rotation
    /// key is taken. It makes new keys and asks again.
    #[serde(rename = "new-keys")]
    NewKeysNeeded,
    /// The account's key log is too long to be sent whole.
    #[serde(rename = "too-large")]
    TooLarge,
    /// The same signed request came before and may not be repeated. A
    /// computer that means to ask again signs a new request.
    #[serde(rename = "repeated")]
    Repeated,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::BadRequest => write!(f, "the request was not understood"),
            Refusal::Clock => write!(f, "this computer's clock is off"),
            Refusal::BadEmail => write!(f, "not an email address"),
            Refusal::TestAddressOnly => {
                write!(f, "test accounts only: use an address that ends in .test")
            }
            Refusal::TooSoon(secs) => {
                write!(f, "a code was just sent; ask again in {secs} seconds")
            }
            Refusal::TooManyCodes => write!(f, "too many codes sent to this address"),
            Refusal::NoChallenge => write!(f, "the code is used up or too old"),
            Refusal::OtherComputer => write!(f, "the code was asked for on another computer"),
            Refusal::WrongCode(left) => write!(f, "wrong code; {left} tries left"),
            Refusal::NoTriesLeft => write!(f, "too many wrong codes; ask for a new one"),
            Refusal::NotVerified => write!(f, "the code has not been checked"),
            Refusal::HasAccount => write!(f, "there is already an account"),
            Refusal::NoAccount => write!(f, "there is no such account"),
            Refusal::BadLog => write!(f, "the key log was refused"),
            Refusal::NotAContinuation => write!(f, "the key log moved on; read it again first"),
            Refusal::NeedsApproval => {
                write!(f, "this account asks for more than the email code")
            }
            Refusal::BadApproval => write!(f, "the approval was refused"),
            Refusal::TooManyComputers => write!(f, "too many computers signed in today"),
            Refusal::NotAComputer => write!(f, "not a computer of the account"),
            Refusal::AlreadyIn => write!(f, "this computer is already in the account"),
            Refusal::NewKeysNeeded => write!(f, "this computer needs new keys to come back"),
            Refusal::TooLarge => write!(f, "the account's key log is too long to send"),
            Refusal::Repeated => write!(f, "this request was already sent"),
        }
    }
}
