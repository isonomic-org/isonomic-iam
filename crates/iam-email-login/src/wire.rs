// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a computer sends the email login and what it answers.
//!
//! A request is a [`Request`] in a signed envelope under [`DOMAIN`], signed
//! by the device key of the computer that asks. The email login ties a
//! one-time code to that key, so a code typed on another computer lets
//! nothing in.
//!
//! An answer is a [`Reply`], and it is **not signed**. The computer verifies
//! every key log and log entry in one itself. The rest it takes at its
//! word: above all the first managed key ([`Answer::ManagedKey`]), which it
//! then commits in its key log, and whether an account was found and strict
//! sign-in is on. So whatever carries the bytes must make sure that it is
//! the email login that answers; see [`crate::Service`].
//!
//! # Repeats
//!
//! A request carries the time it was made and 16 random bytes, and the
//! email login takes it while that time is within
//! [`crate::CLOCK_SKEW_SECS`] of its own clock. Whoever sees a signed
//! request can send it again in that window. [`Call::once`] says which
//! calls the email login refuses the second time ([`Refusal::Repeated`]):
//! the same request from the same device key is turned away for as long
//! as its time is in the window, whatever the first answer was. A
//! computer that asks again, even in the same second, seals a new request
//! with new random bytes, so only a copy is refused.
//!
//! - `Begin`, refused: a repeat would mail a fresh code, which replaces
//!   the one the person is about to type, and use up the address's codes.
//! - `Verify`, refused: a repeat of a wrong code would use up a try, and
//!   a repeat of the right one would hand the account's copy to whoever
//!   sent it.
//! - `NewAccount`, refused: a repeat would make another first managed key
//!   in place of the one the computer is committing, and the log it then
//!   registers would be refused.
//! - `SetStrict`, refused: a repeat of an older call would undo a newer
//!   one, turning strict sign-in back off.
//! - `Register`, allowed: the first one that succeeds uses up the request
//!   for a code, so a repeat is refused with [`Refusal::NoChallenge`], and
//!   while none has succeeded a repeat sends the same log signed by the
//!   same computer.
//! - `Join`, allowed: it names the head of the log it continues. Once a
//!   computer is let in the head moves on, so a repeat is refused with
//!   [`Refusal::NotAContinuation`]; a repeat of a refused one is checked
//!   again in full and can only let in the computer that signed it, with
//!   its own code and approval, under the same limits.
//! - `Fetch`, refused: a repeat would hand the account's copy to whoever
//!   sent it.
//! - `Update`, allowed: the log must continue the one held, so a repeat
//!   either changes nothing (the log is the one held already) or is
//!   refused with [`Refusal::NotAContinuation`] (the log moved on since).
//! - `AddEmail`, allowed: a repeat while the code lasts adds the address
//!   the account has already, which changes nothing. Changing or removing
//!   the address drops every code open for it, so a copy of the request
//!   that added it is refused with [`Refusal::NoChallenge`].
//! - `RemoveEmail`, refused: a copy of an old request could otherwise take
//!   away an address the account added again since. A computer that did
//!   not get the answer asks again, and removing twice changes nothing.

pub use crate::refusal::Refusal;
use id_core::log::Entry;
use id_core::{from_cbor, to_cbor, Digest, Error, PrincipalId, PublicKey, Signed, Signer};
use id_core::{Timestamp, MAX_ENCODED_BYTES};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The signing domain of requests.
pub const DOMAIN: &str = "email-login";
/// The signing domain of an approval one computer gives another.
pub const APPROVAL_DOMAIN: &str = "email-login-approval";
/// The only version of requests and answers this crate reads and writes.
pub const VERSION: u8 = 1;

/// Names one request for a code. Random; it is not a secret.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChallengeId(#[serde(with = "serde_bytes")] pub [u8; 16]);

impl fmt::Debug for ChallengeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChallengeId({})", id_core::hex(&self.0))
    }
}

/// What a computer asks for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Call {
    /// Send a code to this address. Asking again for the same address from
    /// the same computer sends a fresh code, once the wait is over.
    /// Capital letters do not make another address.
    #[serde(rename = "begin")]
    Begin {
        #[serde(rename = "email")]
        email: String,
    },
    /// Check the code the person typed.
    #[serde(rename = "verify")]
    Verify {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "code")]
        code: crate::TypedCode,
    },
    /// First sign-in with this address: make the first managed key for the
    /// identity `id` and say its fingerprint.
    #[serde(rename = "new")]
    NewAccount {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "id")]
        id: PrincipalId,
    },
    /// First sign-in, last step: the identity's key log, whose latest entry
    /// commits the managed key.
    #[serde(rename = "register")]
    Register {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// Let this computer into the account the address signs in to.
    /// `head` is the digest of the latest log entry the computer verified:
    /// if the log moved on since, nothing is signed and the computer checks
    /// its code again to read the newer log. `rotation` is the fingerprint
    /// of the computer's first rotation key. `approval` is needed when the
    /// account has strict sign-in on.
    #[serde(rename = "join")]
    Join {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "head")]
        head: Digest,
        #[serde(rename = "rot")]
        rotation: Digest,
        #[serde(rename = "ok", default, skip_serializing_if = "Option::is_none")]
        approval: Option<Signed>,
    },
    /// The account's key log as the email login holds it, and the
    /// computers it let in. Asked by a computer in the account.
    #[serde(rename = "fetch")]
    Fetch {
        #[serde(rename = "id")]
        id: PrincipalId,
    },
    /// The account's key log after a computer in the account added to it:
    /// signing out, a new rotation key, a wallet linked. It must continue
    /// the log the email login holds.
    #[serde(rename = "update")]
    Update {
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// A wallet account adds the address whose code was checked, so a new
    /// computer finds it: `log` is its key log, which a wallet owns. The
    /// email login keeps no key for it. An address the account had is
    /// changed for this one.
    #[serde(rename = "add-email")]
    AddEmail {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// A wallet account removes `email` if it is still its address: `log`
    /// is its key log, the newest sent or newer, and a computer in it asks.
    /// When the account holds no address the answer is
    /// [`Refusal::NoAccount`], and when it holds another
    /// [`Refusal::HasAccount`]; nothing is removed, so asking again after a
    /// lost answer never removes an address added since.
    #[serde(rename = "remove-email")]
    RemoveEmail {
        #[serde(rename = "e")]
        email: String,
        #[serde(rename = "log")]
        log: Vec<Signed>,
    },
    /// Turn strict sign-in on or off. Asked by a computer in the account,
    /// so holding the mailbox alone cannot turn it off.
    #[serde(rename = "strict")]
    SetStrict {
        #[serde(rename = "id")]
        id: PrincipalId,
        #[serde(rename = "on")]
        on: bool,
    },
}

impl Call {
    /// True when the email login refuses this call a second time from the
    /// same computer while its time is in the clock window. See the
    /// module text for why each call is or is not.
    pub fn once(&self) -> bool {
        match self {
            Call::Begin { .. }
            | Call::Verify { .. }
            | Call::NewAccount { .. }
            | Call::Fetch { .. }
            | Call::SetStrict { .. }
            | Call::RemoveEmail { .. } => true,
            Call::Register { .. }
            | Call::Join { .. }
            | Call::Update { .. }
            | Call::AddEmail { .. } => false,
        }
    }
}

/// A call, with its version and the time the computer made it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "at")]
    pub at: Timestamp,
    /// Random, new for every request, so that asking twice is not
    /// mistaken for a copy sent again.
    #[serde(rename = "n", with = "serde_bytes")]
    pub nonce: [u8; 16],
    #[serde(rename = "call")]
    pub call: Call,
}

impl Request {
    /// Signs the request with the computer's device key and encodes it.
    pub fn seal(call: Call, at: Timestamp, device: &dyn Signer) -> Result<Vec<u8>, Error> {
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Error::Signer("no random bytes".into()))?;
        let request = Request {
            version: VERSION,
            at,
            nonce,
            call,
        };
        Signed::seal(DOMAIN, to_cbor(&request)?, device)?.to_bytes()
    }

    /// Decodes a request and checks its signature and version. Returns it
    /// with the device key that signed it.
    pub fn open(bytes: &[u8]) -> Result<(Request, PublicKey), Error> {
        let signed = Signed::from_bytes(bytes)?;
        signed.verify(DOMAIN)?;
        let request: Request = from_cbor(signed.payload())?;
        if request.version != VERSION {
            return Err(Error::Malformed("request version"));
        }
        Ok((request, signed.signer().clone()))
    }
}

/// One computer in an account approves another that asks to join. Signed
/// under [`APPROVAL_DOMAIN`] by a device key of the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The account.
    #[serde(rename = "id")]
    pub account: PrincipalId,
    /// The device key of the computer let in.
    #[serde(rename = "k")]
    pub device: PublicKey,
    /// When it was given. It is good for [`crate::APPROVAL_SECS`].
    #[serde(rename = "at")]
    pub at: Timestamp,
}

impl Approval {
    /// Signs an approval with the device key of a computer in the account.
    pub fn seal(&self, device: &dyn Signer) -> Result<Signed, Error> {
        Signed::seal(APPROVAL_DOMAIN, to_cbor(self)?, device)
    }

    /// Checks the signature and decodes. Whether the signer is a computer
    /// of the account is for the caller to check against the key log.
    pub fn open(signed: &Signed) -> Result<Approval, Error> {
        signed.verify(APPROVAL_DOMAIN)?;
        from_cbor(signed.payload())
    }
}

/// What the email login knows about an address once its code is checked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Found {
    /// No account signs in with this address yet.
    #[serde(rename = "none")]
    NoAccount,
    /// The address signs in to this account.
    #[serde(rename = "account")]
    Account(AccountCopy),
    /// The address finds this wallet account's key log. The code lets no
    /// computer in: the wallet does.
    #[serde(rename = "wallet")]
    Wallet(Vec<Signed>),
}

/// The email login's copy of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCopy {
    /// The key log, oldest entry first. Signed, so it is verified here.
    #[serde(rename = "log")]
    pub log: Vec<Signed>,
    /// The fingerprint of the managed key the log commits now.
    #[serde(rename = "m")]
    pub managed: Digest,
    /// Whether strict sign-in is on.
    #[serde(rename = "strict")]
    pub strict: bool,
    /// The computers the email login let in and that are still in.
    #[serde(rename = "adm", default)]
    pub admissions: Vec<AdmissionRecord>,
}

/// One computer the email login let in on the email code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionRecord {
    /// The device key let in.
    #[serde(rename = "k")]
    pub device: PublicKey,
    /// The position of the log entry that added it.
    #[serde(rename = "seq")]
    pub seq: u64,
    /// When.
    #[serde(rename = "at")]
    pub at: Timestamp,
}

/// What the email login answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    /// A code is on its way.
    #[serde(rename = "sent")]
    CodeSent {
        #[serde(rename = "c")]
        challenge: ChallengeId,
        /// The code is good for this many seconds.
        #[serde(rename = "exp")]
        expires_in: u64,
        /// Another code can be asked for after this many seconds.
        #[serde(rename = "again")]
        resend_in: u64,
    },
    /// The code was right.
    #[serde(rename = "verified")]
    Verified(Found),
    /// The fingerprint of the first managed key, to commit in the log.
    #[serde(rename = "key")]
    ManagedKey(Digest),
    /// The account is recorded: the address now signs in to it.
    #[serde(rename = "registered")]
    Registered,
    /// The computer is let in. `entry` is the log entry the managed key
    /// signed; `managed` is the fingerprint of the next managed key, which
    /// that entry commits.
    #[serde(rename = "admitted")]
    Admitted {
        #[serde(rename = "e")]
        entry: Signed,
        #[serde(rename = "m")]
        managed: Digest,
    },
    /// The account as the email login holds it.
    #[serde(rename = "account")]
    Account(AccountCopy),
    /// The longer log is kept. `managed` is false when the log no longer
    /// commits the managed key: the email login then forgot the account
    /// and its address, and email no longer signs in to it.
    #[serde(rename = "updated")]
    Updated {
        #[serde(rename = "m")]
        managed: bool,
    },
    /// Strict sign-in is now as said.
    #[serde(rename = "strict")]
    Strict(bool),
    /// No.
    #[serde(rename = "refused")]
    Refused(Refusal),
}

/// An answer with its version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    #[serde(rename = "v")]
    pub version: u8,
    #[serde(rename = "a")]
    pub answer: Answer,
}

impl Reply {
    /// Encodes an answer.
    pub fn encode(answer: Answer) -> Result<Vec<u8>, Error> {
        to_cbor(&Reply {
            version: VERSION,
            answer,
        })
    }

    /// Decodes an answer and checks its version.
    pub fn decode(bytes: &[u8]) -> Result<Answer, Error> {
        let reply: Reply = from_cbor(bytes)?;
        if reply.version != VERSION {
            return Err(Error::Malformed("reply version"));
        }
        Ok(reply.answer)
    }
}

/// The longest request or answer, in bytes. A key log too long to fit is
/// refused before it is sent.
pub const MAX_BYTES: usize = MAX_ENCODED_BYTES;

/// Reads a signed log entry's body. The signature is not checked here.
pub(crate) fn entry_of(signed: &Signed) -> Result<Entry, Error> {
    from_cbor(signed.payload())
}
