// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer already in the account approves a new one.
//!
//! This is how a computer gets into a wallet account, or into an email
//! account with strict sign-in on, without the recovery kit. It needs no
//! network beyond the two computers:
//!
//! 1. A computer in the account opens an [`Offer`] and shows its code, with
//!    a countdown of [`CODE_SECONDS`].
//! 2. The person types the code on the new computer, which sends a
//!    [`JoinRequest`] signed by its own device key.
//! 3. The offer checks the request ([`Offer::receive`]). A wrong code uses
//!    one of [`CODE_TRIES`]; an expired code is refused. A request sent
//!    again gets the answer it had.
//! 4. The first computer shows the new one's key fingerprint and the
//!    person approves ([`approval_entry`]) or refuses ([`Pending::refuse`]).
//!
//! The code only matches a request to the offer on screen. What lets the
//! computer in is the entry the approving computer signs after the person
//! compared the fingerprint; a request that merely carries the right code
//! changes nothing.

use crate::managed::{committed, role_of};
use crate::request::{JoinCode, JoinRequest, SignedJoinRequest, CODE_SECONDS};
use crate::{Account, AccountError, JoinWay};
use id_core::log::{BindingCheck, Commitment, Log, Op, Role, State};
use id_core::{Digest, PrincipalId, PublicKey, Signer, Timestamp};
use std::sync::{Arc, OnceLock};

/// How many wrong codes an offer takes before it closes.
pub const CODE_TRIES: u8 = 5;

/// Why a new computer was not let in. Nothing changes when one is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JoinRefused {
    /// The code's time ran out.
    Expired,
    /// The code typed is not the one shown.
    WrongCode,
    /// Too many wrong codes: the offer is closed and a new code is needed.
    NoTriesLeft,
    /// The code was already used by a request, or the offer was closed.
    Closed,
    /// This request was taken before, and the person has not answered yet.
    StillWaiting,
    /// The request asks to join another account.
    OtherAccount,
    /// The key asking is already one of the account's computers.
    AlreadyIn,
    /// The request is not signed by the key it names, or names a key the
    /// account already has in another place.
    BadRequest,
    /// The person said no on the computer that was asked.
    Declined,
}

impl JoinRefused {
    /// A short fixed name for the refusal, for code that tells refusals
    /// apart. The words of [`JoinRefused::words`] are for people; this is not.
    pub fn code(self) -> &'static str {
        match self {
            JoinRefused::Expired => "join_expired",
            JoinRefused::WrongCode => "join_wrong_code",
            JoinRefused::NoTriesLeft => "join_no_tries_left",
            JoinRefused::Closed => "join_closed",
            JoinRefused::StillWaiting => "join_still_waiting",
            JoinRefused::OtherAccount => "join_other_account",
            JoinRefused::AlreadyIn => "join_already_in",
            JoinRefused::BadRequest => "join_bad_request",
            JoinRefused::Declined => "join_declined",
        }
    }

    /// The refusal in plain words, for either computer to show.
    pub fn words(self) -> &'static str {
        match self {
            JoinRefused::Expired => "That code has expired",
            JoinRefused::WrongCode => "That code is not right",
            JoinRefused::NoTriesLeft => {
                "Too many wrong codes. Show a new code on your other computer"
            }
            JoinRefused::Closed => "That code was already used",
            JoinRefused::StillWaiting => "Your other computer has not answered yet",
            JoinRefused::OtherAccount => "That request is for another account",
            JoinRefused::AlreadyIn => "This computer is already in the account",
            JoinRefused::BadRequest => "The request could not be checked",
            JoinRefused::Declined => "Your other computer did not approve",
        }
    }
}

fn refused<T>(why: JoinRefused) -> Result<T, AccountError> {
    Err(AccountError::Join(why))
}

/// What became of a request that matched the offer. The first answer stays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// The computer was let in.
    Approved,
    /// The person said no.
    Declined,
    /// The offer was closed before the person answered.
    Closed,
}

/// The answer to one request, empty while the person has not given one. The
/// offer and the request it took share it, so each sees what the other did.
type SharedAnswer = Arc<OnceLock<Answer>>;

/// A code on show on a computer already in the account, waiting for one
/// request. It is kept on that computer only, and there is one of it: a
/// copy would give its tries again.
#[derive(Debug, PartialEq, Eq)]
pub struct Offer {
    account: PrincipalId,
    approver: PublicKey,
    code: JoinCode,
    expires: Timestamp,
    tries: u8,
    open: bool,
    /// The IDs of the requests with a wrong code, one for each try used.
    wrong: Vec<Digest>,
    /// The ID of the request that used the code, and the answer to it.
    taken: Option<(Digest, SharedAnswer)>,
}

impl Offer {
    /// Opens an offer at `now`. `state` is the account's verified key log
    /// and `own_key` this computer's device key, which must be in it: a
    /// local identity, or a computer that is not in the account, cannot
    /// approve anyone.
    pub fn open(
        account: &Account,
        state: &State,
        own_key: &PublicKey,
        code: JoinCode,
        now: Timestamp,
    ) -> Result<Self, AccountError> {
        account.admit(JoinWay::Approval)?;
        if state.id != *account.id() {
            return Err(AccountError::OtherIdentity);
        }
        if !state.keys.contains_key(own_key) {
            return Err(AccountError::NotADevice);
        }
        Ok(Offer {
            account: state.id.clone(),
            approver: own_key.clone(),
            code,
            expires: now.saturating_add(CODE_SECONDS),
            tries: CODE_TRIES,
            open: true,
            wrong: Vec::new(),
            taken: None,
        })
    }

    /// The code to show.
    pub fn code(&self) -> JoinCode {
        self.code
    }

    /// When the code stops working.
    pub fn expires(&self) -> Timestamp {
        self.expires
    }

    /// The countdown: seconds until the code stops working, zero once the
    /// offer is closed.
    pub fn seconds_left(&self, now: Timestamp) -> u64 {
        if self.open {
            self.expires.saturating_sub(now)
        } else {
            0
        }
    }

    /// How many more wrong codes the offer takes.
    pub fn tries_left(&self) -> u8 {
        self.tries
    }

    /// True while the offer still waits for a request.
    pub fn is_open(&self, now: Timestamp) -> bool {
        self.open && now < self.expires
    }

    /// Closes the offer: the person left the screen. Its code is dead. A
    /// request that waited for an answer can no longer be approved, and is
    /// told [`JoinRefused::Closed`]; one that had its answer keeps it.
    pub fn close(&mut self) {
        self.open = false;
        if let Some((_, answer)) = &self.taken {
            let _ = answer.set(Answer::Closed);
        }
    }

    /// Checks a request against the offer at `now`, with the account's key
    /// log as it is now. On success the offer is used up, whatever the
    /// person then answers, and the request waits for that answer.
    ///
    /// Only a request that is properly signed and for this account is
    /// compared with the code, and only a wrong code there uses a try; the
    /// last one closes the offer. The same request sent again uses no
    /// second try. One that was taken is told what became of it, also after
    /// the code's time is up: [`JoinRefused::Declined`], or
    /// [`JoinRefused::AlreadyIn`] once it was approved. While the person has
    /// not answered it is told [`JoinRefused::StillWaiting`].
    ///
    /// The time is this computer's alone, so a new computer with a wrong
    /// clock can join. The code comes before the account's keys: a wrong
    /// code uses a try even when the key asking is already in the account,
    /// so a request without the code does not learn which keys are in it.
    /// Once the code's time is up every other request is
    /// [`JoinRefused::Expired`], whatever closed the offer.
    pub fn receive(
        &mut self,
        request: &SignedJoinRequest,
        state: &State,
        now: Timestamp,
    ) -> Result<Pending, AccountError> {
        if state.id != self.account {
            return Err(AccountError::OtherIdentity);
        }
        let late = now >= self.expires;
        if late {
            self.open = false;
        }
        if let Some(answer) = self.answered(request) {
            let is_in = state.keys.contains_key(&request.request().key);
            return refused(match answer {
                Some(Answer::Declined) => JoinRefused::Declined,
                _ if is_in => JoinRefused::AlreadyIn,
                Some(Answer::Approved | Answer::Closed) => JoinRefused::Closed,
                None if late => JoinRefused::Expired,
                None => JoinRefused::StillWaiting,
            });
        }
        if late {
            return refused(JoinRefused::Expired);
        }
        if !self.open {
            return refused(if self.tries == 0 {
                JoinRefused::NoTriesLeft
            } else {
                JoinRefused::Closed
            });
        }
        if request.verify().is_err() {
            return refused(JoinRefused::BadRequest);
        }
        let asked = request.request();
        if asked.account != self.account {
            return refused(JoinRefused::OtherAccount);
        }
        if asked.code != self.code {
            if self.wrong.contains(&request.id()) {
                return refused(JoinRefused::WrongCode);
            }
            self.wrong.push(request.id());
            self.tries = self.tries.saturating_sub(1);
            if self.tries == 0 {
                self.open = false;
                return refused(JoinRefused::NoTriesLeft);
            }
            return refused(JoinRefused::WrongCode);
        }
        fits(state, asked)?;
        self.open = false;
        let answer = SharedAnswer::default();
        self.taken = Some((request.id(), answer.clone()));
        Ok(Pending {
            request: asked.clone(),
            approver: self.approver.clone(),
            expires: self.expires,
            answer,
        })
    }

    /// When `request` is the one that used the code, sent again: the answer
    /// to it so far.
    fn answered(&self, request: &SignedJoinRequest) -> Option<Option<Answer>> {
        let (id, answer) = self.taken.as_ref()?;
        let same = *id == request.id() && request.verify().is_ok();
        same.then(|| answer.get().copied())
    }
}

/// What the account's log must allow for `asked` to be added.
fn fits(state: &State, asked: &JoinRequest) -> Result<(), AccountError> {
    if state.keys.contains_key(&asked.key) {
        return refused(JoinRefused::AlreadyIn);
    }
    // A device key signs everything the computer does; the rotation key is
    // another one, used once. Neither is one the account already commits.
    let key = asked.key.fingerprint();
    let device = asked.rotation == key || is_device(state, &asked.rotation);
    if device || committed(state, &asked.rotation) || committed(state, &key) {
        return refused(JoinRefused::BadRequest);
    }
    Ok(())
}

/// True when `key` is the fingerprint of a device key in the account.
fn is_device(state: &State, key: &Digest) -> bool {
    state.keys.keys().any(|k| k.fingerprint() == *key)
}

/// A request that matched the offer and waits for the person's answer.
/// Only [`Offer::receive`] makes one, and it lets one computer in once.
#[derive(Debug, PartialEq, Eq)]
pub struct Pending {
    request: JoinRequest,
    approver: PublicKey,
    expires: Timestamp,
    answer: SharedAnswer,
}

impl Pending {
    /// The new computer's device key.
    pub fn key(&self) -> &PublicKey {
        &self.request.key
    }

    /// The fingerprint of that key, for the person to compare with the one
    /// the new computer shows before approving.
    pub fn fingerprint(&self) -> Digest {
        self.request.key.fingerprint()
    }

    /// The fingerprint of the new computer's first rotation key.
    pub fn rotation(&self) -> Digest {
        self.request.rotation
    }

    /// When the answer comes too late: the end of the code's time.
    pub fn expires(&self) -> Timestamp {
        self.expires
    }

    /// The person said no. The request is gone, the account's log is as it
    /// was, and the new computer is told [`JoinRefused::Declined`], also
    /// when it sends the request to the offer again.
    pub fn refuse(self) -> JoinRefused {
        let _ = self.answer.set(Answer::Declined);
        JoinRefused::Declined
    }
}

/// The commitments after an approval: the current ones, with the signing
/// rotation key `signer` swapped for the approving computer's next one
/// `own_next`, and the new computer's first rotation key added. Every
/// other commitment stays as it was.
pub fn approval_next(
    state: &State,
    signer: Digest,
    own_next: Digest,
    rotation: Digest,
) -> Vec<Commitment> {
    let device = |key| Commitment {
        key,
        role: Role::Device,
    };
    let kept = state.next.iter().filter(|c| c.key != signer).copied();
    kept.chain([device(own_next), device(rotation)]).collect()
}

/// The person approved: one entry, signed by the approving computer's
/// committed rotation key, that adds the new computer's device key and
/// commits its first rotation key and the approving computer's next one,
/// `own_next`. It does nothing else: the commitments are exactly
/// [`approval_next`]'s, so every other computer's commitment, the email
/// login's and the recovery kit's stay as they were.
///
/// It needs no network; the entry reaches the chain when either computer
/// is next online. It is refused at or after [`Pending::expires`], when the
/// offer was closed ([`Offer::close`]), when the key got into the account in
/// the meantime, when the approving computer left it in the meantime, and
/// when signed by a recovery key, which is the kit's own way in. Nothing
/// changes if it is refused, and `pending` may be tried again while it is in
/// time. Once it let the computer in it is used up
/// ([`JoinRefused::Closed`]): a computer taken out again needs a new code.
///
/// `now` is this computer's clock, which says whether the approval is in
/// time. The entry carries the same time, or the last entry's when that is
/// later: another computer's clock may be ahead, and a log's times never go
/// back.
///
/// The log does not say which device commitment is a computer's and which
/// the email login's, so the caller passes this computer's own rotation key.
/// That this computer is in the account is checked by [`Offer::open`] and
/// again here.
pub fn approval_entry<'a>(
    log: &'a mut Log,
    pending: &mut Pending,
    own_next: Digest,
    now: Timestamp,
    rotation_key: &dyn Signer,
    checks: &[&dyn BindingCheck],
) -> Result<&'a State, AccountError> {
    let state = log.state();
    let asked = &pending.request;
    if state.id != asked.account {
        return Err(AccountError::OtherIdentity);
    }
    if pending.answer.get().is_some() {
        return refused(JoinRefused::Closed);
    }
    if now >= pending.expires {
        return refused(JoinRefused::Expired);
    }
    if !state.keys.contains_key(&pending.approver) {
        return Err(AccountError::NotADevice);
    }
    let signer = rotation_key.public_key().fingerprint();
    if role_of(state, &signer) != Some(Role::Device) {
        return Err(AccountError::NotADevice);
    }
    fits(state, asked)?;
    let device = own_next == asked.key.fingerprint() || is_device(state, &own_next);
    if device || own_next == asked.rotation || own_next == signer || committed(state, &own_next) {
        return Err(AccountError::BadEntry);
    }
    let next = approval_next(state, signer, own_next, asked.rotation);
    let ops = vec![Op::add(asked.key.clone())];
    let at = now.max(state.at);
    let state = log
        .append(ops, next, at, rotation_key, checks)
        .map_err(AccountError::Log)?;
    let _ = pending.answer.set(Answer::Approved);
    Ok(state)
}
