// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The address of a wallet account: kept so a new computer finds the
//! account, with no managed key, so the code lets nobody in. A computer in
//! the account changes it by adding another, and removes it.

use super::{refuse, MockService, Stage};
use crate::client::{agree, ahead, CHECKS};
use crate::{Answer, ChallengeId, Refusal, MAX_BYTES};
use id_core::log::{replay, State};
use id_core::{PublicKey, Signed};
use id_eth::owner_address;

/// The log as the account's, when a wallet owns it.
fn owned(log: &[Signed]) -> Result<State, Refusal> {
    let state = replay(log, CHECKS).map_err(|_| Refusal::BadLog)?;
    match owner_address(&state) {
        Some(_) => Ok(state),
        None => refuse(Refusal::BadLog),
    }
}

impl MockService {
    pub(super) fn add_email(
        &mut self,
        challenge: ChallengeId,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let pending = self.checked(challenge, device)?;
        if !matches!(pending.stage, Stage::Verified) {
            return refuse(Refusal::NotVerified);
        }
        let email = pending.email.clone();
        let state = owned(&log)?;
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if ahead(state.at, 0, self.now) {
            return refuse(Refusal::Clock);
        }
        if id_core::to_cbor(&log).map_or(true, |bytes| bytes.len() > MAX_BYTES / 2) {
            return refuse(Refusal::TooLarge);
        }
        // Sent again, by a computer that did not get the answer.
        let held = self.wallet_emails.get(&email);
        if held.is_some_and(|held| replay(held, CHECKS).is_ok_and(|s| s.id == state.id)) {
            return Ok(Answer::Registered);
        }
        let taken = self.emails.contains_key(&email)
            || self.wallet_emails.contains_key(&email)
            || self.accounts.contains_key(&state.id);
        if taken {
            return refuse(Refusal::HasAccount);
        }
        // An address the account had already is changed for this one. As
        // with every change, a computer that took another out sent `update`
        // first, so the log held no longer names the one taken out. An
        // account whose address went continues the log it had then.
        if let Some(old) = self.wallet_email_of(&state) {
            self.held_continued_by(&old, &log)?;
            self.drop_address(&old);
        } else if let Some(last) = self.wallet_logs.get(&state.id) {
            if log.len() < last.len() || !agree(last, &log) {
                return refuse(Refusal::NotAContinuation);
            }
        }
        // The challenge stays until it runs out, for a repeat; it lets no
        // computer in, as the address now finds a wallet account.
        self.wallet_logs.remove(&state.id);
        self.wallet_emails.insert(email, log);
        Ok(Answer::Registered)
    }

    /// A computer in a wallet account removes its address, and with it any
    /// code asked for it, so a copy of an earlier request cannot bring it
    /// back. An address the account does not have (any more) is answered
    /// with `NoAccount`, and nothing changes.
    pub(super) fn remove_email(
        &mut self,
        email: &str,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let state = owned(&log)?;
        // The computer must be in the log it sends, not only in an older
        // one. A computer taken out can still send the log held before; a
        // computer that takes another out sends `update` first, as always.
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if ahead(state.at, 0, self.now) {
            return refuse(Refusal::Clock);
        }
        // An email account signs in with its address: it keeps it.
        if self.accounts.contains_key(&state.id) {
            return refuse(Refusal::HasAccount);
        }
        let Some(held) = self.wallet_email_of(&state) else {
            return refuse(Refusal::NoAccount);
        };
        // The log is checked before the address, so a wrong guess and a
        // right one with an old log are told apart by nothing.
        let old = self.held_continued_by(&held, &log)?;
        if ahead(state.at, old.at, self.now) {
            return refuse(Refusal::Clock);
        }
        if held != email.to_lowercase() {
            return refuse(Refusal::NoAccount);
        }
        self.drop_address(&held);
        Ok(Answer::Updated { managed: false })
    }

    /// Forgets an address the account had, and every code open for it,
    /// whoever asked: a copy of a request that added it, from a computer in
    /// the account or one taken out, finds no code to add it again. Someone
    /// else who was about to sign in with the address asks for a new code.
    /// The log it had is kept, for an address it adds later to continue.
    fn drop_address(&mut self, email: &str) {
        if let Some(log) = self.wallet_emails.remove(email) {
            if let Ok(state) = replay(&log, CHECKS) {
                self.wallet_logs.insert(state.id, log);
            }
        }
        self.forget(|_, pending| pending.email != email);
    }

    /// The log held for `email`, which `log` must be or continue.
    fn held_continued_by(&self, email: &str, log: &[Signed]) -> Result<State, Refusal> {
        let held = &self.wallet_emails[email];
        if log.len() < held.len() || !agree(held, log) {
            return refuse(Refusal::NotAContinuation);
        }
        replay(held, CHECKS).map_err(|_| Refusal::BadLog)
    }

    /// The address a wallet account added, if any.
    fn wallet_email_of(&self, state: &State) -> Option<String> {
        let mine = |log: &Vec<Signed>| replay(log, CHECKS).is_ok_and(|s| s.id == state.id);
        let (email, _) = self.wallet_emails.iter().find(|(_, log)| mine(log))?;
        Some(email.clone())
    }

    /// A wallet account's newer key log, from one of its computers. When no
    /// wallet owns it any more, or it is too large to send to a new
    /// computer, its address is forgotten: `Updated { managed: false }`.
    pub(super) fn update_wallet_email(
        &mut self,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let email = self.wallet_email_of(&state).ok_or(Refusal::NoAccount)?;
        let old = self.held_continued_by(&email, &log)?;
        if !state.keys.contains_key(device) && !old.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if ahead(state.at, old.at, self.now) {
            return refuse(Refusal::Clock);
        }
        // A log grown too large is not kept stale either: the address is
        // forgotten, and the wallet still lets computers in.
        let large = id_core::to_cbor(&log).map_or(true, |bytes| bytes.len() > MAX_BYTES / 2);
        if owner_address(&state).is_none() || large {
            self.drop_address(&email);
            return Ok(Answer::Updated { managed: false });
        }
        self.wallet_emails.insert(email, log);
        Ok(Answer::Updated { managed: true })
    }
}
