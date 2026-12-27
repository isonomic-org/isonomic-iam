// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The address of a wallet account: kept so a new computer finds the
//! account, with no managed key, so the code lets nobody in. A computer in
//! the account changes it by adding another, and removes it.
//!
//! The email login marks how far the newest key log the account's
//! computers sent had come, also once no address is held, and every
//! request must continue it. A computer taken out in a log sent here can
//! do nothing more. One taken out in a log not sent yet still can, so a
//! computer that takes another out sends [`crate::Client::update`] first.

use super::mark::Mark;
use super::{refuse, MockService, Stage};
use crate::client::{ahead, CHECKS};
use crate::{Answer, ChallengeId, Refusal, MAX_BYTES};
use id_core::log::{replay, State};
use id_core::{PrincipalId, PublicKey, Signed};
use id_eth::owner_address;

/// A wallet account that added an address: the mark of the newest key log
/// its computers sent and, while it has one, its address with that log,
/// which a new computer gets.
pub(super) struct Wallet {
    pub(super) mark: Mark,
    pub(super) address: Option<(String, Vec<Signed>)>,
}

/// Whether a log is too large to hand to a new computer.
fn large(log: &[Signed]) -> bool {
    id_core::to_cbor(&log).map_or(true, |bytes| bytes.len() > MAX_BYTES / 2)
}

impl MockService {
    /// The wallet account that holds `email`.
    pub(super) fn wallet_with(&self, email: &str) -> Option<&Wallet> {
        self.wallets
            .values()
            .find(|wallet| held(wallet) == Some(email))
    }

    /// Whether `email` or the identity `id` is someone's already: an email
    /// account's, or another wallet account's address.
    pub(super) fn taken(&self, email: &str, id: &PrincipalId) -> bool {
        let mut wallets = self.wallets.iter();
        self.emails.contains_key(email)
            || wallets.any(|(of, wallet)| of != id && held(wallet) == Some(email))
            || self.accounts.contains_key(id)
    }

    /// A wallet account no wallet owns any more becomes an email account:
    /// the address it had, and every code for it, go.
    pub(super) fn release(&mut self, id: &PrincipalId) {
        let wallet = self.wallets.remove(id);
        if let Some((gone, _)) = wallet.and_then(|wallet| wallet.address) {
            self.forget(|_, pending| pending.email != gone);
        }
    }

    /// The state the account's newest log had, which `log` must continue
    /// and whose clock it must not run ahead of. `None` for an identity
    /// that never added an address.
    pub(super) fn continued(
        &self,
        state: &State,
        log: &[Signed],
    ) -> Result<Option<State>, Refusal> {
        let Some(wallet) = self.wallets.get(&state.id) else {
            return Ok(None);
        };
        let Some(old) = wallet.mark.continued_by(log) else {
            return refuse(Refusal::NotAContinuation);
        };
        if ahead(state.at, old.at, self.now) {
            return refuse(Refusal::Clock);
        }
        Ok(Some(old))
    }

    /// `log` as the newest of a wallet account `device` is a computer in.
    fn newest(&self, log: &[Signed], device: &PublicKey) -> Result<State, Refusal> {
        let state = replay(log, CHECKS).map_err(|_| Refusal::BadLog)?;
        if owner_address(&state).is_none() {
            return refuse(Refusal::BadLog);
        }
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        if ahead(state.at, 0, self.now) {
            return refuse(Refusal::Clock);
        }
        self.continued(&state, log)?;
        Ok(state)
    }

    /// Marks `log` as the account's newest, with `email` its address. A log
    /// too large to hand on, or one no wallet owns, keeps no address. Every
    /// code open for an address it had ends, whoever asked: a copy of the
    /// request that added it finds no code to add it again, and someone
    /// else about to sign in with it asks for a new code. Returns whether
    /// it holds an address now.
    fn keep(&mut self, state: &State, log: Vec<Signed>, email: Option<String>) -> bool {
        let mark = Mark::of(&log, state);
        let fits = owner_address(state).is_some() && !large(&log);
        let address = email.filter(|_| fits).map(|email| (email, log));
        let now = address.as_ref().map(|(email, _)| email.clone());
        let old = self
            .wallets
            .insert(state.id.clone(), Wallet { mark, address });
        if let Some(gone) = old
            .as_ref()
            .and_then(held)
            .filter(|gone| Some(*gone) != now.as_deref())
        {
            let gone = gone.to_string();
            self.forget(|_, pending| pending.email != gone);
        }
        now.is_some()
    }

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
        // Sent again, by a computer that did not get the answer, maybe with
        // a log another computer has sent a longer one of since. It changes
        // nothing.
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let ours = self.wallets.get(&state.id).and_then(held);
        if ours == Some(email.as_str()) && state.keys.contains_key(device) {
            return Ok(Answer::Registered);
        }
        let state = self.newest(&log, device)?;
        if large(&log) {
            return refuse(Refusal::TooLarge);
        }
        if self.taken(&email, &state.id) {
            return refuse(Refusal::HasAccount);
        }
        // An address the account had already is changed for this one. The
        // challenge stays until it runs out, for a repeat; it lets no
        // computer in, as the address now finds a wallet account.
        self.keep(&state, log, Some(email));
        Ok(Answer::Registered)
    }

    /// A computer in a wallet account removes its address `email`. When the
    /// account holds no address the answer is `NoAccount`, and when it
    /// holds another one (or is an email account) `HasAccount`; a wallet
    /// account's newer log is marked whatever the answer. With a log too
    /// large to hand to a new computer the account keeps no address, as
    /// with `update`: the one named is removed, and another goes too
    /// (`NoAccount`).
    pub(super) fn remove_email(
        &mut self,
        email: &str,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        // The log is checked before the address, so an old log is refused
        // the same whatever address it names.
        let state = self.newest(&log, device)?;
        if self.accounts.contains_key(&state.id) {
            return refuse(Refusal::HasAccount);
        }
        let Some(wallet) = self.wallets.get(&state.id) else {
            return refuse(Refusal::NoAccount);
        };
        let held = held(wallet).map(str::to_string);
        let named = held.as_deref() == Some(email.to_lowercase().as_str());
        let other = held.filter(|_| !named);
        // A log too large keeps no address, as with `update`.
        let kept = self.keep(&state, log, other);
        if named {
            Ok(Answer::Updated { managed: false })
        } else if kept {
            refuse(Refusal::HasAccount)
        } else {
            refuse(Refusal::NoAccount)
        }
    }

    /// A wallet account's newer key log, from one of its computers. Answers
    /// whether it still holds an address: not after a removal, once no
    /// wallet owns the account, or once its log is too large to send to a
    /// new computer.
    pub(super) fn update_wallet_email(
        &mut self,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let old = self.continued(&state, &log)?.ok_or(Refusal::NoAccount)?;
        // A computer that signs itself out is in the log before.
        if !state.keys.contains_key(device) && !old.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        let email = held(&self.wallets[&state.id]).map(str::to_string);
        let managed = self.keep(&state, log, email);
        Ok(Answer::Updated { managed })
    }
}

/// The address a wallet account holds.
fn held(wallet: &Wallet) -> Option<&str> {
    wallet.address.as_ref().map(|(email, _)| email.as_str())
}
