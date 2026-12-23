// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a computer in an account asks for.

use super::{fits, refuse, MockService, Row, RESERVE};
use crate::client::CHECKS;
use crate::{AccountCopy, Answer, Refusal, MAX_BYTES};
use iam_account::managed::has_managed;
use id_core::log::{replay, Role, State};
use id_core::{Digest, PrincipalId, PublicKey, Signed, Signer};

/// Whether the managed key `key`, which `log` commits after its first `held`
/// entries and no longer at its end, was taken out by the recovery kit.
fn kit_took_out(log: &[Signed], held: usize, key: &Digest) -> bool {
    let Ok(mut before) = replay(&log[..held], CHECKS) else {
        return false;
    };
    for (i, entry) in log.iter().enumerate().skip(held) {
        let Ok(after) = replay(&log[..=i], CHECKS) else {
            return false;
        };
        if !has_managed(&after, key) {
            let signer = entry.signer().fingerprint();
            let kit = |c: &id_core::log::Commitment| c.key == signer && c.role == Role::Recovery;
            return before.next.iter().any(kit);
        }
        before = after;
    }
    false
}

impl MockService {
    /// The account's row and verified state, for a computer in it.
    fn member(&self, id: &PrincipalId, device: &PublicKey) -> Result<(&Row, State), Refusal> {
        let row = self.accounts.get(id).ok_or(Refusal::NoAccount)?;
        let state = replay(&row.log, CHECKS).map_err(|_| Refusal::BadLog)?;
        if !state.keys.contains_key(device) {
            return refuse(Refusal::NotAComputer);
        }
        Ok((row, state))
    }

    pub(super) fn fetch(&self, id: &PrincipalId, device: &PublicKey) -> Result<Answer, Refusal> {
        self.member(id, device)?;
        Ok(Answer::Account(self.copy(id)?))
    }

    pub(super) fn update(
        &mut self,
        log: Vec<Signed>,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        let state = replay(&log, CHECKS).map_err(|_| Refusal::BadLog)?;
        let row = self.accounts.get(&state.id).ok_or(Refusal::NoAccount)?;
        // Sent again, by a computer that did not get the answer. It may have
        // signed itself out with this very log.
        if log == row.log {
            return Ok(Answer::Updated { managed: true });
        }
        if log.len() < row.log.len() || row.log.iter().zip(&log).any(|(a, b)| a != b) {
            return refuse(Refusal::NotAContinuation);
        }
        // A computer that signed out is in the old log only, one that the
        // recovery kit brought in is in the new one only.
        if !state.keys.contains_key(device) {
            self.member(&state.id, device)?;
        }
        if has_managed(&state, &row.managed.public_key().fingerprint()) {
            let copy = AccountCopy {
                log: log.clone(),
                ..self.copy(&state.id)?
            };
            // The last part of the room is kept for taking a computer out.
            let old = replay(&row.log, CHECKS).map_err(|_| Refusal::BadLog)?;
            let takes_out = old.keys.keys().any(|key| !state.keys.contains_key(key));
            let room = MAX_BYTES - if takes_out { 0 } else { RESERVE };
            if !fits(copy, room) {
                return refuse(Refusal::TooLarge);
            }
            let row = self.accounts.get_mut(&state.id).ok_or(Refusal::NoAccount)?;
            row.log = log;
            return Ok(Answer::Updated { managed: true });
        }
        // The log no longer commits the managed key. Only the kit may take
        // it out: then forget the account, its address and the key.
        let key = row.managed.public_key().fingerprint();
        if !kit_took_out(&log, row.log.len(), &key) {
            return refuse(Refusal::BadLog);
        }
        if let Some(row) = self.accounts.remove(&state.id) {
            self.emails.remove(&row.email);
            let _ = row.managed.destroy();
        }
        Ok(Answer::Updated { managed: false })
    }

    pub(super) fn set_strict(
        &mut self,
        id: &PrincipalId,
        on: bool,
        device: &PublicKey,
    ) -> Result<Answer, Refusal> {
        self.member(id, device)?;
        let row = self.accounts.get_mut(id).ok_or(Refusal::NoAccount)?;
        row.strict = on;
        Ok(Answer::Strict(self.copy(id)?.strict))
    }
}
