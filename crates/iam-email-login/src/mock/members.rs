// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a computer in an account asks for.

use super::mark::Mark;
use super::{fits, refuse, MockService, Row, RESERVE};
use crate::client::{agree, ahead, CHECKS};
use crate::{AccountCopy, Answer, Refusal, MAX_BYTES};
use iam_account::managed::has_managed;
use id_core::log::{replay, Role, State};
use id_core::{PrincipalId, PublicKey, Signed, Signer};
use id_eth::owner_address;

/// The entries `log` has after its first `held`, each with the state after
/// it and whether the recovery kit signed it. `log` verifies as a whole.
fn added(log: &[Signed], held: usize) -> Result<Vec<(State, bool)>, Refusal> {
    let at = |len: usize| replay(&log[..len], CHECKS).map_err(|_| Refusal::BadLog);
    let mut next = at(held)?.next;
    let mut out = Vec::new();
    for (i, entry) in log.iter().enumerate().skip(held) {
        let signer = entry.signer().fingerprint();
        let kit = next
            .iter()
            .any(|c| c.key == signer && c.role == Role::Recovery);
        let after = at(i + 1)?;
        next.clone_from(&after.next);
        out.push((after, kit));
    }
    Ok(out)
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
        let Some(row) = self.accounts.get(&state.id) else {
            return self.update_wallet_email(log, device);
        };
        // Sent again, by a computer that did not get the answer. It may have
        // signed itself out with this very log.
        let agree = agree(&row.log, &log);
        if agree && log.len() == row.log.len() {
            return Ok(Answer::Updated { managed: true });
        }
        if log.len() < row.log.len() || !agree {
            return refuse(Refusal::NotAContinuation);
        }
        // A computer that signed out is in the old log only, one that the
        // recovery kit brought in is in the new one only.
        if !state.keys.contains_key(device) {
            self.member(&state.id, device)?;
        }
        let old = replay(&row.log, CHECKS).map_err(|_| Refusal::BadLog)?;
        if ahead(state.at, old.at, self.now) {
            return refuse(Refusal::Clock);
        }
        if has_managed(&state, &row.managed.public_key().fingerprint()) {
            let copy = AccountCopy {
                log: log.clone(),
                ..self.copy(&state.id)?
            };
            // The last part of the room is for taking computers out, and
            // the very last for the kit.
            let added = added(&log, row.log.len())?;
            let mut keys = &old.keys;
            let only_takes_out = added.iter().all(|(state, _)| {
                let fewer = state.keys.len() < keys.len()
                    && state.keys.keys().all(|key| keys.contains_key(key));
                keys = &state.keys;
                fewer
            });
            let room = if added.iter().any(|(_, kit)| *kit) {
                MAX_BYTES
            } else if only_takes_out {
                MAX_BYTES - RESERVE / 2
            } else {
                MAX_BYTES - RESERVE
            };
            let owned = added.iter().any(|(s, _)| owner_address(s).is_some());
            if !fits(copy, room) {
                return refuse(Refusal::TooLarge);
            }
            let row = self.accounts.get_mut(&state.id).ok_or(Refusal::NoAccount)?;
            row.log = log;
            // The code alone does not count again when the wallet stops
            // owning the account, until somebody asks for that.
            row.strict |= owned;
            return Ok(Answer::Updated { managed: true });
        }
        // The log no longer commits the managed key. Only the kit may take
        // it out, or agree to it after a computer did: then forget the
        // account, its address and the key.
        let key = row.managed.public_key().fingerprint();
        let added = added(&log, row.log.len())?;
        let by_kit = |(state, kit): &(State, bool)| *kit && !has_managed(state, &key);
        if !added.iter().any(by_kit) {
            return refuse(Refusal::BadLog);
        }
        self.left.insert(state.id.clone(), Mark::of(&log, &state));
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
        let (_, state) = self.member(id, device)?;
        let row = self.accounts.get_mut(id).ok_or(Refusal::NoAccount)?;
        // While a wallet owns the account it is on, and not turned off.
        if on || owner_address(&state).is_none() {
            row.strict = on;
        }
        Ok(Answer::Strict(self.copy(id)?.strict))
    }
}
