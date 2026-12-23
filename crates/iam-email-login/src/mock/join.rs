// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Letting a new computer in.

use super::{refuse, Mail, MailKind, MockService, RESERVE};
use crate::client::CHECKS;
use crate::{
    AdmissionRecord, Answer, Approval, ChallengeId, Refusal, ADMISSIONS_PER_DAY, APPROVAL_SECS,
    CLOCK_SKEW_SECS, MAX_BYTES,
};
use iam_account::managed::{admission_next, admit_entry, Handover, Joining};
use iam_account::AccountError;
use id_core::log::{Log, State};
use id_core::{to_cbor, Digest, PrincipalId, PublicKey, Signed, Signer};
use id_eth::owner_address;

/// More than an admission's entry takes besides its commitments, with its
/// signature and its admission record.
const ENTRY_BYTES: usize = 2048;

impl MockService {
    /// Whether the account can still be sent whole after one more
    /// admission.
    fn has_room(&self, id: &PrincipalId, log: &Log) -> Result<bool, Refusal> {
        let copy = to_cbor(&self.copy(id)?).map_err(|_| Refusal::TooLarge)?;
        let next = to_cbor(&log.state().next).map_err(|_| Refusal::TooLarge)?;
        Ok(copy.len() + next.len() + ENTRY_BYTES + RESERVE <= MAX_BYTES)
    }

    /// True when `approval` is a fresh approval of `device` for `account`,
    /// signed by a computer in the account.
    fn approved(&self, approval: &Signed, account: &State, device: &PublicKey) -> bool {
        let Ok(said) = Approval::open(approval) else {
            return false;
        };
        said.account == account.id
            && said.device == *device
            && account.keys.contains_key(approval.signer())
            && said.at <= self.now + CLOCK_SKEW_SECS
            && self.now <= said.at + APPROVAL_SECS
    }

    pub(super) fn join(
        &mut self,
        challenge: ChallengeId,
        head: Digest,
        rotation: Digest,
        approval: Option<Signed>,
        device: PublicKey,
    ) -> Result<Answer, Refusal> {
        let email = self.checked(challenge, &device)?.email.clone();
        let id = self.emails.get(&email).ok_or(Refusal::NoAccount)?.clone();
        let row = self.accounts.get(&id).ok_or(Refusal::NoAccount)?;
        let mut log = Log::open(row.log.clone(), CHECKS).map_err(|_| Refusal::BadLog)?;
        if log.state().head != head {
            return refuse(Refusal::NotAContinuation);
        }
        let approved = match &approval {
            Some(approval) if self.approved(approval, log.state(), &device) => true,
            Some(_) => return refuse(Refusal::BadApproval),
            None => false,
        };
        let today = row.let_in.iter().filter(|t| self.now - **t < 86_400);
        // Once a wallet owns the account the code alone is not enough.
        let strict = row.strict || owner_address(log.state()).is_some();
        if strict && !approved {
            return refuse(Refusal::NeedsApproval);
        }
        if !approved && today.count() >= ADMISSIONS_PER_DAY {
            return refuse(Refusal::TooManyComputers);
        }
        if log.state().keys.contains_key(&device) {
            return refuse(Refusal::AlreadyIn);
        }
        // The managed key signs only what can be sent to everyone after.
        if !self.has_room(&id, &log)? {
            return refuse(Refusal::TooLarge);
        }
        let then = self.new_key();
        let row = self.accounts.get_mut(&id).ok_or(Refusal::NoAccount)?;
        let keys = Handover {
            now: row.managed.public_key().fingerprint(),
            then: then.public_key().fingerprint(),
        };
        let next = admission_next(log.state(), keys, rotation);
        let at = self.now.max(log.state().at);
        let joining = Joining {
            key: device.clone(),
            rotation,
        };
        let entered = admit_entry(&mut log, joining, keys, next, at, &row.managed, CHECKS);
        if let Err(why) = entered.map(|_| ()) {
            let _ = then.destroy();
            return refuse(match why {
                // The device key was in the account once, or the rotation
                // key is taken.
                AccountError::BadEntry => Refusal::NewKeysNeeded,
                _ => Refusal::BadLog,
            });
        }
        // The managed key signed once: it is destroyed and the next one,
        // which the entry commits, takes its place.
        let used = std::mem::replace(&mut row.managed, then);
        let _ = used.destroy();
        row.log = log.entries().to_vec();
        if !approved {
            row.admissions.push(AdmissionRecord {
                device,
                seq: log.state().seq,
                at,
            });
            row.let_in.push(self.now);
        }
        let entry = row.log.last().cloned().ok_or(Refusal::BadLog)?;
        self.outbox.push(Mail {
            to: row.email.clone(),
            kind: MailKind::NewComputer,
            at: self.now,
        });
        self.forget(|other, _| *other != challenge);
        Ok(Answer::Admitted {
            entry,
            managed: keys.then,
        })
    }
}
