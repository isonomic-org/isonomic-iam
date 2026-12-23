// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a test sees and sets, and the way in for a computer's requests.

use super::{Mail, MailKind, MockService};
use crate::{Answer, Code, Refusal, Reply, Service, Unreachable};
use iam_account::Email;
use id_core::{PrincipalId, Signed, Timestamp};
use id_keys::KeyStore;

impl MockService {
    /// The clock.
    pub fn now(&self) -> Timestamp {
        self.now
    }

    /// Moves the clock forward.
    pub fn advance(&mut self, secs: u64) {
        self.now += secs;
    }

    /// Sets the clock to `now`. It never goes back.
    pub fn set_now(&mut self, now: Timestamp) {
        self.now = self.now.max(now);
    }

    /// From now on, sends codes only to addresses that can be nobody's
    /// ([`super::is_test_address`]).
    pub fn take_test_addresses_only(&mut self) {
        self.test_addresses_only = true;
    }

    /// Makes the mock unreachable, or reachable again.
    pub fn set_offline(&mut self, offline: bool) {
        self.offline = offline;
    }

    /// Every piece of mail so far, oldest first.
    pub fn outbox(&self) -> &[Mail] {
        &self.outbox
    }

    /// Takes the mail out of the outbox, oldest first.
    pub fn take_mail(&mut self) -> Vec<Mail> {
        std::mem::take(&mut self.outbox)
    }

    /// The newest code mailed to `email`, as the person would read it.
    pub fn last_code(&self, email: &Email) -> Option<Code> {
        let mut mail = self.outbox.iter().rev().filter(|m| m.to == email.as_str());
        mail.find_map(|m| match &m.kind {
            MailKind::Code(code) => Some(code.clone()),
            MailKind::NewComputer => None,
        })
    }

    /// The account `email` signs in to.
    pub fn account_of(&self, email: &Email) -> Option<&PrincipalId> {
        self.emails.get(email.as_str())
    }

    /// The key log held for an account.
    pub fn log_of(&self, id: &PrincipalId) -> Option<&[Signed]> {
        self.accounts.get(id).map(|row| row.log.as_slice())
    }

    /// How many managed keys the mock holds right now: one for each
    /// account and one for each first sign-in under way. A used key is
    /// destroyed, so this does not grow with admissions.
    pub fn managed_keys(&self) -> usize {
        self.store.handles().len()
    }
}

impl Service for MockService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        if self.offline {
            return Err(Unreachable);
        }
        let answer = self.handle(request).unwrap_or_else(Answer::Refused);
        Reply::encode(answer)
            .or_else(|_| Reply::encode(Answer::Refused(Refusal::BadRequest)))
            .map_err(|_| Unreachable)
    }
}
