// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a test sees and sets, and the way in for a computer's requests.

use super::{account_name, Mail, MailKind, MockService};
use crate::{
    Answer, Code, Refusal, Reply, Service, Unreachable, CLOCK_SKEW_SECS, CODE_SECS, RESEND_SECS,
};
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

    /// Sets the clock to `now`. When that is back in time, what was
    /// written down for later than now counts from now: a clock that was
    /// wrong once does not shut anybody out after it is put right.
    pub fn set_now(&mut self, now: Timestamp) {
        if now < self.now {
            let sent = self.sent.values_mut();
            let let_in = self.accounts.values_mut().map(|row| &mut row.let_in);
            for time in sent.chain(let_in).flatten() {
                *time = now.min(*time);
            }
            for until in self.seen.values_mut() {
                *until = (now + 2 * CLOCK_SKEW_SECS).min(*until);
            }
            for open in self.pending.values_mut() {
                open.expires_at = (now + CODE_SECS).min(open.expires_at);
                open.resend_at = (now + RESEND_SECS).min(open.resend_at);
            }
        }
        self.now = now;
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
        let to = account_name(email);
        let mut mail = self.outbox.iter().rev().filter(|m| m.to == to);
        mail.find_map(|m| match &m.kind {
            MailKind::Code(code) => Some(code.clone()),
            MailKind::NewComputer => None,
        })
    }

    /// The account `email` signs in to.
    pub fn account_of(&self, email: &Email) -> Option<&PrincipalId> {
        self.emails.get(&account_name(email))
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
            .or_else(|_| Reply::encode(Answer::Refused(Refusal::TooLarge)))
            .map_err(|_| Unreachable)
    }
}
