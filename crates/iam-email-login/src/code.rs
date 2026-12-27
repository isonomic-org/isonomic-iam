// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one-time code and its limits.

use crate::LoginError;
use id_core::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;

/// How many digits a code has.
pub const CODE_DIGITS: usize = 6;
/// How long a code is good for, in seconds.
pub const CODE_SECS: u64 = 600;
/// How long to wait before asking for another code, in seconds.
pub const RESEND_SECS: u64 = 30;
/// How many wrong codes one request for a code takes before it is dead.
pub const CODE_TRIES: u8 = 5;
/// The most codes sent to one address in an hour.
pub const CODES_PER_HOUR: usize = 5;
/// The most codes sent to one address in a day.
pub const CODES_PER_DAY: usize = 10;
/// The most computers let into one account in a day on the code alone.
pub const ADMISSIONS_PER_DAY: usize = 3;
/// How far a request's time may be from the email login's clock, in
/// seconds, either way: [`id_core::clock::MAX_AHEAD_SECS`].
pub const CLOCK_SKEW_SECS: u64 = id_core::clock::MAX_AHEAD_SECS;
/// How long an approval from another computer is good for, in seconds.
pub const APPROVAL_SECS: u64 = 600;

/// A one-time code as the person typed it: six digits. Spaces and hyphens
/// between them are dropped, so a code pasted as `123 456` or `123-456`
/// reads the same.
///
/// It is never printed: its `Debug` form shows no digit.
#[derive(Clone, PartialEq, Eq)]
pub struct Code(String);

impl Code {
    /// Reads a code.
    pub fn parse(text: &str) -> Result<Self, LoginError> {
        let digits: String = text
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if digits.len() != CODE_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(LoginError::BadCode);
        }
        Ok(Code(digits))
    }

    /// The six digits.
    pub fn digits(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Code(******)")
    }
}

/// The code as it is sent, not yet known to be six digits. Its `Debug` form
/// shows nothing of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TypedCode(String);

impl TypedCode {
    /// What was sent.
    pub fn text(&self) -> &str {
        &self.0
    }
}

impl From<Code> for TypedCode {
    fn from(code: Code) -> Self {
        TypedCode(code.0)
    }
}

impl fmt::Debug for TypedCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedCode(******)")
    }
}

/// A code is on its way: what the sign-in step needs to show the code
/// field, the time left and when "Send again" opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge {
    /// Names this request for a code in the steps that follow.
    pub id: crate::ChallengeId,
    /// The code is good until this time on this computer's clock.
    pub expires_at: Timestamp,
    /// Another code can be asked for from this time.
    pub resend_at: Timestamp,
}

impl Challenge {
    /// True when the code is too old to be typed in.
    pub fn expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    /// True when another code can be asked for.
    pub fn can_resend(&self, now: Timestamp) -> bool {
        now >= self.resend_at
    }

    /// Seconds until another code can be asked for; zero when it can.
    pub fn resend_in(&self, now: Timestamp) -> u64 {
        self.resend_at.saturating_sub(now)
    }
}
