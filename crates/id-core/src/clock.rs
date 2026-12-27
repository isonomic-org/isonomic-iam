// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! How far ahead of a reader's clock a signed date may be.
//!
//! A key log entry, a request or a checkpoint carries the date its signer
//! states. A reader refuses one dated further ahead of its own clock than
//! two clocks may differ, unless the date it follows is as far ahead
//! already. Otherwise one entry dated years ahead would stop every later
//! entry, which may not go back in time, until then.

use crate::Timestamp;

/// How far two clocks may differ, in seconds, either way.
pub const MAX_AHEAD_SECS: u64 = 300;

/// Whether `date` is further ahead than the reader's clock `now` allows,
/// and than `before`, the date of what it follows (0 for nothing).
pub fn ahead(date: Timestamp, before: Timestamp, now: Timestamp) -> bool {
    date > before.max(now.saturating_add(MAX_AHEAD_SECS))
}

#[test]
fn a_date_may_be_ahead_by_the_skew_or_as_far_as_before() {
    assert!(!ahead(1_300, 0, 1_000));
    assert!(ahead(1_301, 0, 1_000));
    assert!(!ahead(5_000, 5_000, 1_000));
    assert!(ahead(5_001, 5_000, 1_000));
    assert!(!ahead(u64::MAX, 0, u64::MAX));
}
