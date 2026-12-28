// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What opens a backup (`docs/backup.md`).
//!
//! Each backup key is sealed to every party that may open it, in a signed
//! list kept beside the snapshots ([`wraps`]): each computer of the
//! account, and a root that an established computer recorded. A root
//! ([`Root`]) is what a backup's three values come from; the owner
//! wallet's signature of one fixed message brings one ([`wallet`]), so a
//! new computer opens the backups when no computer is left. Nothing else
//! opens them, and no service holds more than sealed bytes.

pub mod hpke;
mod root;
pub mod wallet;
pub mod wraps;

pub use root::{BackupAuthKey, Root};
