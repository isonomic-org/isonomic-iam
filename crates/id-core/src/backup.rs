// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The domains of what a backup service and a computer sign and hash for a
//! backup. Each is framed like everything else ([`crate::frame`]), so a
//! signature or digest for one of them is valid for nothing else.
//!
//! The names are the backup design's. What is signed under each, and its
//! encoding, is the backup service's to fix; this crate names them so that
//! no other purpose takes them. See `docs/backup.md`.

/// A computer's signed request to the backup service.
pub const OP: &str = "backup-op";
/// The digest of a request's arguments and payload, which the signed
/// request carries.
pub const OP_BODY: &str = "backup-op-body";
/// The service's signed statement of the root of its tree of backups.
pub const ROOT: &str = "backup-root";
/// The name a person's backup is found by, from the secret that finds it.
pub const LEAF_NAME: &str = "backup-leaf-name";
/// A leaf of that tree.
pub const LEAF: &str = "backup-leaf";
/// The name of the pointer to a backup, from what opens it.
pub const POINTER: &str = "backup-pointer";
/// The list of the backup's key wraps, which a computer signs.
pub const WRAPS: &str = "backup-wraps";

/// Every domain here.
pub const ALL: [&str; 7] = [OP, OP_BODY, ROOT, LEAF_NAME, LEAF, POINTER, WRAPS];

#[test]
fn each_domain_is_its_own() {
    let others = [
        crate::log::DOMAIN,
        crate::transfer::DOMAIN,
        "key",
        "grant",
        "row",
        "checkpoint",
    ];
    for (i, d) in ALL.iter().enumerate() {
        assert!(
            d.starts_with("backup-") && !d.as_bytes().contains(&0),
            "{d}"
        );
        assert!(!ALL[i + 1..].contains(d) && !others.contains(d), "{d}");
    }
}
