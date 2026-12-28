// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a backup service and a computer sign and hash for a backup: the
//! domains, each framed like everything else ([`crate::frame`]) so that a
//! signature or digest for one of them is valid for nothing else, and the
//! signed [`Request`]. See `docs/backup.md`.

mod request;
pub use request::{body_digest, Request, MAX_OP_LEN, VERSION};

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
/// A root's sealing key in that list, which the computer that records it
/// signs.
pub const WRAPS_ROOT: &str = "backup-wraps-root";

/// Every domain here.
pub const ALL: [&str; 8] = [
    OP, OP_BODY, ROOT, LEAF_NAME, LEAF, POINTER, WRAPS, WRAPS_ROOT,
];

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
