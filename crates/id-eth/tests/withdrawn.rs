// Copyright 2027 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Negative input only. These three signed envelopes come from the public
//! wallet draft at 62613498006a58f34a84f4fbe55ac912be208636. The first two
//! establish ownership. The third must never admit another computer in v1.

#[path = "support/hex.rs"]
mod hex;

use id_core::log::{Directory, Log, LogError, DOMAIN};
use id_core::Signed;
use id_eth::{owner_address, EthBinding};

#[test]
fn the_signed_wallet_draft_is_malformed_and_never_changes_the_directory() {
    let entries: Vec<_> = include_str!("fixtures/withdrawn-wallet.txt")
        .lines()
        .map(|line| Signed::from_bytes(&hex::bytes(line)).expect("signed envelope"))
        .collect();
    assert_eq!(entries.len(), 3);
    let genesis = hex::fixed("b8b0d7522dabb7bc32723dd1e823d6a5bbd43a25eb57c59116c85cf6ff9087e5");
    assert_eq!(entries[0].id(DOMAIN).as_bytes(), &genesis);
    let prefix = &entries[..2];
    let log = Log::open(prefix.to_vec(), &[&EthBinding]).expect("valid owner binding");
    assert!(owner_address(log.state()).is_some());
    assert_eq!(log.state().keys.len(), 1);

    // A valid envelope signature does not make its payload a v1 entry.
    entries[2].verify(DOMAIN).expect("valid draft signature");
    assert_eq!(
        Log::open(entries.clone(), &[&EthBinding]).err(),
        Some(LogError::Malformed(2))
    );

    let mut directory = Directory::default();
    for known in [false, true] {
        if known {
            assert_eq!(directory.accept(prefix, &[&EthBinding]), Ok(log.state()));
        }
        let version = directory.version();
        assert_eq!(
            directory.accept(&entries, &[&EthBinding]),
            Err(LogError::Malformed(2))
        );
        assert_eq!(directory.version(), version);
        assert_eq!(directory.state(log.id()), known.then_some(log.state()));
    }
}
