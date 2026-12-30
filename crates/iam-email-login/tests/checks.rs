// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

mod common;

use common::{email, key, store, T0};
use iam_email_login::{agree, ahead, is_test_address};
use id_core::{clock::MAX_AHEAD_SECS, log::DOMAIN, Signed};

#[test]
fn both_address_imports_accept_only_the_reserved_domains() {
    for (address, expected) in [
        ("a@example.com", true),
        ("a@one.two.test", true),
        ("a@sub.example.com", false),
        ("a@one.test.org", false),
        ("a@example.org", false),
    ] {
        let address = email(address);
        assert_eq!(is_test_address(&address), expected);
        assert_eq!(iam_email_login::mock::is_test_address(&address), expected);
    }
}

#[test]
fn agreement_compares_payloads_only_over_the_common_prefix() {
    let keys = store();
    let first = key(&keys, "first");
    let second = key(&keys, "second");
    let sign = |byte, signer: &id_keys::StoredKey| {
        Signed::seal(DOMAIN, vec![byte], signer).expect("signed entry")
    };
    let a = [sign(1, &first), sign(2, &first)];
    let b = [sign(1, &second), sign(3, &second)];
    assert!(agree(&[], &a));
    assert!(agree(&a, &a));
    assert!(agree(&a[..1], &b));
    assert!(agree(&a, &b[..1]));
    assert!(!agree(&a, &b));
}

#[test]
fn a_date_may_reach_the_skew_limit_or_the_previous_date() {
    let limit = T0 + MAX_AHEAD_SECS;
    assert!(!ahead(limit, 0, T0));
    assert!(ahead(limit + 1, 0, T0));
    assert!(!ahead(limit + 1, limit + 1, T0));
    assert!(ahead(limit + 2, limit + 1, T0));
}
