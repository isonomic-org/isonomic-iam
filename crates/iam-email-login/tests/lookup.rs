// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Address lookup through the sign-in client, including saved service state.
//! These vectors describe the current spelling rules, without adding a
//! normalization step or changing what the person typed.

mod common;

use common::*;
use iam_email_login::mock::MockService;
use iam_email_login::{LoginError, Refusal, Verified, RESEND_SECS};

fn service() -> MockService {
    let mut mock = MockService::new(T0);
    mock.take_test_addresses_only();
    mock
}

fn reopen(bytes: &[u8]) -> MockService {
    let mut mock = MockService::restore(bytes, T0).expect("restore at the same time");
    mock.take_test_addresses_only();
    mock
}

#[test]
fn typed_address_and_lookup_spelling_are_distinct() {
    for (input, display, lookup) in [
        (" Ana@Home.TEST ", "Ana@home.test", "ana@home.test"),
        ("İ@home.test", "İ@home.test", "i\u{307}@home.test"),
    ] {
        let mut mock = service();
        let address = email(input);
        let device = key(&store(), "device");
        client(&device)
            .begin(&mut mock, &address, T0)
            .expect("begin");
        assert_eq!(address.as_str(), display);
        assert_eq!(mock.outbox()[0].to, lookup);
        assert!(mock.last_code(&email(lookup)).is_some());
    }
}

// U+0130 expands from two bytes to three. Every input here parses before
// lookup. A refused expansion must leave neither an account nor mail.
fn check_limit(input: &str, expected: &str, fits: bool) {
    let address = email(input);
    let mut mock = service();
    let device = key(&store(), "device");
    let result = client(&device).begin(&mut mock, &address, T0);
    if fits {
        result.expect("last spelling that fits");
        assert_eq!(mock.outbox().len(), 1);
        assert_eq!(mock.outbox()[0].to, expected);
    } else {
        assert_eq!(result.err(), Some(LoginError::Refused(Refusal::BadEmail)));
        assert!(mock.outbox().is_empty());
        assert!(mock.account_of(&address).is_none());
        assert_eq!(mock.managed_keys(), 0);
    }
}

#[test]
fn expanded_local_part_must_fit_at_either_end() {
    for n in [61, 62] {
        let a = "a".repeat(n);
        check_limit(
            &format!("İ{a}@example.test"),
            &format!("i\u{307}{a}@example.test"),
            n == 61,
        );
        check_limit(
            &format!("{a}İ@home.test"),
            &format!("{a}i\u{307}@home.test"),
            n == 61,
        );
    }
}

#[test]
fn expanded_address_must_fit_as_a_whole() {
    for n in [62, 63] {
        let a = "a".repeat(60);
        let domain = format!("{a}.{a}.{a}.{}.test", "a".repeat(n));
        check_limit(
            &format!("İ@{domain}"),
            &format!("i\u{307}@{domain}"),
            n == 62,
        );
    }
}

#[test]
fn restart_preserves_case_aliases_and_distinct_combining_spellings() {
    let mut mock = service();
    let cases = [
        (" Ana@Home.TEST ", "aNA@home.test"),
        ("İ@home.test", "i\u{307}@home.test"),
        ("É@home.test", "é@home.test"),
        ("E\u{301}@home.test", "e\u{301}@home.test"),
    ];
    let mut ids = Vec::new();
    for (input, alias) in cases {
        let first = first_sign_in(&mut mock, input);
        assert_eq!(mock.account_of(&email(alias)), Some(&first.local));
        assert!(!ids.contains(&first.local));
        ids.push(first.local);
    }

    let mut restored = reopen(&mock.save().expect("save accounts"));
    for ((_, alias), id) in cases.into_iter().zip(ids) {
        let device = key(&store(), "returning");
        let (_, found) = sign_in(&mut restored, &device, &email(alias));
        assert_eq!(account(found).log.id(), &id);
    }
}

#[test]
fn pending_code_and_resend_wait_survive_restart_for_the_same_device() {
    let mut mock = service();
    let device = key(&store(), "device");
    let c = client(&device);
    let address = email("Ana@home.test");
    let challenge = c.begin(&mut mock, &address, T0).expect("begin");
    let code = mock.last_code(&address).expect("original code");
    let saved = mock.save().expect("save challenge");

    // Verifying the code consumes it. Check the wait on a separate restore.
    let found = c
        .verify(&mut reopen(&saved), &challenge, &code, T0)
        .expect("verify after restore");
    assert!(matches!(found, Verified::NoAccount));
    let mut waiting = reopen(&saved);
    let alias = email("aNA@HOME.TEST");
    let result = c.begin(&mut waiting, &alias, T0);
    assert_eq!(
        result.err(),
        Some(LoginError::Refused(Refusal::TooSoon(RESEND_SECS)))
    );
    assert!(waiting.outbox().is_empty());
    waiting.advance(RESEND_SECS);
    c.begin(&mut waiting, &alias, T0 + RESEND_SECS)
        .expect("resend when due");
    assert_eq!(waiting.outbox().len(), 1);
}
