// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The joins of an account, each shown once; the notice's encoding and its
//! refusals.

mod notice_support;

use iam_account::notice::{self, joins, verify_notice, Join, JoinId, Notice, NoticeError, Shown};
use iam_account::JoinWay;
use id_core::log::Role;
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signer};
use notice_support::{email_account, tell, RawNotice};

#[test]
fn a_key_that_left_and_came_back_joined_twice() {
    let mut w = email_account();
    let d2 = w.key("d2");
    let r2 = w.join_by_email(&d2, 120);
    let first_time = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    w.sign_out(&d2, &r2, 130);
    w.join_by_approval(&d2, 140);

    let all = joins(&w.log);
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|j| j.computer == d2.public_key()));
    assert_eq!((all[0].seq, all[1].seq), (2, 4));
    assert_ne!(all[0].id(), all[1].id());

    // A notice made now is of the latest join.
    let again = Notice::of(&w.log, &d2.public_key(), JoinWay::Approval).expect("notice");
    assert_eq!((again.seq, again.entry), (4, w.entry(4)));
    assert_eq!(again.join_id(), all[1].id());
    let second_time = again.sign(&d2).expect("sign");
    assert_ne!(second_time.id(), first_time.id());

    // Both still verify; the computer is in the account again.
    let told = verify_notice(&w.log, &first_time).expect("first join");
    assert_eq!(told.join, all[0]);
    assert!(told.still_in);
    let told = verify_notice(&w.log, &second_time).expect("second join");
    assert_eq!(told.join, all[1]);

    // Each is news once.
    let mut shown = Shown::new();
    assert_eq!(shown.news(&w.log, &w.first.public_key()), all);
}

#[test]
fn a_join_told_twice_and_then_read_in_the_log_is_shown_once() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let own = w.first.public_key();
    let by_itself = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let by_other = tell(&w.log, &d2, JoinWay::Approval, &w.first);

    let mut shown = Shown::new();
    assert!(shown.is_empty());
    let told = verify_notice(&w.log, &by_itself).expect("verifies");
    assert!(shown.show(&told.join, &own), "shown the first time");
    let told = verify_notice(&w.log, &by_other).expect("verifies");
    assert!(
        !shown.show(&told.join, &own),
        "not again for another notice"
    );
    assert!(
        shown.news(&w.log, &own).is_empty(),
        "nor once read in the log"
    );
    assert_eq!(shown.len(), 1);
    assert!(shown.has(&told.join.id()));
}

#[test]
fn a_join_read_in_the_log_first_is_not_shown_again_by_a_notice() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let own = w.first.public_key();

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &own);
    assert_eq!(news, joins(&w.log));
    assert!(shown.news(&w.log, &own).is_empty());
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let told = verify_notice(&w.log, &signed).expect("verifies");
    assert!(!shown.show(&told.join, &own));
    assert_eq!(shown.len(), 1);
}

#[test]
fn a_computer_is_never_shown_its_own_join() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let own = d2.public_key();

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &own);
    assert_eq!(news.len(), 1);
    assert_eq!(news[0].computer, d3.public_key());
    let own_join = joins(&w.log)[0].clone();
    assert_eq!(own_join.computer, own);
    assert!(shown.has(&own_join.id()), "remembered all the same");
    assert_eq!(shown.len(), 2);

    // Its own notice, signed by itself, is not shown either.
    let mut fresh = Shown::new();
    let told =
        verify_notice(&w.log, &tell(&w.log, &d2, JoinWay::EmailCode, &d2)).expect("verifies");
    assert!(!fresh.show(&told.join, &own));
    assert!(fresh.has(&told.join.id()));
    assert!(!fresh.show(&told.join, &own));
}

#[test]
fn a_computer_caught_up_is_shown_only_later_joins() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    let own = d2.public_key();

    // d2 has just joined: what came before is not news to it.
    let mut shown = Shown::caught_up(&w.log);
    assert_eq!(shown.len(), 1);
    assert!(shown.news(&w.log, &own).is_empty());

    w.join_by_email(&d3, 130);
    let news = shown.news(&w.log, &own);
    assert_eq!(news.len(), 1);
    assert_eq!(news[0].computer, d3.public_key());
    assert!(shown.news(&w.log, &own).is_empty());

    assert!(Shown::caught_up(&email_account().log).is_empty());
}

#[test]
fn news_comes_oldest_first() {
    let mut w = email_account();
    let (d2, d3, d4) = (w.key("d2"), w.key("d3"), w.key("d4"));
    w.join_by_email(&d2, 120);
    w.join_by_kit(&d3, 130);
    w.join_by_approval(&d4, 140);

    let mut shown = Shown::new();
    let news = shown.news(&w.log, &w.first.public_key());
    let seqs: Vec<u64> = news.iter().map(|j| j.seq).collect();
    assert_eq!(seqs, vec![2, 3, 4]);
    let ats: Vec<u64> = news.iter().map(|j| j.at).collect();
    assert_eq!(ats, vec![120, 130, 140]);
    let who: Vec<PublicKey> = news.iter().map(|j| j.computer.clone()).collect();
    assert_eq!(who, vec![d2.public_key(), d3.public_key(), d4.public_key()]);
    let roles: Vec<Role> = news.iter().map(|j| j.signed_by).collect();
    assert_eq!(roles, vec![Role::Device, Role::Recovery, Role::Device]);
    assert_eq!(news, joins(&w.log));
}

#[test]
fn what_was_shown_is_kept_across_restarts() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let own = w.first.public_key();

    let mut shown = Shown::new();
    shown.news(&w.log, &own);
    let stored: Vec<JoinId> = shown.ids().collect();
    assert_eq!(stored.len(), 2);
    let restored: Shown = stored.into_iter().collect();
    assert_eq!(restored, shown);
    assert_eq!(restored.len(), 2);
    assert!(!restored.is_empty());
    for join in joins(&w.log) {
        assert!(restored.has(&join.id()));
    }
    let mut restored = restored;
    assert!(restored.news(&w.log, &own).is_empty());

    let unknown = JoinId {
        entry: Digest::from_bytes([1; 32]),
        key: Digest::from_bytes([2; 32]),
    };
    assert!(!restored.has(&unknown));
    assert_eq!(Shown::new(), Vec::<JoinId>::new().into_iter().collect());
}

#[test]
fn the_notice_payload_encoding_is_stable() {
    let notice = Notice {
        version: notice::VERSION,
        account: PrincipalId::from_genesis(&Digest::from_bytes([0x11; 32])),
        seq: 5,
        entry: Digest::from_bytes([0x22; 32]),
        computer: PublicKey::new(KeyAlg::Ed25519, vec![0x33; 32]).expect("key"),
        way: JoinWay::Approval,
    };
    let bytes = to_cbor(&notice).expect("encode");
    assert_eq!(id_core::hex(&bytes), PINNED);
    assert_eq!(
        id_core::from_cbor::<Notice>(&bytes).expect("decode"),
        notice
    );
    assert_eq!(to_cbor(&RawNotice::of(&notice)).expect("encode"), bytes);
    assert_eq!(notice::DOMAIN, "sign-in-notice");
    assert_eq!(notice::VERSION, 1);
}

/// A map of six fields: `v` 1; `acct` the 72-character ID; `seq` 5;
/// `entry` 32 bytes of 0x22; `key` with `a` "ed25519" and `k` 32 bytes of
/// 0x33; `way` 3 for an approval.
const PINNED: &str = concat!(
    "a6",
    "617601",
    "6461636374",
    "7848",
    "6469643a69736f3a",
    "3131313131313131313131313131313131313131313131313131313131313131",
    "3131313131313131313131313131313131313131313131313131313131313131",
    "63736571",
    "05",
    "65656e747279",
    "5820",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "636b6579",
    "a2",
    "6161",
    "6765643235353139",
    "616b",
    "5820",
    "3333333333333333333333333333333333333333333333333333333333333333",
    "63776179",
    "03",
);

#[test]
fn every_refusal_reads_differently() {
    let all = [
        NoticeError::Malformed,
        NoticeError::BadSignature,
        NoticeError::Signer("no key".into()),
        NoticeError::OtherAccount,
        NoticeError::AheadOfLog { have: 2, want: 3 },
        NoticeError::OtherEntry,
        NoticeError::NotAJoin,
        NoticeError::WrongWay,
        NoticeError::NotADevice,
    ];
    let texts: Vec<String> = all.iter().map(ToString::to_string).collect();
    for (i, text) in texts.iter().enumerate() {
        assert!(!text.is_empty());
        for other in &texts[i + 1..] {
            assert_ne!(text, other);
        }
    }
    assert!(texts[4].contains('2') && texts[4].contains('3'));
    assert!(texts[2].contains("no key"));

    // Each kind of refusal has a fixed code of its own.
    let codes: Vec<&str> = all.iter().map(NoticeError::code).collect();
    assert_eq!(
        codes,
        [
            "malformed_notice",
            "bad_signature",
            "signing_failed",
            "other_account",
            "ahead_of_log",
            "other_entry",
            "not_a_join",
            "wrong_way",
            "not_a_device",
        ]
    );
    assert_eq!(
        NoticeError::AheadOfLog { have: 0, want: 9 }.code(),
        "ahead_of_log"
    );
    assert_eq!(NoticeError::Signer(String::new()).code(), "signing_failed");
}

/// A join as a plain value, to check the fields the tests above rely on.
#[test]
fn a_join_is_named_by_its_entry_and_key() {
    let computer = PublicKey::new(KeyAlg::Ed25519, vec![9; 32]).expect("key");
    let join = Join {
        computer: computer.clone(),
        seq: 3,
        entry: Digest::from_bytes([4; 32]),
        at: 50,
        signed_by: Role::Device,
        by_wallet: false,
    };
    let other_time = Join {
        seq: 7,
        at: 90,
        ..join.clone()
    };
    assert_eq!(
        join.id(),
        other_time.id(),
        "seq and time are not part of it"
    );
    assert_eq!(join.id().key, computer.fingerprint());
}
