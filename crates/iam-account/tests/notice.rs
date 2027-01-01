// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The signed notice of a new computer, checked against the key log.

mod notice_support;

use iam_account::notice::{self, joins, verify_notice, JoinId, Notice, NoticeError, SignedNotice};
use iam_account::JoinWay;
use id_core::log::{self, Log, Role};
use id_core::{Digest, Signed, Signer};
use notice_support::{claim, email_account, tell, RawNotice};

#[test]
fn a_join_by_email_code_is_listed_with_its_entry() {
    let mut w = email_account();
    assert!(joins(&w.log).is_empty(), "the first computer is not a join");
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    let join = &all[0];
    assert_eq!(join.computer, d2.public_key());
    assert_eq!(join.seq, 2);
    assert_eq!(join.entry, w.entry(2));
    assert_eq!(join.at, 120);
    assert_eq!(
        join.signed_by,
        Role::Device,
        "the managed key is a device key"
    );
    assert!(join.fits(JoinWay::EmailCode));
    assert!(join.fits(JoinWay::Approval));
    assert!(!join.fits(JoinWay::RecoveryKit));
    assert_eq!(
        join.id(),
        JoinId {
            entry: w.entry(2),
            key: d2.public_key().fingerprint(),
        }
    );
    assert!(all.iter().all(|j| j.computer != w.first.public_key()));
}

#[test]
fn a_notice_from_either_computer_verifies_against_the_log() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);

    let own = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let told = verify_notice(&w.log, &own).expect("the new computer's notice");
    assert!(told.by_itself);
    assert_eq!(told.teller, d2.public_key());
    assert_eq!(told.way, JoinWay::EmailCode);
    assert!(told.still_in);
    assert_eq!(told.join, joins(&w.log)[0]);
    assert_eq!(own.signer(), &d2.public_key());

    let other = tell(&w.log, &d2, JoinWay::EmailCode, &w.first);
    let told = verify_notice(&w.log, &other).expect("the first computer's notice");
    assert!(!told.by_itself);
    assert_eq!(told.teller, w.first.public_key());
    assert!(told.still_in);

    // The same join by the same way: one ID, whoever signed it.
    assert_eq!(own.id(), other.id());
    assert_eq!(own.notice().join_id(), other.notice().join_id());
    assert_eq!(own.notice().join_id(), told.join.id());
    assert_ne!(own, other, "the signatures differ");
    // Another way is another notice of the same join.
    let approval = tell(&w.log, &d2, JoinWay::Approval, &d2);
    assert_ne!(approval.id(), own.id());
    assert_eq!(approval.notice().join_id(), own.notice().join_id());
}

#[test]
fn a_notice_round_trips_through_bytes_and_envelopes() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &w.first);

    let bytes = signed.to_bytes().expect("encode");
    let back = SignedNotice::from_bytes(&bytes).expect("decode");
    assert_eq!(back, signed);
    assert_eq!(back.id(), signed.id());
    assert_eq!(back.to_bytes().expect("encode"), bytes);
    assert_eq!(verify_notice(&w.log, &back), verify_notice(&w.log, &signed));

    let opened = SignedNotice::from_envelope(signed.envelope().clone()).expect("envelope");
    assert_eq!(opened, signed);
    assert_eq!(opened.id(), signed.envelope().id(notice::DOMAIN));

    // A payload written field by field reads as the same notice.
    let raw = RawNotice::of(signed.notice()).seal(&w.first);
    assert_eq!(raw.payload(), signed.envelope().payload());
    let read = SignedNotice::from_envelope(raw).expect("same fields");
    assert_eq!(read.notice(), signed.notice());
    assert_eq!(read.id(), signed.id());
}

#[test]
fn bytes_that_are_not_a_notice_are_malformed() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    let bytes = signed.to_bytes().expect("encode");

    let malformed = Err(NoticeError::Malformed);
    assert_eq!(SignedNotice::from_bytes(b"not a notice"), malformed);
    assert_eq!(SignedNotice::from_bytes(&[]), malformed);
    assert_eq!(
        SignedNotice::from_bytes(&bytes[..bytes.len() - 1]),
        malformed
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(SignedNotice::from_bytes(&longer), malformed);

    // An envelope whose payload is not a notice at all.
    let entry = w.log.entries()[2].clone();
    assert_eq!(SignedNotice::from_envelope(entry), malformed);

    // Another version, and ways this version does not know.
    let mut raw = RawNotice::of(signed.notice());
    raw.v = notice::VERSION + 1;
    assert_eq!(SignedNotice::from_envelope(raw.seal(&d2)), malformed);
    for way in [0, 4, 5, 9, 255] {
        let mut raw = RawNotice::of(signed.notice());
        raw.way = way;
        assert_eq!(
            SignedNotice::from_envelope(raw.seal(&d2)),
            malformed,
            "way {way}"
        );
    }
    // A key of the wrong length.
    let mut raw = RawNotice::of(signed.notice());
    raw.key.bytes.pop();
    assert_eq!(SignedNotice::from_envelope(raw.seal(&d2)), malformed);
}

#[test]
fn a_notice_with_a_bad_signature_or_about_another_account_is_refused() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);

    // The same payload signed under the log's domain reads as a notice
    // but does not verify as one.
    let payload = signed.envelope().payload().to_vec();
    let elsewhere = Signed::seal(log::DOMAIN, payload, &d2).expect("seal");
    let wrong = SignedNotice::from_envelope(elsewhere).expect("decodes");
    assert_eq!(
        verify_notice(&w.log, &wrong),
        Err(NoticeError::BadSignature)
    );

    // A notice from another account's log.
    let mut v = email_account();
    let e2 = v.key("e2");
    v.join_by_email(&e2, 120);
    let theirs = tell(&v.log, &e2, JoinWay::EmailCode, &e2);
    verify_notice(&v.log, &theirs).expect("fine for its own account");
    assert_eq!(
        verify_notice(&w.log, &theirs),
        Err(NoticeError::OtherAccount)
    );
}

#[test]
fn a_notice_ahead_of_the_log_held_waits_for_the_log() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let signed = tell(&w.log, &d3, JoinWay::EmailCode, &d3);
    assert_eq!(signed.notice().seq, 3);

    // This computer has read only up to entry 2.
    let entries = w.log.entries();
    let behind = Log::open(entries[..3].to_vec(), &[]).expect("open");
    assert_eq!(
        verify_notice(&behind, &signed),
        Err(NoticeError::AheadOfLog { have: 2, want: 3 })
    );
    let further_behind = Log::open(entries[..1].to_vec(), &[]).expect("open");
    assert_eq!(
        verify_notice(&further_behind, &signed),
        Err(NoticeError::AheadOfLog { have: 0, want: 3 })
    );
    // Once it reads the rest, the notice holds.
    let caught_up = Log::open(entries.to_vec(), &[]).expect("open");
    let told = verify_notice(&caught_up, &signed).expect("verifies");
    assert_eq!(told.join.seq, 3);
}

#[test]
fn a_notice_naming_another_entry_is_refused() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let d2_key = d2.public_key();

    // The right position, a digest the log does not hold there.
    let made_up = Digest::from_bytes([7; 32]);
    let signed = claim(&w.log, 2, made_up, &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    // The entry's digest, at another position.
    let signed = claim(&w.log, 3, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    let signed = claim(&w.log, 1, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::OtherEntry));
    // The right entry fits.
    let signed = claim(&w.log, 2, w.entry(2), &d2_key, JoinWay::EmailCode, &d2);
    verify_notice(&w.log, &signed).expect("the right entry");
}

#[test]
fn a_notice_about_an_entry_that_does_not_add_the_key_is_refused() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let way = JoinWay::EmailCode;

    // Entry 2 added d2, not d3.
    let signed = claim(&w.log, 2, w.entry(2), &d3.public_key(), way, &d3);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));
    // The first computer did not join: it made the account.
    let first = w.first.public_key();
    let signed = claim(&w.log, 0, w.entry(0), &first, way, &w.first);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));
    // Entry 1 adds no key at all.
    let signed = claim(&w.log, 1, w.entry(1), &first, way, &w.first);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotAJoin));

    // No notice can be made for a key that never joined.
    let stranger = w.key("stranger").public_key();
    assert_eq!(
        Notice::of(&w.log, &stranger, way),
        Err(NoticeError::NotAJoin)
    );
    assert_eq!(Notice::of(&w.log, &first, way), Err(NoticeError::NotAJoin));
}

#[test]
fn the_way_must_fit_the_key_that_signed_the_entry() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_kit(&d3, 130);
    let (d2_key, d3_key) = (d2.public_key(), d3.public_key());

    // A device-signed entry was not the recovery kit.
    let signed = claim(&w.log, 2, w.entry(2), &d2_key, JoinWay::RecoveryKit, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::WrongWay));
    assert_eq!(
        Notice::of(&w.log, &d2_key, JoinWay::RecoveryKit),
        Err(NoticeError::WrongWay)
    );
    // A recovery-signed entry was neither the email code nor an approval.
    for way in [JoinWay::EmailCode, JoinWay::Approval] {
        let signed = claim(&w.log, 3, w.entry(3), &d3_key, way, &d3);
        assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::WrongWay));
        assert_eq!(Notice::of(&w.log, &d3_key, way), Err(NoticeError::WrongWay));
    }
}

#[test]
fn only_a_device_key_the_account_had_then_can_tell() {
    let mut w = email_account();
    let (d2, d3) = (w.key("d2"), w.key("d3"));
    w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    let way = JoinWay::EmailCode;

    let stranger = w.key("stranger");
    let signed = tell(&w.log, &d2, way, &stranger);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // A rotation key signs log entries, not notices.
    let signed = tell(&w.log, &d2, way, &w.rot);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    let signed = tell(&w.log, &d2, way, &w.managed);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // d3 joined only after d2 did, so it cannot vouch for d2's join.
    let signed = tell(&w.log, &d2, way, &d3);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // But d2 can tell of d3.
    let signed = tell(&w.log, &d3, way, &d2);
    let told = verify_notice(&w.log, &signed).expect("d2 was in by then");
    assert!(!told.by_itself);
}

#[test]
fn a_join_by_the_recovery_kit_fits_only_the_kit() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_kit(&d2, 125);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].signed_by, Role::Recovery);
    assert_eq!((all[0].seq, all[0].at), (2, 125));
    assert!(all[0].fits(JoinWay::RecoveryKit));
    assert!(!all[0].fits(JoinWay::EmailCode));
    assert!(!all[0].fits(JoinWay::Approval));

    let signed = tell(&w.log, &d2, JoinWay::RecoveryKit, &w.first);
    let told = verify_notice(&w.log, &signed).expect("kit");
    assert_eq!(told.way, JoinWay::RecoveryKit);
    assert_eq!(told.join.signed_by, Role::Recovery);
    assert!(told.still_in);
}

#[test]
fn a_join_approved_by_a_computer_fits_approval_and_the_email_code() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_approval(&d2, 125);

    let all = joins(&w.log);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].signed_by, Role::Device);
    assert!(all[0].fits(JoinWay::Approval));
    assert!(
        all[0].fits(JoinWay::EmailCode),
        "the log cannot tell them apart"
    );
    assert!(!all[0].fits(JoinWay::RecoveryKit));

    for way in [JoinWay::Approval, JoinWay::EmailCode] {
        let signed = tell(&w.log, &d2, way, &d2);
        let told = verify_notice(&w.log, &signed).expect("approval");
        assert_eq!(told.way, way);
        assert!(told.by_itself);
    }
}

#[test]
fn a_computer_that_signed_out_is_still_told_of() {
    let mut w = email_account();
    let d2 = w.key("d2");
    let r2 = w.join_by_email(&d2, 120);
    let signed = tell(&w.log, &d2, JoinWay::EmailCode, &d2);
    w.sign_out(&d2, &r2, 130);
    assert!(!w.log.state().keys.contains_key(&d2.public_key()));

    // It was in the account when the entry was written, so its own notice
    // still holds; it is no longer in now.
    let told = verify_notice(&w.log, &signed).expect("still verifies");
    assert!(!told.still_in);
    assert!(told.by_itself);
    let told = verify_notice(&w.log, &tell(&w.log, &d2, JoinWay::EmailCode, &w.first))
        .expect("told by the first computer");
    assert!(!told.still_in);
    assert_eq!(joins(&w.log).len(), 1, "signing out is not a join");
}

#[test]
fn a_computer_removed_since_can_tell_of_joins_made_while_it_was_in() {
    let mut w = email_account();
    let (d2, d3, d4) = (w.key("d2"), w.key("d3"), w.key("d4"));
    let r2 = w.join_by_email(&d2, 120);
    w.join_by_email(&d3, 130);
    w.sign_out(&d2, &r2, 140);
    w.join_by_email(&d4, 150);
    assert!(!w.log.state().keys.contains_key(&d2.public_key()));
    let way = JoinWay::EmailCode;

    // d2 was a device key when entry 3 was written, so its notice of d3
    // holds although d2 has left since.
    let told = verify_notice(&w.log, &tell(&w.log, &d3, way, &d2)).expect("d2 was in then");
    assert_eq!(told.teller, d2.public_key());
    assert_eq!(told.join.computer, d3.public_key());
    assert!(told.still_in, "d3 is still in");
    assert!(!told.by_itself);
    // Its notice of its own join holds too.
    verify_notice(&w.log, &tell(&w.log, &d2, way, &d2)).expect("its own join");
    // d4 joined after d2 left: d2 cannot tell of it.
    let signed = tell(&w.log, &d4, way, &d2);
    assert_eq!(verify_notice(&w.log, &signed), Err(NoticeError::NotADevice));
    // A computer that is still in can.
    verify_notice(&w.log, &tell(&w.log, &d4, way, &d3)).expect("d3 is in");
}

#[test]
fn a_notice_of_another_version_cannot_be_signed() {
    let mut w = email_account();
    let d2 = w.key("d2");
    w.join_by_email(&d2, 120);
    let good = Notice::of(&w.log, &d2.public_key(), JoinWay::EmailCode).expect("notice");
    for version in [0, notice::VERSION + 1, u8::MAX] {
        let other = Notice {
            version,
            ..good.clone()
        };
        assert_eq!(
            other.sign(&d2),
            Err(NoticeError::Malformed),
            "version {version}"
        );
    }
    let signed = good.sign(&d2).expect("version 1 signs");
    assert_eq!(signed.notice().version, notice::VERSION);
}
