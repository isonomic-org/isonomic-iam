// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signing a computer out of an email account, and the person taking the
//! email login out of it.

mod email_support;

use email_support::*;
use iam_account::managed::{
    admission_next, admit_entry, commitment, has_managed, remove_managed_entry,
};
use iam_account::{
    devices, sign_out_entry, Account, AccountError, AccountKind, AccountState, JoinRule, JoinWay,
    Reach,
};
use id_core::log::{Commitment, LogError, Role};
use id_core::Signer;
use id_keys::StoredKey;

#[test]
fn signing_out_leaves_every_other_commitment_as_it_was() {
    let mut a = email_account();
    let m1 = Some(fp(&a.m1));
    let rec = Commitment::recovery(&a.kit.public_key());
    let before = a.log.state().clone();
    // Dropping the email login's key, or the recovery kit's, is more than
    // signing out.
    for next in [vec![rec], vec![commitment(fp(&a.m1))], Vec::new()] {
        assert_eq!(
            sign_out_entry(
                &mut a.log,
                &a.account,
                leaving(&a.dev1, &a.rot, m1),
                next,
                120,
                &[]
            ),
            Err(AccountError::BadEntry)
        );
    }
    // So is committing a new key on the way out.
    let extra = key(&a.store, "extra");
    let next = vec![commitment(fp(&a.m1)), rec, dev(&extra)];
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&a.dev1, &a.rot, m1),
            next,
            120,
            &[]
        ),
        Err(AccountError::BadEntry)
    );
    // The recovery kit is not this computer's rotation key.
    let next = vec![commitment(fp(&a.m1)), dev(&a.rot)];
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&a.dev1, &a.kit, m1),
            next,
            120,
            &[]
        ),
        Err(AccountError::BadEntry)
    );
    assert_eq!(a.log.state(), &before);
}

#[test]
fn signing_out_keeps_the_other_computers_commitments() {
    let mut a = email_account();
    let (_, r2, j2) = joining(&a, "d2");
    let m2 = key(&a.store, "m2");
    let next = admission_next(a.log.state(), keys(&a.m1, &m2), fp(&r2));
    admit_entry(&mut a.log, j2, keys(&a.m1, &m2), next, 120, &a.m1, &[]).expect("in");
    assert_eq!(devices(&a.log)[0].key, a.dev1.public_key());
    let m2_fp = Some(fp(&m2));
    // The first computer signs out and tries to take the second one's
    // rotation key with it: refused.
    let rec = Commitment::recovery(&a.kit.public_key());
    let drops = vec![commitment(fp(&m2)), rec];
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&a.dev1, &a.rot, m2_fp),
            drops,
            130,
            &[]
        ),
        Err(AccountError::BadEntry)
    );
    let mut next = a.log.state().next.clone();
    next.retain(|c| *c != dev(&a.rot));
    let state = sign_out_entry(
        &mut a.log,
        &a.account,
        leaving(&a.dev1, &a.rot, m2_fp),
        next,
        130,
        &[],
    )
    .expect("out");
    assert!(state.next.contains(&dev(&r2)));
    assert!(has_managed(state, &fp(&m2)));
}

#[test]
fn managing_the_account_oneself_ends_the_email_way_in() {
    let mut a = email_account();
    let account = Account::local(a.log.id().clone())
        .sign_in_with_email(email("ana@example.com"))
        .expect("in")
        .with_strict_sign_in(true)
        .expect("strict");

    // Refused while the log still commits the managed key.
    assert_eq!(
        account.leave_managed(&a.log, &fp(&a.m1)),
        Err(AccountError::StillManaged)
    );
    let kit2 = key(&a.store, "kit2");
    let next = vec![dev(&a.rot), Commitment::recovery(&kit2.public_key())];
    remove_managed_entry(&mut a.log, fp(&a.m1), next, 120, &a.kit, &[]).expect("out");

    let other = signed_in(false);
    assert_eq!(
        other.leave_managed(&a.log, &fp(&a.m1)),
        Err(AccountError::OtherIdentity)
    );
    let mine = account.leave_managed(&a.log, &fp(&a.m1)).expect("leave");
    assert_eq!(mine.kind(), AccountKind::Email);
    assert_eq!(mine.id(), account.id());
    assert!(!mine.methods().managed_key);
    assert_eq!(mine.methods().email, None);
    assert!(!mine.strict_sign_in());

    // The email code no longer lets a computer in; the kit and an approval
    // still do.
    assert_eq!(mine.join_rule(), Ok(JoinRule::KitOrApproval));
    assert_eq!(
        mine.admit(JoinWay::EmailCode),
        Err(AccountError::NeedsKitOrApproval)
    );
    assert!(mine.admit(JoinWay::RecoveryKit).is_ok());
    assert!(mine.admit(JoinWay::Approval).is_ok());
    // Email cannot bring it back, so the last computer saves the kit first.
    assert_eq!(
        mine.sign_out_guard(1, false),
        Ok(iam_account::SignOutGuard::SaveKitFirst)
    );
    assert_eq!(
        mine.sign_out_guard(1, true),
        Ok(iam_account::SignOutGuard::Proceed)
    );
    // Nothing is left to leave, and no strict sign-in to set.
    assert_eq!(
        mine.leave_managed(&a.log, &fp(&a.m1)),
        Err(AccountError::NotManaged)
    );
    assert_eq!(
        mine.with_strict_sign_in(true),
        Err(AccountError::NotManaged)
    );
    assert_eq!(
        Account::local(a.log.id().clone()).leave_managed(&a.log, &fp(&a.m1)),
        Err(AccountError::NotSignedIn)
    );
}

#[test]
fn leaving_needs_the_kit_to_have_removed_that_very_managed_key() {
    let mut a = email_account();
    let account = Account::local(a.log.id().clone())
        .sign_in_with_email(email("ana@example.com"))
        .expect("in");
    let unrelated = key(&a.store, "unrelated");

    // A digest the log never committed is refused while the real managed
    // key is still committed.
    assert!(has_managed(a.log.state(), &fp(&a.m1)));
    assert_eq!(
        account.leave_managed(&a.log, &fp(&unrelated)),
        Err(AccountError::NotRemoved)
    );

    // A managed key handed over to the next one was not removed by the kit.
    let (_, r2, j2) = joining(&a, "d2");
    let m2 = key(&a.store, "m2");
    let next = admission_next(a.log.state(), keys(&a.m1, &m2), fp(&r2));
    admit_entry(&mut a.log, j2, keys(&a.m1, &m2), next, 120, &a.m1, &[]).expect("in");
    assert_eq!(
        account.leave_managed(&a.log, &fp(&a.m1)),
        Err(AccountError::NotRemoved)
    );

    // Once the kit removes the current managed key, a wrong digest is
    // still refused and the right one is accepted.
    let kit2 = key(&a.store, "kit2");
    let mut next = a.log.state().next.clone();
    next.retain(|c| c.key != fp(&m2) && c.role == Role::Device);
    next.push(Commitment::recovery(&kit2.public_key()));
    remove_managed_entry(&mut a.log, fp(&m2), next, 130, &a.kit, &[]).expect("out");
    for wrong in [fp(&unrelated), fp(&a.m1)] {
        assert_eq!(
            account.leave_managed(&a.log, &wrong),
            Err(AccountError::NotRemoved)
        );
    }
    let left = account.leave_managed(&a.log, &fp(&m2)).expect("leave");
    assert!(!left.methods().managed_key);
}

#[test]
fn the_managed_key_cannot_sign_a_computer_out() {
    let mut a = email_account();
    let rec = Commitment::recovery(&a.kit.public_key());
    let before = a.log.state().clone();
    // Signed by the managed key, the entry would drop the email login's
    // commitment and keep the computer's rotation key: refused.
    let next = vec![dev(&a.rot), rec];
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&a.dev1, &a.m1, Some(fp(&a.m1))),
            next,
            120,
            &[]
        ),
        Err(AccountError::BadEntry)
    );
    // A managed key the log does not commit is out of date: refused.
    let stale = key(&a.store, "stale");
    let next = vec![commitment(fp(&a.m1)), rec];
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&a.dev1, &a.rot, Some(fp(&stale))),
            next,
            120,
            &[]
        ),
        Err(AccountError::NotManaged)
    );
    assert_eq!(a.log.state(), &before);
    assert!(has_managed(a.log.state(), &fp(&a.m1)));
}

/// A signer that reports one key and signs with another.
struct Claims<'a> {
    key: id_core::PublicKey,
    signs_with: &'a StoredKey,
}

impl Signer for Claims<'_> {
    fn public_key(&self) -> id_core::PublicKey {
        self.key.clone()
    }
    fn sign(&self, framed: &[u8]) -> Result<Vec<u8>, id_core::Error> {
        self.signs_with.sign(framed)
    }
}

#[test]
fn one_computer_cannot_sign_another_out() {
    let mut a = email_account();
    let (d2, r2, j2) = joining(&a, "d2");
    let m2 = key(&a.store, "m2");
    let next = admission_next(a.log.state(), keys(&a.m1, &m2), fp(&r2));
    admit_entry(&mut a.log, j2, keys(&a.m1, &m2), next, 120, &a.m1, &[]).expect("in");
    let before = a.log.state().clone();

    // The first computer names the second one's device key, which it does
    // not hold, and signs with its own rotation key: refused, and the log
    // is left as it was.
    let other = Claims {
        key: d2.public_key(),
        signs_with: &a.dev1,
    };
    let mut next = a.log.state().next.clone();
    next.retain(|c| *c != dev(&a.rot));
    let m2_fp = Some(fp(&m2));
    assert_eq!(
        sign_out_entry(
            &mut a.log,
            &a.account,
            leaving(&other, &a.rot, m2_fp),
            next,
            130,
            &[]
        ),
        Err(AccountError::NotADevice)
    );
    assert_eq!(a.log.state(), &before);

    // The second computer signs itself out with its own two keys.
    let mut next = a.log.state().next.clone();
    next.retain(|c| *c != dev(&r2));
    let state = sign_out_entry(
        &mut a.log,
        &a.account,
        leaving(&d2, &r2, m2_fp),
        next,
        130,
        &[],
    )
    .expect("out");
    assert!(!state.keys.contains_key(&d2.public_key()));
    assert!(state.keys.contains_key(&a.dev1.public_key()));
    assert!(state.next.contains(&dev(&a.rot)));
    assert!(has_managed(state, &fp(&m2)));
}

#[test]
fn a_rotation_key_the_log_does_not_commit_changes_nothing() {
    let mut a = email_account();
    let spare = key(&a.store, "spare");
    let rec = Commitment::recovery(&a.kit.public_key());
    let before = a.log.state().clone();
    let entries = a.log.entries().len();
    let m1 = Some(fp(&a.m1));
    let unchanged = a.log.state().next.clone();
    for next in [
        unchanged,
        vec![rec],
        vec![commitment(fp(&a.m1)), rec],
        Vec::new(),
    ] {
        assert_eq!(
            sign_out_entry(
                &mut a.log,
                &a.account,
                leaving(&a.dev1, &spare, m1),
                next,
                120,
                &[]
            ),
            Err(AccountError::Log(LogError::NotCommitted(before.seq + 1)))
        );
    }
    assert_eq!(a.log.state(), &before);
    assert_eq!(a.log.entries().len(), entries);
    assert_eq!(devices(&a.log).len(), 1);
}

#[test]
fn the_managed_key_cannot_be_left_out() {
    let mut a = email_account();
    let before = a.log.state().clone();
    let rec = Commitment::recovery(&a.kit.public_key());
    // Left out, the managed key could pass for the computer's own.
    for (rotation, stays) in [(&a.m1, dev(&a.rot)), (&a.rot, commitment(fp(&a.m1)))] {
        let keys = leaving(&a.dev1, rotation, None);
        let next = vec![stays, rec];
        let got = sign_out_entry(&mut a.log, &a.account, keys, next, 120, &[]);
        assert_eq!(got, Err(AccountError::NotManaged));
    }
    // Nor is one named for an account that has none, or another's account.
    let next = vec![commitment(fp(&a.m1)), rec];
    let local = Account::local(a.log.id().clone());
    let keys = leaving(&a.dev1, &a.rot, Some(fp(&a.m1)));
    let got = sign_out_entry(&mut a.log, &local, keys, next.clone(), 120, &[]);
    assert_eq!(got, Err(AccountError::NotManaged));
    let got = sign_out_entry(&mut a.log, &signed_in(false), keys, next, 120, &[]);
    assert_eq!(got, Err(AccountError::OtherIdentity));
    assert_eq!(a.log.state(), &before);
}

#[test]
fn a_full_recovery_also_takes_the_email_login_out() {
    let mut a = email_account();
    let (fresh, kit2) = (key(&a.store, "fresh"), key(&a.store, "kit2"));
    let next = vec![dev(&fresh), Commitment::recovery(&kit2.public_key())];
    a.log.append(vec![], next, 120, &a.kit, &[]).expect("kit");
    let left = a.account.leave_managed(&a.log, &fp(&a.m1)).expect("leave");

    // The account goes through an export as it is, and gains nothing by it.
    let state = AccountState {
        account: left,
        log: a.log,
        reach: Reach::default(),
        managed_key: None,
    };
    let bytes = state.export().expect("export");
    let back = AccountState::import(&bytes, &[]).expect("import");
    assert_eq!(back.account, state.account);
    assert!(back.account.admit(JoinWay::EmailCode).is_err());
}
