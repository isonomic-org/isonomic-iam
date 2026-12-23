// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every refusal reached through the public calls, with its words and code.

use iam_account::managed::{
    admit_entry, commit_managed_entry, commitment as managed, remove_managed_entry,
};
use iam_account::managed::{Handover, Joining};
use iam_account::{sign_out_entry, Account, AccountError, Email, JoinWay, Reach, Step};
use id_core::log::{Binding, BindingCheck, Commitment, Kind, Log, LogError, Op};
use id_core::{KeyAlg, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn fp(k: &StoredKey) -> id_core::Digest {
    k.public_key().fingerprint()
}

/// A person with one device `d1`, its rotation key `r1` and a kit key `kit`.
struct Person {
    store: Arc<dyn KeyStore>,
    log: Log,
    d1: StoredKey,
    r1: StoredKey,
    kit: StoredKey,
}

fn person() -> Person {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let next = vec![dev(&r1), Commitment::recovery(&kit.public_key())];
    let log = Log::create(
        Kind::Person,
        None,
        vec![Op::add(d1.public_key())],
        next,
        100,
        &d1,
    )
    .expect("create");
    Person {
        store,
        log,
        d1,
        r1,
        kit,
    }
}

impl Person {
    fn rec(&self) -> Commitment {
        Commitment::recovery(&self.kit.public_key())
    }

    /// Binds a wallet, in one entry signed by the device's rotation key.
    fn bind(&mut self, wallet: &EthKey) {
        self.put(wallet.bind(self.log.id()));
    }

    /// As [`Person::bind`], with the wallet agreeing to be the owner.
    fn bind_owner(&mut self, wallet: &EthKey) {
        self.put(wallet.bind_owner(self.log.id()));
    }

    fn put(&mut self, binding: Binding) {
        let fresh = key(&self.store, &format!("r{}", self.log.state().seq + 2));
        let next = vec![dev(&fresh), self.rec()];
        let ops = vec![Op::Bind(binding)];
        self.log
            .append(ops, next, 110, &self.r1, CHECKS)
            .expect("bind");
        self.r1 = fresh;
    }

    fn local(&self) -> Account {
        Account::local(self.log.id().clone())
    }
}

fn email(text: &str) -> Email {
    Email::parse(text).expect("email")
}

fn assert_refusal(got: Result<impl std::fmt::Debug, AccountError>, message: &str, code: &str) {
    let e = got.expect_err("refused");
    assert_eq!(e.to_string(), message, "{e:?}");
    assert_eq!(e.code(), code, "{e:?}");
}

#[test]
fn sign_in_and_kind_refusals_have_their_words() {
    let p = person();
    let local = p.local();
    let account = local
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in");
    assert_refusal(
        account.sign_in_with_email(email("ana@example.com")),
        "already signed in to an account",
        "already_signed_in",
    );
    assert_refusal(
        local.with_strict_sign_in(true),
        "not signed in to an account",
        "not_signed_in",
    );
    assert_refusal(
        local.sign_out_guard(1, false),
        "not signed in to an account",
        "not_signed_in",
    );
    assert_refusal(
        account.add_email(email("b@example.com")),
        "not available for an email account",
        "wrong_account_kind",
    );
    assert_refusal(
        Email::parse("no-at-sign"),
        "not an email address",
        "bad_email",
    );
}

#[test]
fn wallet_refusals_have_their_words() {
    let mut p = person();
    let local = p.local();
    assert_refusal(
        local.connect_wallet(p.log.state()),
        "the key log binds no wallet",
        "no_wallet",
    );
    let mut other = person();
    other.bind(&EthKey::generate());
    assert_refusal(
        local.connect_wallet(other.log.state()),
        "the key log belongs to another identity",
        "other_identity",
    );

    p.bind_owner(&EthKey::generate());
    let wallet = local.connect_wallet(p.log.state()).expect("connect");
    assert_refusal(
        wallet.unlink_wallet(p.log.state()),
        "a wallet account cannot unlink its own wallet",
        "wallet_is_account",
    );
    assert_refusal(
        wallet.link_wallet(p.log.state()),
        "not available for a wallet account",
        "wrong_account_kind",
    );
    assert_refusal(
        wallet.change_email(email("b@example.com")),
        "the account has no email address",
        "no_email",
    );
    assert_refusal(
        wallet.remove_email(),
        "the account has no email address",
        "no_email",
    );

    let by_email = local
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in");
    assert_refusal(
        by_email.link_wallet(p.log.state()),
        "the wallet is bound as an owner, not as one more key",
        "owner_wallet",
    );
    p.bind(&EthKey::generate());
    assert_refusal(
        local.connect_wallet(p.log.state()),
        "the wallet did not agree to let computers in",
        "not_owner_wallet",
    );
    let by_email = by_email.link_wallet(p.log.state()).expect("link");
    assert_refusal(
        by_email.unlink_wallet(p.log.state()),
        "the key log still binds the wallet",
        "wallet_still_bound",
    );
}

#[test]
fn joining_and_reach_refusals_have_their_words() {
    let p = person();
    let account = p
        .local()
        .sign_in_with_email(email("ana@example.com"))
        .expect("sign in");
    let strict = account.with_strict_sign_in(true).expect("strict");
    assert_refusal(
        strict.admit(JoinWay::EmailCode),
        "the recovery kit or an approval from another computer is needed",
        "needs_kit_or_approval",
    );
    assert_refusal(
        p.local().admit(JoinWay::RecoveryKit),
        "not signed in to an account",
        "not_signed_in",
    );

    let mut w = person();
    w.bind_owner(&EthKey::generate());
    let wallet = w.local().connect_wallet(w.log.state()).expect("connect");
    assert_refusal(
        wallet.admit(JoinWay::EmailCode),
        "not available for a wallet account",
        "wrong_account_kind",
    );

    let reach = Reach {
        only_this_device: true,
    };
    for step in [Step::SignIn, Step::SignOut, Step::ChangeEmail] {
        assert_refusal(
            reach.allow(step),
            "turn off \"Only this device\" first",
            "only_this_device",
        );
    }
}

#[test]
fn managed_key_refusals_have_their_words() {
    let mut p = person();
    let (r2, m1) = (key(&p.store, "r2"), key(&p.store, "m1"));

    // The managed key left out of the commitments.
    let missing = vec![dev(&r2), p.rec()];
    assert_refusal(
        commit_managed_entry(&mut p.log, fp(&m1), missing, 110, &p.r1, &[]),
        "the entry does not do exactly what the step asks",
        "bad_entry",
    );
    // Signed by a key that is not a device rotation key.
    let next = vec![dev(&r2), managed(fp(&m1)), p.rec()];
    assert_refusal(
        commit_managed_entry(&mut p.log, fp(&m1), next.clone(), 110, &p.d1, &[]),
        "not a device key of the account",
        "not_a_device",
    );
    commit_managed_entry(&mut p.log, fp(&m1), next, 110, &p.r1, &[]).expect("commit");

    // Only the current managed key lets a computer in.
    let (d3, r3, m2) = (
        key(&p.store, "d3"),
        key(&p.store, "r3"),
        key(&p.store, "m2"),
    );
    let joining = Joining {
        key: d3.public_key(),
        rotation: fp(&r3),
    };
    let handover = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    assert_refusal(
        admit_entry(&mut p.log, joining, handover, vec![], 120, &r2, &[]),
        "not the email login's key",
        "not_managed_key",
    );

    // Only the kit takes the managed key out.
    let without = vec![dev(&r2), p.rec()];
    assert_refusal(
        remove_managed_entry(&mut p.log, fp(&m2), without.clone(), 120, &p.kit, &[]),
        "not the email login's key",
        "not_managed_key",
    );
    assert_refusal(
        remove_managed_entry(&mut p.log, fp(&m1), without, 120, &r2, &[]),
        "a recovery key is needed",
        "needs_recovery_key",
    );
    assert_eq!(p.log.state().seq, 1, "nothing was added");
}

#[test]
fn signing_out_refusals_have_their_words() {
    let mut p = person();
    let stranger = key(&p.store, "stranger");
    let next = vec![p.rec()];
    assert_refusal(
        sign_out_entry(&mut p.log, &stranger, next.clone(), 110, &p.r1, &[]),
        "not a device key of the account",
        "not_a_device",
    );

    // Refusals by the key log keep its words and code.
    let e = sign_out_entry(&mut p.log, &p.d1, next.clone(), 110, &stranger, &[])
        .expect_err("not committed");
    assert_eq!(e, AccountError::Log(LogError::NotCommitted(1)));
    assert_eq!(
        e.to_string(),
        "entry 1 is signed by a key the entry before it did not commit to"
    );
    assert_eq!(e.code(), "log_not_committed");

    assert_refusal(
        sign_out_entry(&mut p.log, &p.d1, next.clone(), 99, &p.r1, &[]),
        "entry 1 does not follow the entry before it",
        "log_broken_chain",
    );
    let gone = p.r1.clone();
    gone.clone().destroy().expect("destroy");
    assert_refusal(
        sign_out_entry(&mut p.log, &p.d1, next, 110, &gone, &[]),
        "the key store refused to sign the entry",
        "log_signing_failed",
    );
    assert_eq!(p.log.state().seq, 0, "nothing was added");
}
