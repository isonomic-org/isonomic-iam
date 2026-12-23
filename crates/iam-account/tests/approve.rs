// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer already in the account approves a new one: offers, codes,
//! tries, expiry, refusals and the entry that adds the new computer.

use iam_account::managed::{
    admission_next, admit_entry, commitment, has_managed, Handover, Joining,
};
use iam_account::{
    approval_entry, approval_next, devices, sign_out_entry, Account, AccountError, Email, JoinCode,
    JoinRefused, JoinRequest, Offer, Pending, SignedJoinRequest, CODE_SECONDS, CODE_TRIES,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op, State};
use id_core::{Digest, KeyAlg, PrincipalId, Signer};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn dev(k: &StoredKey) -> Commitment {
    Commitment::device(&k.public_key())
}

fn code(text: &str) -> JoinCode {
    JoinCode::parse(text).expect("code")
}

fn sorted(mut v: Vec<Commitment>) -> Vec<Commitment> {
    v.sort();
    v
}

fn snapshot(log: &Log) -> (usize, State) {
    (log.entries().len(), log.state().clone())
}

/// A computer in the account: its log, device key, current rotation key,
/// the recovery kit and, for an email account, the managed key.
struct Home {
    store: Arc<dyn KeyStore>,
    log: Log,
    account: Account,
    device: StoredKey,
    rot: StoredKey,
    kit: StoredKey,
    managed: Option<StoredKey>,
}

fn genesis() -> (Arc<dyn KeyStore>, Log, StoredKey, StoredKey, StoredKey) {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let next = vec![dev(&r1), Commitment::recovery(&kit.public_key())];
    let add = vec![Op::add(d1.public_key())];
    let log = Log::create(Kind::Person, None, add, next, 100, &d1).expect("new");
    (store, log, d1, r1, kit)
}

fn wallet_home() -> Home {
    let (store, mut log, device, r1, kit) = genesis();
    let r2 = key(&store, "r2");
    let bind = vec![Op::Bind(EthKey::generate().bind_owner(log.id()))];
    let next = vec![dev(&r2), Commitment::recovery(&kit.public_key())];
    log.append(bind, next, 110, &r1, CHECKS).expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("wallet");
    Home {
        store,
        log,
        account,
        device,
        rot: r2,
        kit,
        managed: None,
    }
}

fn email_home(strict: bool) -> Home {
    let (store, mut log, device, r1, kit) = genesis();
    let (r2, m1) = (key(&store, "r2"), key(&store, "m1"));
    let next = vec![
        dev(&r2),
        commitment(fp(&m1)),
        Commitment::recovery(&kit.public_key()),
    ];
    iam_account::managed::commit_managed_entry(&mut log, fp(&m1), next, 110, &r1, &[])
        .expect("commit");
    let account = Account::local(log.id().clone())
        .sign_in_with_email(Email::parse("ana@example.com").expect("email"))
        .and_then(|a| a.with_strict_sign_in(strict))
        .expect("email account");
    Home {
        store,
        log,
        account,
        device,
        rot: r2,
        kit,
        managed: Some(m1),
    }
}

impl Home {
    fn id(&self) -> PrincipalId {
        self.log.id().clone()
    }

    fn offer(&self, code: JoinCode, now: u64) -> Offer {
        let own = self.device.public_key();
        Offer::open(&self.account, self.log.state(), &own, code, now).expect("offer")
    }

    /// Approves `pending` with this computer's rotation key and a fresh next one.
    fn approve(&mut self, pending: &mut Pending, at: u64) -> Result<(), AccountError> {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let next = key(&self.store, &format!("next-{n}"));
        approval_entry(&mut self.log, pending, fp(&next), at, &self.rot, CHECKS)?;
        self.rot = next;
        Ok(())
    }
}

/// A computer asking to join: its device key and first rotation key.
struct Newcomer {
    device: StoredKey,
    rotation: StoredKey,
}

fn newcomer(h: &Home, name: &str) -> Newcomer {
    Newcomer {
        device: key(&h.store, &format!("{name}-device")),
        rotation: key(&h.store, &format!("{name}-rotation")),
    }
}

impl Newcomer {
    fn ask(&self, account: PrincipalId, code: JoinCode) -> SignedJoinRequest {
        let (k, r) = (self.device.public_key(), fp(&self.rotation));
        let request = JoinRequest::new(account, k, r, code);
        request.sign(&self.device).expect("sign")
    }
}

#[test]
fn a_computer_in_a_wallet_account_approves_a_new_one() {
    let mut h = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    assert!(offer.is_open(1000));
    assert_eq!(offer.code(), c);
    assert_eq!(offer.expires(), 1000 + CODE_SECONDS);
    assert_eq!(offer.seconds_left(1000), CODE_SECONDS);
    assert_eq!(offer.tries_left(), CODE_TRIES);

    let n = newcomer(&h, "d2");
    let request = n.ask(h.id(), c);
    let mut pending = offer
        .receive(&request, h.log.state(), 1005)
        .expect("receive");
    assert_eq!(*pending.key(), n.device.public_key());
    assert_eq!(pending.fingerprint(), fp(&n.device));
    assert_eq!(pending.rotation(), fp(&n.rotation));
    assert_eq!(pending.expires(), offer.expires());
    assert!(!offer.is_open(1005), "the offer is used up");

    let len = h.log.entries().len();
    let own_next = key(&h.store, "r3");
    let expected = approval_next(h.log.state(), fp(&h.rot), fp(&own_next), fp(&n.rotation));
    let state = approval_entry(
        &mut h.log,
        &mut pending,
        fp(&own_next),
        1010,
        &h.rot,
        CHECKS,
    )
    .expect("approve");
    assert!(state.keys.contains_key(&n.device.public_key()));
    assert_eq!(sorted(state.next.clone()), sorted(expected));
    assert!(!state.next.contains(&dev(&h.rot)), "the used key is gone");
    assert!(state.next.contains(&dev(&own_next)));
    assert!(state.next.contains(&dev(&n.rotation)));
    assert!(state
        .next
        .contains(&Commitment::recovery(&h.kit.public_key())));
    assert_eq!(state.next.len(), 3);
    assert_eq!(h.log.entries().len(), len + 1, "exactly one entry");
    let listed = devices(&h.log);
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[1].key, n.device.public_key());
    assert_eq!(listed[1].added_at, 1010);
    h.rot = own_next;

    // The new computer approves a third one with its own rotation key...
    let mut second = Home {
        store: h.store.clone(),
        log: h.log.clone(),
        account: h.account.clone(),
        device: n.device,
        rot: n.rotation,
        kit: h.kit.clone(),
        managed: None,
    };
    let c3 = code("654321");
    let mut offer = second.offer(c3, 1020);
    let third = newcomer(&second, "d3");
    let request = third.ask(second.id(), c3);
    let mut pending = offer
        .receive(&request, second.log.state(), 1021)
        .expect("receive");
    second.approve(&mut pending, 1022).expect("approve third");
    assert!(
        second.log.state().next.contains(&dev(&h.rot)),
        "others kept"
    );
    assert_eq!(devices(&second.log).len(), 3);

    // ...and the third signs itself out with its own.
    let mut after = second.log.state().next.clone();
    after.retain(|c| *c != dev(&third.rotation));
    let own = third.device.public_key();
    let state = sign_out_entry(
        &mut second.log,
        &third.device,
        after,
        1030,
        &third.rotation,
        &[],
    )
    .expect("out");
    assert!(!state.keys.contains_key(&own));
}

#[test]
fn approval_keeps_the_email_login_in_a_strict_email_account() {
    let mut h = email_home(true);
    let m1 = h.managed.clone().expect("managed");
    let c = code("000042");
    let mut offer = h.offer(c, 1000);
    let n = newcomer(&h, "d2");
    let mut pending = offer
        .receive(&n.ask(h.id(), c), h.log.state(), 1000)
        .expect("receive");
    h.approve(&mut pending, 1001).expect("approve");
    assert!(
        has_managed(h.log.state(), &fp(&m1)),
        "managed key untouched"
    );
    assert!(h.log.state().keys.contains_key(&n.device.public_key()));

    // The email login can still let a computer in afterwards.
    let (d3, r3, m2) = (
        key(&h.store, "d3"),
        key(&h.store, "r3"),
        key(&h.store, "m2"),
    );
    let keys = Handover {
        now: fp(&m1),
        then: fp(&m2),
    };
    let joining = Joining {
        key: d3.public_key(),
        rotation: fp(&r3),
    };
    let next = admission_next(h.log.state(), keys, fp(&r3));
    let state = admit_entry(&mut h.log, joining, keys, next, 1002, &m1, &[]).expect("admit");
    assert!(state.keys.contains_key(&d3.public_key()));
    assert!(
        state.next.contains(&dev(&n.rotation)),
        "approved computer kept"
    );
    assert_eq!(devices(&h.log).len(), 3);
}

#[test]
fn only_a_computer_in_the_account_opens_an_offer() {
    let h = wallet_home();
    let c = code("111111");
    let own = h.device.public_key();
    let local = Account::local(h.id());
    let r = Offer::open(&local, h.log.state(), &own, c, 1000);
    assert_eq!(r, Err(AccountError::NotSignedIn));
    let stranger = key(&h.store, "stranger").public_key();
    let r = Offer::open(&h.account, h.log.state(), &stranger, c, 1000);
    assert_eq!(r, Err(AccountError::NotADevice));
    let other = wallet_home();
    let r = Offer::open(&h.account, other.log.state(), &own, c, 1000);
    assert_eq!(r, Err(AccountError::OtherIdentity));
    // An offer is checked against its own account's log only.
    let mut offer = h.offer(c, 1000);
    let request = newcomer(&h, "d2").ask(h.id(), c);
    let r = offer.receive(&request, other.log.state(), 1000);
    assert_eq!(r.map(|_| ()), Err(AccountError::OtherIdentity));
    assert!(offer.is_open(1000));
}

#[test]
fn an_email_account_with_strict_off_also_approves() {
    let mut h = email_home(false);
    assert!(!h.account.strict_sign_in());
    let c = code("909090");
    let mut offer = h.offer(c, 1000);
    let n = newcomer(&h, "d2");
    let mut pending = offer
        .receive(&n.ask(h.id(), c), h.log.state(), 1000)
        .expect("receive");
    h.approve(&mut pending, 1001).expect("approve");
    assert!(h.log.state().keys.contains_key(&n.device.public_key()));
}

#[test]
fn a_wrong_code_uses_a_try_and_the_last_closes_the_offer() {
    let h = wallet_home();
    let before = snapshot(&h.log);
    let mut offer = h.offer(code("123456"), 1000);
    let n = newcomer(&h, "d2");
    let wrong = |n: u8| newcomer(&h, &format!("w{n}")).ask(h.id(), code("123457"));
    for left in (1..CODE_TRIES).rev() {
        // Sent again, the same request uses no second try.
        let wrong = wrong(left);
        for _ in 0..3 {
            let r = offer.receive(&wrong, h.log.state(), 1001);
            assert_eq!(r, Err(AccountError::Join(JoinRefused::WrongCode)));
            assert_eq!(offer.tries_left(), left);
            assert!(offer.is_open(1001));
        }
    }
    let r = offer.receive(&wrong(0), h.log.state(), 1002);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::NoTriesLeft)));
    assert_eq!(offer.tries_left(), 0);
    assert!(!offer.is_open(1002));
    let right = n.ask(h.id(), code("123456"));
    let r = offer.receive(&right, h.log.state(), 1003);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::NoTriesLeft)));
    assert_eq!(snapshot(&h.log), before, "nothing changed");
}

#[test]
fn the_code_stops_working_when_its_time_runs_out() {
    let h = wallet_home();
    let c = code("246810");
    let n = newcomer(&h, "d2");
    let mut offer = h.offer(c, 1000);
    assert_eq!(offer.seconds_left(1100), CODE_SECONDS - 100);
    assert_eq!(offer.seconds_left(1600), 0);
    assert_eq!(offer.seconds_left(5000), 0);
    let request = n.ask(h.id(), c);
    // A second late request reads the same as the first.
    for late in [offer.expires(), offer.expires() + 1] {
        let r = offer.receive(&request, h.log.state(), late);
        assert_eq!(r, Err(AccountError::Join(JoinRefused::Expired)));
    }
    assert!(!offer.is_open(1000), "closed");
    assert_eq!(offer.seconds_left(1000), 0);
    assert_eq!(
        offer.receive(&request, h.log.state(), 1001),
        Err(AccountError::Join(JoinRefused::Closed))
    );

    let mut offer = h.offer(c, 1000);
    let pending = offer
        .receive(&request, h.log.state(), 1599)
        .expect("in time");
    assert_eq!(pending.expires(), 1600);
}

#[test]
fn a_request_sent_again_is_told_what_became_of_it() {
    let mut h = wallet_home();
    let c = code("135790");
    let (n, m) = (newcomer(&h, "d2"), newcomer(&h, "d3"));
    let told = |offer: &mut Offer, h: &Home, r: &SignedJoinRequest| {
        let got = offer.receive(r, h.log.state(), 1001);
        got.expect_err("told")
    };
    let is = AccountError::Join;
    let (request, other) = (n.ask(h.id(), c), m.ask(h.id(), c));

    let mut offer = h.offer(c, 1000);
    let mut pending = offer
        .receive(&request, h.log.state(), 1000)
        .expect("receive");
    let waiting = is(JoinRefused::StillWaiting);
    assert_eq!(told(&mut offer, &h, &request), waiting);
    assert_eq!(told(&mut offer, &h, &request), waiting, "each time");
    let closed = is(JoinRefused::Closed);
    assert_eq!(told(&mut offer, &h, &other), closed, "nobody else");
    h.approve(&mut pending, 1001).expect("approve");
    let in_now = is(JoinRefused::AlreadyIn);
    assert_eq!(told(&mut offer, &h, &request), in_now);

    // The person left the screen without an answer.
    let mut offer = h.offer(c, 1000);
    offer.receive(&other, h.log.state(), 1000).expect("receive");
    offer.close();
    assert_eq!(told(&mut offer, &h, &other), closed);
}

#[test]
fn an_approval_is_good_once() {
    let mut h = wallet_home();
    let c = code("864209");
    let n = newcomer(&h, "d2");
    let mut offer = h.offer(c, 1000);
    let mut pending = offer
        .receive(&n.ask(h.id(), c), h.log.state(), 1000)
        .expect("receive");
    h.approve(&mut pending, 1001).expect("approve");
    // The new computer signs out at once; the approval is still in time.
    let mut after = h.log.state().next.clone();
    after.retain(|c| *c != dev(&n.rotation));
    sign_out_entry(&mut h.log, &n.device, after, 1002, &n.rotation, &[]).expect("out");
    let before = snapshot(&h.log);
    let r = h.approve(&mut pending, 1003);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::Closed)));
    assert_eq!(snapshot(&h.log), before);
}

#[test]
fn a_key_already_in_the_account_is_refused_without_using_a_try() {
    let mut h = wallet_home();
    let c = code("192837");
    let n = newcomer(&h, "d2");
    let mut pending = h
        .offer(c, 1000)
        .receive(&n.ask(h.id(), c), h.log.state(), 1000)
        .expect("receive");
    h.approve(&mut pending, 1001).expect("approve");
    let before = snapshot(&h.log);

    let mut offer = h.offer(c, 1002);
    let again = n.ask(h.id(), c);
    assert!(again.verify().is_ok(), "signed correctly");
    let r = offer.receive(&again, h.log.state(), 1002);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::AlreadyIn)));
    assert_eq!(offer.tries_left(), CODE_TRIES, "no try used");
    assert!(offer.is_open(1002), "the offer still waits");

    // The device key of the computer that opened the offer is in too.
    let own = Newcomer {
        device: h.device.clone(),
        rotation: key(&h.store, "own-rotation"),
    };
    let r = offer.receive(&own.ask(h.id(), c), h.log.state(), 1003);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::AlreadyIn)));
    assert_eq!(offer.tries_left(), CODE_TRIES);
    assert!(offer.is_open(1003));
    assert_eq!(snapshot(&h.log), before, "nothing changed");

    let d3 = newcomer(&h, "d3");
    let mut pending = offer
        .receive(&d3.ask(h.id(), c), h.log.state(), 1004)
        .expect("the code still works");
    h.approve(&mut pending, 1005).expect("approve");
}

#[test]
fn an_approval_after_the_end_changes_nothing() {
    let mut h = wallet_home();
    let c = code("112233");
    let mut offer = h.offer(c, 1000);
    let n = newcomer(&h, "d2");
    let mut pending = offer
        .receive(&n.ask(h.id(), c), h.log.state(), 1005)
        .expect("receive");
    let before = snapshot(&h.log);
    let late = pending.expires();
    for at in [late, late + 1] {
        let r = h.approve(&mut pending, at);
        assert_eq!(r, Err(AccountError::Join(JoinRefused::Expired)));
        assert_eq!(snapshot(&h.log), before);
    }
    h.approve(&mut pending, late - 1).expect("still in time");
}

#[test]
fn refusing_uses_up_the_offer_and_changes_nothing() {
    let h = wallet_home();
    let before = snapshot(&h.log);
    let c = code("314159");
    let mut offer = h.offer(c, 1000);
    let n = newcomer(&h, "d2");
    let request = n.ask(h.id(), c);
    let pending = offer
        .receive(&request, h.log.state(), 1000)
        .expect("receive");
    assert_eq!(pending.refuse(), JoinRefused::Declined);
    assert_eq!(snapshot(&h.log), before);
    // Sent again, the request is told so, on a closed screen too.
    for _ in 0..2 {
        let r = offer.receive(&request, h.log.state(), 1001);
        assert_eq!(r, Err(AccountError::Join(JoinRefused::Declined)));
        offer.close();
    }
    // A new offer shows a new code; the old one does not match it.
    let mut fresh = h.offer(code("271828"), 1002);
    let r = fresh.receive(&request, h.log.state(), 1002);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::WrongCode)));
    let again = n.ask(h.id(), code("271828"));
    fresh
        .receive(&again, h.log.state(), 1003)
        .expect("new code");
}

#[test]
fn one_code_lets_one_request_through() {
    let h = wallet_home();
    let c = code("777777");
    let mut offer = h.offer(c, 1000);
    let first = newcomer(&h, "d2").ask(h.id(), c);
    offer.receive(&first, h.log.state(), 1000).expect("first");
    let second = newcomer(&h, "d3").ask(h.id(), c);
    let r = offer.receive(&second, h.log.state(), 1001);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::Closed)));

    let mut offer = h.offer(c, 1000);
    offer.close();
    assert!(!offer.is_open(1000));
    assert_eq!(offer.seconds_left(1000), 0);
    let r = offer.receive(&second, h.log.state(), 1001);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::Closed)));
}

#[test]
fn the_approval_entry_is_signed_by_a_computer_and_commits_new_keys() {
    let mut h = wallet_home();
    let c = code("505050");
    let mut offer = h.offer(c, 1000);
    let n = newcomer(&h, "d2");
    let mut pending = offer
        .receive(&n.ask(h.id(), c), h.log.state(), 1000)
        .expect("receive");
    let before = snapshot(&h.log);
    let fresh = key(&h.store, "fresh");
    let stranger = key(&h.store, "stranger");
    let mut attempt = |own_next: Digest, signer: &StoredKey| {
        let r = approval_entry(&mut h.log, &mut pending, own_next, 1001, signer, CHECKS);
        r.map(|_| ())
    };
    assert_eq!(attempt(fp(&fresh), &h.kit), Err(AccountError::NotADevice));
    assert_eq!(
        attempt(fp(&fresh), &stranger),
        Err(AccountError::NotADevice)
    );
    assert_eq!(
        attempt(fp(&fresh), &h.device),
        Err(AccountError::NotADevice)
    );
    let bad = [
        fp(&n.rotation),
        fp(&n.device),
        fp(&h.device),
        fp(&h.rot),
        fp(&h.kit),
    ];
    for own_next in bad {
        assert_eq!(attempt(own_next, &h.rot), Err(AccountError::BadEntry));
    }
    assert_eq!(snapshot(&h.log), before);

    let mut other = wallet_home();
    let r = other.approve(&mut pending, 1001);
    assert_eq!(r, Err(AccountError::OtherIdentity));

    h.approve(&mut pending, 1002).expect("approve");
    let before = snapshot(&h.log);
    let r = h.approve(&mut pending, 1003);
    assert_eq!(r, Err(AccountError::Join(JoinRefused::Closed)));
    assert_eq!(snapshot(&h.log), before);
}
