// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a new computer sends to be approved: the code as typed and shown,
//! the signed request, how it is encoded and which requests are refused.

use iam_account::{
    approval_entry, Account, AccountError, JoinCode, JoinRefused, JoinRequest, Offer,
    SignedJoinRequest, CODE_DIGITS, CODE_SECONDS, CODE_TRIES, JOIN_REQUEST_DOMAIN,
    JOIN_REQUEST_VERSION,
};
use id_core::log::{BindingCheck, Commitment, Kind, Log, Op, State};
use id_core::{to_cbor, Digest, KeyAlg, PrincipalId, PublicKey, Signed, Signer, Timestamp};
use id_eth::{EthBinding, EthKey};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

const CHECKS: &[&dyn BindingCheck] = &[&EthBinding];

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn fp(k: &StoredKey) -> Digest {
    k.public_key().fingerprint()
}

fn code(text: &str) -> JoinCode {
    JoinCode::parse(text).expect("code")
}

/// A wallet account with one computer: its log, device key, current
/// rotation key and the recovery kit.
struct Home {
    store: Arc<dyn KeyStore>,
    log: Log,
    account: Account,
    device: StoredKey,
    rot: StoredKey,
    kit: StoredKey,
}

fn wallet_home() -> Home {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let (d1, r1, kit) = (key(&store, "d1"), key(&store, "r1"), key(&store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let next = vec![Commitment::device(&r1.public_key()), rec];
    let add = vec![Op::add(d1.public_key())];
    let mut log = Log::create(Kind::Person, None, add, next, 100, &d1).expect("new");
    let r2 = key(&store, "r2");
    let bind = vec![Op::Bind(EthKey::generate().bind_owner(log.id()))];
    let next = vec![Commitment::device(&r2.public_key()), rec];
    log.append(bind, next, 110, &r1, CHECKS).expect("bind");
    let account = Account::local(log.id().clone())
        .connect_wallet(log.state())
        .expect("wallet");
    Home {
        store,
        log,
        account,
        device: d1,
        rot: r2,
        kit,
    }
}

impl Home {
    fn id(&self) -> PrincipalId {
        self.log.id().clone()
    }

    fn offer(&self, code: JoinCode, now: Timestamp) -> Offer {
        let own = self.device.public_key();
        Offer::open(&self.account, self.log.state(), &own, code, now).expect("offer")
    }
}

fn snapshot(log: &Log) -> (usize, State) {
    (log.entries().len(), log.state().clone())
}

/// The request as it is encoded, built by hand.
#[derive(serde::Serialize)]
struct Wire {
    v: u8,
    acct: PrincipalId,
    k: PublicKey,
    r: Digest,
    c: u32,
}

impl Wire {
    fn seal(&self, domain: &str, signer: &StoredKey) -> Vec<u8> {
        let payload = to_cbor(self).expect("encode");
        let envelope = Signed::seal(domain, payload, signer).expect("seal");
        envelope.to_bytes().expect("bytes")
    }
}

fn wire(account: PrincipalId, device: &StoredKey, rotation: Digest, c: u32) -> Wire {
    Wire {
        v: JOIN_REQUEST_VERSION,
        acct: account,
        k: device.public_key(),
        r: rotation,
        c,
    }
}

#[test]
fn a_code_is_six_digits_with_spaces_or_dashes_anywhere() {
    let want = code("123456");
    for text in ["123 456", "123-456", " 12-34 56 ", "1 2 3 4 5 6"] {
        assert_eq!(JoinCode::parse(text), Ok(want), "{text:?}");
    }
    let refused = [
        "",
        "12345",
        "1234567",
        "12345a",
        "abcdef",
        "123+456",
        "١٢٣٤٥٦",
        "１２３４５６",
    ];
    for text in refused {
        assert_eq!(
            JoinCode::parse(text),
            Err(AccountError::BadCode),
            "{text:?}"
        );
    }
    assert_eq!(CODE_DIGITS, 6);
}

#[test]
fn a_code_shows_as_two_groups_and_reads_back() {
    assert_eq!(code("012345").to_string(), "012 345");
    assert_eq!(code("000000").to_string(), "000 000");
    assert_eq!(code("999999").to_string(), "999 999");
    for text in ["000007", "012345", "500000", "999999"] {
        let c = code(text);
        assert_eq!(JoinCode::parse(&c.to_string()), Ok(c));
        let debug = format!("{c:?}");
        assert!(!debug.contains(text), "{debug}");
        assert!(!debug.contains(&c.to_string()), "{debug}");
    }
}

#[test]
fn a_random_code_always_has_six_digits() {
    let samples = [[0u8; 8], [0xff; 8], [1, 2, 3, 4, 5, 6, 7, 8], [0x80; 8]];
    for bytes in samples.into_iter().chain((0..=255u8).map(|b| [b; 8])) {
        let c = JoinCode::from_random(bytes);
        let shown = c.to_string();
        assert_eq!(shown.len(), CODE_DIGITS + 1);
        assert_eq!(JoinCode::parse(&shown), Ok(c));
    }
    assert_eq!(JoinCode::from_random([0; 8]), code("000000"));
}

#[test]
fn a_request_for_another_account_uses_no_try() {
    let h = wallet_home();
    let other = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    let (d, r) = (key(&h.store, "d2"), key(&h.store, "r2b"));
    let request = JoinRequest::new(other.id(), d.public_key(), fp(&r), c)
        .sign(&d)
        .expect("sign");
    let got = offer.receive(&request, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::OtherAccount)));
    assert_eq!(offer.tries_left(), CODE_TRIES);
    assert!(offer.is_open(1000));
}

#[test]
fn a_request_is_signed_by_the_key_it_names() {
    let h = wallet_home();
    let (d, r, x) = (key(&h.store, "d"), key(&h.store, "r"), key(&h.store, "x"));
    let request = JoinRequest::new(h.id(), d.public_key(), fp(&r), code("123456"));
    assert!(request.clone().sign(&x).is_err());
    assert!(request.sign(&d).is_ok());
}

#[test]
fn a_badly_signed_request_is_refused_without_using_a_try() {
    let h = wallet_home();
    let before = snapshot(&h.log);
    let (d, r, x) = (key(&h.store, "d"), key(&h.store, "r"), key(&h.store, "x"));
    let mut offer = h.offer(code("123456"), 1000);
    let body = wire(h.id(), &d, fp(&r), 123_456);
    // Signed by a key other than the one it names.
    let other_signer = body.seal(JOIN_REQUEST_DOMAIN, &x);
    // Signed by the named key, but not as a join request.
    let other_domain = body.seal("other-domain", &d);
    for bytes in [other_signer, other_domain] {
        let request = SignedJoinRequest::from_bytes(&bytes).expect("decodes");
        assert!(request.verify().is_err());
        let got = offer.receive(&request, h.log.state(), 1000);
        assert_eq!(got, Err(AccountError::Join(JoinRefused::BadRequest)));
    }
    assert_eq!(offer.tries_left(), CODE_TRIES);
    assert!(offer.is_open(1000));
    assert_eq!(snapshot(&h.log), before);
    // The same body properly signed goes through.
    let good = SignedJoinRequest::from_bytes(&body.seal(JOIN_REQUEST_DOMAIN, &d)).expect("ok");
    offer.receive(&good, h.log.state(), 1000).expect("receive");
}

#[test]
fn a_key_already_in_the_account_or_a_committed_rotation_is_refused() {
    let h = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    let r = key(&h.store, "r");
    let again = JoinRequest::new(h.id(), h.device.public_key(), fp(&r), c)
        .sign(&h.device)
        .expect("sign");
    let got = offer.receive(&again, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::AlreadyIn)));
    let d = key(&h.store, "d");
    let reused = JoinRequest::new(h.id(), d.public_key(), fp(&h.rot), c)
        .sign(&d)
        .expect("sign");
    let got = offer.receive(&reused, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::BadRequest)));
    // Nor is a device key a rotation key, the asking one's own or another's.
    for device in [&d, &h.device] {
        let same = JoinRequest::new(h.id(), d.public_key(), fp(device), c)
            .sign(&d)
            .expect("sign");
        let got = offer.receive(&same, h.log.state(), 1000);
        assert_eq!(got, Err(AccountError::Join(JoinRefused::BadRequest)));
    }
    assert_eq!(offer.tries_left(), CODE_TRIES);

    // With a wrong code it uses a try like any other, and the answer does
    // not say that the key is in the account.
    let wrong = JoinRequest::new(h.id(), h.device.public_key(), fp(&r), code("654321"))
        .sign(&h.device)
        .expect("sign");
    let got = offer.receive(&wrong, h.log.state(), 1000);
    assert_eq!(got, Err(AccountError::Join(JoinRefused::WrongCode)));
    assert_eq!(offer.tries_left(), CODE_TRIES - 1);
}

#[test]
fn a_computer_that_left_the_account_approves_nobody() {
    let mut h = wallet_home();
    let c = code("123456");
    let (d, r) = (key(&h.store, "d"), key(&h.store, "r"));
    let request = JoinRequest::new(h.id(), d.public_key(), fp(&r), c)
        .sign(&d)
        .expect("sign");
    let mut offer = h.offer(c, 1000);
    let mut pending = offer
        .receive(&request, h.log.state(), 1000)
        .expect("receive");

    // The kit takes the computer out while the person decides, and leaves
    // its rotation key committed.
    let kit2 = key(&h.store, "kit2");
    let next = vec![
        Commitment::device(&h.rot.public_key()),
        Commitment::recovery(&kit2.public_key()),
    ];
    let ops = vec![Op::RemoveKey(h.device.public_key())];
    h.log.append(ops, next, 1001, &h.kit, CHECKS).expect("kit");
    let before = snapshot(&h.log);
    let own_next = fp(&key(&h.store, "r3"));
    let got = approval_entry(&mut h.log, &mut pending, own_next, 1002, &h.rot, CHECKS);
    assert_eq!(got.map(|_| ()), Err(AccountError::NotADevice));
    assert_eq!(snapshot(&h.log), before, "nothing changed");
}

#[test]
fn a_request_reads_back_as_it_was_sent() {
    let h = wallet_home();
    let (d, r) = (key(&h.store, "d"), key(&h.store, "r"));
    let sent = JoinRequest::new(h.id(), d.public_key(), fp(&r), code("012345"))
        .sign(&d)
        .expect("sign");
    assert_eq!(*sent.envelope().signer(), d.public_key());
    let bytes = sent.to_bytes().expect("bytes");
    let read = SignedJoinRequest::from_bytes(&bytes).expect("read");
    assert_eq!(read.request(), sent.request());
    assert_eq!(read.id(), sent.id());
    assert_eq!(read, sent);
    // Printed, it shows neither the code nor the bytes that hold it.
    let debug = format!("{read:?}");
    assert!(debug.contains("JoinCode(..)"), "{debug}");
    assert!(
        !debug.contains("payload") && !debug.contains("12345"),
        "{debug}"
    );
    read.verify().expect("verifies");
    assert_eq!(read.id(), sent.envelope().id(JOIN_REQUEST_DOMAIN));
}

#[test]
fn a_request_that_does_not_decode_is_refused() {
    let h = wallet_home();
    let (d, r) = (key(&h.store, "d"), key(&h.store, "r"));
    let garbage: &[&[u8]] = &[b"", b"not a request", &[0xff; 16]];
    for bytes in garbage {
        assert!(SignedJoinRequest::from_bytes(bytes).is_err());
    }
    let body = wire(h.id(), &d, fp(&r), 999_999);
    let mut bytes = body.seal(JOIN_REQUEST_DOMAIN, &d);
    assert!(
        SignedJoinRequest::from_bytes(&bytes).is_ok(),
        "largest code"
    );
    bytes.push(0);
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "trailing");

    let mut later = wire(h.id(), &d, fp(&r), 123_456);
    later.v = JOIN_REQUEST_VERSION + 1;
    let bytes = later.seal(JOIN_REQUEST_DOMAIN, &d);
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "version");
    for c in [1_000_000, u32::MAX] {
        let bytes = wire(h.id(), &d, fp(&r), c).seal(JOIN_REQUEST_DOMAIN, &d);
        assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "code {c}");
    }
    // A payload that is not a request at all.
    let envelope = Signed::seal(JOIN_REQUEST_DOMAIN, b"hello".to_vec(), &d).expect("seal");
    let bytes = envelope.to_bytes().expect("bytes");
    assert!(SignedJoinRequest::from_bytes(&bytes).is_err(), "payload");
}

#[test]
fn every_refusal_has_its_own_words() {
    use JoinRefused::*;
    let all = [
        Expired,
        WrongCode,
        NoTriesLeft,
        Closed,
        StillWaiting,
        OtherAccount,
        AlreadyIn,
        BadRequest,
        Declined,
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut codes = std::collections::BTreeSet::new();
    for why in all {
        assert!(!why.words().is_empty());
        assert!(seen.insert(why.words()), "{why:?} repeats words");
        let (first, rest) = why.words().split_at(1);
        let shown = format!("{}{rest}", first.to_lowercase());
        assert_eq!(AccountError::Join(why).to_string(), shown);
        assert!(codes.insert(why.code()), "{why:?} repeats its code");
    }
}

/// A new computer's request with the right code.
fn ask(h: &Home, name: &str, c: JoinCode) -> (PublicKey, SignedJoinRequest) {
    let (d, r) = (key(&h.store, name), key(&h.store, &format!("{name}-r")));
    let request = JoinRequest::new(h.id(), d.public_key(), fp(&r), c);
    (d.public_key(), request.sign(&d).expect("sign"))
}

fn told(offer: &mut Offer, request: &SignedJoinRequest, h: &Home, now: Timestamp) -> JoinRefused {
    match offer.receive(request, h.log.state(), now) {
        Err(AccountError::Join(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn closing_the_offer_cancels_the_approval_that_waits() {
    let mut h = wallet_home();
    let c = code("123456");
    let (_, request) = ask(&h, "d", c);
    let mut offer = h.offer(c, 1000);
    let mut pending = offer
        .receive(&request, h.log.state(), 1000)
        .expect("receive");
    offer.close();
    let before = snapshot(&h.log);
    let own_next = fp(&key(&h.store, "r3"));
    let got = approval_entry(&mut h.log, &mut pending, own_next, 1001, &h.rot, CHECKS);
    let closed = Err(AccountError::Join(JoinRefused::Closed));
    assert_eq!(got.map(|_| ()), closed);
    assert_eq!(snapshot(&h.log), before, "nothing changed");
    // A no after that changes nothing either.
    pending.refuse();
    assert_eq!(told(&mut offer, &request, &h, 1002), JoinRefused::Closed);
}

#[test]
fn an_answer_is_told_after_the_code_s_time_too() {
    let mut h = wallet_home();
    let c = code("123456");
    let late = 1000 + CODE_SECONDS;

    let (_, no) = ask(&h, "no", c);
    let mut offer = h.offer(c, 1000);
    let pending = offer.receive(&no, h.log.state(), 1000).expect("receive");
    pending.refuse();
    offer.close();
    assert_eq!(told(&mut offer, &no, &h, late), JoinRefused::Declined);
    // Any other request learns only that the time is up.
    let (_, other) = ask(&h, "other", c);
    assert_eq!(told(&mut offer, &other, &h, late), JoinRefused::Expired);

    // With no answer in time, the time is what it is told.
    let (_, none) = ask(&h, "none", c);
    let mut offer = h.offer(c, 1000);
    let pending = offer.receive(&none, h.log.state(), 1000).expect("receive");
    assert_eq!(
        told(&mut offer, &none, &h, late - 1),
        JoinRefused::StillWaiting
    );
    assert_eq!(told(&mut offer, &none, &h, late), JoinRefused::Expired);
    drop(pending);

    let (device, yes) = ask(&h, "yes", c);
    let mut offer = h.offer(c, 1000);
    let mut pending = offer.receive(&yes, h.log.state(), 1000).expect("receive");
    let r3 = key(&h.store, "r3");
    approval_entry(&mut h.log, &mut pending, fp(&r3), 1001, &h.rot, CHECKS).expect("approve");
    offer.close();
    assert_eq!(told(&mut offer, &yes, &h, late), JoinRefused::AlreadyIn);
    // Taken out again, it needs a new code.
    let next = h.log.state().next.clone().into_iter();
    let next = next.filter(|n| n.key != fp(&h.kit)).collect::<Vec<_>>();
    let kit2 = Commitment::recovery(&key(&h.store, "kit2").public_key());
    let next = [next, vec![kit2]].concat();
    let ops = vec![Op::RemoveKey(device)];
    h.log.append(ops, next, 1002, &h.kit, CHECKS).expect("kit");
    assert_eq!(told(&mut offer, &yes, &h, late), JoinRefused::Closed);
}

#[test]
fn an_approval_follows_an_entry_dated_ahead_of_this_clock() {
    // The log's last entry is dated 110; this computer's clock says 50.
    let mut h = wallet_home();
    let c = code("123456");
    let (device, request) = ask(&h, "d", c);
    let mut offer = h.offer(c, 40);
    let mut pending = offer.receive(&request, h.log.state(), 45).expect("receive");
    let r3 = key(&h.store, "r3");
    let state =
        approval_entry(&mut h.log, &mut pending, fp(&r3), 50, &h.rot, CHECKS).expect("approve");
    assert!(state.keys.contains_key(&device));
    assert_eq!(state.at, 110, "times in a log never go back");
}

#[test]
fn a_device_key_the_account_commits_already_is_refused() {
    let h = wallet_home();
    let c = code("123456");
    let mut offer = h.offer(c, 1000);
    let r = key(&h.store, "r");
    for committed in [&h.rot, &h.kit] {
        let request = JoinRequest::new(h.id(), committed.public_key(), fp(&r), c);
        let request = request.sign(committed).expect("sign");
        let why = told(&mut offer, &request, &h, 1000);
        assert_eq!(why, JoinRefused::BadRequest);
    }
    assert!(offer.is_open(1000));
}
