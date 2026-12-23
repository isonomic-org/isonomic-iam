// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A signed request sent again while its time is in the clock window: the
//! calls whose repeat could do harm are refused, the others are answered
//! as the module text of `wire` says.

mod common;

use common::*;
use iam_account::managed::{commit_managed_entry, commitment};
use iam_account::{devices, sign_out_entry};
use iam_email_login::mock::MockService;
use iam_email_login::{
    Answer, Call, ChallengeId, Code, Found, LoginError, Refusal, Reply, Request, Service,
    Unreachable, CLOCK_SKEW_SECS,
};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{Digest, Signer};
use id_keys::{KeyStore, StoredKey};
use std::sync::Arc;

/// Passes requests on to the mock and keeps a copy of each, as someone
/// who sees them on the way would.
struct Tap<'a> {
    mock: &'a mut MockService,
    sent: Vec<Vec<u8>>,
}

impl<'a> Tap<'a> {
    fn new(mock: &'a mut MockService) -> Self {
        Tap {
            mock,
            sent: Vec::new(),
        }
    }

    fn last(&self) -> Vec<u8> {
        self.sent.last().cloned().expect("a request was sent")
    }
}

impl Service for Tap<'_> {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        self.sent.push(request.to_vec());
        self.mock.call(request)
    }
}

/// Sends `request` again, as it was, and reads the answer.
fn again(mock: &mut MockService, request: &[u8]) -> Answer {
    let reply = mock.call(request).expect("reply");
    Reply::decode(&reply).expect("decode")
}

#[test]
fn which_calls_are_taken_once() {
    let store = store();
    let d = key(&store, "d");
    let id = other_identity(&store, "id").id().clone();
    let challenge = ChallengeId([1; 16]);
    let digest = d.public_key().fingerprint();
    let calls = [
        (
            Call::Begin {
                email: ADDRESS.into(),
            },
            true,
        ),
        (
            Call::Verify {
                challenge,
                code: Code::parse("123456").expect("code").into(),
            },
            true,
        ),
        (
            Call::NewAccount {
                challenge,
                id: id.clone(),
            },
            true,
        ),
        (
            Call::SetStrict {
                id: id.clone(),
                on: true,
            },
            true,
        ),
        (
            Call::Register {
                challenge,
                log: vec![],
            },
            false,
        ),
        (
            Call::Join {
                challenge,
                head: digest,
                rotation: digest,
                approval: None,
            },
            false,
        ),
        (Call::Fetch { id }, false),
        (Call::Update { log: vec![] }, false),
    ];
    for (call, once) in calls {
        assert_eq!(call.once(), once, "{call:?}");
    }
}

#[test]
fn two_requests_for_the_same_call_differ() {
    let store = store();
    let d = key(&store, "d");
    let call = Call::Begin {
        email: ADDRESS.into(),
    };
    let one = Request::seal(call.clone(), T0, &d).expect("seal");
    let two = Request::seal(call, T0, &d).expect("seal");
    let (one, _) = Request::open(&one).expect("open");
    let (two, _) = Request::open(&two).expect("open");
    assert_eq!((one.at, &one.call), (two.at, &two.call));
    assert_ne!(one.nonce, two.nonce);
}

#[test]
fn a_request_for_a_code_sent_again_mails_nothing() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let mail = email(ADDRESS);
    let mut tap = Tap::new(&mut mock);
    client(&d).begin(&mut tap, &mail, T0).expect("begin");
    let begin = tap.last();
    let code = mock.last_code(&mail).expect("code");
    let sent = mock.outbox().len();

    // Even once the wait for another code is over.
    mock.advance(CLOCK_SKEW_SECS - 1);
    assert_eq!(again(&mut mock, &begin), Answer::Refused(Refusal::Repeated));
    assert_eq!(mock.outbox().len(), sent, "no code mailed");
    assert_eq!(mock.last_code(&mail), Some(code));

    // Out of the window, the clock refuses it.
    mock.advance(2);
    assert_eq!(again(&mut mock, &begin), Answer::Refused(Refusal::Clock));

    // The computer itself can still ask again.
    let now = mock.now();
    assert!(client(&d).begin(&mut mock, &mail, now).is_ok());
}

#[test]
fn a_code_sent_again_uses_up_no_try_and_shows_nothing() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");

    let mut tap = Tap::new(&mut mock);
    let r = c.verify(&mut tap, &challenge, &wrong(&code), T0);
    assert!(r.is_err());
    let bad = tap.last();
    for _ in 0..5 {
        assert_eq!(again(&mut mock, &bad), Answer::Refused(Refusal::Repeated));
    }
    // The person typing the same wrong code again is a new request.
    let r = c.verify(&mut mock, &challenge, &wrong(&code), T0).err();
    assert_eq!(r, Some(refusal(Refusal::WrongCode(3))));

    let mut tap = Tap::new(&mut mock);
    c.verify(&mut tap, &challenge, &code, T0).expect("verify");
    let right = tap.last();
    assert_eq!(again(&mut mock, &right), Answer::Refused(Refusal::Repeated));
}

#[test]
fn a_request_for_the_first_managed_key_sent_again_changes_nothing() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let local = other_identity(&store, "local");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    c.verify(&mut mock, &challenge, &code, T0).expect("verify");
    let mut tap = Tap::new(&mut mock);
    c.new_account(&mut tap, &challenge, &local, T0)
        .expect("new");
    let ask = tap.last();
    assert_eq!(again(&mut mock, &ask), Answer::Refused(Refusal::Repeated));
    assert_eq!(mock.managed_keys(), 1);
}

#[test]
fn an_older_strict_sign_in_call_sent_again_does_not_undo_a_newer_one() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    let c = client(&first.device);
    let now = mock.now();
    let mut tap = Tap::new(&mut mock);
    assert_eq!(c.set_strict(&mut tap, &first.log, false, now), Ok(false));
    let off = tap.last();
    assert_eq!(c.set_strict(&mut mock, &first.log, true, now), Ok(true));

    assert_eq!(again(&mut mock, &off), Answer::Refused(Refusal::Repeated));
    let held = c.fetch(&mut mock, &first.log, now).expect("fetch");
    assert!(held.strict, "strict sign-in stays on");
}

#[test]
fn a_registration_sent_again_is_refused_for_its_used_code() {
    let mut mock = MockService::new(T0);
    let store = store();
    let d = key(&store, "d");
    let mail = email(ADDRESS);
    let c = client(&d);
    let challenge = c.begin(&mut mock, &mail, T0).expect("begin");
    let code = mock.last_code(&mail).expect("code");
    c.verify(&mut mock, &challenge, &code, T0).expect("verify");
    let mut first = first_log(&store, &d);
    let m = c
        .new_account(&mut mock, &challenge, &first.0, T0)
        .expect("new");
    first.commit(m);
    let mut tap = Tap::new(&mut mock);
    c.register(&mut tap, &challenge, &first.0, m, T0)
        .expect("register");
    let register = tap.last();
    let held = mock.log_of(first.0.id()).map(<[_]>::to_vec);

    let answer = again(&mut mock, &register);
    assert_eq!(answer, Answer::Refused(Refusal::NoChallenge));
    assert_eq!(mock.log_of(first.0.id()).map(<[_]>::to_vec), held);
}

#[test]
fn a_join_sent_again_lets_nobody_else_in() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let second = computer(&first.store, "second");
    let (challenge, found) = sign_in(&mut mock, &second.device, &first.email);
    let held = account(found);
    let now = mock.now();
    let mut tap = Tap::new(&mut mock);
    let joined = client(&second.device)
        .join(&mut tap, &challenge, &held, fp(&second.rotation), None, now)
        .expect("join");
    let join = tap.last();
    let mail = mock.outbox().len();

    let answer = again(&mut mock, &join);
    assert!(matches!(answer, Answer::Refused(_)), "{answer:?}");
    assert_eq!(mock.log_of(&first.local), Some(joined.log.entries()));
    assert_eq!(mock.outbox().len(), mail, "nobody is told twice");
}

#[test]
fn a_fetch_or_an_update_sent_again_changes_nothing() {
    let (mut mock, first, second, joined) = two_computers();
    let now = mock.now();
    let c1 = client(&first.device);
    let mut tap = Tap::new(&mut mock);
    let held = c1.fetch(&mut tap, &first.log, now).expect("fetch");
    let fetch = tap.last();
    match again(&mut mock, &fetch) {
        Answer::Account(copy) => assert_eq!(copy.log, held.log.entries()),
        other => panic!("expected the account, got {other:?}"),
    }

    let mut after = joined.log.clone();
    let mut next = joined.log.state().next.clone();
    next.retain(|c| *c != dev(&second.rotation));
    sign_out_entry(&mut after, &second.device, next, now, &second.rotation, &[]).expect("out");
    let mut tap = Tap::new(&mut mock);
    let c2 = client(&second.device);
    assert_eq!(c2.update(&mut tap, &joined.log, &after, now), Ok(true));
    let update = tap.last();
    // The computer that signed it is out now, so the copy is refused.
    let answer = again(&mut mock, &update);
    assert_eq!(answer, Answer::Refused(Refusal::NotAComputer));
    assert_eq!(mock.log_of(&first.local), Some(after.entries()));

    // From a computer still in the account, the log the email login holds
    // already is taken each time and changes nothing.
    let call = Call::Update {
        log: after.entries().to_vec(),
    };
    let same = Request::seal(call, now, &first.device).expect("seal");
    for _ in 0..2 {
        assert_eq!(again(&mut mock, &same), Answer::Updated { managed: true });
        assert_eq!(mock.log_of(&first.local), Some(after.entries()));
    }
    assert_eq!(devices(&after).len(), 1);
}

fn refusal(r: Refusal) -> LoginError {
    LoginError::Refused(r)
}

/// A local identity's log, its first rotation key, the one it commits
/// next and the recovery commitment.
struct FirstLog(Log, StoredKey, StoredKey, Commitment);

fn first_log(store: &Arc<dyn KeyStore>, d: &StoredKey) -> FirstLog {
    let (r1, r2, kit) = (key(store, "r1"), key(store, "r2"), key(store, "kit"));
    let rec = Commitment::recovery(&kit.public_key());
    let add = vec![Op::add(d.public_key())];
    let next = vec![dev(&r1), rec];
    let log = Log::create(Kind::Person, None, add, next, T0, d).expect("log");
    FirstLog(log, r1, r2, rec)
}

impl FirstLog {
    fn commit(&mut self, m: Digest) {
        let next = vec![dev(&self.2), commitment(m), self.3];
        commit_managed_entry(&mut self.0, m, next, T0, &self.1, &[]).expect("commit");
    }
}

#[test]
fn the_found_account_is_not_handed_out_twice() {
    let mut mock = MockService::new(T0);
    let first = first_sign_in(&mut mock, ADDRESS);
    mock.advance(60);
    let other = computer(&first.store, "other");
    let now = mock.now();
    let c = client(&other.device);
    let challenge = c.begin(&mut mock, &first.email, now).expect("begin");
    let code = mock.last_code(&first.email).expect("code");
    let mut tap = Tap::new(&mut mock);
    c.verify(&mut tap, &challenge, &code, now).expect("verify");
    let verify = tap.last();
    let answer = again(&mut mock, &verify);
    assert!(!matches!(answer, Answer::Verified(Found::Account(_))));
    assert_eq!(answer, Answer::Refused(Refusal::Repeated));
}
