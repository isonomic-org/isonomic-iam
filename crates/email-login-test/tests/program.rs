// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The test program over its connection, and what it keeps.

mod common;

use common::*;
use email_login_test::{serve, LocalService, TestLogin, MAILBOX, STATE, TEST_ONLY};
use iam_account::{Email, Reach};
use iam_email_login::mock::MockService;
use iam_email_login::{Client, LoginError, Refusal, Service, MAX_BYTES};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;

#[test]
fn two_computers_sign_in_over_the_connection() {
    let dir = Dir::new();
    let mut service = start(&dir.0);
    let (device, log) = first_sign_in(&mut service, &dir.0, "ana@home.test");
    let joined = join(&mut service, &dir.0, "ana@home.test");
    assert_eq!(joined.log.id(), log.id());

    let first = Client::new(&device, Reach::default());
    let held = first.fetch(&mut service, &log, now()).expect("fetch");
    assert_eq!(held.log.state().keys.len(), 2);
    let mail = mailbox(&dir.0);
    assert!(mail.contains("To: ana@home.test\nA new computer signed in to your account."));
    assert_eq!(mail.matches("To: ").count(), 3);
    assert_eq!(mail.matches(TEST_ONLY).count(), 3);
}

#[test]
fn accounts_are_there_after_a_restart() {
    let dir = Dir::new();
    let mut before = direct(&dir.0);
    let (ana, log) = first_sign_in(&mut before, &dir.0, "ana@home.test");
    let (_, other) = first_sign_in(&mut before, &dir.0, "ben@home.test");
    let client = Client::new(&ana, Reach::default());
    assert_eq!(client.set_strict(&mut before, &other, true, now()), {
        Err(LoginError::NotThisAccount)
    });
    let second = join(&mut before, &dir.0, "ana@home.test");
    drop(before);

    let mut after = direct(&dir.0);
    let held = client.fetch(&mut after, &log, now()).expect("fetch");
    assert_eq!(held.log.entries(), second.log.entries());
    assert_eq!(held.managed, second.managed);
    assert_eq!(held.admissions.len(), 1);
    // The managed key came back too: it lets a third computer in.
    let third = join(&mut after, &dir.0, "ana@home.test");
    assert_eq!(third.log.state().keys.len(), 3);
    assert_eq!(
        join(&mut after, &dir.0, "ben@home.test").log.id(),
        other.id()
    );
    // The hour's codes are still counted: ana had three, two are left.
    let email = Email::parse("ana@home.test").expect("email");
    for _ in 0..2 {
        let fresh = key(&store(), "d");
        let asked = Client::new(&fresh, Reach::default()).begin(&mut after, &email, now());
        assert!(asked.is_ok());
    }
    drop(after);
    let asked = client.begin(&mut direct(&dir.0), &email, now());
    assert_eq!(asked, Err(LoginError::Refused(Refusal::TooManyCodes)));
}

#[test]
fn a_sign_in_under_way_starts_over_after_a_restart() {
    let dir = Dir::new();
    let device = key(&store(), "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana@home.test").expect("email");
    let asked = client.begin(&mut direct(&dir.0), &email, now());
    let found = client.verify(
        &mut direct(&dir.0),
        &asked.expect("begin"),
        &code(&dir.0),
        now(),
    );
    assert!(matches!(
        found,
        Err(LoginError::Refused(Refusal::NoChallenge))
    ));
}

#[test]
fn an_address_that_could_be_somebodys_is_refused() {
    let dir = Dir::new();
    let mut service = direct(&dir.0);
    let device = key(&store(), "d");
    let client = Client::new(&device, Reach::default());
    for address in [
        "ana@example.org",
        "ana@test",
        "ana@home.test.org",
        "a@xtest.co",
    ] {
        // Some of these are no address at all, which is as good.
        let Ok(email) = Email::parse(address) else {
            continue;
        };
        let asked = client.begin(&mut service, &email, now());
        let why = Err(LoginError::Refused(Refusal::TestAddressOnly));
        assert_eq!(asked, why, "{address}");
    }
    assert!(!dir.0.join(MAILBOX).exists());
    let email = Email::parse("ana@example.com").expect("email");
    assert!(client.begin(&mut service, &email, now()).is_ok());
}

#[test]
fn what_is_no_request_is_dropped_and_the_next_one_answered() {
    let dir = Dir::new();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let to = listener.local_addr().expect("address");
    let mut login = TestLogin::open(&dir.0, now()).expect("open");
    std::thread::spawn(move || serve(listener, &mut login, &mut std::io::sink()));

    let too_long = u32::try_from(MAX_BYTES + 1).expect("small").to_be_bytes();
    let web = b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    for bytes in [&web[..], &too_long[..], &[0; 4], &[]] {
        let mut stream = TcpStream::connect(to).expect("connect");
        stream.write_all(bytes).expect("write");
        stream.shutdown(std::net::Shutdown::Write).expect("done");
        let mut answer = Vec::new();
        // The end of the connection, or its reset; never an answer.
        let _ = stream.read_to_end(&mut answer);
        assert!(answer.is_empty());
    }
    // Many that say nothing hold nobody up.
    let _idle: Vec<_> = (0..20).map(|_| TcpStream::connect(to)).collect();
    let started = std::time::Instant::now();
    // A message that is no signed request gets the refusal.
    let mut service = LocalService::new(to.port());
    let answer = service.call(b"hello").expect("an answer");
    let answer = iam_email_login::Reply::decode(&answer).expect("decodes");
    let why = iam_email_login::Answer::Refused(Refusal::BadRequest);
    assert_eq!(answer, why);
    assert!(started.elapsed().as_secs() < 4);
}

#[test]
fn a_clock_that_was_ahead_once_shuts_nobody_out() {
    let dir = Dir::new();
    let day = 86_400;
    let device = key(&store(), "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana@home.test").expect("email");
    let mut ahead = MockService::new(now() + day);
    client
        .begin(&mut ahead, &email, now() + day)
        .expect("begin");
    drop(direct(&dir.0));
    std::fs::write(dir.0.join(STATE), ahead.save().expect("save")).expect("write");
    first_sign_in(&mut direct(&dir.0), &dir.0, "ana@home.test");
}

#[test]
fn nothing_is_answered_once_it_cannot_save() {
    let dir = Dir::new();
    let mut service = direct(&dir.0);
    let (device, log) = first_sign_in(&mut service, &dir.0, "ana@home.test");
    let client = Client::new(&device, Reach::default());
    let kept = std::fs::read(dir.0.join(STATE)).expect("state");
    let mail = mailbox(&dir.0);

    // A second program on the same folder writes to it.
    let mut second = direct(&dir.0);
    let email = Email::parse("ben@home.test").expect("email");
    client.begin(&mut second, &email, now()).expect("begin");
    let mail_now = mailbox(&dir.0);
    assert_ne!(mail, mail_now);
    let strict = client.set_strict(&mut service, &log, true, now());
    assert_eq!(strict, Err(LoginError::Unreachable));

    // Not even when the file is as it left it again.
    std::fs::write(dir.0.join(STATE), &kept).expect("write");
    let strict = client.set_strict(&mut service, &log, true, now());
    assert_eq!(strict, Err(LoginError::Unreachable));
    assert_eq!(mailbox(&dir.0), mail_now);
    let held = client.fetch(&mut direct(&dir.0), &log, now());
    assert!(!held.expect("fetch").strict);
}

#[test]
fn a_damaged_accounts_file_is_refused_and_left_alone() {
    let dir = Dir::new();
    first_sign_in(&mut direct(&dir.0), &dir.0, "ana@home.test");
    let path = dir.0.join(STATE);
    let whole = std::fs::read(&path).expect("state");
    for len in 0..whole.len() {
        let cut = MockService::restore(&whole[..len], now());
        assert!(cut.is_err(), "{len}");
    }
    for cut in [&whole[..0], &whole[..whole.len() - 1]] {
        std::fs::write(&path, cut).expect("write");
        assert!(TestLogin::open(&dir.0, now()).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), cut);
    }
}

#[cfg(unix)]
#[test]
fn only_this_person_can_read_the_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new();
    first_sign_in(&mut direct(&dir.0), &dir.0, "ana@home.test");
    let mode = |path: &Path| {
        let found = std::fs::metadata(path).expect("metadata");
        found.permissions().mode() & 0o777
    };
    assert_eq!(mode(&dir.0), 0o700);
    assert_eq!(mode(&dir.0.join(STATE)), 0o600);
    assert_eq!(mode(&dir.0.join(MAILBOX)), 0o600);

    // A folder others can look into is not used.
    let open = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&dir.0, open).expect("open it");
    assert!(TestLogin::open(&dir.0, now()).is_err());
}
