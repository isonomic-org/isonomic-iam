// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The test program over its connection, and what it keeps.

use email_login_test::{serve, LocalService, TestLogin, MAILBOX, STATE, TEST_ONLY};
use iam_account::managed::{commit_managed_entry, commitment};
use iam_account::{Email, Reach};
use iam_email_login::mock::MockService;
use iam_email_login::{Client, Code, Joined, LoginError, Refusal, Service, Verified, MAX_BYTES};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer, Timestamp};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// A folder of its own for each test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("email-login-test-{}-{n}", std::process::id());
        Dir(std::env::temp_dir().join(name))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("clock").as_secs()
}

/// Starts the program on the folder. It answers until the tests end.
fn start(folder: &Path) -> LocalService {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("address").port();
    let mut login = TestLogin::open(folder, now()).expect("open");
    std::thread::spawn(move || serve(listener, &mut login, &mut std::io::sink()));
    LocalService::new(port)
}

/// The program without a connection.
struct Direct(TestLogin);

impl Service for Direct {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, iam_email_login::Unreachable> {
        let answer = self.0.answer(request, now(), &mut std::io::sink());
        answer.map_err(|_| iam_email_login::Unreachable)
    }
}

fn direct(folder: &Path) -> Direct {
    Direct(TestLogin::open(folder, now()).expect("open"))
}

fn mailbox(folder: &Path) -> String {
    std::fs::read_to_string(folder.join(MAILBOX)).expect("mailbox")
}

/// The newest code in the mailbox, as a tester reads it.
fn code(folder: &Path) -> Code {
    let mail = mailbox(folder);
    let says = "Your sign-in code is ";
    let line = mail.lines().rev().find_map(|l| l.strip_prefix(says));
    Code::parse(line.expect("a code")).expect("six digits")
}

fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

fn store() -> Arc<dyn KeyStore> {
    Arc::new(MemoryKeyStore::new())
}

/// A computer with a local identity makes it an email account.
fn first_sign_in(service: &mut dyn Service, folder: &Path, address: &str) -> (StoredKey, Log) {
    let (store, at) = (store(), now());
    let (device, r1, r2) = (key(&store, "d"), key(&store, "r1"), key(&store, "r2"));
    let kit = Commitment::recovery(&key(&store, "kit").public_key());
    let own = |k: &StoredKey| Commitment::device(&k.public_key());
    let add = vec![Op::add(device.public_key())];
    let mut log =
        Log::create(Kind::Person, None, add, vec![own(&r1), kit], at, &device).expect("log");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse(address).expect("email");
    let asked = client.begin(service, &email, at).expect("begin");
    let found = client.verify(service, &asked, &code(folder), at);
    assert!(matches!(found, Ok(Verified::NoAccount)));
    let managed = client
        .new_account(service, &asked, &log, at)
        .expect("managed key");
    let next = vec![own(&r2), commitment(managed), kit];
    commit_managed_entry(&mut log, managed, next, at, &r1, &[]).expect("commit");
    client
        .register(service, &asked, &log, managed, at)
        .expect("register");
    (device, log)
}

/// Another computer signs in to the account with the code alone.
fn join(service: &mut dyn Service, folder: &Path, address: &str) -> Joined {
    let (store, at) = (store(), now());
    let (device, rotation) = (key(&store, "d"), key(&store, "r"));
    let client = Client::new(&device, Reach::default());
    let email = Email::parse(address).expect("email");
    let asked = client.begin(service, &email, at).expect("begin");
    let found = client.verify(service, &asked, &code(folder), at);
    let Ok(Verified::Account(held)) = found else {
        panic!("expected an account");
    };
    let rotation = rotation.public_key().fingerprint();
    let joined = client.join(service, &asked, &held, rotation, None, at);
    let joined = joined.expect("join");
    assert!(joined.log.state().keys.contains_key(&device.public_key()));
    joined
}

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
