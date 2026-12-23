// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The program in a folder of its own, and sign-ins over it.

#![allow(dead_code)]

use email_login_test::{serve, LocalService, TestLogin, MAILBOX};
use iam_account::managed::{commit_managed_entry, commitment};
use iam_account::{Email, Reach};
use iam_email_login::{Client, Code, Joined, Service, Verified};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer, Timestamp};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// A folder of its own for each test, removed at the end.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new() -> Self {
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

pub fn now() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.expect("clock").as_secs()
}

/// Starts the program on the folder. It answers until the tests end.
pub fn start(folder: &Path) -> LocalService {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("address").port();
    let mut login = TestLogin::open(folder, now()).expect("open");
    std::thread::spawn(move || serve(listener, &mut login, &mut std::io::sink()));
    LocalService::new(port)
}

/// The program without a connection.
pub struct Direct(pub TestLogin);

impl Service for Direct {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, iam_email_login::Unreachable> {
        let answer = self.0.answer(request, now(), &mut std::io::sink());
        answer.map_err(|_| iam_email_login::Unreachable)
    }
}

pub fn direct(folder: &Path) -> Direct {
    Direct(TestLogin::open(folder, now()).expect("open"))
}

pub fn mailbox(folder: &Path) -> String {
    std::fs::read_to_string(folder.join(MAILBOX)).expect("mailbox")
}

/// The newest code in the mailbox, as a tester reads it.
pub fn code(folder: &Path) -> Code {
    let mail = mailbox(folder);
    let says = "Your sign-in code is ";
    let line = mail.lines().rev().find_map(|l| l.strip_prefix(says));
    Code::parse(line.expect("a code")).expect("six digits")
}

pub fn key(store: &Arc<dyn KeyStore>, label: &str) -> StoredKey {
    StoredKey::generate(store.clone(), KeyAlg::P256, label).expect("key")
}

pub fn store() -> Arc<dyn KeyStore> {
    Arc::new(MemoryKeyStore::new())
}

/// A computer with a local identity makes it an email account.
pub fn first_sign_in(service: &mut dyn Service, folder: &Path, address: &str) -> (StoredKey, Log) {
    let (device, _, log) = first_sign_in_with(service, folder, address, true);
    (device, log)
}

/// The same, with its rotation key as well, and with a recovery key in the
/// log or none.
pub fn first_sign_in_with(
    service: &mut dyn Service,
    folder: &Path,
    address: &str,
    recovery: bool,
) -> (StoredKey, StoredKey, Log) {
    let (store, at) = (store(), now());
    let (device, r1, r2) = (key(&store, "d"), key(&store, "r1"), key(&store, "r2"));
    let kit = Commitment::recovery(&key(&store, "kit").public_key());
    let kit = recovery.then_some(kit);
    let own = |k: &StoredKey| Commitment::device(&k.public_key());
    let add = vec![Op::add(device.public_key())];
    let mut log = Log::create(
        Kind::Person,
        None,
        add,
        [own(&r1)].into_iter().chain(kit).collect(),
        at,
        &device,
    )
    .expect("log");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse(address).expect("email");
    let asked = client.begin(service, &email, at).expect("begin");
    let found = client.verify(service, &asked, &code(folder), at);
    assert!(matches!(found, Ok(Verified::NoAccount)));
    let managed = client
        .new_account(service, &asked, &log, at)
        .expect("managed key");
    let next = [own(&r2), commitment(managed)].into_iter().chain(kit);
    let next = next.collect();
    commit_managed_entry(&mut log, managed, next, at, &r1, &[]).expect("commit");
    client
        .register(service, &asked, &log, managed, at)
        .expect("register");
    (device, r2, log)
}

/// Another computer signs in to the account with the code alone.
pub fn join(service: &mut dyn Service, folder: &Path, address: &str) -> Joined {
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
