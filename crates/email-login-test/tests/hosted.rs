// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The way to a hosted test login, against one that speaks HTTP on this
//! computer.

mod common;

use common::*;
use email_login_test::{HostedError, HostedService, TestLogin, WalletLogError};
use iam_account::{Email, Reach};
use iam_email_login::{
    Answer, Call, Client, LoginError, Refusal, Reply, Request, Service, Verified, MAX_BYTES,
};
use id_core::log::{Commitment, Kind, Log, Op};
use id_core::Signer;
use id_eth::{EthBinding, EthKey};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

const KEY: &str = "a test key of more than 32 characters";
const TEST_MODE: &str = r#"{"mode":"test","attestation":null}"#;

type Asked = Arc<Mutex<Vec<String>>>;

/// One request: its first line, its test key and its body.
fn read(stream: &TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut from = BufReader::new(stream);
    let (mut first, mut key, mut len) = (String::new(), String::new(), 0);
    from.read_line(&mut first).ok()?;
    loop {
        let mut line = String::new();
        from.read_line(&mut line).ok()?;
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        match name.to_lowercase().as_str() {
            "isonomic-test-key" => key = value.to_string(),
            "content-length" => len = value.parse().ok()?,
            _ => {}
        }
    }
    let mut body = vec![0; len];
    from.read_exact(&mut body).ok()?;
    Some((first.trim_end().to_string(), key, body))
}

/// Answers every request with what `how` makes of it: a status, headers of
/// its own and a body. Returns the address, and what was asked for.
fn serve(
    mut how: impl FnMut(&str, &str, &[u8]) -> (u16, String, Vec<u8>) + Send + 'static,
) -> (String, Asked) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let to = format!("http://{}", listener.local_addr().expect("address"));
    let asked = Asked::default();
    let list = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("stream");
            let Some((first, key, body)) = read(&stream) else {
                continue;
            };
            let what = first.trim_end_matches(" HTTP/1.1").to_string();
            list.lock().expect("list").push(what.clone());
            let (status, head, body) = how(&what, &key, &body);
            let len = body.len();
            let head = format!("HTTP/1.1 {status} -\r\ncontent-length: {len}\r\n{head}\r\n");
            let _ = stream.write_all(&[head.as_bytes(), &body].concat());
        }
    });
    (to, asked)
}

/// Always the same answer.
fn says(status: u16, head: &str, body: &str) -> (String, Asked) {
    let (head, body) = (head.to_string(), body.as_bytes().to_vec());
    serve(move |_, _, _| (status, head.clone(), body.clone()))
}

/// The test program behind HTTP, as a hosted one answers.
fn hosted(dir: &Dir) -> (HostedService, Asked) {
    let folder = dir.0.clone();
    let mut login = TestLogin::open(&folder, now()).expect("open");
    let (to, asked) = serve(move |what, key, body| {
        let answer = match what {
            _ if key != KEY => return (403, String::new(), Vec::new()),
            "GET /v1/attestation" => TEST_MODE.into(),
            _ if what.starts_with("GET /v1/test/mail/") => {
                let code = code(&folder);
                format!(
                    r#"[{{"subject":"000000 is old","text":""}},
                        {{"subject":"{} is your code","text":""}},
                        {{"subject":"A new computer","text":""}}]"#,
                    code.digits()
                )
                .into()
            }
            _ => login
                .answer(body, now(), &mut std::io::sink())
                .expect("answer"),
        };
        (200, String::new(), answer)
    });
    (HostedService::connect(&to, KEY).expect("connect"), asked)
}

#[test]
fn each_request_goes_to_its_path() {
    let dir = Dir::new();
    let (mut service, asked) = hosted(&dir);
    let (device, log) = first_sign_in(&mut service, &dir.0, "ana@home.test");
    let joined = join(&mut service, &dir.0, "ana@home.test");
    let client = Client::new(&device, Reach::default());
    let held = client.fetch(&mut service, &log, now()).expect("fetch");
    assert_eq!(held.log.entries(), joined.log.entries());
    client
        .set_strict(&mut service, &held.log, true, now())
        .expect("strict");

    let mut asked = asked.lock().expect("list").clone();
    let id = log.id().as_str();
    for what in &mut asked {
        // The challenge is another one each time.
        if let Some(rest) = what.strip_prefix("POST /v1/signin/challenges/") {
            let (challenge, end) = rest.split_once('/').expect("two parts");
            assert_eq!((challenge.len(), end), (32, "answer"));
            *what = "POST a code".into();
        }
    }
    let fetch = format!("POST /v1/logs/{id}");
    let expected = [
        "GET /v1/attestation",
        "POST /v1/signin/challenges",
        "POST a code",
        "POST /v1/signin/accounts",
        "POST /v1/signin/accounts",
        "POST /v1/signin/challenges",
        "POST a code",
        "POST /v1/signin/admissions",
        &fetch,
        "POST /v1/signin/settings",
    ];
    assert_eq!(asked, expected);
}

#[test]
fn a_changed_key_log_goes_to_its_account() {
    let dir = Dir::new();
    let (mut service, asked) = hosted(&dir);
    let (device, log) = first_sign_in(&mut service, &dir.0, "ana@home.test");
    let client = Client::new(&device, Reach::default());
    // The same log again changes nothing, and is sent all the same.
    let sent = client.update(&mut service, &log, &log, now());
    assert_eq!(sent, Ok(true));
    let last = asked.lock().expect("list").last().cloned();
    let entries = format!("POST /v1/logs/{}/entries", log.id().as_str());
    assert_eq!(last, Some(entries));
}

#[test]
fn a_test_reads_its_own_newest_code() {
    let dir = Dir::new();
    let (mut service, asked) = hosted(&dir);
    let store = store();
    let device = key(&store, "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana+1@home.test").expect("email");
    let challenge = client.begin(&mut service, &email, now()).expect("begin");
    let code = service.newest_code(&email).expect("mail").expect("a code");
    let found = client.verify(&mut service, &challenge, &code, now());
    assert!(matches!(found, Ok(Verified::NoAccount)));
    let asked = asked.lock().expect("list").clone();
    assert!(asked.contains(&"GET /v1/test/mail/ana%2B1@home.test".to_string()));
    for odd in ["a/b@home.test", "a\\b@home.test", "100%@home.test"] {
        let odd = Email::parse(odd).expect("email");
        assert_eq!(
            service.newest_code(&odd).err(),
            Some(HostedError::BadAddress)
        );
    }
}

#[test]
fn a_refusal_comes_through() {
    let dir = Dir::new();
    let (mut service, _) = hosted(&dir);
    let store = store();
    let device = key(&store, "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana@example.org").expect("email");
    let asked = client.begin(&mut service, &email, now());
    let why = LoginError::Refused(Refusal::TestAddressOnly);
    assert_eq!(asked, Err(why));
}

#[test]
fn a_wallet_accounts_log_is_kept_and_read() {
    let dir = Dir::new();
    let (mut service, asked) = hosted(&dir);
    let store = store();
    let (device, first, second) = (key(&store, "d"), key(&store, "r"), key(&store, "s"));
    let wallet = EthKey::from_seed(&[7; 32]);
    assert!(matches!(service.wallet_log(&wallet.address()), Ok(None)));

    let own = |k: &id_keys::StoredKey| vec![Commitment::device(&k.public_key())];
    let add = vec![Op::add(device.public_key())];
    let mut log = Log::create(Kind::Person, None, add, own(&first), now(), &device).expect("log");
    assert_eq!(service.keep_wallet_log(&log), Err(WalletLogError::NoWallet));
    let bind = vec![Op::Bind(wallet.bind_owner(log.id()))];
    log.append(bind, own(&second), now(), &first, &[&EthBinding])
        .expect("bind");
    service.keep_wallet_log(&log).expect("kept");
    let read = service.wallet_log(&wallet.address()).expect("answered");
    assert_eq!(read.expect("a log").entries(), log.entries());
    let last = asked.lock().expect("list").last().cloned();
    assert_eq!(last.as_deref(), Some("POST /v1/test/wallet-logs"));
}

#[test]
fn one_test_mode_allows_other_fields_and_leading_whitespace() {
    let (to, asked) = says(200, "", r#"  {"details":{"mode":"live"},"mode":"test"}"#);
    HostedService::connect(&to, KEY).expect("one top-level test declaration");
    assert_eq!(*asked.lock().expect("list"), ["GET /v1/attestation"]);
}

#[test]
fn only_a_service_in_test_mode_is_taken() {
    use HostedError::{BadAddress, BadKey, NotInTestMode, Unreachable};
    for (status, head, body, why) in [
        (
            200,
            "",
            r#"{"mode":"live","attestation":"AAAA"}"#,
            NotInTestMode,
        ),
        (200, "", r#"{"mode":"live","mode":"test"}"#, NotInTestMode),
        (200, "", r#"{"mode":"test","mode":"live"}"#, NotInTestMode),
        (200, "", r#"{"mode":"test","mode":"test"}"#, NotInTestMode),
        (
            200,
            "",
            r#"{"mode":null,"mo\u0064e":"test"}"#,
            NotInTestMode,
        ),
        (
            200,
            "",
            r#"{"mode":"test","other":"\ud800"}"#,
            NotInTestMode,
        ),
        (
            200,
            "",
            r#"{"extra":{"v":1e999},"mode":"test"}"#,
            NotInTestMode,
        ),
        (200, "", r#"["test"]"#, NotInTestMode),
        (200, "", r#"{"mode":["test"]}"#, NotInTestMode),
        (200, "", r#"{"attestation":null}"#, NotInTestMode),
        (200, "", "test", NotInTestMode),
        (200, "", "", NotInTestMode),
        (404, "", TEST_MODE, Unreachable),
        (500, "", TEST_MODE, Unreachable),
        (403, "", TEST_MODE, BadKey),
    ] {
        let (to, asked) = says(status, head, body);
        assert_eq!(HostedService::connect(&to, KEY).err(), Some(why), "{body}");
        // Nothing else was asked.
        assert_eq!(*asked.lock().expect("list"), ["GET /v1/attestation"]);
    }
    let bad = HostedService::connect("http://127.0.0.1:1", "a\nkey").err();
    assert_eq!(bad, Some(BadKey));
    let bad = HostedService::connect("http://login.example.com", KEY).err();
    assert_eq!(bad, Some(BadAddress));
}

#[test]
fn a_redirect_is_not_followed() {
    let (other, asked) = says(200, "", TEST_MODE);
    let (to, _) = says(307, &format!("location: {other}/v1/attestation\r\n"), "");
    let found = HostedService::connect(&to, KEY).err();
    assert_eq!(found, Some(HostedError::Unreachable));
    assert!(asked.lock().expect("list").is_empty());
}

/// Answer the mode check first, then the signed request for a code.
fn answering(status: u16, body: Vec<u8>) -> HostedService {
    let (to, _) = serve(move |what, _, request| {
        if what == "GET /v1/attestation" {
            return (200, String::new(), TEST_MODE.into());
        }
        if what != "POST /v1/signin/challenges" || Request::open(request).is_err() {
            return (
                200,
                String::new(),
                Reply::encode(Answer::Refused(Refusal::TestAddressOnly)).expect("reply"),
            );
        }
        (status, String::new(), body.clone())
    });
    HostedService::connect(&to, KEY).expect("connect")
}

#[test]
fn only_an_answer_status_carries_a_refusal() {
    let store = store();
    let device = key(&store, "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana@home.test").expect("email");
    let refusal = Reply::encode(Answer::Refused(Refusal::BadRequest)).expect("reply");
    for (status, expected) in [
        (400, LoginError::Refused(Refusal::BadRequest)),
        (429, LoginError::Unreachable),
        (503, LoginError::Unreachable),
    ] {
        let mut service = answering(status, refusal.clone());
        let result = client.begin(&mut service, &email, now());
        assert_eq!(result, Err(expected), "HTTP {status}");
    }
    for status in [200, 400] {
        let mut service = answering(status, vec![0xff]);
        let result = client.begin(&mut service, &email, now());
        assert_eq!(result, Err(LoginError::BadAnswer), "HTTP {status}");
    }
}

#[test]
fn the_reader_allows_one_byte_more_than_the_decoder() {
    let store = store();
    let device = key(&store, "d");
    let call = Call::Begin {
        email: "ana@home.test".into(),
    };
    let request = Request::seal(call, now(), &device).expect("seal");
    // At the limit the decoder tries to read CBOR. One byte over it
    // rejects the size before looking at the same invalid first byte.
    for size in [MAX_BYTES, MAX_BYTES + 1] {
        let body = vec![0xff; size];
        let mut service = answering(200, body.clone());
        let received = service.call(&request).expect("read body");
        assert_eq!(received, body);
        let error = Reply::decode(&received).expect_err("invalid reply");
        if size == MAX_BYTES {
            assert!(matches!(error, id_core::Error::Malformed(_)));
        } else {
            assert_eq!(error, id_core::Error::TooLarge);
        }
    }
}

#[test]
fn an_answer_that_is_too_long_is_none() {
    let store = store();
    let device = key(&store, "d");
    let client = Client::new(&device, Reach::default());
    let email = Email::parse("ana@home.test").expect("email");
    for (size, expected) in [
        (MAX_BYTES + 1, LoginError::BadAnswer),
        (MAX_BYTES + 2, LoginError::Unreachable),
    ] {
        let mut service = answering(200, vec![0; size]);
        let asked = client.begin(&mut service, &email, now());
        assert_eq!(asked, Err(expected), "{size} bytes");
    }
}

/// Over `https://` nothing is sent in the clear, not even to something that
/// would answer.
#[test]
fn https_does_not_fall_back() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("address").port();
    let got = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut start = [0; 512];
        let n = stream.read(&mut start).expect("read");
        let _ = stream.write_all(b"HTTP/1.1 200 -\r\ncontent-length: 0\r\n\r\n");
        start[..n].to_vec()
    });
    let found = HostedService::connect(&format!("https://127.0.0.1:{port}"), KEY).err();
    assert_eq!(found, Some(HostedError::Unreachable));
    // A TLS handshake starts with this byte.
    let got = got.join().expect("read");
    assert_eq!(got.first(), Some(&0x16));
    assert!(!got.windows(8).any(|w| w == &KEY.as_bytes()[..8]));
}

#[test]
fn the_test_key_is_not_printed() {
    let dir = Dir::new();
    let (service, _) = hosted(&dir);
    assert!(!format!("{service:?}").contains(KEY));
}
