// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The way to a hosted email login for test accounts, over HTTPS.

use crate::{Call, Request, Service, Unreachable, MAX_BYTES};
use id_core::hex;
use id_core::log::replay;
use id_eth::EthBinding;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use ureq::http;
use ureq::tls::TlsConfig;
use ureq::Agent;

/// The header the test key is sent in.
const KEY_HEADER: &str = "isonomic-test-key";
/// Where the service says what it is.
const ABOUT: &str = "/v1/attestation";
/// Where the calls that only tests make begin.
#[cfg_attr(not(feature = "test-calls"), allow(dead_code))]
const TEST_CALLS: &str = "/v1/test/";
/// How long one call may take, from looking up the name to the last byte.
const PATIENCE: Duration = Duration::from_secs(20);

/// Why there is no way to a hosted test login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedError {
    /// Not `https://` and a host, with a port or without.
    BadAddress,
    /// The service does not take this test key.
    BadKey,
    /// What answers does not say that it is for test accounts.
    NotInTestMode,
    /// There is no answer, or none that is understood.
    Unreachable,
}

impl fmt::Display for HostedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HostedError::BadAddress => "not the address of a test login",
            HostedError::BadKey => "the test key was refused",
            HostedError::NotInTestMode => "the service is not for test accounts",
            HostedError::Unreachable => "the test login cannot be reached",
        })
    }
}

impl std::error::Error for HostedError {}

/// Carries requests to an email login on another computer that is for test
/// accounts, over HTTPS with the certificate checked.
///
/// It takes no other: [`HostedService::connect`] asks the service first,
/// and fails unless it says it is for test accounts. A build that people
/// download may have it; it reads no codes. That answer is the service's
/// word alone, which is enough for test accounts and nothing more: a way
/// for real accounts has to check who the service is from what the app
/// already holds, as `attestation` is meant to.
///
/// A call waits for the answer, 20 seconds at most, on a connection of its
/// own. Redirects are not followed.
#[derive(Clone)]
pub struct HostedService {
    /// Without a slash at the end.
    base: String,
    key: String,
    agent: Agent,
}

/// The key is left out.
impl fmt::Debug for HostedService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = f.debug_struct("HostedService");
        out.field("base", &self.base).finish_non_exhaustive()
    }
}

/// Whether `host` is a name or an IPv4 address, with a port or without:
/// no path, no user name, nothing that could be read another way.
fn is_host(host: &str) -> bool {
    let (name, port) = host.split_once(':').unwrap_or((host, "443"));
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
    !name.is_empty() && name.bytes().all(plain) && port.parse::<u16>().is_ok_and(|p| p != 0)
}

/// Reads a base address. Without HTTPS it has to be this computer's own,
/// `http://127.0.0.1`, where a test login may run as well; only with the
/// feature `test-calls`, which the ordinary app does not have.
fn read_base(base: &str) -> Option<(String, bool)> {
    let base = base.strip_suffix('/').unwrap_or(base);
    let (host, here) = match base.strip_prefix("https://") {
        Some(host) => (host, false),
        None => (base.strip_prefix("http://")?, true),
    };
    let name = host.split(':').next();
    let local = cfg!(feature = "test-calls") && name == Some("127.0.0.1");
    let fits = is_host(host) && (!here || local);
    fits.then(|| (base.to_string(), here))
}

/// `ring` is what the rest of this library signs and checks with. It has no
/// key exchange that a quantum computer could not undo, and is marked
/// deprecated for that; what is sent here is about test accounts only.
#[allow(deprecated)]
fn agent(here: bool) -> Agent {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = TlsConfig::builder().unversioned_rustls_crypto_provider(provider);
    let config = Agent::config_builder()
        .tls_config(tls.build())
        .https_only(!here)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_idle_connections(0)
        .timeout_global(Some(PATIENCE));
    // What is on this computer is not asked for through a proxy.
    let config = if here { config.proxy(None) } else { config };
    config.build().into()
}

/// Whether `path` is under `/v1/test/` and stays there, however it is
/// decoded: plain parts, none empty or `..`, no escape that spells a dot,
/// a slash, a backslash, another escape or a control, and whole UTF-8
/// characters only.
#[cfg_attr(not(feature = "test-calls"), allow(dead_code))]
fn is_test_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(TEST_CALLS) else {
        return false;
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._~@%/".contains(&b);
    if !rest.bytes().all(plain) || rest.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return false;
    }
    let mut decoded = Vec::new();
    for (i, after) in rest.split('%').enumerate() {
        let (escape, plain) = match i {
            0 => (None, after),
            _ => (after.get(..2), after.get(2..).unwrap_or("")),
        };
        if i > 0 {
            let byte = escape.and_then(|h| u8::from_str_radix(h, 16).ok());
            let odd = |b: u8| b"./\\%".contains(&b) || b.is_ascii_alphanumeric();
            match byte {
                Some(b) if b.is_ascii_graphic() && !odd(b) || b >= 0x80 => decoded.push(b),
                _ => return false,
            }
        }
        decoded.extend_from_slice(plain.as_bytes());
    }
    // Only whole characters: no overlong form that spells a dot or a slash.
    std::str::from_utf8(&decoded).is_ok()
}

/// An identity as one part of a path: never `.` or `..`, which a server
/// could read as a step up.
fn part(id: &str) -> Option<&str> {
    (!matches!(id, "" | "." | "..")).then_some(id)
}

/// Where a request goes: the path says what the request asks.
fn path(request: &[u8]) -> Option<String> {
    let (request, _) = Request::open(request).ok()?;
    Some(match request.call {
        Call::Begin { .. } => "/v1/signin/challenges".into(),
        Call::Verify { challenge, .. } => {
            format!("/v1/signin/challenges/{}/answer", hex(&challenge.0))
        }
        Call::NewAccount { .. } | Call::Register { .. } => "/v1/signin/accounts".into(),
        Call::Join { .. } => "/v1/signin/admissions".into(),
        Call::SetStrict { .. } => "/v1/signin/settings".into(),
        Call::AddEmail { .. } => "/v1/signin/wallet-emails".into(),
        Call::RemoveEmail { .. } => "/v1/signin/wallet-emails/removals".into(),
        Call::Fetch { id } => format!("/v1/logs/{}", part(id.as_str())?),
        Call::Update { log } => {
            let state = replay(&log, &[&EthBinding]).ok()?;
            format!("/v1/logs/{}/entries", part(state.id.as_str())?)
        }
    })
}

// A generic JSON value keeps only the last occurrence of a field. Read
// mode exactly once, and exclude the positional form of a struct.
fn declares_test_mode(body: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Declaration {
        mode: String,
        // Parse extensions as JSON too, so malformed values cannot pass unnoticed.
        #[serde(flatten)]
        _other: std::collections::BTreeMap<String, serde_json::Value>,
    }
    body.trim_ascii_start().starts_with(b"{")
        && serde_json::from_slice::<Declaration>(body).is_ok_and(|d| d.mode == "test")
}

impl HostedService {
    /// The test login at `base`, such as `https://login.example.com`, for
    /// those who have its test key. Asks it first whether it is for test
    /// accounts; nothing about a person is sent before it says so.
    ///
    /// `base` is fixed when the app is built, such as with `env!`: test
    /// mode is the service's own word, so the address must never come from
    /// what a person, a file or a link gives the app. That first question
    /// carries the test key too, which the service wants before it answers
    /// anything.
    ///
    /// # Errors
    ///
    /// [`HostedError`].
    pub fn connect(base: &'static str, test_key: &str) -> Result<Self, HostedError> {
        Self::open(base, test_key)
    }

    /// As [`HostedService::connect`], at an address known only when the
    /// program runs, for tests: only with the feature `test-calls`.
    ///
    /// # Errors
    ///
    /// [`HostedError`].
    #[cfg(feature = "test-calls")]
    #[doc(hidden)]
    pub fn connect_any(base: &str, test_key: &str) -> Result<Self, HostedError> {
        Self::open(base, test_key)
    }

    fn open(base: &str, test_key: &str) -> Result<Self, HostedError> {
        let (base, here) = read_base(base).ok_or(HostedError::BadAddress)?;
        if http::HeaderValue::from_str(test_key).is_err() {
            return Err(HostedError::BadKey);
        }
        let service = HostedService {
            base,
            key: test_key.to_string(),
            agent: agent(here),
        };
        let (status, body) = service.send("GET", ABOUT, &[])?;
        match status {
            200 => {}
            403 => return Err(HostedError::BadKey),
            _ => return Err(HostedError::Unreachable),
        }
        if declares_test_mode(&body) {
            Ok(service)
        } else {
            Err(HostedError::NotInTestMode)
        }
    }

    /// One of the calls that only tests make, under `/v1/test/`, with the
    /// status and body of the answer. For the test program's crate, which
    /// keeps wallet accounts' logs and reads test codes through it; only
    /// with the feature `test-calls`, which no build that people download
    /// has.
    ///
    /// # Errors
    ///
    /// [`HostedError::BadAddress`] for a path anywhere else, and
    /// [`HostedError::Unreachable`].
    #[cfg(feature = "test-calls")]
    #[doc(hidden)]
    pub fn test_call(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), HostedError> {
        if !is_test_path(path) {
            return Err(HostedError::BadAddress);
        }
        self.send(method, path, body)
    }

    fn send(&self, method: &str, path: &str, body: &[u8]) -> Result<(u16, Vec<u8>), HostedError> {
        let request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(KEY_HEADER, &self.key)
            .body(body)
            .map_err(|_| HostedError::BadAddress)?;
        let unreachable = |_| HostedError::Unreachable;
        let mut answer = self.agent.run(request).map_err(unreachable)?;
        let limit = MAX_BYTES as u64 + 1;
        let body = answer.body_mut().with_config().limit(limit).read_to_vec();
        Ok((answer.status().as_u16(), body.map_err(unreachable)?))
    }

    /// The answer to a request, which may be that it was refused.
    fn post(&self, path: &str, body: &[u8]) -> Option<Vec<u8>> {
        match self.send("POST", path, body).ok()? {
            (200 | 400, answer) => Some(answer),
            _ => None,
        }
    }
}

impl Service for HostedService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let path = path(request).ok_or(Unreachable)?;
        self.post(&path, request).ok_or(Unreachable)
    }
}

#[test]
fn only_https_or_this_computer() {
    for good in [
        "https://login.example.com",
        "https://login.example.com/",
        "https://login.example.com:8443",
    ] {
        assert!(read_base(good).is_some(), "{good}");
    }
    let here = read_base("http://127.0.0.1:47621");
    assert_eq!(here.is_some(), cfg!(feature = "test-calls"));
    for bad in [
        "",
        "login.example.com",
        "https://",
        "https://:443",
        "https://login.example.com:0",
        "https://login.example.com:x",
        "https://login.example.com/path",
        "https://login.example.com//",
        "https://login.example.com?x",
        "https://user@login.example.com",
        "https://login.example.com#x",
        "http://login.example.com",
        "http://localhost",
        "http://127.0.0.1.example.com",
        "http://127.0.0.1@login.example.com",
        "ftp://127.0.0.1",
    ] {
        assert!(read_base(bad).is_none(), "{bad}");
    }
}

#[test]
fn a_wallet_accounts_address_goes_to_its_path() {
    let store = id_keys::MemoryKeyStore::new();
    let handle = id_keys::KeyStore::generate(&store, id_core::KeyAlg::P256, "d").expect("key");
    let device = id_keys::StoredKey::open(std::sync::Arc::new(store), handle).expect("open");
    let sealed = |call| Request::seal(call, 0, &device).expect("seal");
    let add = Call::AddEmail {
        challenge: crate::ChallengeId([1; 16]),
        log: Vec::new(),
    };
    let remove = Call::RemoveEmail {
        email: "ana@home.test".into(),
        log: Vec::new(),
    };
    let paths = [path(&sealed(add)), path(&sealed(remove))];
    let expected = [
        "/v1/signin/wallet-emails",
        "/v1/signin/wallet-emails/removals",
    ];
    assert_eq!(paths, expected.map(|p| Some(p.to_string())));
}

#[test]
fn an_identity_is_one_part_of_the_path() {
    assert_eq!(part("did:iso:ab-1.2"), Some("did:iso:ab-1.2"));
    for bad in ["", ".", ".."] {
        assert_eq!(part(bad), None, "{bad:?}");
    }
}

#[test]
fn test_calls_stay_under_their_path() {
    for bad in [
        "/v1/signin/accounts",
        "/v1/test",
        "/v1/test/",
        "/v1/test/../signin/accounts",
        "/v1/test/%2e%2e/signin/accounts",
        "/v1/test/%2E%2E%2Fsignin",
        "/v1/test/mail/a%2Fb",
        "/v1/test/mail/a%5Cb",
        "/v1/test/mail/a%252Fb",
        "/v1/test/mail/a%41b",
        "/v1/test/mail/a%2",
        "/v1/test/mail/a%zz",
        "/v1/test/mail/a%00b",
        "/v1/test/mail/a%0Ab",
        "/v1/test/mail/a%20b",
        "/v1/test/mail/a%7Fb",
        "/v1/test/%C0%AE%C0%AE%C0%AFsignin",
        "/v1/test/mail/a%C3b",
        "/v1/test//x",
        "/v1/test/./x",
        "/v1/test/x?y",
        "/v1/test/x#y",
    ] {
        assert!(!is_test_path(bad), "{bad}");
    }
    for good in [
        "/v1/test/wallet-logs",
        "/v1/test/mail/a%2Bb%3Fc%C3%A9@home.test",
    ] {
        assert!(is_test_path(good), "{good}");
    }
}

#[cfg(not(feature = "test-calls"))]
#[test]
fn the_ordinary_app_takes_https_alone() {
    let found = HostedService::connect("http://127.0.0.1:1", "key").err();
    assert_eq!(found, Some(HostedError::BadAddress));
    assert!(!crate::TEST_CALLS);
}
