// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The app's side of a test login on another computer.

use crate::wallets::{self, WalletLogError};
use iam_email_login::{Call, Request, Service, Unreachable, MAX_BYTES};
use id_core::hex;
use id_core::log::{replay, Log};
use id_eth::{Address, EthBinding};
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
/// Where wallet accounts' key logs are kept and read.
const WALLET_LOGS: &str = "/v1/test/wallet-logs";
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

/// Carries requests to a test login on another computer, over HTTPS with
/// the certificate checked. Test accounts only, like all of this crate.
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
/// `http://127.0.0.1`, where a test login may run as well.
fn read_base(base: &str) -> Option<(String, bool)> {
    let base = base.strip_suffix('/').unwrap_or(base);
    let (host, here) = match base.strip_prefix("https://") {
        Some(host) => (host, false),
        None => (base.strip_prefix("http://")?, true),
    };
    let name = host.split(':').next();
    let fits = is_host(host) && (!here || name == Some("127.0.0.1"));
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
        Call::Fetch { id } => format!("/v1/logs/{}", id.as_str()),
        Call::Update { log } => {
            let state = replay(&log, &[&EthBinding]).ok()?;
            format!("/v1/logs/{}/entries", state.id.as_str())
        }
    })
}

impl HostedService {
    /// The test login at `base`, such as `https://login.example.com`, for
    /// those who have its test key. Asks it first whether it is for test
    /// accounts; nothing about a person is sent before it says so.
    ///
    /// # Errors
    ///
    /// [`HostedError`].
    pub fn connect(base: &str, test_key: &str) -> Result<Self, HostedError> {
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
        match serde_json::from_slice::<serde_json::Value>(&body) {
            Ok(about) if about["mode"] == "test" => Ok(service),
            _ => Err(HostedError::NotInTestMode),
        }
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

    /// As [`crate::LocalService::keep_wallet_log`].
    ///
    /// # Errors
    ///
    /// [`WalletLogError`], with nothing kept.
    pub fn keep_wallet_log(&mut self, log: &Log) -> Result<(), WalletLogError> {
        wallets::keep(log, |ask| self.post(WALLET_LOGS, ask))
    }

    /// As [`crate::LocalService::wallet_log`].
    ///
    /// # Errors
    ///
    /// [`WalletLogError`].
    pub fn wallet_log(&mut self, wallet: &Address) -> Result<Option<Log>, WalletLogError> {
        wallets::fetch(wallet, |ask| self.post(WALLET_LOGS, ask))
    }
}

impl Service for HostedService {
    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, Unreachable> {
        let path = path(request).ok_or(Unreachable)?;
        self.post(&path, request).ok_or(Unreachable)
    }
}

/// Reading a test address's own codes, for tests that sign in by
/// themselves.
#[cfg(feature = "read-codes")]
mod codes {
    use super::{HostedError, HostedService};
    use iam_account::Email;
    use iam_email_login::Code;
    use serde::Deserialize;

    /// Where the mail to an address is read, the address after it.
    const MAIL: &str = "/v1/test/mail/";

    #[derive(Deserialize)]
    struct Letter {
        subject: String,
    }

    /// An address as one part of a path.
    fn in_path(address: &str) -> String {
        let part = |b: u8| match b {
            b if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        };
        address.bytes().map(part).collect()
    }

    /// The code a subject starts with.
    fn code_in(subject: &str) -> Option<Code> {
        let end = subject.find(|c: char| !c.is_ascii_digit());
        Code::parse(&subject[..end.unwrap_or(subject.len())]).ok()
    }

    impl HostedService {
        /// The newest code sent to a test address, or `None` when there is
        /// none.
        ///
        /// # Errors
        ///
        /// [`HostedError::Unreachable`].
        pub fn newest_code(&self, address: &Email) -> Result<Option<Code>, HostedError> {
            let path = format!("{MAIL}{}", in_path(address.as_str()));
            let (200, mail) = self.send("GET", &path, &[])? else {
                return Err(HostedError::Unreachable);
            };
            let mail: Vec<Letter> =
                serde_json::from_slice(&mail).map_err(|_| HostedError::Unreachable)?;
            Ok(mail.iter().rev().find_map(|m| code_in(&m.subject)))
        }
    }

    #[test]
    fn an_address_is_one_part_of_the_path() {
        assert_eq!(in_path("a+b/../c?d%@home.test"), {
            "a%2Bb%2F..%2Fc%3Fd%25@home.test"
        });
    }

    #[test]
    fn a_code_is_six_digits_at_the_start() {
        let digits = |s| code_in(s).map(|c| c.digits().to_string());
        assert_eq!(digits("402913 is your code").as_deref(), Some("402913"));
        for other in ["", "A new computer", "4029134 x", "40291 x", "é402913"] {
            assert_eq!(digits(other), None, "{other}");
        }
    }
}

#[test]
fn only_https_or_this_computer() {
    for good in [
        "https://login.example.com",
        "https://login.example.com/",
        "https://login.example.com:8443",
        "http://127.0.0.1:47621",
    ] {
        assert!(read_base(good).is_some(), "{good}");
    }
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
