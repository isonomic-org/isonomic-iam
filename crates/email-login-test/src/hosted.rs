// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The app's side of a test login on another computer: the email login's
//! own way there, with the calls only tests make.

use crate::wallets::{self, WalletLogError};
pub use iam_email_login::HostedError;
use iam_email_login::{Service, Unreachable};
use id_core::log::Log;
use id_eth::Address;

/// Where wallet accounts' key logs are kept and read.
const WALLET_LOGS: &str = "/v1/test/wallet-logs";

/// [`iam_email_login::HostedService`], which carries requests to a test
/// login on another computer, with what test builds have besides: wallet
/// accounts' key logs and, with `read-codes`, the codes sent to test
/// addresses.
#[derive(Clone, Debug)]
pub struct HostedService {
    inner: iam_email_login::HostedService,
}

impl HostedService {
    /// As [`iam_email_login::HostedService::connect`], at any address.
    ///
    /// # Errors
    ///
    /// [`HostedError`].
    pub fn connect(base: &str, test_key: &str) -> Result<Self, HostedError> {
        let inner = iam_email_login::HostedService::connect_any(base, test_key)?;
        Ok(HostedService { inner })
    }

    /// The email login's own way, which a build without this crate has.
    #[must_use]
    pub fn into_inner(self) -> iam_email_login::HostedService {
        self.inner
    }

    /// The answer to a request, which may be that it was refused.
    fn post(&self, path: &str, body: &[u8]) -> Option<Vec<u8>> {
        match self.inner.test_call("POST", path, body).ok()? {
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
        self.inner.call(request)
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
        /// [`HostedError::BadAddress`] when the address has `/`, `\` or
        /// `%` in it, which no path to its mail may carry, and
        /// [`HostedError::Unreachable`].
        pub fn newest_code(&self, address: &Email) -> Result<Option<Code>, HostedError> {
            let path = format!("{MAIL}{}", in_path(address.as_str()));
            let (200, mail) = self.inner.test_call("GET", &path, &[])? else {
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
