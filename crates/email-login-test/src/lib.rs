// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A test program that stands in for the email login on one computer.
//!
//! **Test accounts only.** It listens on this computer alone, sends no
//! mail, and takes only addresses that can be nobody's: those under `.test`
//! and those at `example.com`. It writes each code to a text file, and
//! keeps its accounts, with their private keys in the clear, in another.
//!
//! It also keeps the key logs of wallet accounts, so that a person who
//! lost their only computer gets back in with their wallet
//! ([`LocalService::wallet_log`]).
//!
//! With the feature `hosted`, `HostedService` carries the same requests to
//! a test login on another computer, over HTTPS.
//!
//! An app talks to it through [`LocalService`], the same way it will talk
//! to the email login. `README.md` says how to start it and what a tester
//! sees.

mod folder;
mod frame;
#[cfg(feature = "hosted")]
mod hosted;
mod local;
mod server;
mod wallets;

#[cfg(feature = "hosted")]
pub use hosted::{HostedError, HostedService};
pub use local::LocalService;
pub use server::{serve, TestLogin};
pub use wallets::{WalletLogError, TEST_CHAIN};

/// Said when the program starts, and in every piece of mail.
pub const TEST_ONLY: &str = "TEST ACCOUNTS ONLY. This is not the real email sign-in.";

/// The port it listens on when none is given.
pub const PORT: u16 = 47620;

/// The file in its folder that codes and notices are written to.
pub const MAILBOX: &str = "mailbox.txt";

/// The file in its folder that holds the accounts and their private keys.
pub const STATE: &str = "accounts.bin";

/// The file in its folder that holds the key logs of wallet accounts.
pub const WALLETS: &str = "wallets.bin";
