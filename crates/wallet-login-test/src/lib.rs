// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Wallet sign-in against a chain that runs on this computer.
//!
//! **Test accounts only.** [`LocalChain`] talks to a node on this computer
//! and to no other, and pays with a key everybody knows, which holds test
//! funds on such a chain and nothing anywhere else. [`SignIn`] is a sign-in
//! with the wallet in the person's browser. `README.md` says how to
//! run it.

mod chain;
mod http;
mod rpc;
mod send;
mod sign_in;

pub use chain::{ChainError, LocalChain};
pub use sign_in::{typed_data, Chain, NewComputer, Outcome, SignIn};
