// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Signs a made-up computer in with the wallet in your browser, to try it:
//!
//! ```sh
//! cargo run -p wallet-login-test --example sign_in -- <path>/devnet.json "My computer"
//! ```
//!
//! It opens your default browser, or the program named in `BROWSER`, which
//! has to be the one that has your wallet. Run it again with another name for
//! a second computer. The computer's keys are gone when it ends.

use id_core::{KeyAlg, PublicKey};
use id_keys::{KeyError, KeyStore, MemoryKeyStore};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;
use wallet_login_test::{LocalChain, NewComputer, Outcome, SignIn};

/// What opens a page: the program in `BROWSER`, or the system's own.
fn browser() -> OsString {
    let system = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::env::var_os("BROWSER").unwrap_or_else(|| system.into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut words = std::env::args().skip(1);
    let file = words.next().ok_or("say where devnet.json is")?;
    let name = words.next().unwrap_or_else(|| "My computer".into());
    let keys = MemoryKeyStore::new();
    let key = |label: &str| -> Result<PublicKey, KeyError> {
        keys.public_key(&keys.generate(KeyAlg::P256, label)?)
    };
    let id = id_eth::EthKey::generate().address();
    let computer = NewComputer {
        name,
        device_key: key("device")?,
        encryption_key: [&[2], &key("encryption")?.bytes[..]].concat(),
        rotation_key: key("rotation")?,
        nonce: std::array::from_fn(|i| id[i]),
    };
    let sign_in = SignIn::start(LocalChain::open(&PathBuf::from(file))?, computer)?;
    // Who knows the address can use the page, so it is not printed. Other
    // people with an account on this computer may still see it in the list
    // of programs that run.
    let opened = Command::new(browser()).arg(sign_in.page()).spawn();
    opened.map_err(|_| "no browser opened; name one in BROWSER")?;
    println!("The sign-in opens in your browser.");
    let hex = |wallet: [u8; 20]| {
        wallet
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    match sign_in.wait(Duration::from_secs(900)) {
        Outcome::SignedIn { wallet, account } => {
            let (wallet, computers) = (hex(wallet), account.computers().len());
            println!("Signed in. The account at 0x{wallet} has {computers} computer(s).");
        }
        Outcome::Cancelled => println!("Nobody signed in."),
        Outcome::Unknown { wallet } => {
            println!("The chain did not say whether 0x{} signed in.", hex(wallet));
        }
    }
    // The page still shows how it ended.
    std::thread::sleep(Duration::from_secs(1));
    Ok(())
}
