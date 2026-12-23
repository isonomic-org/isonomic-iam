// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `email-login-test <folder> [port]`: the stand-in email login, for test
//! accounts on this computer only.

use email_login_test::{serve, TestLogin, MAILBOX, PORT, TEST_ONLY};
use std::io::{self, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: email-login-test <folder> [port]";

fn run(folder: &Path, port: u16) -> io::Result<()> {
    // The port first: a second program stops here, before it reads the
    // folder.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| {
        let what = format!("port {port} cannot be used; is it running already? {e}");
        io::Error::new(e.kind(), what)
    })?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_err(io::Error::other)?.as_secs();
    let mut login = TestLogin::open(folder, now)?;
    let mut screen = io::stdout();
    let port = listener.local_addr()?.port();
    let mailbox = folder.join(MAILBOX);
    let _ = write!(
        screen,
        "{TEST_ONLY}\nListening on 127.0.0.1:{port}, for this computer only.\n\
         Use an address that ends in .test. Codes appear here and in {}\n\n",
        mailbox.display()
    );
    let _ = screen.flush();
    serve(&listener, &mut login, &mut screen)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let folder = args.next();
    let port = match args.next() {
        None => Some(PORT),
        Some(text) => text.to_str().and_then(|t| t.parse().ok()),
    };
    let (Some(folder), Some(port), None) = (folder, port, args.next()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if folder.to_string_lossy().starts_with('-') {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(Path::new(&folder), port) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("email-login-test stopped: {e}");
            ExitCode::FAILURE
        }
    }
}
