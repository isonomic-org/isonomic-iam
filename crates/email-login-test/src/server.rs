// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The program's side of the connection.

use crate::folder::{Folder, Saved};
use crate::wallets::{Wallets, TAG};
use crate::{frame, STATE, TEST_ONLY, WALLETS};
use iam_email_login::mock::{Mail, MailKind, MockService};
use iam_email_login::Service;
use id_core::Timestamp;
use std::io::{self, ErrorKind, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The stand-in email login with a folder to keep its accounts in.
pub struct TestLogin {
    service: MockService,
    folder: Folder,
    accounts: Saved,
    wallets: Wallets,
    /// Set once something could not be saved. What is in memory is then
    /// ahead of the folder, and nothing is answered any more.
    stopped: bool,
}

fn text(mail: &Mail) -> String {
    let says = match &mail.kind {
        MailKind::Code(code) => format!("Your sign-in code is {}", code.digits()),
        MailKind::NewComputer => "A new computer signed in to your account.".to_string(),
    };
    format!("To: {}\n{says}\n{TEST_ONLY}\n\n", mail.to)
}

impl TestLogin {
    /// Opens the accounts kept in the folder at `path`, or starts with
    /// none when it is new.
    ///
    /// # Errors
    ///
    /// When the folder cannot be used, or its accounts file does not read
    /// back whole. The file is left as it is.
    pub fn open(path: &Path, now: Timestamp) -> io::Result<Self> {
        let folder = Folder::open(path)?;
        let accounts = folder.file(STATE)?;
        let unread = |name: &str, e: id_core::Error| {
            let what = format!("{} cannot be read: {e}", path.join(name).display());
            io::Error::new(ErrorKind::InvalidData, what)
        };
        let mut service = match accounts.bytes() {
            None => MockService::new(now),
            Some(bytes) => MockService::restore(bytes, now).map_err(|e| unread(STATE, e))?,
        };
        let wallets = Wallets::open(folder.file(WALLETS)?).map_err(|e| unread(WALLETS, e))?;
        service.take_test_addresses_only();
        Ok(TestLogin {
            service,
            folder,
            accounts,
            wallets,
            stopped: false,
        })
    }

    /// Answers one request. What it changed is in the folder, and its mail
    /// in the mailbox, before the answer is returned. The mail is copied to
    /// `screen` as well.
    ///
    /// # Errors
    ///
    /// When that could not be written. There is no answer then, nor to any
    /// later request: the program is to be started again.
    pub fn answer(
        &mut self,
        request: &[u8],
        now: Timestamp,
        screen: &mut dyn Write,
    ) -> io::Result<Vec<u8>> {
        if self.stopped {
            return Err(io::Error::other("stopped after a failure to save"));
        }
        self.stopped = true;
        if let Some(ask) = request.strip_prefix(TAG) {
            let answer = self.wallets.answer(ask, now)?;
            self.stopped = false;
            return Ok(answer);
        }
        self.service.set_now(now);
        let answer = self.service.call(request);
        let answer = answer.map_err(|_| io::Error::other("no answer"))?;
        let state = self.service.save().map_err(io::Error::other)?;
        self.accounts.save(state)?;
        for mail in self.service.take_mail() {
            let text = text(&mail);
            self.folder.mail(&text)?;
            // Nobody has to be reading the screen.
            let _ = screen.write_all(text.as_bytes());
        }
        self.stopped = false;
        Ok(answer)
    }
}

fn now() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map(|d| d.as_secs()).unwrap_or_default()
}

type Asked = (Vec<u8>, TcpStream);

/// How many connections are read at once. One more is closed unread.
const CONNECTIONS: usize = 32;
/// How many times in a row taking a connection may fail before the program
/// gives up, and how long it waits in between. Together that is longer
/// than an idle connection is kept.
const FAILURES: u32 = 100;
const PAUSE: Duration = Duration::from_millis(100);

/// Hands each connection's request to `to`. Every connection is read on
/// its own, so one that sends nothing holds up no other.
fn accept(listener: &TcpListener, to: &Sender<io::Result<Asked>>) {
    // Each thread holds one of these while it reads.
    let open = Arc::new(());
    let mut failures = 0;
    loop {
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) => {
                failures += 1;
                if failures == FAILURES {
                    let _ = to.send(Err(e));
                    return;
                }
                std::thread::sleep(PAUSE);
                continue;
            }
        };
        failures = 0;
        if Arc::strong_count(&open) > CONNECTIONS {
            continue;
        }
        let (to, held) = (to.clone(), open.clone());
        // When no thread can be started, only this connection is lost.
        let _ = std::thread::Builder::new().spawn(move || {
            // One that fails or sends no request is dropped.
            let request = frame::read(&mut stream);
            drop(held);
            if let Ok(request) = request {
                let _ = to.send(Ok((request, stream)));
            }
        });
    }
}

/// Answers the requests that come to `listener`, one at a time, until
/// something fails. The listener is not closed then before the program
/// ends.
///
/// # Errors
///
/// When no connection can be taken any more, and as [`TestLogin::answer`].
pub fn serve(
    listener: TcpListener,
    login: &mut TestLogin,
    screen: &mut dyn Write,
) -> io::Result<()> {
    let (to, asked) = channel();
    std::thread::spawn(move || accept(&listener, &to));
    for next in asked {
        let (request, mut stream) = next?;
        let answer = login.answer(&request, now(), screen)?;
        let _ = frame::write(&mut stream, &answer);
    }
    Err(io::Error::other("no connections are taken any more"))
}
