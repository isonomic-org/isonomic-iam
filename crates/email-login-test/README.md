# email-login-test

A test program that stands in for the email login on one computer.

**Test accounts only.** It protects nothing: the accounts' private keys are
in a file in the clear, and any program on the computer can talk to it. It
takes only addresses that can be nobody's: those that end in `.test`, and
those at `example.com`. It sends no mail and listens on `127.0.0.1` alone.

## Starting it

```
cargo run --release -p email-login-test -- <folder> [port]
```

- `<folder>` is where it keeps everything; it is made when it is not there.
  One that is there must be closed to the computer's other users
  (`chmod 700`).
- `[port]` is 47620 unless given.
- It runs until it is stopped. Stop it at any time: every answer is saved
  before it is sent.
- One program per folder. When the port is taken, it says so and stops; an
  app can then use the one that is running.
- A program that starts it has to read or discard what it prints.

## Codes

Each code goes to `mailbox.txt` in the folder and to the screen:

```
To: ana@home.test
Your sign-in code is 402913
TEST ACCOUNTS ONLY. This is not the real email sign-in.
```

The newest mail is at the end. The code is typed in the app.

## From an app

`LocalService` carries the requests. Everything else is `iam-email-login`,
the same as with the email login itself:

```rust
use email_login_test::{LocalService, PORT};
use iam_email_login::{Client, Code};

let mut service = LocalService::new(PORT);
let client = Client::new(&device_key, reach);
let challenge = client.begin(&mut service, &email, now)?;
// The person types the code.
let found = client.verify(&mut service, &challenge, &Code::parse(&typed)?, now)?;
```

What comes next depends on `found`:

- `Verified::NoAccount`, the address is new: `Client::new_account`, then
  `iam_account::managed::commit_managed_entry` on this computer's key log,
  which holds the recovery kit's commitment, then `Client::register`. The
  first sign-in is done when `register` returns. Do this on a copy of the
  log, and keep the copy only then: a sign-in that starts over starts from
  the log as it was before.
- `Verified::Account`, the address has an account: `Client::join` with a
  fresh rotation key. It returns the account's key log with this computer
  in it.

`tests/program.rs` does both from beginning to end.

A call blocks for a few seconds at most, so it does not belong on the thread
that draws. `LoginError::Unreachable` means the program is not running or
has stopped; what it printed last says why.

If the answer to `join` or `register` is lost, sign in again with a new
code. When this computer is already in the key log `verify` returns, the
sign-in had gone through: keep that log, and do not call `join`.

To tell the person about new computers, call `Client::fetch` now and then
and pass the log it returns to `notices`, with a `Shown` the app keeps. A
computer that has just joined starts from `Shown::caught_up`.

## Limits

The same as the email login's: a code lasts ten minutes and takes five
tries, a new one can be asked for after 30 seconds, five an hour and ten a
day go to one address, and three new computers a day join one account on the
code alone. A sign-in under way when the program stops has to start over.

Capital letters do not make another address. To begin again with nothing, stop the program and delete its folder. The
app has to forget its account too: the program no longer knows it.
