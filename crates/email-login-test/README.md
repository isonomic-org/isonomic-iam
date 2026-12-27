# email-login-test

A test program that stands in for the email login on one computer.

The crate also holds an app's way to it, and to a test login on another
computer. **An app must not have this crate in a release build**; see
[Release builds](#release-builds).

**Test accounts only.** It protects nothing: the accounts' private keys are
in a file in the clear, and any program on the computer can talk to it. It
takes only addresses that can be nobody's: those that end in `.test`, and
those at `example.com`. It sends no mail and listens on `127.0.0.1` alone. A real wallet can be
used, but what it signs counts in test builds only.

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
  with or without a recovery kit in it, then `Client::register`. The
  first sign-in is done when `register` returns. Do this on a copy of the
  log, and keep the copy only then: a sign-in that starts over starts from
  the log as it was before.
- `Verified::Account`, the address has an account: `Client::join` with a
  fresh rotation key. It returns the account's key log with this computer
  in it.

- `LoginError::WalletAccount` from `verify`, the address belongs to a
  wallet account: the code lets no computer in. The key log it carries
  names the account; its wallet lets this computer in, as under
  [Wallet accounts](#wallet-accounts).

A wallet account adds an address with a code to it: `begin`, `verify`
(`NoAccount`), then `Client::add_email` with the account's key log, and
`iam_account::Account::add_email` here. After the log changes,
`Client::update` keeps the copy current. The same with a code to another
address changes it (`Account::change_email`), and `Client::remove_email`
removes it (`Account::remove_email`).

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

## A test login on another computer

With the feature `hosted`, `HostedService` takes the place of `LocalService`
and everything else stays as above:

```rust
use email_login_test::HostedService;

let mut service = HostedService::connect("https://login.example.com", &test_key)?;
```

- The address is `https://` and a host; the certificate is checked and no
  redirect is followed. Only `http://127.0.0.1` goes without HTTPS.
- `connect` asks the service what it is. Unless it says it is for test
  accounts, `connect` fails and nothing about a person was sent.
- The test key is given to the app when it is started. It is not to be in
  the code or in a file of the repository.
- A call waits for up to 20 seconds.
- `keep_wallet_log` and `wallet_log` are there as well.

The ordinary app, without this crate, has the same way there:
`iam_email_login::HostedService`, under the feature `hosted` of
`iam-email-login`, off by default. Its address is fixed when the app is
built (`connect` takes a `&'static str`). It connects the same way, takes only a
service that says it is for test accounts, and carries email sign-in alone:
no wallet logs, no codes (those calls are the feature `test-calls`, which
only this crate turns on). `HostedService::into_inner` gives it from this
crate's.

With the feature `read-codes`, `newest_code` reads the newest code sent to a
test address, so a test can sign in with nobody at the screen. It is for
automated tests alone: leave it off in every build that somebody downloads,
a test build included.

## Release builds

An app takes this crate only under a feature of its own for test builds, off
by default. These checks keep it out of a release:

- `id_core::WALLET_JOIN_DRAFT` is true in any build that has this crate, so a
  release build can refuse to compile:
  `const _: () = assert!(!id_core::WALLET_JOIN_DRAFT);`
- `cargo tree -e normal -i email-login-test`, with the features of the
  release, has to find nothing.
- `iam_email_login::TEST_CALLS` is true in any build that has this crate:
  `const _: () = assert!(!iam_email_login::TEST_CALLS);`. Likewise
  `cargo tree -e normal,features -i iam-email-login`, built the same way,
  has to show no `test-calls`. Cargo turns a feature on for every crate in
  one build, so a release is built on its own, never together with a test
  build.

## Wallet accounts

A person who lost their only computer still has their wallet. The new
computer needs the account's key log before the wallet can let it in, so the
program keeps the log and gives it out by the wallet's address. A key log
holds no secret.

```rust
use email_login_test::{LocalService, TEST_CHAIN};

// On the first computer: when the wallet is bound as the owner, and again
// after every new entry.
service.keep_wallet_log(&log)?;

// On a new computer, once the wallet is connected.
let Some(mut log) = service.wallet_log(&address)? else {
    // The wallet has no account yet: make one here.
};
let account = Account::local(log.id().clone()).connect_wallet(log.state())?;
let join = WalletJoin {
    account: address,
    wallet: address,
    identity: log.id().clone(),
    device_key: device_key.public_key(),
    rotation_key: rotation_key.public_key().fingerprint(),
    seq: log.state().seq + 1,
    deadline: now + 600,
    chain_id: TEST_CHAIN,
};
// The wallet signs `join.message()` as a personal message.
account.join_by_wallet(&mut log, &join, &signature, TEST_CHAIN, now, &device_key)?;
service.keep_wallet_log(&log)?;
```

The computer is signed in once the last call has succeeded. When it answers
`NotAContinuation`, another computer was faster: read the log again and ask
the wallet again. If its answer is lost, send the same log again.

`wallet_log` answers `NotOwnerNow` when the wallet has an account but no say
in it now, after a change by a recovery key or with another wallet in its
place: it is not to get a second account. The program keeps logs of up to 64 KB, about a hundred sign-ins and sign-outs;
`TooLong` means the test account is to be started anew, in an empty folder.

To bind the wallet on the first computer, it signs
`id_eth::owner_message(log.id())` as a personal message, and the log takes
`Op::Bind(Binding { scheme: "eth", subject: address, proof: signature })` in
an entry signed by the computer's rotation key.

This works in test builds only. This crate turns on `wallet-join-draft` of
`id-core`; a build without it refuses the entry, since its format is a draft
(`docs/wallet-join.md`). An app must not have this crate in a release build.

## Signing out of the only computer

It works for both kinds of account, with a recovery key in the log or
without: `iam_account::sign_out_entry`, then `Client::update` for an email
account or `keep_wallet_log` for a wallet account. The code or the wallet
then lets a computer with new keys in. `tests/way_back.rs` does each from
beginning to end. An email account with strict sign-in on has no way back
from its only computer but the kit, so turn it off first
(`Account::sign_out_guard_checked` says which it is).

## Limits

The same as the email login's: a code lasts ten minutes and takes five
tries, a new one can be asked for after 30 seconds, five an hour and ten a
day go to one address, and three new computers a day join one account on the
code alone. A sign-in under way when the program stops goes on once it is started again: a code works until its ten minutes are up.

Capital letters do not make another address. To begin again with nothing, stop the program and delete its folder. The
app has to forget its account too: the program no longer knows it.
