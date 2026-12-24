# wallet-login-test

Wallet sign-in from start to end against a chain that runs on this computer.

**Test accounts only.** `LocalChain` opens no node but one at
`http://127.0.0.1`. It pays with account 7 of the test phrase that local nodes
start with. Everybody knows that key, so never send it anything of value.

## What it does

A wallet's account is at the wallet's own address, and the contract
`AccountAdmissions` holds its computers.

1. `LocalChain::account` reads the account and checks the wallet's signature
   under every computer (`id_eth::wallet`).
2. `WalletAccount::start` gives what the wallet signs for its first computer,
   and `WalletAccount::admit` what it signs for each one after that.
3. `LocalChain::admit` sends the signed admission, waits for it and reads the
   account again. It succeeds only if the computer is in the account then.

A computer is in as soon as the chain has the admission. There is no wait, and
no other computer is asked. Nothing here takes a computer out again. An
address set up with the account contract's code is refused, since that code
holds the account's computers itself.

The first record of an account has to come from the person's own computer and
has to be kept: the wallet cannot sign for another one later.

## With the wallet in the browser

An app cannot reach a wallet, which lives in the browser. `SignIn` serves one
page on this computer for one sign-in, and the app opens it there:

```rust
use wallet_login_test::{LocalChain, NewComputer, Outcome, SignIn};

let sign_in = SignIn::start(LocalChain::open(file)?, computer)?;
open_in_browser(&sign_in.page());
match sign_in.wait(limit) {
    Outcome::SignedIn { wallet, account } => { /* in the account */ }
    Outcome::Cancelled => { /* not signed in, and no signature was sent */ }
    Outcome::Unknown { wallet } => { /* keep the keys, look later */ }
}
```

- The app makes the computer's keys and keeps them, the private halves in its
  key store and the `NewComputer` as it is. For a wallet's first computer it
  gives the account's first record again (`NewComputer::record`).
- The page finds the browser's wallets, connects one, moves it to the test
  chain and asks for one signature. A first computer and a later one take the
  same steps. It passes on what the wallet says and decides nothing.
- The page's address holds a secret, so keep it out of logs. Other sites in the
  browser cannot use the page.
- If the chain took the signature and its answer was lost, connecting again
  ends the sign-in without a second signature. If the person stops there, the
  outcome is `Unknown`: the computer may be in the account, so its keys have to
  stay until `LocalChain::account` says. A later sign-in that ends as
  `Cancelled` does not change that: it speaks for itself only.

To try it with your own wallet, with an account that holds nothing:

```sh
cargo run -p wallet-login-test --example sign_in -- <path>/devnet.json "My computer"
```

It opens your default browser, or the program named in `BROWSER`. Try it on a
computer only you use: the list of running programs can show the page's address
to its other users.

## Running the test

It needs a node with the contracts and the file `devnet.json` that describes
them:

```json
{
  "l2": { "rpc": "http://127.0.0.1:9545" },
  "isonomic": { "contracts": { "AccountAdmissions": "0x…" } }
}
```

```sh
ISONOMIC_DEVNET=<path>/devnet.json cargo test -p wallet-login-test -- --ignored
```

The chain's number is the node's own answer, and every run uses new keys. CI
does not run this test: it has no chain. The other tests need none (those of
the page make one up), and
`crates/id-eth/tests/wallet.rs` holds what a real contract gave.
