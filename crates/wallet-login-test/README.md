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
does not run this test: it has no chain. The other tests need none, and
`crates/id-eth/tests/wallet.rs` holds what a real contract gave.
