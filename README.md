# Isonomic IAM

Identity and authority for Isonomic. The repository is `isonomic-iam`.

- Every person, agent and app has a cryptographic identity: a signed key log
  its owner keeps, with an Ethereum key bound in.
- Every permission is a signed grant.
- One function decides access: allow, deny or ask, with a reason.

This is a pure library. It opens no socket and makes no chain call, and a
test keeps it that way (`docs/deps-allow.txt`).

## Crates

| Crate | Holds |
| --- | --- |
| `id-core` | Principal IDs, the key log and the directory that holds logs, public keys, digests, the byte encoding, the signed envelope, and owners' signed consents to moving an agent. |
| `id-keys` | The key-store trait, the in-memory store and the Mac key store. Private keys never leave a store. A P-256 key also signs typed data for the chain, with low `s`. |
| `id-resource` | Resource IDs, owner, collection, provenance, selectors. |
| `id-grants` | The grant format, narrowing, revocation, chain verification, and signed approvals for "ask first" uses. |
| `id-check` | The check function, a cache of verified chains, and the check of a signed approval against a request. |
| `id-eth` | The Ethereum key, its address and the two-way binding; what accounts on the chain take: admissions, key changes, user operations. No chain calls. |
| `id-recovery` | The recovery kit: 24 words, the recovery keys and the Ethereum key they bring back. |
| `id-stream` | Streams of rows chained by digest, and signed checkpoints over a stream's head (`docs/streams.md`). |
| `iam-account` | The account on a computer: local, email account or wallet account, its two sign-in methods, the computers in it, how a new computer joins (by the email code, or by a code shown on a computer already in the account, which then approves it) and the signed notice the others get, the managed email key, "Only this device", signing out, the review of entries written elsewhere, the chain status line ("Not on the chain yet" until the network is live), and export and import of the account's state, never a secret (`docs/account-export.md`). |
| `iam-email-login` | The computer's side of the managed email login: its requests and answers, asking for a one-time code and checking it, the first sign-in, signing in on another computer, the notice the other computers show, strict sign-in, and a stand-in service for tests. It opens no connection. |
| `email-login-test` | A small program around that stand-in, for test accounts on one computer: it listens on that computer only, keeps its accounts after a restart and writes the codes to a text file (`crates/email-login-test/README.md`). With a feature that is off by default it also carries an app's requests to a test login on another computer, over HTTPS. Not shipped. |
| `wallet-login-test` | Wallet sign-in against a chain on this computer, for test accounts: it brings a wallet's signed admission there with public test funds and reads the account back (`crates/wallet-login-test/README.md`). Not shipped. |
| `iam-bench` | Benchmarks of the key log, the recovery kit and signing in (`cargo bench -p iam-bench`; numbers in `docs/benchmarks.md`). Not shipped. |
| `id-testkit` | Fake principals, a fake world and a manual clock. |
| `spikes/root` | The two ways of rooting an identity that were tested before the key log was chosen. Evidence; not shipped. |

`apps/sign-in` is the web page that signs a new computer in, by an email
code or a wallet, and sends the person back to the app (`docs/sign-in.md`).
It is TypeScript outside the Cargo workspace: in that folder, `npm ci`,
then `npm run lint`, `npm run typecheck`, `npm test` and `npm run build`.

`vectors/` holds reference bytes every later version must reproduce: `v1` for
the frozen formats, `kit` for the recovery kit, `stream` for streams. `fuzz/`
holds the fuzz targets, outside the workspace (`fuzz/README.md`).

## Working here

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
```

CI also runs `cargo deny` (`deny.toml`), a build on the workspace's
`rust-version`, and `cargo doc` with warnings as errors.

- One task per branch and pull request. Merge when every check is green.
- The ID format, the grant format and the check function are shared
  contracts. Once frozen, a change to any of them needs a maintainer's
  review.
- Every source and doc file stays under 20 KB.
- Cryptography comes from audited libraries. No primitive is written here,
  with one exception that no crate is built from: `vectors/crosscheck.py`
  verifies the public test vectors a second time in plain Python, so that
  the check shares nothing with those libraries.
- Tests are hermetic. Anything that needs a Mac runs with one command, listed in
  `docs/status.md`. The vectors' second check needs `python3` on the path.
- The product is Isonomic IAM. The earlier name stays only in frozen wire
  values (prefixes, salts, the binding message, key-store labels and
  `vectors/`); `crates/id-core/tests/names.rs` holds the list.
- `CONTRACTS_REF` is the commit of `isonomic-contracts` this repository is
  written against: one line of 40 lower-case hexadecimal characters, checked
  by the same test.

Read `docs/spec.md` for the contracts, `docs/accounts.md` for accounts in
product terms, `docs/security-model.md` for who can change an account,
`docs/status.md` for where things stand, and `docs/PROGRESS.md` for the log.
