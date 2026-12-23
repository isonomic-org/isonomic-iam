# Progress

## 23 Dec 2026, the end of a key log is kept for the recovery kit

- Key log rule 6: the last 64 of the 4096 entries a log can hold are signed
  by a recovery key (`RECOVERY_ENTRIES`, `log_kept_for_recovery`). A log
  shorter than 4033 entries is read as before; no vector changes.
- A change to a version 1 rule with no new version number, approved by the
  owner, since nothing has shipped on version 1.

## 23 Dec 2026, every stored record pinned

- `iam-account/tests/records.rs` pins the stored form of every kind of key
  log entry and change, an owner's consent and a new computer's notice, in
  `tests/vectors/records.txt`. They are made from fixed seeds, so a change
  of format fails the test even where the new bytes would read back.

## 23 Dec 2026, clearer names and helpers in the account crate's API

- Added, nothing removed: `Email` reads through `FromStr` and `TryFrom`;
  `AccountKind` and `ChainStatus` implement `Display`; `AccountError`
  converts from `LogError`; `Account::sign_in_with_email_checked` checks
  the key log; `managed::admit_computer` works out the commitments;
  `sign_out_next` gives the ones `sign_out_entry` takes; `Reach::EVERYWHERE`,
  `Reach::ONLY_THIS_DEVICE`, `Gate::is_go`, `SignInMethods::is_empty`;
  `#[must_use]` on pure functions.
- Deprecated, still forwarding: `Account::strict` (now `strict_sign_in`),
  `Account::set_strict` (now `with_strict_sign_in`), `managed::managed`
  (now `managed::commitment`).
- Known limit: `sign_in_with_email_checked` cannot tell the managed key
  from a computer's own rotation key, as the log names neither.
- Left for a breaking release: `#[non_exhaustive]` on `AccountError`,
  clearer names for `Handover`'s fields, and `sign_out_entry` checking
  that its commitments drop only the signer's.

## 14 Dec 2026, every parser and decoder fuzzed

- Six more fuzz targets: `records` (every record decoded
  and read back, and IDs, action names and email addresses as text),
  `key_log_logic` (key logs built from input and signed with test keys,
  so the log rules behind the signature check are fuzzed), `account`,
  `recovery_kit`, `checkpoint_standing` and `eth`. `fuzz/README.md` lists
  them.
- `fuzz/smoke.sh` runs every target for a few seconds, starting from the
  frozen vectors. CI runs it on every pull request, five seconds a target.
- Fixed: an email address could be kept longer than its limit, because
  some letters are longer in lower case than as typed, and was then
  refused when read again. The limit now holds for the address as kept.
- All fourteen targets that existed then ran five minutes each with no failure.

## 14 Dec 2026, the account crate under generated cases

- `iam-account` gets tests over generated cases with fixed seeds:
  `email_props.rs` reads 20,000 generated texts as email addresses;
  `account_props.rs` holds the join rule, strict sign-in, wallet linking
  and "Only this device" to plain models over random histories of account
  changes; `managed_props.rs` mutates the
  managed key's entries one commitment at a time, on accounts of one to
  four computers, and checks each change beyond the step is refused with
  nothing appended.
- Fixed: an email address is also limited to 254 bytes once its domain is
  in lower case, which can take more bytes than the domain as typed.
- Fixed: an email account can unlink its wallet once the key log binds
  another wallet in its place; only the linked wallet still bound holds the
  unlink back.

## 14 Dec 2026, the key log held to a model

- `crates/id-recovery/tests/key_log_model.rs` (an integration test split
  into `tests/key_log_model/{model,world,planner}.rs`, run on every CI
  run, with a fixed seed): 32 random lives of a key
  log, each about 40 attempted entries (appends, rotations, revocations,
  recoveries from the kit, and faults), judged by a plain model that keeps
  numbers and knows no keys. The log accepts and refuses exactly what the
  model does, with the same error, and agrees on signing keys, commitments,
  owner, wallet, the kit's next key, every replayed prefix, and which role
  signed each side of a fork.
- The log and the model agreed everywhere; no library code changed.
- The key-log rules behind the signature check are covered by this
  integration test, not by fuzzing.
- Known limit: a rotation key that signed an earlier entry can be committed
  to again by a later one. The log refuses only an entry that commits to
  its own signer (rule 3); that owners use each key once is their
  practice, not a check.

## 14 Dec 2026, account export and import

- `AccountState::export` writes what a computer keeps about its account to
  one versioned file: the key log, the kind of account, the email address,
  the linked wallet, strict sign-in, "Only this device" and the managed
  key's fingerprint. No private key and no recovery words; the format has
  no field for one.
- `AccountState::import` verifies the log from its first entry and replays
  the settings through the account's own steps, so a file can only bring
  back a state those steps reach for that log. Another version is refused
  by name; version 1 refuses unknown fields.
- Every export refusal has a fixed code (`code()`), as every other
  `iam-account` error has; one raised by the key log or an account step has
  that one's code.
- The format is in `docs/account-export.md`; one export of each kind is
  pinned in `crates/iam-account/tests/vectors/exports.txt`. No frozen format changes.

## 14 Dec 2026, benchmarks

- `iam-bench`: benchmarks of appending to and verifying a key log, making
  and opening a recovery kit, and signing in (email sign-in, a new
  computer let in with the email code, connecting a wallet, reading the
  account's computers). Baseline numbers in `docs/benchmarks.md`.
  Run with `cargo bench -p iam-bench`.
- `Directory::accept` verifies only the new entries of a continuation of a
  log it knows: one more entry on a 256-entry log went from 15 ms to
  0.24 ms. Its answers do not change: known bindings are checked again
  with the checkers passed in, and entries whose bytes differ from the
  ones it accepted, signature included, are verified in full. `Directory`
  moved to its own file, `crates/id-core/src/log/directory.rs`. Tested in
  `crates/id-core/tests/directory.rs`.

## 14 Dec 2026, the signed notice of a new computer

- `iam_account::notice`: a computer can be sent a signed notice that a new
  computer joined its account, before it next reads the log. The notice
  names the account, the entry that added the computer (position and
  digest), the computer's device key and what it brought (email code,
  recovery kit or an approval). It travels in the signed envelope under
  the domain `sign-in-notice`.
- `verify_notice` checks it against the verified log the computer holds:
  signature, account, that the log holds that very entry, that the entry
  brings that key in, that it can have been signed that way (a recovery
  key for the kit, a device-role key otherwise), and that the notice's
  signer was a device key of the account once the entry was written. A
  notice about an entry not read yet says so (`AheadOfLog`), to be checked
  again after the log is read.
- `joins` reads the same joins from the log alone. `Shown` remembers each
  join by its entry and key, so one is shown once whether it came as a
  notice, as several, or from the log, and a computer is never shown its
  own arrival.
- A notice's signer is judged at the entry: a computer removed since can
  still tell of a join made while it was in the account, and of none
  after. The format and the order of the checks are in `docs/spec.md`.
- `new_computers`, which compared lists of keys, is retired: it missed a
  key that left and came back between two reads. `Shown` decides when the
  notice is shown.
- Every notice refusal has a fixed code (`code()`). The fuzz target signs
  fuzzed fields with the account's own keys, so every refusal after the
  signature is reached.
- No frozen format changes: the notice is a new format of its own, at
  version 1.

## 14 Dec 2026, stricter CI

- `cargo deny` checks advisories, licences, sources and bans. The bans
  allow-list is `docs/deps-allow.txt`, appended to `deny.toml` in CI, so
  there is still one list.
- The workspace is built on its `rust-version` (1.86), and the docs are
  built with warnings as errors. Both use the build cache.
- No semver check: no crate is published.
- RUSTSEC-2026-0387, timing leaks in crypto-bigint 0.5 through k256 and
  p256 0.13, is ignored with its reason in `deny.toml`. The fix needs the
  0.14 line of both, a change of its own.
- serde, serde_core and serde_derive move from the yanked 1.0.229 to
  1.0.230. CI stops if `[bans]` is not the last table of `deny.toml`, and
  trims spaces around each name of the allow-list, as the test does.

## 14 Dec 2026, the managed key proposed for version 2

- The branch `iam12-managed-key-spec` adds the managed key of an email
  account to the version 2 proposal: its name in the log, the entry at
  email sign-in, the entry and statement that add a computer, and its
  removal by a recovery key, with draft vectors. Nothing on `main` changes
  format or code.
- `isonomic-contracts` is still private, so the account's address and
  operations still wait, and `CONTRACTS_REF` stays at `9fe3a41`.

## 14 Dec 2026, tighter dependency features

- Shared dependencies are built without their default features: only
  `alloc`, `derive` and `ecdsa` are switched on where they are used.
  `once_cell` leaves `Cargo.lock` and the allow-list.
- The fuzz crate forbids `unsafe` as the workspace does.
- Member crates take their licence from the workspace. No dependency was
  unused and no behaviour changes.

## 14 Dec 2026, the account crate documented

- Every public item of `iam-account` has rustdoc, and the crate warns on a
  missing one (`missing_docs`), which the clippy check turns into a
  failure. Each function that can refuse lists its errors, and the crate
  page has a table of where to look and an example that runs as a test.
- `docs/accounts.md` explains accounts in product terms: local, email and
  wallet accounts, adding a new computer, Strict sign-in, why the recovery
  kit comes first, "Only this device", signing out and the chain line.

## 14 Dec 2026, the vectors checked by a second implementation

- `vectors/crosscheck.py` reads every line of `vectors/v1`, `vectors/kit`
  and `vectors/stream` with code that shares nothing with the crates: its
  own CBOR reader, signature checks, key-log rules, grant chain, phrase and
  key derivation and row chain, written from `docs/spec.md` with the Python
  standard library. A line it does not know, a missing line or a new
  directory fails it.
- `crates/id-check/tests/crosscheck.rs` runs it in `cargo test`, has it
  change every line in turn to show each change is caught, and needs
  `python3` on the path. No vector and no crate changed.

## 14 Dec 2026, the managed key's entries made exact

- `managed::admit_entry` takes the joining computer's device key and its
  first rotation key (`Joining`). Its commitments must be exactly
  `admission_next`: the current ones with the managed key handed on and the
  new computer's rotation key added, so no other computer's commitment can
  be dropped or added. The new computer can then sign itself out.
- `commit_managed_entry` and `remove_managed_entry` likewise change only
  the commitments their step is for. A computer's key passed as the managed
  key is refused at sign-in, and at removal takes out that one commitment
  only.
- Signing out waits while "Only this device" is on; the entry itself still
  needs no network. Both are documented and tested.

## 14 Dec 2026, the account crate, new computers and the managed key

- `Account::admit` says whether the email code, the recovery kit or an
  approval from another computer lets a new computer in, and who signs it
  in. The email code alone works for an email account with strict sign-in
  off; strict sign-in and every wallet account need the kit or an approval.
- `new_computers` gives the computers to show "A new computer signed in to
  your account" for.
- `KeyHolder`: the email login's key is a device key like a computer's,
  and the recovery kit outranks both.
- `managed`: the entry that commits the first managed key at email sign-in,
  the admission the managed key signs (one new device key, the next managed
  key, recovery commitments unchanged), and its removal, by a recovery key
  only.
- `Reach`: "Only this device" pauses chain checks and the email login; the
  status line reads "Checking paused" once the network is live.

## 14 Dec 2026, the account crate, part 1

- `iam-account`: local, email account or wallet account, with the email
  address and a wallet as the only two sign-in methods. Email sign-in keeps
  the identity and marks the managed key; a wallet account is at the
  wallet the key log binds; linking, unlinking, adding and changing an
  email, strict sign-in, and what signing out the last computer needs.
- `anchor_status` compares the head stored on the chain with the held log:
  not anchored, anchored, pending, behind, or a fork. `confirmed_len` is how
  far a computer with no head of its own accepts a log.
- `ChainStatus` is the account page's line. Until the network is live it is
  "Not on the chain yet", an ordinary state.
- `devices` lists the computers from the log, and `sign_out_entry` removes
  this computer's own key in one entry, offline.
- No frozen format changes. The parts that need the contracts' bindings
  wait for that repository to be public.

## 14 Dec 2026, the name and the contracts pin

- The prose says Isonomic IAM: `README.md`, `NOTICE`, `SECURITY.md`,
  `docs/`. Crate names and every frozen wire value are unchanged, and the
  vectors are untouched.
- `names.rs` lists every place the earlier name is still allowed and fails
  on any other.
- `CONTRACTS_REF` pins `isonomic-contracts` at `9fe3a41`.
- The version 2 format proposal is on the branch `iam2-spec-v2`, waiting
  for the owner.

## 9 Dec 2026, fuzzing the new formats

- Three fuzz targets, ten minutes each, no failure: `signed_formats`
  (approvals, consents and checkpoints decoded and read back), `ownership`
  (`verify_ownership` against a plain model, and never verified with fewer
  consents) and `stream` (rows and checkpoints).
- `transfer_model`: the same ownership model over 100 random histories, in
  the normal tests.

## 9 Dec 2026, adoption requests

- Updates to the engine and agent host requests proposed: pinned at
  `b16468e`, with signed approvals and owners' consents.

## 9 Dec 2026, streams and checkpoints

- `id-stream` (issue 15): rows chained by a fixed 88-byte digest, signed
  checkpoints over a stream's head, and `verify_checkpoint` from row 0 or
  from a trusted earlier point. `KeyHistory` reads when each key was an
  identity's key, so a checkpoint from a removed key is reported, never
  accepted.
- `vectors/stream/vectors.txt` pins row digests and one checkpoint.
- No frozen format changes; `docs/spec.md` specifies it, and `docs/streams.md`
  explains removed keys.

## 8 Dec 2026, ownership of agents

- `id_core::transfer`: a signed consent to one change of owner, under the
  domain `transfer`, pinned to the log entry that makes it.
- `verify_ownership` reads an agent's log with consents and reports the
  owner the log claims, the verified owner, and every move with who agreed.
  A move needs the consent of the owner before and of the owner after. One
  move without them makes the answer not verified for good, so consents
  left out can only lose verification, never produce it. A consent whose
  key is not current makes the answer incomplete, not wrong. A person's log
  has no verified owner.
- The key log, its rules and `vectors/v1/` are unchanged.

## 8 Dec 2026, signed approvals

- `id_grants::Approval`: a signed approval of one "ask first" use, under
  the domain `approval`, with its ID from the payload.
- `id_check::verify_approval` checks one against a request: version,
  signature and current key, expiry, an approver upstream of the restriction
  and not the caller, the exact caller, action, resource and chain, a cost
  ceiling in the same unit, and not used before. `Approvals::is_used` is the
  host's record of used approvals; `TestWorld` keeps one.
- The check function, the grant format and `vectors/v1/` are unchanged.

## 8 Dec 2026, stress tests and two fixes

- Stress, property and end-to-end tests for the key log, the check
  function and its cache, and the recovery kit.
- `Log::append` refuses to grow a log past `MAX_ENTRIES`, which `replay`
  already refuses.
- A log refuses an entry that adds a key of the wrong length for its scheme,
  using the lengths in the spec's key table. Valid logs and `vectors/v1/` are unchanged.
- `id_check::MAX_CACHED` is exported.
- The `phrase` fuzz target ran for ten minutes: 349.2 million runs, no
  failures.

## 6 Dec 2026, the key log rule

- Key log rule 4: a rotation key committed under both roles signs as a
  recovery key, in either order. A version 1 rule change with no new version
  number, approved by Omar. Tests cover both orders; `vectors/v1/vectors.txt`
  gained a `dual` log that pins it, with the earlier lines unchanged.

## 6 Dec 2026, the recovery kit

- `id-recovery` (issue 14): a 24-word phrase on the standard list, read
  back with errors that name a position and never a word; Ed25519 recovery
  keys derived from its seed; `RecoveryKit::find` picks the key a log is
  waiting for; the Ethereum key comes back from the same seed.
- `vectors/kit/vectors.txt` pins phrase, seed, the first two recovery
  fingerprints and the Ethereum address for the four public test phrases.
  The fingerprints were checked against a second implementation.
- Tests: recovery from the words alone, twice running; a spent key and a
  strange kit refused; a kit replaced; a stolen kit shown as a fork.
- A fifth fuzz target, `phrase`.
- No frozen format changed.

## 15 Nov 2026, version 1 frozen

- CI builds with `--locked` (issue 7).
- `id-check`: `ChainCache` remembers verified chains; a repeated check takes
  1.7 µs on Linux against 174 µs from cold (issue 17). The directory has a
  version that moves whenever a log changes.
- Four fuzz targets, ten minutes each with no failure (issue 9). One signs
  mutated grants again so the chain rules themselves are reached, and checks
  that the cached and plain answers always agree.
- Version 1 frozen: `vectors/v1/vectors.txt` holds real logs and grants as
  bytes with the IDs and decisions they must keep producing.
- `id-keys`: `MacKeyStore`, the secure chip where allowed, the login
  keychain otherwise (issue 8). Tested on the Intel Mac, where a cached chain
  check takes 7.2 µs and a first check 256 µs.
- Adoption requests filed with the engine, the harness, the SDK and one other
  component.

## 15 Nov 2026, after the decision

- Omar decided the root: a key log with an Ethereum account bound in.
- `id-core`: the key log. IDs are `did:iso:` plus the digest of the first
  entry. Rotation keys with device and recovery roles, used once. The
  directory accepts continuations and refuses forks.
- `id-eth`: key derivation from a seed, address, personal-message signing
  and recovery, the two-way binding, account address arithmetic.
- `id-check`: a test over real logs. A person issues an agent and a
  subagent; a lost device is recovered from the kit; old grants stop and are
  issued again under the same ID.
- Spec, status and README rewritten for the key-log root.
- 37 tests across the workspace.

## 15 Nov 2026

- Repository created. Workspace, shared CI, README, spec.
- `id-core`: principal IDs (opaque), public keys and signature checks for
  Ed25519 and P-256, digests with domains, CBOR codec, signed envelope.
- Dependency allow-list and the test that enforces it.
- `id-keys`: key-store trait, in-memory store, seeded keys for tests.
- `id-resource`: resource IDs, the resource record, parent and provenance
  walks, selectors.
- `id-grants`: the grant format and chain verification.
- `id-check`: the check function. `id-testkit`: principals, world, clock.
- `spikes/root`: a smart-account root (two variants) and a key-log root run
  through the same ten tests, with timings. 28 tests across the workspace.
- The root decision: an identity is rooted in a key log.
