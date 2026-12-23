# Progress

## 23 Dec 2026, signing out near a log's end, and a found fork stays shown

- In the entries kept for the recovery kit, `sign_out_entry` takes the kit's
  key: no other key can sign there. Before them it still refuses it.
- A device key store that fails to sign reads `log_signing_failed`, not
  `not_a_device`. The proof that the computer holds its device key is a check
  on the computer, not a rule of the log, and the docs say so.
- With "Only this device" on, a fork already found still reads "Fork
  found" instead of "Checking paused".

## 23 Dec 2026, a security review of the account crate

- `sign_out_entry` takes the computer's device key as a signer and checks
  that it can sign. It takes out only the signing key's commitment: every
  other computer's, the email login's and the recovery commitments must
  stay, and a recovery key does not sign a computer out.
- `remove_managed_entry` must leave at least one recovery commitment.
  The kit can take the managed key out whichever roles its own key is
  committed under.
- `admit_entry` refuses a device key that was ever taken out of the account.
  A removal of a key that was not in the account does not count.
  A computer that signed out signs in by email again with new keys.
- `review` checks entries a computer fetched against the account's own
  steps and reports what goes further: commitments of others dropped, more
  added than a step does or one added again under another role, more than
  one key added or removed, a computer removed, a removed key back, an
  encryption key changed, a wallet bound or unbound, a new owner, the kit
  used, a date far ahead, and a log close to the entries kept for the kit.
  Entries are placed by their own `seq`. The first email sign-in is no
  concern, however many computers the account has.
- No frozen format or key-log rule changed.

## 23 Dec 2026, a computer already in the account approves a new one

- This is the way into a wallet account, or an email account with strict
  sign-in on, without the recovery kit. It works for every account and
  needs no network beyond the two computers.
- `Offer`: a computer in the account shows a six-digit code (`JoinCode`)
  with a ten-minute countdown. The random bytes for the code are handed
  in, so the crate still draws none. A local identity, or a key that is
  not in the account, cannot open one.
- `JoinRequest`: the new computer sends the account, its device key, the
  fingerprint of its first rotation key and the code typed, signed by that device key under the domain `join-request`
  (version 1, not frozen, in `docs/join-request.md`). `SignedJoinRequest::from_bytes` is in the
  `signed_formats` fuzz target; the ten-minute run with it is still to do.
- `Offer::receive` refuses a request that is badly signed, for another
  account, for a key already in the account, or with the wrong code, and
  every new request once the code's time is up by its own clock. Only a wrong
  code uses one of five tries; the last closes the offer. A code takes one
  request: a match uses the offer up. A request sent again uses no second
  try, and one that matched is told what became of it, also later.
  `Offer::close` cancels an approval that still waits.
- The match gives a `Pending` with the key's fingerprint for the person
  to compare. `Pending::refuse` drops it and changes nothing.
  `approval_entry` is the one entry, signed by the approving computer's
  rotation key, that adds the device key and commits the new computer's
  rotation key and the approver's next one; every other commitment stays
  (`approval_next`). It is refused once the time is up, when signed by a
  recovery key, when the key got in meanwhile, or when the approving
  computer left the account meanwhile. An approval is good once.
- The code matches a request to the offer on screen and nothing more: the
  person's check of the fingerprint and the approver's signature are what
  let the computer in.
- No frozen format changes.

## 23 Dec 2026, a new computer let in by the owner wallet

- A wallet account's own wallet lets a new computer in on one signature,
  checked offline (`Account::admit_by_wallet`), and the entry is written on
  it alone (`Account::join_by_wallet`). `docs/wallet-join.md` has the
  message, a draft and not frozen, and every refusal (`WalletRefusal`).
- Key log rule 2 takes such an entry: signed by the device key it adds and
  vouched for by an outside account the log binds (`Vouch`,
  `BindingCheck::vouches`). It counts as a device's. A log without one
  reads as before. `vectors/v1` gains the `joined` log, which
  `crosscheck.py` reads too; the lines before it are unchanged. Approved
  by the owner with no new version number, as rule 6 below.
- Only a wallet that agreed to it when it was bound can do this
  (`EthKey::bind_owner`), so a wallet linked to an email account cannot.
  Only a person's log has one, and any entry the recovery kit signs ends it
  until it is bound again. `sign_out_guard_checked` reads that from the log,
  and whether the log has room for a way back.
- An owner wallet that is not the account's is seen by every computer
  (`Account::wrong_owner`) and ends with the computer that is removed
  (`Account::remove_computer`). The account still exports and imports
  meanwhile, and `Account::other_owners` says when an imported account's
  address is worth a check by the person.
- `id-eth`: `recover_strict` refuses high-`s` signatures.

## 23 Dec 2026, the security model written down

- `docs/security-model.md`: who can add a computer, what the recovery kit
  can override, and what a lost computer can and can't do, as the code has
  it today.

## 23 Dec 2026, the sign-in page's admission

- The page asks the wallet for the account contract's type, `Admission`, with
  the chain and the contract in the domain. The domain's name and version are
  not final, and `config.json` holds a placeholder contract.
- The computer's request is version 2: it brings an encryption key, covered by
  the device key's proof. A version 1 request is refused; no app makes one.

## 23 Dec 2026, the end of a key log is kept for the recovery kit

- Key log rule 6: the last 64 of the 4096 entries a log can hold are signed
  by a recovery key (`RECOVERY_ENTRIES`, `log_kept_for_recovery`). A log
  shorter than 4033 entries is read as before; no vector changes.
- A change to a version 1 rule with no new version number, approved by the
  owner, since nothing has shipped on version 1.

## 23 Dec 2026, an optional passkey on the sign-in page

- After a sign-in the page offers a passkey, with Skip. It is added to the
  person signed in, never makes an account, and signs them in to an email
  account later. It signs nothing for a wallet, so a person with a wallet of
  their own is not offered one.
- Every passkey is bound to `passkeyDomain`, our root domain; an answer that
  names another domain is refused.
- A passkey Privy refused is reported to the browser as unknown, an ended
  sign-in goes on to the app, and a lost answer is never called "not added".
- Privy's server API lists an optional `public_key` for each passkey. Whether
  it is always there needs a live app id; `docs/sign-in.md` has the plan for
  both cases.

## 23 Dec 2026, the sign-in page

- `apps/sign-in`: a static TypeScript page, outside the Cargo workspace,
  that signs a new computer in by email code or wallet through Privy's
  device authorization, approves or denies only on a click, and returns to
  the app by a link with no token. Design: `docs/sign-in.md`.
- The device key comes in the link's fragment, signed with the user code;
  a swapped key is refused. A wallet signs one EIP-712 admission (not
  frozen) for a relay interface; account and wallet stay separate fields.
- No live Privy app id yet (a marked test value); whether `device_verify`
  takes a wallet login's token is unconfirmed. 54 tests against fakes; CI
  job `sign-in page`.
- An expired request is refused again on Approve, also while the wallet is
  open. Once the relay has taken an admission the account is settled, and
  Deny says the key is already in. The framing and fingerprints are held to
  `id-core` by one vector file both sides test.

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

Older entries are in `PROGRESS-older.md`.
