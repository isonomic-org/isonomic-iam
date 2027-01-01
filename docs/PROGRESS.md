# Progress

## 1 Jan 2027, version 1 requires a committed signer

The test-only wallet join was removed to restore frozen rule 2 and its
vectors. Earlier entries below describe historical builds. Wallet
admission now has one contract format in version 2. Version 1 keeps
owner checks and protects the last computer without asking for a kit.

## 27 Dec 2026, the key log in version 2 (draft)

- `id_eth::log` replays it, trusting what the chain vouched for;
  `iam_account::v2` (feature `format-v2`). `docs/key-log-v2.md`.

## 27 Dec 2026, a computer already in use joins an account

- `AccountState::join_from_local`: a computer with a local identity that
  joined an existing account with a new device key keeps both, the
  account and the local identity, unchanged and unmerged
  (`JoinedFromLocal`). Refused when the two share a signing, rotation or
  encryption key (`AccountError::SharedWithLocal`) or are one identity
  (`AccountError::SameIdentity`). `docs/accounts.md`, "A computer already
  in use".

## 27 Dec 2026, written against the newest contracts

- `CONTRACTS_REF` moves from `9fe3a41` to `ce9995c`. What changed there
  for IAM since the last match (`6f0920b`): a hold (`id_eth::change::Hold`,
  signed by the login and a computer, so that a computer about to be
  removed cannot change its key first) and a wallet's move of its account
  to a new key log (`id_eth::admission::Move`). Both match the contracts'
  own examples, now in `tests/vectors/login-changes.txt` and
  `admissions.txt`.

## 27 Dec 2026, streams and checkpoints frozen

- The row chain and the checkpoint are frozen at version 1, with their
  bytes in `vectors/stream/vectors.txt`, which now also holds two
  checkpoints to refuse: one at version 2, one signed under the row
  domain. `vectors/crosscheck.py` checks both without the crates' code.

## 27 Dec 2026, a key log as a backup service holds it

- `id_core::log::HeldLog`: applies what a current computer brings, holds an
  entry that takes from another computer until a second one, current
  there for 48 hours before, brings it, keeps
  a fork frozen until a recovery key settles it, and refuses entries dated
  too far ahead. Offers and outcomes are in
  `crates/id-core/tests/vectors/held.txt`.

## 27 Dec 2026, what a backup request signs, and how far ahead a date may be

- `id_core::backup::Request`: a computer's signed request to the backup
  service (operation, person, backup, machine, counter, body digest, time),
  under `backup-op`, and `body_digest` under `backup-op-body`. Its bytes,
  and requests to refuse, are in `crates/id-core/tests/vectors/backup.txt`.
- `id_core::clock`: a signed date further ahead of the reader's clock than
  `MAX_AHEAD_SECS` (300) is refused, unless what it follows is as far
  ahead. The email login uses the same rule.

## 26 Dec 2026, a wallet account changes or removes its address

- `Client::add_email` with a code to another address now changes a wallet
  account's address; `Client::remove_email` (call `RemoveEmail`, hosted
  path `/v1/signin/wallet-emails/removals`) removes it. Both need a
  computer in the account and the log the email login holds, or newer.
- Removing also drops any code open for that address, so a copy of an
  earlier request cannot add it back.

## 25 Dec 2026, a call said in plain words before it is signed

- `id_eth::call`: the calls an account makes, written as its contract's
  `execute` takes them (one call, or a batch), and read back only in that
  exact form, so the sheet shows what the account will do.
- `Call::action` says what each call does: sending ether, moving tokens
  (also from someone else), allowing tokens with or without a limit or a
  whole collection, calling the account itself, or another call, with any
  ether it sends. Addresses carry the capitals of EIP-55.

## 25 Dec 2026, what a computer signs to make a call from its account

- `id_eth::user_op`: a user operation for the ERC-4337 entry point 0.8,
  its hash as the entry point computes it (checked against every example
  the contracts' tests got from the entry point), and its signature as an
  account contract reads it. `Contract::separator` gives the domain a
  computer's key signs typed data for.
- The ABI pieces that `admission`, `change` and `wallet` each had are in one
  place now, `id_eth::abi`, which `user_op` builds from too.
- No bundler is called yet.

## 25 Dec 2026, a computer's key signs typed data for the chain

- `StoredKey::sign_typed` (and `KeyStore::sign_typed`): a P-256 key signs
  typed data (`TypedData`, the chain's EIP-712 form) with low `s`, which is
  what an account contract checks. The Mac signs it in the secure chip; the
  in-memory store signs it too. The signature is checked against the key
  before it is handed out. A bare digest cannot be signed, so nothing can
  pass off the hash of a framed message as one.
- Not tried on a Mac yet; `cargo test -p id-keys --test macos -- --ignored`
  has a test for it.

## 25 Dec 2026, a wallet account adds an email address

- `Client::add_email`: after a code to a new address, a wallet account
  sends its key log, and the email login keeps the address with it and no
  key. A code from a new computer then finds the account
  (`LoginError::WalletAccount`, with its key log); the wallet lets the
  computer in, never the code.
- `Client::update` keeps that log current. Changing or removing the
  address is not here yet.

## 25 Dec 2026, the ordinary app reaches a test login on another computer

- `iam-email-login` has `HostedService`, behind its feature `hosted`, off by
  default: the way to an email login elsewhere over HTTPS, which an app
  without `email-login-test` can have. It still takes only a service that
  says it is for test accounts.
- Reading codes, and wallet accounts' key logs, stay in `email-login-test`
  for test builds; its `HostedService` now goes through this one.
- Without the feature, the email login opens no connection; CI checks that.

## 24 Dec 2026, a wallet signs in from the browser, on a test chain

- `wallet-login-test` has `SignIn`: an app opens a page that only this
  computer serves, the person connects the wallet they have in the browser,
  and it signs once. The app makes what is signed, brings it to the chain and
  checks the chain afterwards. No other service is involved.
- Tried in a real browser with a made-up wallet, against the contracts on a
  chain on this computer. No wallet people use has been tried with it yet.

## 24 Dec 2026, a wallet's own account on a chain on this computer

- `id_eth::wallet` makes the first admission of a wallet's own account and the
  next ones, and reads the account back from what a node gives. It checks the
  wallet's signature under every computer, so a node cannot show one the
  wallet never signed for. An address set up with the account contract's
  code is refused: that code holds its computers itself.
- `wallet-login-test`, for tests only, does it against the contracts on a chain
  on this computer: a first and a second computer sign in, and what the
  contract has to refuse is refused.
- In such an account a computer is in as soon as the chain has the wallet's
  signature. There is no wait, and nothing here takes a computer out again.

## 24 Dec 2026, who may change which keys in version 2, ready to be used

- `id_eth::keys` holds an account's keys and gives those after a change, if the
  account contract takes it: one a computer or a recovery key signs, one a
  computer the wallet admitted signs, and one the login asks for.
- It says which changes wait for 48 hours. What only the chain knows, such as
  when a computer joined, stays the chain's to answer.
- It gives the contract's outcome for all of the contracts' examples. It is
  a draft: no key log uses it yet.

## 24 Dec 2026, how an account's keys change in version 2, ready to be used

- `id_eth::change` computes what is signed when keys change: a key change,
  what an email login or a wallet asks for, and a computer's objection. It
  checks P-256 and wallet signatures in the one form the contract takes.
- All of it matches the examples the contracts gave out. It is a draft: the
  key log is still version 1.
- `p256`, until now for the Mac key store only, checks the signatures.

## 24 Dec 2026, the page asks for what the account contract checks

- The wallet signs the contract's `Admission`, version 2 of the format, with
  the chain and the contract in the domain. The page's tests check it against
  the contract's own examples. `config.json` holds a placeholder contract.
- It names the account's identity (`genesis`), which the relay gives with
  each account, and hands the signature over in the form the contract takes.
- The computer's request is version 2: it brings an encryption key, covered by
  the device key's proof. A version 1 request is refused; no app makes one.

## 24 Dec 2026, what a wallet signs in version 2, ready to be used

- `id_eth::admission` computes the typed data a wallet signs to let a
  computer in, checks the signature the way the contract does, and computes
  the first record an account's identity on the chain is the hash of.
- All of it matches the examples the contracts gave out. It is a draft, and
  no key log takes it: version 1 and `WalletJoin` are unchanged.

## 24 Dec 2026, email sign-in with a test login on another computer

- `email-login-test` has `HostedService`, behind the feature `hosted`: the
  same requests as to the test program on this computer, over HTTPS. It
  first asks whether the service is for test accounts and takes no other.
- A second feature, `read-codes`, lets an automated test read the codes
  sent to its own test address. Both are off by default.
- This brings an HTTPS client into `Cargo.lock`, for that crate alone; a
  test keeps every other crate from reaching it.

## 23 Dec 2026, a wallet brings a lost account back, in test builds

- `email-login-test` keeps the key logs of wallet accounts and gives them
  out by the wallet's address, so a new computer can add itself on the
  wallet's signature when no other computer is left.
- That entry's format is still a draft. A key log takes it only in a build
  with the feature `wallet-join-draft` of `id-core`; a normal build refuses
  it, and CI checks that. The program keeps a wallet account's log only
  when its wallet signed for a test chain.
- Signing out of the only computer and coming back is tested from beginning
  to end, by email code and by wallet, without a recovery kit.

## 23 Dec 2026, the email login's computer side, and a test program

- `iam-email-login`: signed requests and answers, a six-digit code (ten
  minutes, five tries), the first sign-in, which keeps the identity and
  commits the first managed key, signing in on another computer, the notice
  the others show, and strict sign-in. It opens no connection: a `Service`
  carries the bytes.
- An entry the email login signed is accepted only if it lets this computer
  in and changes nothing else. Requests that could do harm when sent twice
  are refused the second time.
- `email-login-test` runs the stand-in service as a program, for test
  accounts on one computer. It listens there only, takes addresses under
  `.test` and at `example.com` only, writes codes to a text file, and has
  its accounts again after a restart. It uses the standard library for the
  connection; no library crate depends on it.
- Not built: changing or removing the email, closing the account, and a key
  log sent in parts. No real email account before version 2 of the format.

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
