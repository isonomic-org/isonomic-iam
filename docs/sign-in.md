# The sign-in page

The web page a person opens to sign a new computer in to their Isonomic
account, by an email code or by connecting a wallet, and that sends them
back to the desktop app. The code is in `apps/sign-in`, a small static
TypeScript app outside the Cargo workspace; the library crates do not
depend on it and `docs/deps-allow.txt` does not list its packages.

## How it fits together

Privy's device authorization flow (OAuth 2.0 device authorization grant)
carries the sign-in:

1. **The app asks for a device code.** It calls Privy's
   `device_authorization` endpoint with the app id and gets a
   `device_code` (kept on the computer), a `user_code` such as
   `ABCD-1234`, and `verification_uri_complete`, which is this page with
   `?user_code=ABCD-1234`. The app shows the code and opens the link.
2. **The page signs the person in** with an email code or a wallet, shows
   the code and the computer asking, and waits for a click.
3. **The person clicks Approve or Deny.** Only then does the page call
   `device_verify` with the user code, the action and the person's access
   token. A wallet sign-in first asks the wallet for the admission
   signature and hands it to the relay; see below.
4. **The app polls Privy's token endpoint** at the interval it was given,
   until it gets a token, `access_denied` or `expired_token`.
5. **The page opens the app's link**, which carries no token. If the page
   is still in front after a moment, it shows a plain "Go back to the
   Isonomic app" state with a link to try again.

The app needs no Privy code for this: three HTTP calls. The person's access
token stays in the page's memory; nothing is stored in the browser.

## The computer's request

The computer's public device key reaches the page in the link's fragment:

```
<page>?user_code=ABCD-1234#request=<base64url of JSON>
```

```json
{ "v": 2, "user_code": "ABCD-1234", "computer": "Studio Mac",
  "alg": "p256", "key": "<base64url>", "enc": "<base64url>",
  "expires": 1800000600, "proof": "<base64url>" }
```

- **Nothing secret is in the link.** The request holds two public keys, a
  name, an expiry and a signature. The fragment is not sent to any server
  and is not in the `Referer` header; the page also sets
  `referrer: no-referrer`.
- **The key is bound to the user code.** `proof` is the device key's
  signature over the request, in the same framing as every other signature
  of the account (`id_core::frame`: its fixed prefix, the domain, a zero
  byte, then the message), under the domain `sign-in-request`. The message is,
  one field a line with no line break at the end:

  ```
  v=2
  user_code=ABCD-1234
  computer=Studio Mac
  alg=p256
  key=<key in lower-case hex>
  enc=<encryption key in lower-case hex>
  expires=1800000600
  ```

  The page refuses a request whose `user_code` is not the one in the query
  ("This link's code does not match its request"), whose proof does not
  verify under its own key ("This link was changed"), or that has expired.
  So another computer's key cannot be swapped into this request, and this
  request cannot be moved to another computer's code, without the private
  key.
- **It brings an encryption key,** the one others seal keys to for this
  computer: the byte 2, then an uncompressed P-256 point (66 bytes in all),
  made for this alone. The page refuses a request without one, with one of
  another shape or not on the curve, or with the device key again.
- **The person compares.** The page shows the computer's name, the user
  code and the key's fingerprint: the first 20 hex digits of
  `PublicKey::fingerprint` (SHA-256 over the framed `key` domain, the
  scheme byte and the key), in groups of four. The app shows the same
  code and fingerprint. A computer that is not the person's, sending them
  its own link with its own code, signs its own request correctly; that
  is the attack device codes always face, and comparing the two screens is
  what stops it.
- Keys are Ed25519 (32 bytes) or P-256 (65 bytes, uncompressed, as a
  Mac's secure chip makes them); signatures are checked with the browser's
  own WebCrypto.

## Email sign-in

The person types their address, then the code Privy sends to it. Once
signed in, the page shows the email address next to the computer, its
code and its key, with **Approve** and **Deny**. Approve calls
`device_verify` with `approve`, and the app's polling gets its token. How
the app then joins the account with the email code is in
`docs/accounts.md`; the page asks no wallet for anything.

## Wallet sign-in

1. The page asks the browser's wallet (EIP-1193) to connect, then signs
   the person in to Privy with a sign-in-with-Ethereum message (EIP-4361),
   one wallet signature.
2. It asks the relay which accounts that wallet can admit keys to. A
   wallet can have several, and an account is never taken to be the
   wallet's address or to have one workspace: if there are more, the
   person picks one. The page shows the **wallet** and the **account** on
   separate lines, even where they are the same address today.
3. On **Approve**, the wallet is asked to switch to the account's chain if
   it is on another, since wallets refuse typed data for a chain they are
   not on, and then for one typed-data signature
   (EIP-712, `eth_signTypedData_v4`) that admits the computer's key. The
   page checks the signature recovers to the wallet, hands it to the
   relay, and only then calls `device_verify` with `approve`. If the person
   cancels in the wallet, nothing is approved: no signature reaches the
   relay and the computer keeps waiting, so they can try again or deny.
   If the relay took the signature but the approval itself failed, trying
   again approves without asking the wallet a second time, and the account
   can no longer be changed: the key would end up in both. If the relay's
   answer is lost, the page hands over the same signature again.
4. **Deny** asks the wallet for nothing. If the admission was already handed
   over, denying cannot take the key back out, and the page says to remove
   the computer in the app. It says the same wherever the sign-in ends
   without the computer signed in: an expired code, or a session that ended.

If the relay refuses an admission, the page reads the account again before
the next try, since another computer may have been let in meanwhile. If the
account still takes that admission's number next, nothing handed over for
it is in and the account is free. If not, an admission handed over before
it, whose answer was lost, may be why, so the page keeps saying the key may
be in (`src/handed.ts`).

While a step runs, every button and choice on the page is disabled. If the
answer to an approval is lost and the code is then refused, the request runs
out or the session ends, the page says the computer may already be signed
in, whichever of these ended it.

Approve checks the request's expiry again, before the wallet is asked and
before the signature is handed over, since the page may have been open for a
while. If the relay cannot be reached for the list of accounts, the person
can try again without signing in a second time.

### The admission (not frozen)

The wallet signs one typed-data `Admission`, made so that the account
contract and the account's key log can both check it and the person signs
once.
`apps/sign-in/src/admission.ts` holds the whole layout. It is marked not
frozen (`ADMISSION_FROZEN = false`): it is version 2 of the account format,
the contract's to change until it is deployed. The page's tests check it
against the contract's own examples, the ones `id_eth::admission` is checked
against. The page fills it so:

| Field | Type | From |
| --- | --- | --- |
| `account` | `address` | The account the person picked. |
| `wallet` | `address` | The wallet that signs. A separate field from `account`. |
| `genesis` | `bytes32` | The hash of the account's first record, from the relay: which identity the wallet means. |
| `key` | `bytes` | The device key: a scheme byte (1 Ed25519, 2 P-256), then the key. |
| `encryptionKey` | `bytes` | The encryption key, as in the request. |
| `sequence` | `uint64` | The account's next admission number, from the relay. |
| `deadline` | `uint64` | Unix seconds; the earlier of now plus `admissionSeconds` and the request's expiry. |

A wrong `genesis` from the relay lets nobody in: the contract refuses one
that is not the account's, and the new computer reads the account's key log
itself. An account's first admission is another matter. It fixes the identity
for good, and the contract may have nothing to compare it with, so a wrong one
would shut the wallet out. The page therefore signs none on the relay's word:
an account whose next number is 0 is not offered.

The EIP-712 domain is `name: "IsonomicAccountAdmissions"`, `version: "2"`,
the chain ID and the contract (`verifyingContract`). The signature is handed
over in the form the contract takes: 27 or 28 at the end and a low `s`,
whichever the wallet gave.

A wallet that has no account yet is told so. Making one starts in the app,
and how its first admission reaches the page is not built.

### The relay

The relay is isonomic-chain's admission relay (its
`docs/admission-relay.md`), which puts an admission on the chain and pays
the fee. The page uses two of its calls (`src/relay.ts`):

- `GET <relayUrl>/v1/accounts?wallet=0x…` returns
  `{"accounts": [{"account", "wallet", "genesis", "next_sequence"}]}`.
  The page passes over an account whose `next_sequence` is `"0"`.
- `POST <relayUrl>/v1/admissions` with `{"typed_data", "signature"}`
  answers `200 {"taken": true}` once it is on the chain, also when it was
  before, so the page may hand the same one over again. A `4xx` other than
  `408`, `410` and `429` means it was not taken; any other answer, `503`
  included, says nothing, and the page lets the person try again. The
  relay takes nothing within 60 seconds of an admission's deadline and
  answers `410` then, even for one it took before. So the page hands
  nothing over within 90 seconds of it (`DEADLINE_MARGIN_SECONDS`). For one
  whose answer was lost, it reads the account again: if its number moved
  on, or the account is not listed, it stops and says the key may be in; if
  not, it asks for a new signature for the same number, so only one of the
  two can land, while the request has the time. A first admission the relay answers
  `410` for is not in, and the page says only that the request ended.

Tests run the page's client against a stand-in that answers as the relay
does (`test/fakes/relay-server.ts`), and the flows against a fake relay that
keeps what it is handed and refuses a signature its wallet did not make.

## A passkey, if the person wants one

Once the computer is signed in, the page offers a passkey, with **Add a
passkey** and **Skip**. Nothing done here can undo the sign-in. The page does
not offer one to a person who has one, to a person with a wallet of their own
linked, since it could not sign them in here, or when no `passkeyDomain` is set.

- **It never makes an account.** It is added to the person already signed in
  (`passkeys/link`), and signing in with one Privy does not know is refused.
- **When it does not work out.** The page says what it knows: after a lost
  answer the passkey may have been added, and it keeps saying so until it is
  settled. One Privy refused is reported to the browser, where it can be, so
  the device stops offering it. If the sign-in on the page has ended, the page
  says so and goes on to the app.
- **What it does.** On a later sign-in the person picks **Sign in with a
  passkey** in place of an email code, then approves as before.
- **What it cannot do.** It signs nothing for a wallet. With an external
  wallet, letting in a computer still needs the wallet's signature, so a
  person with a wallet of their own linked, or with no email, is told to
  connect the wallet or sign in by email. The
  passkey is also no key of the account: it is not in the key log and does
  not replace the recovery kit.
- **The domain.** A passkey works only for the domain it was made for. The
  page sends `passkeyDomain`, the root domain, on every passkey call, and
  makes or uses none if the answer names another. Changing the domain later
  stops every passkey made before, so it is set before the first person
  signs up.
- **Which kind.** The device can find it by itself (a resident key), it asks
  for a fingerprint, face or passcode every time, and no attestation is
  asked for.

### Leaving Privy

A passkey can be checked by anyone who has its public key and serves a page
under its domain. The domain is ours. Privy's server API has the key: a
person's `linked_accounts` entry of type `passkey` has `credential_id` and an
optional `public_key`. The schema does not say when it is left out.

- If a live app id shows that it is always there, our own service reads both
  from Privy before the move, and people keep their passkeys.
- If not, the page already holds the key when the passkey is made
  (`getPublicKey`, sent to Privy as `public_key`). The proposal is to hand
  the credential id and the key to our own service in the same step, with the
  browser's answer, so that service checks and keeps them itself. This is not
  built: it needs that service.

## Configuration

`config.json`, served next to `index.html`, so one build serves every
environment:

| Key | Meaning |
| --- | --- |
| `privyAppId` | The Privy app id. |
| `privyClientId` | Optional: the Privy client id, if the app has one. |
| `privyBaseUrl` | Privy's API, `https://auth.privy.io`. |
| `domain` | The host the page is served from, as the wallet shows it in the sign-in message. |
| `relayUrl` | Where admissions are handed to. |
| `chainId` | The accounts' chain. |
| `admissionContract` | The contract on that chain that takes admissions. The checked-in value is a placeholder for a local chain; `targets/test-chain.json` has the hosted test chain's. |
| `returnUrl` | The link that brings the app forward, such as `isonomic://sign-in/done`. No token, no code. |
| `admissionSeconds` | How long a signed admission is valid; more than 90. |
| `passkeyDomain` | Optional: the root domain passkeys are bound to, the page's host or a parent of it. |

`SIGN_IN_TARGET=test-chain npm run build` builds the page for the hosted
test chain: `targets/test-chain.json` sets its chain id (901) and
admission contract, and where it is served is given at build time, as it
differs between hosts: `SIGN_IN_DOMAIN` (the page's own host, never this
computer), `SIGN_IN_RELAY_URL` (an https address on another host), and
`SIGN_IN_PASSKEY_DOMAIN` for passkeys.
The build checks the result as the page does at load.

No live Privy app id exists yet. The checked-in `config.json` holds
`TEST-ONLY-not-a-real-privy-app-id` (`TEST_PRIVY_APP_ID`), and the page
says it is a test setup whenever that value is in use. A deployment
replaces the file. In Privy's dashboard the app needs **Enable for CLI and
agent access** on, with this page as the verification URI.

## What is confirmed and what needs a live app id

From Privy's documentation of device authorization ("Authorized wallet
access for self-hosted agents"), read on 23 Dec 2026.

Confirmed:

- The flow and its calls: `device_authorization`, polling `token` with
  `grant_type: device_code`, and `device_verify` with
  `{user_code, action: "approve" | "deny"}`, the `privy-app-id` header and
  the person's access token. Codes last 10 minutes; `device_verify`
  answers `400` for a code that is wrong or expired; polling answers
  `authorization_pending`, `slow_down`, `expired_token` or
  `access_denied`.
- `device_verify` asks only for "the user's access token". The
  documentation names no login method it is limited to, and a person who
  signs in with an external wallet (sign-in with Ethereum) gets a Privy
  session and access token like any other login.
- The token the app receives is for Privy's own wallet calls:
  `wallets/authenticate` returns a signing key for the person's Privy
  wallets, and wallet RPC is addressed by Privy wallet id. An external
  wallet has no Privy wallet id and Privy never holds its key. So for a
  wallet account the app's token proves who approved, but cannot sign
  with the wallet. This is why the page asks the wallet itself for the
  admission and hands it to the relay.

Not confirmed until a live app id exists:

- That `device_verify` accepts an access token from a wallet login. The
  documentation neither says so nor rules it out.
- What `wallets/authenticate` returns to the app for a person with only an
  external wallet: an empty list or an error.
- The page signs in through the same HTTP calls Privy's browser library
  makes (`/api/v1/passwordless/init` and `/authenticate` for email,
  `/api/v1/siwe/init` and `/authenticate` for a wallet). These are not
  documented as a public API, and whether this app needs a client id, an
  allowed origin or a CAPTCHA token for them is set in the app's
  dashboard.
- The passkey calls (`/api/v1/passkeys/link`, `/authenticate` and their
  `/init`) take the form in Privy's published packages
  (`@privy-io/js-sdk-core` 0.83.0, `@privy-io/api-types` 0.29.0). That
  `relying_party` takes the root domain as an `https` origin, and which
  dashboard setting allows it, is unconfirmed.
- Whether Privy's server API always returns a passkey's `public_key`.
- The body of `device_verify`'s answers, so the page tells a wrong code
  from an expired one only by its own check of the request's expiry.

## Tests

`npm test` in `apps/sign-in` runs, with no network: a fake Privy over real
HTTP (device codes, polling, email codes, sign-in with Ethereum that
checks the signature, `device_verify`), a fake wallet with a real
secp256k1 key, a fake relay, and a fake computer with a real P-256 or
Ed25519 key. Both sign-ins run end to end, from the computer's device
code to its token. The passkey is made and used with real P-256
keys behind a fake of the browser's interface. Also covered: deny, an expired request, a code that
expires at Privy, a wrong code, a link whose code does not match its
request, a swapped encryption key, a cancelled signature, a signature from another wallet, a
swapped device key, a lost answer from the relay or from
`device_verify`, a wallet on another chain, the "go back to the app" state, and the EIP-712
hash against the example in the EIP. `test/vectors.txt` holds the
fingerprints and a signed request that the page's tests and
`crates/id-core/tests/sign_in.rs` both check. CI runs the lint (Biome), the type
check, the tests and the build.

The browser needs WebCrypto Ed25519 for Ed25519 keys (current Chrome,
Firefox and Safari have it), and says so if it lacks it; P-256 works
everywhere.
