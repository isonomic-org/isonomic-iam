# Security model

Who can change an account, what outranks what, and what a lost computer can
and can't do. `docs/accounts.md` describes the accounts themselves and
`docs/spec.md` the exact rules. To report a problem, see `SECURITY.md`.

## The keys of an account

An account is an append-only list of signed changes, its key log. Anyone
handed the log can check all of it offline. Two kinds of key matter:

- **Device keys** sign what a computer does for the person: permissions it
  gives out and data it makes. They cannot change the account.
- **Rotation keys** change the account and do nothing else. The account
  names, ahead of time, the rotation keys that may sign its next change.
  Each one is meant to sign once and then be destroyed by its holder.

Every rotation key has one of two roles:

| Holder | Role | Where the key is |
| --- | --- | --- |
| Each computer in the account | Device | The computer's secure chip where the system allows it, its login keychain otherwise |
| The email login, for an email account | Device | A secure enclave run by the email login |
| The recovery kit | Recovery | Nowhere: it is made again from the 24 words when they are typed |

A wallet account's own wallet holds no rotation key. Its signature can let
one computer in, counts as a device's for that, and does nothing else.

## Who can add a computer

| Signed by | Email account, Strict sign-in off | Email account, Strict sign-in on | Wallet account |
| --- | --- | --- | --- |
| The email login, after the email code | Yes | No | No |
| The recovery kit | Yes | Yes | Yes |
| A computer already in the account | Yes | Yes | Yes |
| The account's own wallet | No | No | Yes |

Nobody else can. In particular:

- **A wallet linked to an email account does not add a computer.** It proves
  that the address belongs to the person, and nothing more.
- **A wallet account's wallet adds one only if it agreed to** when it was
  bound to the account (`docs/wallet-join.md`). Whoever controls that wallet
  can then add a computer, as whoever reads the email can with Strict
  sign-in off.
- **A passkey creates no account and is no key of one.** For an email account
  it can take the place of the email code on the sign-in page, where that
  code is enough. There is no password.
- **An email address on a wallet account adds nobody.** It only helps the
  person find the account.

With Strict sign-in off, whoever can read the person's email, or unlock a
device that holds their passkey, can add a computer. That is the price of
signing in with a code alone, and the switch is there for people who do not
want it. Strict sign-in is kept by the email login, which is trusted to
follow it: the key log does not record the switch, so it cannot enforce it.

Every computer in the account shows "A new computer signed in to your
account" once it reads a change that adds a device key. It works that out
from the key log itself, so nobody has to be trusted to announce it. The
notice is about computers added. A computer also checks every change it did
not write against what the account's own steps do (`review`) and shows what
goes further, such as a wallet bound or another computer taken out.

## What the recovery kit can override

The kit outranks the computers, the email login and the wallet.

- **It can undo what they do**: remove any computer, and take the email
  login's key out of the account.
- **Only the kit can replace the kit.** A change signed by a computer or by
  the email login is refused if it touches the recovery keys.
- **It needs nothing from the computers.** The words are enough, together
  with a copy of the account's key log.
- **It ends a wallet's say.** After any change the kit signs, no wallet adds
  a computer until one is bound for it again.
- **It always has room.** A key log can hold 4096 changes, and only the kit
  signs the last 64. So nobody can fill the log to keep the kit out.

What the kit does not do:

- **It does not settle a fork.** If two histories of one account turn up,
  the person is shown both and decides. A rule that let the kit win would
  also let an old, stolen kit rewrite the account.
- **It is not protected by a second secret.** Whoever has the 24 words has
  the kit's full power, so they belong on paper or somewhere as safe.

If the kit is lost, a computer in the account carries on as before but
cannot make a new kit by itself. If every computer and the kit are lost, an
email account with Strict sign-in off comes back with the email code, and a
wallet account with its wallet, unless the wallet's say had ended. An email
account with Strict sign-in on does not come back.

## A lost or stolen computer

**While it is locked**, it can do nothing with the account. A key in the
secure chip cannot be copied out. A key in the login keychain is as safe as
the keychain's own password.

**If someone can use it unlocked**, it is still a full member until it is
removed:

| It can | It can't |
| --- | --- |
| Sign as the person, within what others accept from the person | Read or use the recovery kit, which is never stored on it |
| Approve another computer | Replace the recovery kit or change its keys |
| Remove other computers from the account, and change which device-role rotation keys it names | Sign for a wallet whose key it does not hold |
| Bind a wallet to the account, or unbind one | |
| Read what is already on it | |

**Removing it** is one change to the account, best signed by the recovery
kit, since the kit outranks whatever the lost computer did. The change has
to leave in the account only what is known to belong there:

- **Device keys:** drop the lost computer's, and those of any computer it
  added while it was in the wrong hands.
- **Rotation keys:** name only those of the computers that stay, the email
  login's if there is one, and the kit's. Drop every other one, not only
  the one known to be the lost computer's: a rotation key left behind can
  still change the account.
- **Bindings:** end a wallet that is not the account's. A wallet stays bound
  after the computer that bound it is gone, and one bound to add computers
  could let it back in.

`Account::remove_computer` drops one computer's device key and ends a wallet
that is not the account's and may add computers. A foreign wallet that is
only linked cannot add one; it needs its own change (`Op::Unbind`). The
rotation keys are the caller's to choose, since the log does not say which
one is whose.

**After it is removed**, nothing it signs is accepted as the person's, and
the permissions it signed before stop working too: a signing key must be in
the account at the moment of the check, not only when it signed. The one
exception is a notice that a computer joined: it is accepted from any
computer that was a member when that join was written, and it changes
nothing in the account.

Two limits:

- **Others have to hear of the removal.** A computer or service that has
  not read the change yet still accepts the old key.
- **A newcomer can be shown a false history.** Someone holding an unused
  rotation key can write a different next change and show it to somebody
  who has never seen the real log. Whoever already has the real log sees a
  fork and refuses it. Publishing the newest entry on the chain closes this
  gap; no account is on the chain yet.

## What Isonomic holds

- **For a local identity and a wallet account:** no key.
- **For an email account:** the address and one device-role key, which the
  email login uses to let a computer in (`managed::admit_entry`). The key
  log gives it the rank of a computer's rotation key: it cannot touch the
  kit, and the kit can remove it. No real email account is made on version
  1; version 2 names this key in the log.
- **Never** the recovery kit, a computer's keys or a wallet's key.
