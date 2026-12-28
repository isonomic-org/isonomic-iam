# The key log in version 2 (draft)

A draft, not in use yet. It is written in `id_eth::log` and checked
offline by the same rules as the account contract (`id_eth::keys`).

## Where it starts

An account's log starts from its first record (`GenesisRecord`). A computer
that signed the record also signs its encryption key, as typed data in the
account's domain (`FirstKey(bytes32 genesis,bytes encryptionKey)`), like
every other statement, so that a key store never signs a bare digest.
An account that a wallet opened has no such key.

## An entry

Each entry has a body and a proof. The body names:

- its position, from 1, and the digest of the entry at the position before
  it (the genesis for the first). That is the last entry, but for a
  recovery key, which may set the log back and replace the entries from
  its position on;
- when it was written, never before the last entry;
- the signing keys and the commitments after it;
- the encryption key of each signing key it adds, and of no other;
- the account's new code, if any.

Its digest, the head the account holds once it took the entry, is

    keccak256("isonomic-iam/v2/entry\0" ‖ chain id ‖ account ‖ position ‖ prev ‖ at
              ‖ keccak256(keys) ‖ keccak256(commitments) ‖ keccak256(encryption keys)
              ‖ new code)

with each number and address as a 32-byte word, as in the contracts' ABI.
`keys` is each key's `keccak256(scheme ‖ keccak256(bytes))`, `commitments`
each commitment's `keccak256(fingerprint ‖ role ‖ device)`, and `encryption
keys` each `keccak256(key id ‖ keccak256(key))`, in the order the entry
lists them.

An encryption key is 66 bytes: `0x02`, then an uncompressed P-256 point on
the curve.

## Who lets an entry in

- A rotation key or a recovery key signs the entry's statement
  (`KeyChange`).
- The account's wallet admits a computer (`Admission`), and the computer
  signs the statement that adds it. The admission is for the contract the
  reader names as the one that takes the account's admissions, and the
  encryption key the entry names for the computer is the one the wallet
  signed.
- The account's login asks for it (`LoginChange`), with or without a
  computer's approval.

An entry is not dated after the deadline of the admission or the request
it rests on.

Some entries are trusted only once the chain took them: an admission or a
request without an approval, which waits, until the chain carried it out;
and any admission or request, as the date by which its deadline was met is
its author's own. The replay names them (`unconfirmed`) and keeps the keys
from before the first apart (`settled`). The encryption keys to trust
(`trusted`) are those of the computers in both: one the chain is sure of,
and no later entry took out.

The reader gives what the chain says of each entry it took, by the entry's
head (`OnChain`, `Seen`), as a recovery puts two entries at one position:
the next admission number then (a removal or a recovery ends the admissions
before it), the next request number (a request a computer objected to uses
its number with no entry in the log), and whether an entry that waited was
carried out. Read offline, a request number may be skipped and an admission
that a removal ended is not seen.

The reader also gives the head the account holds now (`ChainView`). The log
must hold that entry: a log behind the chain, or on a branch a recovery set
back, is refused. What the chain says counts only for that entry and those
before it. The log may go on past it, also by a recovery the chain has yet
to take. Any of what the chain says may be left out where it is not known;
without the head, what it says of each entry counts as given.

## On a computer

`iam_account::v2` (feature `format-v2`, not in use yet) holds an account's
log (`KeyLog`): it opens one, reads it with what the chain says (how the
person signs in, and each computer, trusted or waiting), writes the entries
a computer signs itself (joining on its wallet's admission, signing out),
and approves or objects to what the login asks for. For a computer that
signs in by email, the email login asks for the entry that adds it and
hands the login on to its next key (`grant`); the computer rebuilds that
entry from what it asked for, so that a login that signed anything else is
refused (`asked`). It waits on the chain, unless a computer approved it
before the login signed (`approve_join`). Every statement is
typed data in the account's domain (`Signs`).

What the apps show comes from one read (`KeyLog::read`, a `View`):

- **Sign-in**: how the person signs in now (`sign_in`), and how they will
  once what waits applies (`sign_in_after`).
- **Computers**: each one, and whether its encryption key is trusted yet.
  A new computer that is not trusted yet shows that it waits.
- **Waiting**: each entry that waits 48 hours on the chain (`waiting`): the
  computer it brings in, the ones it takes out, and, when the chain holds
  it open (`openRequest()`), its request number. A login's request opens
  one, and so does a wallet's admission that no computer approved, each
  taking the next number. A computer objects to the open one (`object`);
  the chain takes the objection only from a computer that may object.
  One the chain took and closed unapplied (objected to, or lapsed) is no
  longer listed, and `drop_closed` takes it, and any entry after it, out
  of the log, so its keys leave the log's end; an entry that follows an
  earlier position, as a recovery that sets the log back, stays.
- **Approving**: a computer approves what the login asks for before the
  login signs it (`approve_join`), so that it applies at once.

A computer stores the log (`save`) and reads it back (`load`), naming the
account and genesis it expects, so that a log of another account is
refused.

`crates/id-eth/tests/vectors/log.txt` pins the digests of a three-entry log.
