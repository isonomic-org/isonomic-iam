# Backup

What this library gives a backup service and the computers that use it.
The service's own formats are its own; these are the names and keys that
have to be the same on both sides.

## Domains

`id_core::backup` names the domains. Each is framed like every other
domain (`docs/spec.md`, "Everything signed or hashed is framed first"):

| Constant | Domain | For |
| --- | --- | --- |
| `OP` | `backup-op` | A computer's signed request |
| `OP_BODY` | `backup-op-body` | The digest of a request's arguments and payload |
| `ROOT` | `backup-root` | The service's statement of its tree's root |
| `LEAF_NAME` | `backup-leaf-name` | The name a backup is found by |
| `LEAF` | `backup-leaf` | A leaf of the tree |
| `POINTER` | `backup-pointer` | The name of the pointer to a backup |
| `WRAPS` | `backup-wraps` | The list of a backup's key wraps |

## The signed request

`id_core::backup::Request`, version 1, is in the envelope under
`backup-op`. The envelope's key is the one that asks: a computer's signing
key, or the key that opens a backup when no computer is left.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `op` | The operation: 1 to 32 bytes of `a` to `z` and `-` |
| `iss` | The person whose backup it is |
| `leaf` | The backup's name (`backup-leaf-name`) |
| `to` | The fingerprint of the machine key it is for |
| `ctr` | Counts up from 1 for each machine and signing key |
| `body` | The digest of the arguments and payload |
| `iat` | When the signer says it asked |

`body = digest("backup-op-body", len(args) ‖ args ‖ payload_len ‖
payload_sha256)`, lengths 8 bytes big-endian, so a payload can be checked
as it streams. `Request::open` checks the signature, the version and the
operation; whether the key may ask, the counter and the time are the
service's to check. `crates/id-core/tests/vectors/backup.txt` has a request,
its digests, and requests to refuse.

## Dates ahead of the clock

A request, key log entry or checkpoint dated further ahead of the reader's
clock than `id_core::clock::MAX_AHEAD_SECS` (300 seconds) is refused, unless
what it follows is dated as far ahead already (`clock::ahead`). One entry
dated years ahead would otherwise stop every later one, as entries never go
back in time.

## A key log the service holds

A service cannot confirm a key change itself, so `id_core::log::HeldLog`
keeps what it applied, what it holds and a branch that forked, and says
what each offer led to (`Outcome`, or `OfferError` with nothing changed):

- A continuation is applied when a current computer brings it (the caller
  checked its request), or when a recovery key signed its last entry. A
  new computer brings its own admission itself: the next entry, signed
  under a device's rotation key (the email login's included) or with the
  word of the owner wallet the log binds, that adds its signing key and
  one device rotation key for it, replaces at most the signer's own, and
  does nothing else. It is taken only while nothing is held or forked.
  The log does not say which device rotation key is the email login's,
  so any one still committed can let a computer in this way: taking a
  computer out must leave out its rotation key too.
  Once applied, the new computer is current and can save.
- An entry under a device's rotation key that takes something from a
  computer other than the one that brings it (a signing key or its
  encryption key, a device rotation key it does not sign with, a bound
  account or owner, or the controller) is held until a second current
  computer brings it. The second is not the one that brought it first,
  nor one it takes out, and was current there 48 hours
  (`CONFIRM_AFTER_SECS`) before the entry was first held, by the
  service's clock (for the first log's computers, from when it was
  taken), so a computer the first one has just added cannot
  confirm it. A computer that takes out or rekeys only its own key is not
  held. An entry under a recovery key after it settles it. Each computer
  has one held entry at most, a newer one replacing it; at most
  `MAX_HELD` (8) wait.
- A log that parts from the applied one is a fork, and so is an entry that
  would be applied at once while another at its place is held. The first
  branch is kept and nothing moves until an entry under a recovery key
  arrives. On a branch where the applied log has none since they parted,
  it replaces the log; on the applied log, the fork ends.
- A branch that parts before a recovery entry the applied log has is
  refused (`Superseded`): that entry settled the place.
- After an entry that takes it out, under a recovery key or its own, a
  computer brings nothing more: the entries after it are dropped.
- An entry dated too far ahead (`clock::ahead`) is refused.

`to_bytes` and `from_bytes` store it; `from_bytes` verifies everything
again. `crates/id-core/tests/vectors/held.txt` has entries and offers with
what each must lead to.

## Streams and checkpoints

The backup service chains rows and checks checkpoints as `id-stream` does
(`docs/spec.md`, "Streams and checkpoints"). Both formats are frozen at
version 1; `vectors/stream/vectors.txt` has their bytes.

## Opening a backup without a computer

A recovery kit derives three values for its backup, each
HKDF-SHA256 of the seed, with the salt of the kit's other keys
(`crates/id-recovery`) and this info:

- `RecoveryKit::backup_find`, info `backup-find`: names the pointer.
- `RecoveryKit::backup_wrap`, info `backup-wrap`: the X25519 secret that
  computers seal to.
- `RecoveryKit::backup_auth`, info `backup-auth`: the Ed25519 key that signs
  an undo, a purge and a pointer rewrite.

For a seed of 32 bytes of 99, `backup_find` is
`7ae983eca856360d18162e0bcea47a71bbc02a60a6ca75c04d5fa7eb30c6d308`.

When no computer is left, the account's wallet opens the backup. A
computer still in the account can give a new one the backup key after it
approves it. An email-only account that loses every computer cannot open
its earlier backups and starts a new one; no copy of the backup key is
kept anywhere else.

### The wallet's root (`id_backup::wallet`)

The owner wallet signs, with `personal_sign`, the text that
`KeyOf::message` gives for the account, the chain and a key number. The
signature must be 65 bytes from the owner wallet itself: a contract
wallet's signature is refused, as it need not be the same each time.
From it, `r ‖ s` with `s` in its low form (`v` dropped, so 0/1 and 27/28
are the same) is the key material, and

    root = HKDF-SHA256(ikm = r ‖ s, salt = "isonomic-backup-root",
        info = "wallet-v1" ‖ chain id (u64) ‖ account (20 bytes) ‖ n (u64))

The three values above come from `root` as they come from a kit's seed
(`Root::of_kit_seed`), so the service sees no difference. A wallet must
give the same signature for the same text; `same_signature` lets an app
ask twice and compare before it records a root. Examples:
`crates/id-core/tests/vectors/backup-wallet.txt`.

### The list of key wraps (`id_backup::wraps`)

Each backup key is sealed once per opener, with HPKE base mode
(RFC 9180: HKDF-SHA256, ChaCha20-Poly1305), with the backup's name and
the key number as associated data. A computer is sealed to with
DHKEM(P-256), as its encryption key in the key log is a P-256 key that
can stay in its secure chip; a root is sealed to with DHKEM(X25519). A
computer of the account signs the list (domain `backup-wraps`). A root's
sealing key is in the list only with the signature of the computer that
recorded it for that backup (domain `backup-wraps-root`). Each list has a
generation, later than the list it replaces by at most `MAX_GAP` (list
version 2).

A reader refuses a list its writer's key is not in the key log for, and
keeps a root only if a computer that is established in the account
recorded it, so a computer that has just joined cannot add a way in;
it drops the root's wrap with it. A service or a computer that already
keeps a list takes the next one with `Account::read_after`. It takes the
list of a later generation and no earlier key, or the same list again; one
that seals only to computers in the key log; and, from a computer on
probation, only one that keeps the root and the wrap to it as they are and,
while there is a root, the same key. Such a computer writes a list again
with `Wraps::rewrite`, which keeps both and counts the next generation.
Lists are checked against the key log as it is when they are read, so a
list is written again before its writer leaves the account.
Examples: `crates/id-core/tests/vectors/backup-wraps.txt`.
