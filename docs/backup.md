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

## Streams and checkpoints

The backup service chains rows and checks checkpoints as `id-stream` does
(`docs/spec.md`, "Streams and checkpoints"). Both formats are frozen at
version 1; `crates/id-stream/tests/vectors/streams.txt` has their bytes.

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

When no computer is left, the account's wallet or email sign-in opens the
backup, with the recovery kit as the fallback. How the wallet and the email
sign-in get these three values is not written yet; until it is, only the
kit has them.
