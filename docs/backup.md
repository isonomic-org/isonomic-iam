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

Kits are set aside for now, and recovery is to be by wallet or email. How
either of those opens a backup is not decided yet; when it is, it gets the
same three values from somewhere else, and this section changes.
