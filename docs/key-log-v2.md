# The key log in version 2 (draft)

A draft, not in use yet. It is written in `id_eth::log` and checked
offline by the same rules as the account contract (`id_eth::keys`).

## Where it starts

An account's log starts from its first record (`GenesisRecord`). A computer
that signed the record also signs its encryption key, over

    keccak256("isonomic-iam/v2/first-encryption-key\0" ‖ genesis ‖ keccak256(key))

An account that a wallet opened has no such key.

## An entry

Each entry has a body and a proof. The body names:

- its position, from 1, and the digest of the entry before it (the genesis
  for the first);
- when it was written, never before the entry before it;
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
  signs the statement that adds it. The encryption key the entry names for
  it is the one the wallet signed.
- The account's login asks for it (`LoginChange`), with or without a
  computer's approval. One without waits on the chain; the replay names it,
  and a reader takes it only once the chain carried it out.

Request and admission numbers may be skipped, as the chain allows, and are
never used twice.

`crates/id-eth/tests/vectors/log.txt` pins the digests of a three-entry log.
