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

An admission or a request without an approval waits on the chain. The
replay names it, and keeps the keys from before it apart (`settled`). The
encryption keys to trust (`trusted`) are those of the computers in both:
one the chain is sure of, and no later entry took out.

Some things only the chain knows, and the reader gives them for each entry
by its index in the log (`Counted`), as a recovery puts two entries at one
position: whether an entry that waited was carried out, the next request
number (a request a computer objected to uses its number with no entry in
the log), and the next admission number (a removal or a recovery ends the
admissions before it). Read offline, a request number may be skipped, an
admission that a removal ended is not seen, and nothing that waits is
carried out, so that reading is not final.

`crates/id-eth/tests/vectors/log.txt` pins the digests of a three-entry log.
