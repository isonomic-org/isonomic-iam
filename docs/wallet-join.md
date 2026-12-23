# A new computer let in by the owner wallet

A wallet account lets a new computer in on one signature from the wallet
the account lives at, with no recovery kit and no other computer
(`Account::admit_by_wallet`, `WalletJoin`). It works for wallet accounts
only. An email account never takes a wallet's signature, strict sign-in on
or off, even with a wallet linked. The email code, the recovery kit and an
approval from a computer keep the rules in `docs/accounts.md`.

The wallet's signature counts as a device's (`KeyHolder::Wallet`, role
`device`). The recovery kit outranks it, as it outranks every computer: it
can remove a computer the wallet let in, and the wallet cannot touch the
kit's commitments.

## The message

**The format is a draft and not frozen.** It is not part of the version 1
formats and may change before any account relies on it; its second line
says so.

The wallet signs it as a personal message (the same prefix as the `eth`
binding in `docs/spec.md`). It is plain text, one field a line, so a
wallet shows the person what they agree to:

```
Add a computer to your Isonomic Account
Format: draft 1, not final
Account: 0x<the account's address, 40 hex digits>
Wallet: 0x<the wallet's address, 40 hex digits>
Identity: did:iso:<the identity>
Computer key: <p256 or ed25519> <the new device key, hex>
Rotation key: <fingerprint of the rotation key the computer brings, hex>
Position: <the position the entry that adds the computer will have>
Valid until: <Unix seconds>
Chain: <the chain ID>
```

The account's address and the wallet's address are separate lines. Today
a wallet account lives at its wallet's address, so they are equal; a
check compares each with its own value, so that they can part later. The
message names the account and its identity, nothing broader or narrower,
so one wallet's signature for one account says nothing about another.

## The checks

`Account::admit_by_wallet(log, join, signature, chain_id, now)` checks,
offline and in this order; the first failure is the answer:

| Check | Refusal (`code`) |
| --- | --- |
| The account is a wallet account | `not_signed_in` for a local identity, `wrong_account_kind` for an email account |
| `log` is this account's verified key log | `other_identity` |
| `Account` and `Identity` are this account's | `wallet_join_wrong_account` |
| `Wallet` is the account's wallet, and the log binds it under `eth` | `wallet_join_wrong_wallet` |
| `Chain` is the chain the caller is on | `wallet_join_wrong_chain` |
| `now` is not after `Valid until` | `wallet_join_expired` |
| `Position` is the next position of the log | `wallet_join_wrong_sequence` |
| The device key is not in the account now | `wallet_join_already_in` |
| The device key was never removed from the account | `wallet_join_removed_computer` |
| The device key has its scheme's length | `wallet_join_bad_device_key` |
| The signature is not a contract wallet's (below) | `wallet_join_contract_wallet` |
| The signature is 65 well-formed bytes, last byte 0, 1, 27 or 28 | `wallet_join_malformed_signature` |
| Its `s` is in the lower half of the curve order | `wallet_join_malleable_signature` |
| It recovers to the wallet's address over this message | `wallet_join_not_the_wallet` |

What each line stops:

- **Another account, computer or rotation key.** They are in the message,
  so a signature for one is not the wallet's over another.
- **Another chain.** The chain ID is in the message and is compared with
  the chain the caller is on.
- **Another time.** The deadline is in the message. The position is the
  log's next one, so once any entry takes it, the signature is spent, and
  it cannot be used before the log reaches it.
- **A second form of the signature.** A high-`s` signature is refused by
  name (`id_eth::recover_strict`), so each signature has one form.
- **A removed computer.** Its key does not come back on the wallet alone;
  the recovery kit or an approval can bring it back, or it joins with a
  fresh key.

## Contract wallets

A contract wallet has no key whose signature recovers to its address. Only
the chain can say whether a signature is its own, and this crate makes no
call to the chain, so a contract wallet's signature is refused as
`wallet_join_contract_wallet`: any signature longer than 65 bytes, and any
that ends with the 32 bytes that mark a signature wrapped for a contract
not yet deployed (`0x6492` repeated). A 65-byte signature a contract
wallet passes on from one of its owners recovers to that owner, not to the
wallet, and is refused as `wallet_join_not_the_wallet`. A contract wallet
cannot connect as a wallet account in the first place, since the `eth`
binding is checked the same way.

## Writing the entry

The check says whether the computer may come in. Writing the entry that
adds it is not built yet, because the key log does not take it: rule 2 of
the key log has every entry after the first signed by a rotation key the
entry before committed to, in the envelope's P-256 or Ed25519 schemes. A
wallet holds no such key, and the key log is frozen in version 1.

The smallest change that lets it in, for a later version of the key log:

1. An entry may instead be signed by the key it adds, when its only
   changes are that one `add`, and it carries the wallet's signature over
   the message above, with the entry's own position, the key it adds and
   the one rotation key it newly commits to, under the device role.
2. Such an entry counts as signed by a device-role key. Its `next` keeps
   every commitment of the entry before, recovery ones included, and adds
   that one. Rule 4 is unchanged, so the wallet can never touch the
   recovery kit's commitments.
3. The wallet is the address the log binds under `eth`, checked offline
   as the binding is. The new field holds the signature, the deadline, the
   chain ID and the account's address; the deadline is checked against the
   entry's `at`.

Every other rule stays as it is. Until then a wallet account's new
computer comes in with the recovery kit or an approval, and a sign-in
notice can name the wallet's way (`way` 4) but never fits an entry.
