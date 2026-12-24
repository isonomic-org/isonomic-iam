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

Version 2 of the account format replaces this message with typed data that
the account contract checks too. `id_eth::admission` computes it, and the
account's first record it names. It is a draft as well, and no key log takes
it yet.

## The message

**The format is a draft and not frozen.** It is not part of the version 1
formats and may change before any account relies on it; its second line
says so. Until it is final, only test builds write or read the entry: those
with the feature `wallet-join-draft` of `id-core`, such as the test program
`email-login-test`. A normal build refuses it (`LogError::NotVouched`), so
no real account can hold one.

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
| `now`, and the `at` of the log's last entry, are not after `Valid until` | `wallet_join_expired` |
| `Position` is the next position of the log | `wallet_join_wrong_sequence` |
| The device key is not in the account now | `wallet_join_already_in` |
| The device key was never taken out of the account | `wallet_join_removed_computer` |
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
  fresh key. The log does not say who took a key out, so this holds for a
  computer that signed itself out too: signing out leaves it with new keys,
  and with those the wallet brings it back. A removal of a key that was not
  in the account does not count.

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

## The entry

`Account::join_by_wallet` makes the checks above and writes the entry. The
new computer's device key signs it, and it carries the wallet's signature
in place of a committed rotation key. Any verifier of the key log checks
it offline, by this part of key log rule 2:

1. The identity is a person. The entry's only change is one `add`, of the
   key that signs it, which the identity does not hold already.
2. Its `next` is the `next` of the entry before, in the same order, and
   then one new commitment under the role `device`. So the wallet can
   never touch the recovery kit's commitments, or anyone else's.
3. `vch` holds the wallet's word:

   | Field | Meaning |
   | --- | --- |
   | `s` | The binding scheme, `eth` |
   | `a` | The account's address, 20 bytes |
   | `exp` | `Valid until`. The entry's `at` is not after it. |
   | `c` | The chain ID |
   | `p` | The signature, in its one form |

4. The log binds a wallet under `eth` as its owner (below), and `p` is that
   wallet's signature over the message above, with the entry's own
   position, the key it adds and the commitment it adds.

Such an entry counts as signed by a device-role key: it changes no recovery
key and cannot be among the last entries of a log, which are kept for the
recovery kit. A `vch` on any other entry is refused (`log_not_vouched`).
A log without one is read as before, and an earlier reader refuses one
that has it. A sign-in notice for it names the wallet's way (`way` 4), and
no other.

The key log does not know the caller's chain, the time now or whether a key
was removed before. `Account` checks those three on the computer that
joins, and a reader of the log cannot tell that it did. So:

- **The position spends the signature, not the deadline.** `at` is what
  the new computer says. A signature that was made and not used stays good
  until another entry takes its position, whatever its deadline. Someone who
  changes their mind adds any entry to the log, such as a new rotation key.
- Even then, the unused signature can make a branch that a verifier with no
  copy of the log takes for the real one, as an unused rotation key can
  (`docs/spec.md`, the key log).
- A removed computer that skips the check needs a fresh signature from the
  wallet, which could as well name a fresh key.

## The owner wallet

A wallet lets computers in only if it agreed to when it was bound. The
owner's binding is an `eth` binding (`docs/spec.md`) whose proof signs one
more line after the ID:

```
This wallet may add computers
```

A wallet account's wallet has to be bound this way when it connects
(`Account::connect_wallet`, `EthKey::bind_owner`). A wallet linked to an
email account must not be (`Account::link_wallet`,
`Account::sign_in_with_email_checked`). An agent's or an app's log never has
an owner wallet, so nothing bound before it changes hands lets anyone in
after.

Any computer in the account can bind a wallet, as it can add another
computer. So that the recovery kit undoes both, **an entry signed by a
recovery key ends the owner**: the wallet stays bound, and the account
stays at its address, but its signature lets nobody in until it is bound
as the owner again. The kit's own entry can do that, with the binding the
log holds already and no new signature from the wallet. Show the person the
address first: it has to be their wallet. Unbinding the wallet, or binding
one without the last line, ends the owner too.

### An owner that is not the account's

A wallet bound by a computer stays bound after that computer is removed, and
the log does not say which computer bound it. So the account decides: a
wallet account's only rightful owner is the wallet it lives at, and an email
account has none.

- **Every computer sees it.** `Account::wrong_owner` gives the log's owner
  wallet when it is not the account's. A computer asks after reading new
  entries and after an import, and shows "A wallet that is not this
  account's can add computers" (`WRONG_OWNER_NOTICE`).
- **Removing a computer ends it.** `Account::remove_computer` gives the
  changes for the entry: the computer's key goes, and with it such a wallet.
  `Account::end_wrong_owner` gives the second part alone. The entry's `next`
  also has to leave out the removed computer's rotation key, or it could
  still sign; the log does not say which one that is, so the caller does it.
- **Exports go on.** An account is written and read while such a wallet is
  bound in its own wallet's place. The file says which wallet the account
  lives at, and the log cannot tell a wrong one: where
  `Account::other_owners` names another past owner after an import, the
  person is shown the account's address and asked.
- **The account's own wallet comes back** from its earlier binding in the
  log, with no new signature: as the owner for a wallet account, unless the
  kit or an unbinding had ended it before, and as one more key for an email
  account. Without such a binding, the wallet is only unbound.

### No way back

Until it is bound again, only the kit or another computer brings the account
back, and `Account::sign_out_guard_checked` says so. It says the same once
the log is so long that the entry after the sign-out is one only the kit
may sign.
