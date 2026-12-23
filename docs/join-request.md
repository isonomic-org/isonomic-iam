# Join requests

A new computer asks a computer already in the account to approve it
(`iam_account::Offer`, `iam_account::JoinRequest`). The request is in the
signed envelope of `docs/spec.md` under the domain `join-request`, signed by
the new computer's device key. It is not part of the frozen version 1
formats.

| Field | Meaning |
| --- | --- |
| `v` | Version, 1 |
| `acct` | The account the computer asks to join |
| `k` | The new computer's device key, which signs the request |
| `r` | The fingerprint of its first rotation key |
| `c` | The code the person typed, a number from 0 to 999999 |

A request carries no time. The code is good for ten minutes by the clock of
the computer that shows it, and that clock alone decides, so a new computer
whose clock is wrong can still join.

## Order of the checks

The computer showing the code checks a request in this order
(`Offer::receive`). The first check that fails gives the refusal.

1. The request that used the code, sent again, is told what became of it,
   also after the ten minutes: `join_declined`, `join_already_in` once
   approved, or `join_closed` when the offer was closed first. With no answer
   yet it is `join_still_waiting`, and `join_expired` once the time is up.
2. The code's ten minutes are not over: `join_expired`. Then the offer still
   waits: `join_no_tries_left` after five wrong codes, `join_closed` when a
   request already used the code or the offer was closed.
3. The key in `k` signed the request: `join_bad_request`.
4. `acct` is this account: `join_other_account`.
5. The code is the one shown: `join_wrong_code`. This uses one of five tries,
   also when `k` is already in the account, so a request without the code
   does not learn which keys are in it. The same request sent again uses no
   second try.
6. `k` is not in the account yet: `join_already_in`.
7. The log commits neither `r` nor `k` already, and `r` is no device key,
   neither `k` nor one in the account: `join_bad_request`.

A request that passes uses the offer up. The person then compares the
fingerprint of `k` on both computers and approves or refuses. The approval
is an entry of the key log, checked again when it is written: in time, the
offer not closed, the approving computer still in the account, and `k` and
`r` still new. It lets the computer in once: one taken out again needs a new
code. The entry carries the approving computer's time, or the last entry's
when that is later.
