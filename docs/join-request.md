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
| `exp` | Not valid from this time on, by the new computer's clock |

## Order of the checks

The computer showing the code checks a request in this order
(`Offer::receive`). The first check that fails gives the refusal.

1. The code's ten minutes are not over: `join_expired`.
2. The offer still waits: `join_no_tries_left` after five wrong codes,
   `join_closed` when a request already used the code or the offer was closed.
3. The key in `k` signed the request: `join_bad_request`.
4. `acct` is this account: `join_other_account`.
5. `exp` has not passed: `join_expired`.
6. The code is the one shown: `join_wrong_code`. This uses one of five tries,
   also when `k` is already in the account, so a request without the code
   does not learn which keys are in it.
7. `k` is not in the account yet: `join_already_in`.
8. The log does not commit `r` already: `join_bad_request`.

A request that passes uses the offer up. The person then compares the
fingerprint of `k` on both computers and approves or refuses. The approval
is an entry of the key log, checked again when it is written: in time, the
approving computer still in the account, and `k` and `r` still new.
