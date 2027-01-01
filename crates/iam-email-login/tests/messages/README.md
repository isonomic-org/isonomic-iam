# Email login message pairs

Version 1 is the only supported wire version. The v2 rows are test inputs for
review of #92. They do not allocate a version or change the client, mock or
service. Run both readers from the repository root.

```sh
cargo test --locked -p iam-email-login --test messages
python3 -I crates/iam-email-login/tests/messages/check.py
```

The Rust tests also run the second command. Python uses the independent CBOR
reader and signature checks in `vectors/`. Its `examples()` lists the exact
decoded values in both columns, including which field changed.

## Reading the file

Each row of [pairs.tsv](pairs.tsv) has four tab-separated fields, with no
header. They are the case, kind (request or reply), valid hex and changed hex.
Decode each value as a complete message. Each pair stands alone. Both requests
have valid signatures from the same public test key, including the request with
one field changed. A signature error would obscure the field being tested.

- The fixed Ed25519 test seed is byte 42 repeated 32 times. Sign the exact CBOR
  payload under the existing `email-login` domain. Every example has time
  1700000000 and a nonce of bytes 0 through 15. Never reuse these test inputs
  in a client.
- The independent account for the Join case is `did:iso:` followed by 32 bytes
  of `ab` in hex. The challenge, head and rotation values are respectively
  16 bytes of 07, 32 of 08 and 32 of 09. These are synthetic fields for a
  non-strict Join. A matching request is still subject to challenge, account,
  head, key and approval checks. The mock has no pending challenge.
- Replies are unsigned. The changed column tests the shape of a refusal,
  without assuming that a decoder can authenticate a service or detect a
  different well-formed reason.

| Field | Version 1 | Proposed example | Single-field rejection |
| --- | --- | --- | --- |
| Begin | `email` only | Omit `name` or include literal text such as `<Ana & Zoë>` | Numeric name, line break or 65 UTF-8 bytes. The sample accepts 64 bytes. |
| Join | `c`, `head`, `rot` | Add the signed `id` | Missing ID or a well-formed ID for another account |
| Ended code | `no-challenge` | Keep that fallback for unknown codes. Separate `code-expired`, `code-replaced` and `code-used`. | Unknown reason tag |
| Mail failure | No dedicated refusal | `mail-failed` for a confirmed failure | Unknown reason tag |
| Limits | Unit tags `too-many-codes`, `too-many-computers` | Each carries unsigned seconds like `too-soon` | Text instead of an integer |

All draft messages must fail in the v1 reader. The mock must reject draft
requests before sending mail or creating a managed key. Never send a new
field under the old version or silently retry a Join without the account.

Before adoption, agree on version selection, signing domains, time bounds,
name limits and text escaping in both emails. Check the account against the
verified log and the challenge before admission or replay of a cached result.
Limit detailed code reasons to the requesting device, distinguish uncertain
delivery from confirmed failure, and reconcile seconds with transport retry
hints. Both endpoints still need matching service tests. These examples do
not exercise rendering, a mail provider, rate windows or admission.
