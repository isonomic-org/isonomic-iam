# Wallet admission in version 2

Version 1 uses committed rotation keys. Binding an owner proves its address
and remains visible to `Account::wrong_owner`. It cannot authorize the next
entry. The same rule applies to test builds.

Version 2 uses the account contract's `Admission`. See
[the version 2 key log](key-log-v2.md), `id_eth::admission` and
`crates/id-eth/tests/vectors/admissions.txt` for the shared examples.
