# Change: the server refuses LDAP transactions

- Change class: `D` (LDAP operation semantics / data safety). **Incompatible** for clients
  that use LDAP transactions (RFC 5805).
- Related issue: [#560](https://github.com/dasomel/ldapium/issues/560)
- Status: `Implemented, unreleased; independent review pending`
- Affected: releases up to and including 0.4.1. Measured on 0.3.3, 0.4.0 and images built
  from `main`.

## Cause

`slapd` runs the operations of a transaction one by one inside one database write
(`servers/slapd/txn.c`, `txn_end_extop`) and commits after the last one. The replication
and reference overlays (`syncprov`, `refint`) and the audit log act when each step reports
success, before the commit, and nothing takes that back when the transaction is rolled
back. `back-mdb` announces support with `SLAP_BFLAG_TXNS`
(`servers/slapd/back-mdb/init.c:441`); `txn_preop` (`servers/slapd/txn.c:390`) is the only
reader of that flag.

Measured on three nodes that were all up, 3 of 3 runs for each kind of change:

| The transaction | The node it was sent to | The other nodes |
|---|---|---|
| fails, with adds or changes | unchanged | keep the changes |
| fails, with deletes or renames | entries unchanged, group references damaged | keep the changes |
| `txn=abort`, or the client goes away first | unchanged | unchanged |
| succeeds, with a mix | correct | all changes arrive, but an old `owner` value can remain |

A standalone server is affected too: after a failed transaction with deletes or renames,
`member` and `owner` values stay removed or changed.

## Decision

**D560-1 - refuse transactions.** A carried patch
(`image/patches/openldap-2.6.16-no-transactions.patch`, on by default,
`APPLY_NO_TRANSACTIONS_PATCH`): `back-mdb` does not set `SLAP_BFLAG_TXNS`, so the first
operation of a transaction gets 53 (`unwillingToPerform`) and nothing is changed. Start
and End Transaction are marked hidden in `servers/slapd/extended.c`, so the root DSE
`supportedExtension` no longer lists them (the transaction control was never listed).

- Reason: silent damage is worse than a clear error, ldapium itself uses no transactions,
  and ordinary changes are not affected.
- Cost: clients that use transactions stop working until they send ordinary changes.
- Escape hatch: build with `--build-arg APPLY_NO_TRANSACTIONS_PATCH=false`.

Start Transaction is deliberately **not** refused: when only the Start fails,
`ldapmodify -E txn=commit` goes on and applies the changes without a transaction.

## What else reads the flag

Nothing. In the 2.6.16 source `SLAP_BFLAG_TXNS` / `SLAP_TXNS` appear only in `slap.h`,
`back-mdb/init.c` and `txn.c` (`txn_preop`). `bi_op_txn` is called only from
`txn_end_extop`. `txn_preop` is reached only by a request that carries the transaction
control (`add.c`, `modify.c`, `delete.c`, `modrdn.c`, `passwd.c`). Replication, the
overlays and the offline tools do not use LDAP transactions.

## Limits

- **Every node needs the new image.** A node on an older image accepts transactions, and
  its failed ones leave changes on the patched nodes too (inferred, not measured).
- **Damage already done is not repaired**
  ([how to check](../../troubleshooting.md#ldap-transactions)).
- A client that sends End Transaction with commit after the refusals gets an error
  (nothing is left to commit), not 53 (from the source; `ldapmodify` does not do this).
- A client that applies its changes without a transaction after any failure does so at its
  own choice; the server cannot prevent it.

## Evidence (local Docker; not a production cluster)

`scripts/test/test-transactions-refused.sh`, one standalone node and two replicated nodes:
`txn=commit`, `txn=abort`, their critical forms, a batch that fails, `-c`, and a control
not marked critical; after each, the entries including group references are unchanged on
every node; ordinary changes apply and replicate. Patched image: 40 of 40 checks, 3 of 3
runs. Built with `APPLY_NO_TRANSACTIONS_PATCH=false`: 26 of 40 fail, 2 of 2 runs.

## Rollback

Run the previous image. The patch stores nothing and changes no format on disk or on the
wire. Rolling back brings the defect back.

## Alternatives

| Alternative | Why not |
|---|---|
| Send changes to peers only after the commit (prototype, 134 lines) | A failed transaction changed nothing, but after a **successful** one the three nodes still differed, 6 of 6 runs. (Ordinary delete batches differed in the same test too.) |
| Refuse Start Transaction (module or `olcRestrict: extended`) | `ldapmodify -E txn=commit` then applied all changes without a transaction, the failing batch included. `olcRestrict: extended` also refused `ldapwhoami` |
| `olcRestrict` for the transaction operations only | Not accepted by `slapd` ("unknown operation") |
| `olcRestrict: modify` | Refuses ordinary changes too |
| A module that clears the flag at load time | Also gave 53 with nothing changed, but needs an extra compiled module and a `cn=config` entry on every volume, existing ones included |
