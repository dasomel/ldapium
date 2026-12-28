# Change: refuse a write the other nodes would ignore because of the clock

- Change class: `D` (LDAP operation semantics / data safety). **Incompatible**: writes that
  succeeded before can be refused.
- Related issue: [#541](https://github.com/dasomel/ldapium/issues/541) (not closing: this
  mitigates it, see [Limits](#limits))
- Status: `Implemented, unreleased; independent review of the code pending`
- Affected: releases up to and including 0.4.1, multi-provider only.

## Cause

Change numbers (CSNs) are made from the clock. A change is ignored by the other nodes when its
number is not newer than the newest one they hold of that serverID, or than the `entryCSN` of
the entry. The writing node acknowledges it. This happens after a clock was set back and with
clocks seconds apart ([measurements](../../ha-profile.md#required-synchronized-clocks)).

## Decision

**D541-1 - refuse, with busy (51).** A carried patch
(`image/patches/openldap-2.6.16-clock-guard.patch`, `APPLY_CLOCK_GUARD_PATCH`): `back-mdb`
compares the number it is about to use, inside the write transaction and after the access
check, with the newest number of its own serverID and with the entry's `entryCSN`. Behaviour,
log line and what is not covered: [image README](../../../image/README.md#writes-are-refused-while-the-clock-is-behind).

- Reason: a refusal is visible and can be repeated; the loss is not.
- Cost: writes are refused for as long as a clock was ahead, locked accounts included; each
  client delete costs one more commit.
- Escape hatch: `LDAP_REPLICATION_CLOCK_GUARD=false` (chart `replication.clockGuard`).

The UI backend maps 51 to 503 `directory_busy` (retryable, the `Idempotency-Key` stays usable).

## Limits

- Nodes on an older image are not protected, also during an upgrade.
- Offline `slapadd`/`slapmodify` and an `entryCSN` sent with the relax control are not checked.
- A node that has not learned its own newest number yet (restored, no contact with a peer) does
  not refuse.
- A newer change on a peer that has not arrived yet is not seen.
- Losses that already happened are not repaired.

## Evidence (local Docker, clocks shifted inside `slapd` only; not a production cluster)

Three nodes, 3 runs each, final patch against the same Dockerfile without it:

| Case | With the patch | Without |
|---|---|---|
| node 1 back 60 s: 20 adds, 10 changes | refused, nothing changed; accepted after 58-59 s and then on all nodes | 20/0/0, 10/0/0 (entries on nodes 1, 2, 3) |
| node 3 was one hour ahead: changes on node 1 of its entries | refused | on node 1 only |

`scripts/test/test-clock-guard.sh` (two nodes) passed 53 checks, and runs in `e2e.yml`.
The recovery for a clock that was ahead by days was tested with an earlier prototype only
([steps](../../troubleshooting.md#a-clock-was-ahead-by-days)). The UI's 503 was checked live once
(two nodes, the written node's clock 60 s back): create, patch, delete, password, lock and
unlock through the API got 503 `directory_busy`, reading users stayed 200, the English and
Korean screens showed the message, and the lock succeeded after time had caught up.

## Rollback

Run the previous image. The patch changes no format on disk or between nodes. The loss comes
back.

## Alternatives

| Alternative | Why not |
|---|---|
| Never issue a number older than the newest stored or received one | Kept the cases above, but lost writes the unpatched image keeps: after a partition, a SIGKILL, a rollback and in a mixed cluster |
| Make the write wait until the clock has caught up | Threads held for seconds; the wait came before the access check |
| Detection and documentation only | The loss stays silent |
