# Change: refuse a write the other nodes would ignore because of the clock

- Change class: `D` (LDAP operation semantics / data safety). **Incompatible**: writes that
  succeeded before can be refused.
- Related issue: [#541](https://github.com/dasomel/ldapium/issues/541) (not closing: this
  mitigates it, see [Limits](#limits))
- Status: `Implemented, unreleased; independent review passed with changes at d34f303, re-review
  passed at 70ed955`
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
- Cost: writes are refused for as long as a clock was ahead, locked accounts included; one wrong
  password on a node whose clock is ahead is such a write. Client deletes cost one more commit per
  second of deleting.
- Escape hatch: `LDAP_REPLICATION_CLOCK_GUARD=false` (chart `replication.clockGuard`).

The UI backend maps 51 to 503 `directory_busy` (retryable, the `Idempotency-Key` stays usable).

**D541-2 - a delete is stored once a second, and a start counts that second as used.** A delete
leaves no entry, so syncprov stores `contextCSN` before it answers the first client delete of a
second; at start the stored number is rounded up to the end of its second (in memory only, nothing
is written, so idle restarts move nothing).

- Reason: storing each delete halved the delete rate (216-217/s against 415-422/s without the
  patch; once a second: 416-421/s; tmpfs, 2 ms per commit, three nodes, 8 clients, 3 runs).
- Cost: a restart within the second of the last change can refuse for less than 1 s (`back-mdb`
  does not tell a crash from a stop, so it cannot be limited to crashes). A delete answered while an
  earlier add or change is still being answered is not stored by itself (forced in a test; 0 of 1200
  times under ordinary load; the version that stored every delete had it too). Measured restarts took
  0.9-4.6 s from the write before to the next accepted one.

## Limits

- Nodes on an older image are not protected, also during an upgrade.
- Offline `slapadd`/`slapmodify` and an add that carries `entryCSN` with the relax control are not
  checked. A modify cannot change `entryCSN`: `slapd` answers 19 (tested on the image without the
  patch for delete, replace without value and replace).
- **After a crash, adds and changes since the last stored `contextCSN` are not known** until a peer
  is reached (`back-mdb` always reports a clean database, so syncprov does not rescan entries). A
  write made alone with a clock behind them is accepted and lost. Reproduced 2 of 2 with this
  patch, and 2 of 2 without it and with the reviewed version, so it is not new.
- A node that has not learned its own newest number yet (restored, no contact with a peer) does
  not refuse.
- A newer change on a peer that has not arrived yet is not seen.
- Losses that already happened are not repaired.

## Evidence (local Docker, clocks shifted inside `slapd` only; not a production cluster)

Three nodes, 3 runs each, the reviewed version (d34f303) against the same Dockerfile without it:

| Case | With the patch | Without |
|---|---|---|
| node 1 back 60 s: 20 adds, 10 changes | refused, nothing changed; accepted after 58-59 s and then on all nodes | 20/0/0, 10/0/0 (entries on nodes 1, 2, 3) |
| node 3 was one hour ahead: changes on node 1 of its entries | refused | on node 1 only |

`scripts/test/test-clock-guard.sh` (two nodes, in `e2e.yml`) has cells for the review findings:
two deletes of one second followed by `SIGKILL` (fails without the rounding), a restored node
behind a number held by its peer (fails without noting peer numbers), and one wrong password
while ahead.

Recovery for a clock 400 days ahead, with the image of this change and the block taken from
[troubleshooting](../../troubleshooting.md#a-clock-was-ahead-by-days): three nodes, 3 runs,
contents and `entryUUID`s as before, writes accepted on every node right after the start and then
on all. Kubernetes not tested.

Also with the changed patch: `test-catch-up-claim.sh`, the write race (`plain` and `pw`, 0 of 200
diverged each) and `test-transactions-refused.sh`, once each; a three-node run with clock jumps of
up to 10 s under client writes without deletes, 3 runs, 0 acknowledged writes lost; the cells
`back step crash burst wrong restore login` on an ASan/UBSan build: no report from the changed
code (one UBSan report in upstream `bconfig.c` during `slapadd -n 0`).

The UI's 503 was checked live once (two nodes, the written node's clock 60 s back) with the
reviewed version: create, patch, delete, password, lock and unlock through the API got 503
`directory_busy`, reading users stayed 200, the English and Korean screens showed the message, and
the lock succeeded after time had caught up.

## Rollback

Run the previous image. The patch changes no format on disk or between nodes. The loss comes
back.

## Alternatives

| Alternative | Why not |
|---|---|
| Never issue a number older than the newest stored or received one | Kept the cases above, but lost writes the unpatched image keeps: after a partition, a SIGKILL, a rollback and in a mixed cluster |
| Make the write wait until the clock has caught up | Threads held for seconds; the wait came before the access check |
| Detection and documentation only | The loss stays silent |
