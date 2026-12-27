# Change: a node still catching up does not tell a peer it is up to date

- Change class: `D` (replication semantics / data safety)
- Related issue: [#545](https://github.com/dasomel/ldapium/issues/545) (not closing: see
  [Limits](#limits))
- Status: `Implemented on branch fix/catch-up-claim; independent review passed`
- Affected: releases up to and including 0.4.0. #545 itself was measured on 0.3.3 and on
  images built from `main`; 0.4.0 has the same replication code (inferred, not measured).

## Cause

A provider that is catching up holds entries its `contextCSN` does not cover yet. When a
peer refreshes from it, `syncprov` sends changes only from the oldest CSN in which the
peer's cookie and the provider's `contextCSN` differ (with a session log: replays the log
and searches from there). Entries the provider holds below that CSN are not sent. When the
provider later finishes, it passes its new `contextCSN` on, and the peer now claims entries
it never received, so it never asks for them again. A peer that refreshes from that node
can then take the missing entries for deleted ones and delete them on their author.

## Decision

**D545-1 - send what the consumer does not cover.** A carried patch
(`image/patches/openldap-2.6.16-catch-up-claim.patch`, `syncprov.c` only, on by default,
`APPLY_CATCH_UP_CLAIM_PATCH`): for a persistent search, `syncprov` starts sending changes
at the oldest entry, among those the consumer asked for, that the consumer's cookie does
not cover. The present phase already reads all of them, so the minimum is taken there.
With a session log, or an accesslog used as one, the same search runs once after the log
replay and sends nothing itself; deletes still come from the log, before the entries, and
not every one is replayed (see [Limits](#limits)).

- Reason: the claim is made by the provider, and only it knows that it holds the entry.
- Cost: more entries are sent while the provider is behind, and whenever it holds entries
  of a serverID that no `contextCSN` names. A provider with a session log reads the
  consumer's whole scope at every persistent refresh, as one without a log already does.
- Escape hatch: build with `--build-arg APPLY_CATCH_UP_CLAIM_PATCH=false`.

## Limits

- **Every node needs the patched image.** An unpatched node that passes entries on can
  still make the false claim.
- **Entries already lost are not repaired** where `contextCSN` covers them
  ([compare and repair](../../troubleshooting.md#compare-the-nodes)).
- **A node restored from an older volume can still miss entries.** In the reviewer's
  test it was left with 289 of 2,000, with and without the patch (one run each).
- **A clock set back** ([#541](https://github.com/dasomel/ldapium/issues/541)) is not
  addressed. Entries whose CSN has no serverID (written without replication) are not
  treated specially.
- **Deleted entries can still come back**
  ([#536](https://github.com/dasomel/ldapium/issues/536), not addressed). In two cases the
  patch brings them back where the unpatched image did not:
  - A node deletes entries it received moments before, while still catching up, then loses
    the author and refreshes from a peer that still holds them. Reviewer's test, 10 deletes:
    patched, all 10 returned on every node in 2 of 6 runs and 1 on two nodes in 1 more;
    unpatched, at most 3 copies returned (2 of 6 runs), and the unpatched image also lost
    added entries in 2 of 6 runs. In 3 of these runs (1 patched, 2 unpatched) the script
    reported its precondition as not met.
  - Entries whose serverID no `contextCSN` names, deleted while a node was down. Reviewer's
    test: patched, returned on all 3 nodes in 2 of 2 runs; unpatched, stayed only on the
    node that had been down (2 of 2).
- **Consumers with a size limit** may now get error 4 (`sizeLimitExceeded`), because more
  entries count against it. The replication identities of this image have no limit.
- **Session log:** the losses of [#524](https://github.com/dasomel/ldapium/issues/524) are
  unchanged. The entries this patch adds are newer than every delete the log replays for
  their serverID, so those deletes do not make the consumer refuse them.
- **Session log, deletes not replayed:** the replay stops at the first log entry that is
  newer than the provider's `contextCSN` for its serverID, so later deletes of other
  serverIDs are not sent. Existing behavior (`syncprov_play_sessionlog`), not changed by the
  patch. Reviewer's test with a log of 1,000: up to 10 deletes acknowledged by a relay that
  was catching up stayed on one peer, with equal `contextCSN`; patched in 4 of 4 runs (10,
  10, 4, 10 entries), unpatched in 4 of 4 (10 each). Without a log: 0 of 2 runs in both.
- A provider with `syncprov-nopresent` and no log is not covered; this image does not
  configure that.
- An error of the new search is ignored (no path to one is known other than a database
  read error; failing the refresh would change the answer for a base that does not exist).
- The patch closes one cause. It does not prove that no other sequence loses entries, so
  the [restart procedure](../../troubleshooting.md#before-you-restart-a-replicated-node)
  stays.

## Evidence (local Docker, 3 and 4 nodes; not a production cluster)

"Unpatched" is `main` at dbac50b built with `APPLY_CATCH_UP_CLAIM_PATCH=false`, not a
released image. Runs that lost acknowledged entries, patched against unpatched:

| Test | Patched | Unpatched |
|---|---|---|
| `test-catch-up-claim.sh`, deterministic provider and 3-node cells | 0 of 3 | 3 of 3 |
| Cause provoked on purpose with a slow link, 2,000 adds | 0 of 5 | 3 of 5 |
| Links cut and restored while a node restarts | 0 of 5 | 3 of 5 |
| Relay with a session log of 1,000 | 0 of 3 (reviewer: 0 of 6) | 1 of 3 (reviewer: 5 of 6) |
| Relay without a session log | 0 of 3 | not repeated |
| 4 nodes, one as the only bridge | 0 of 2 | 0 of 2 (the reviewer: 2 of 3) |
| Adds, modifies and deletes on all nodes, session log (reviewer) | 0 of 4 | 4 of 4 |

The reviewer's numbers under [Limits](#limits) were measured with the provider rule of this
patch before the session log search was added (the same behavior without a session log).
With a session log that version still lost entries in 2 of 2 runs.

Also passing on the patched image: `test-bootstrap-peers.sh`,
`test-replication-sessionlog-loss.sh`, both shards of `test-first-sync.sh`, the `replication-chaos` job of
`replication-chaos-e2e.yml` on a local kind cluster. The `replication-identity-dedicated`
job of that workflow passed in CI of pull request #556.

## Rollback

Run the previous image. The patch stores nothing and changes no format on disk or on the
wire; patched and unpatched nodes replicate with each other (without the protection where
an unpatched node passes entries on).

## Alternatives

| Alternative | Why not |
|---|---|
| A consumer-side change in `syncrepl.c` (tried) | The reviewed version could never run |
| delta-syncrepl | Does not solve #545: falls back to the same refresh when its log does not reach back |
| A larger rewrite of the replication code (prototypes for #536 and #545) | Failed review or stricter tests |
