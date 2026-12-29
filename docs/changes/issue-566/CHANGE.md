# Change: slapd no longer crashes when a consumer takes its refresh turn by itself

- Change class: `D` (replication consumer behaviour).
- Related issue: [#566](https://github.com/dasomel/ldapium/issues/566)
- Status: `Implemented, unreleased; independent review passed (634b3d6), its findings applied`
- Affected: multi-provider nodes of releases up to and including 0.4.1 (the code is
  OpenLDAP 2.6.16's own). Since which OpenLDAP version is not known.

## Cause

slapd lets only one consumer of a database refresh at a time (`servers/slapd/syncrepl.c`).
A consumer that has to wait is marked (`si_paused`) and its task is stopped.
`refresh_finished()` clears the mark when it reschedules that consumer, but
`start_refresh()` does not clear it when the consumer gets the turn by itself. The next
consumer to finish then sees the stale mark and starts the first one a second time. When
one of the two runs ends, the other calls `ldap_pvt_runqueue_stoptask()` for a task that
is no longer in the run list, and slapd ends with SIGSEGV (exit 139).

The crash and its stack (`ldap_pvt_runqueue_stoptask` called from `start_refresh`) are
measured from a core dump. The order of the steps is read from the source and supported by
the fact that clearing the mark removes the crash.

## Decision

**D566-1 - carried patch** (`image/patches/openldap-2.6.16-refresh-paused.patch`, on by
default, `APPLY_REFRESH_PAUSED_PATCH`): `start_refresh()` clears `si_paused` when the
consumer gets the turn (the cause), and stops the task only if it is running, as the other
callers of `ldap_pvt_runqueue_stoptask()` in that file do.

- Reason: a crash that needs only peers that reconnect.
- Cost: one more patch to rebase on every OpenLDAP bump.
- Escape hatch: build with `--build-arg APPLY_REFRESH_PAUSED_PATCH=false`.

Not for OpenLDAP upstream.

## Limits

- **Reproduced with scripted peers and a retry of 1 s**, with `time()` 50 times faster in
  the test, and on the real clock in the investigation. **Not reproduced with real slapd
  peers**; there only the step before it was seen: with five nodes and a retry of 1 s a consumer
  that did not wait was started again 40 times without the patch and never with it. With three
  nodes and the shipped retry that did not happen in either image. The crash seen in CI left no stack; that it is this defect is likely, not proven.
- A longer retry interval (the image ships a longer one) does not remove the defect; how
  often it then happens was not measured.
- Every node needs the new image; an older node can still crash.
- Restarting a node under writes keeps its known risks (#536, #545); this change does not
  touch them.

## Evidence (local Docker, arm64; not a production cluster)

`scripts/test/test-refresh-crash.sh`: one slapd, four scripted providers, `time()` 50 times
faster, 150 s.

- Built with `APPLY_REFRESH_PAUSED_PATCH=false`: ended with exit 139 in every run (53 of 53,
  of which 45 with a shorter window of 90 or 120 s, some with the node limited to 1, 0.5 or
  0.25 CPU), 4 to 79 s after start, mean about 19 s. A survival of 150 s without the patch
  would have a probability of about 0.04 %, assuming exponentially distributed times, or 1 %
  with the mean of 34 s that the reviewer measured. The test therefore also fails when a
  consumer that did not wait is started again, which catches an image that has only the running
  check of the patch.
- Patched image: 5 of 5 runs passed at the defaults, with 518 to 708 refreshes that a paused
  consumer started by itself (the test requires 250). 9 more runs of 120 s, down to
  0.25 CPU, passed with 408 to 558.

Patched image, other checks, once unless stated: `test-catch-up-claim.sh`,
`test-transactions-refused.sh`, `test-slapd-stop.sh`, the write race test `plain` and `pw`
(0 of 200 diverged each), `test-first-sync.sh` cells `empty4 empty2 kill1` (2 runs).
Three real nodes, one stopped or killed in each of nine cycles while the other two were
written to (144 adds): 0 lost, 0 diverged, every node still followed every peer, 3 of 3 runs.
The unpatched image gave the same, without a crash, so this shows no new damage and does
not show the fix.

## Rollback

Run the previous image. The patch stores nothing and changes no format on disk or on the
wire. Rolling back brings the crash back.

## Alternatives

| Alternative | Why not |
|---|---|
| Only the running check before `stoptask` | No crash in the investigation (240 s), but the consumer is still started twice |
| Only clearing the mark | No crash in the investigation (240 s); the running check is kept as the same guard as the other callers |
