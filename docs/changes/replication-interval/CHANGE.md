# Change: no `interval=` in olcSyncrepl

- Change class: `D` (replication consumer configuration)
- Related issue: [#536](https://github.com/dasomel/ldapium/issues/536) (the slow catch-up
  part only; returned entries are **not** fixed by this change)
- Status: `Implemented on branch fix/replication-interval; review pending`

## Problem

The entrypoint rendered `interval=` together with `type=refreshAndPersist`. `interval=` only
has a meaning for `refreshOnly`. In OpenLDAP 2.6.16 (`syncrepl.c`, value parsing) its
presence with `refreshAndPersist` sets the task interval to 0 instead of the default, and
while a catch-up refresh runs with traffic the listener reschedules the task in a loop,
holding the task-queue mutex that refint needs for every delete and rename. Measured
(rename/move/modify load, restarted node, 8 runs each): 22-40 s to catch up after writes
stop (one run over 180 s) and 38-196 s of CPU, against 5-6 s and 1.1 s without `interval=`.

## Decisions

- **D536-1 - render no `interval=`**, in the stored values and in the first-copy consumer.
  Section 4 replaces `olcSyncrepl` on every start in every identity mode, so existing
  volumes are converted at their next start; no migration.
  Cost: with several peers, `refresh_finished` reschedules the paused consumer without
  waking the listener, so the next refresh starts at the next listener event or timer:
  usually at once, at most about a minute (57 samples: median 0, 5 over 1 s, maximum 24.8 s). Escape hatch: none by setting;
  run the previous image.
- **D536-2 - keep the inputs, ignore them.** `LDAP_REPLICATION_INTERVAL` and
  `replication.interval` stay accepted so upgrades do not break; a set variable logs one
  line, the chart no longer passes it, and its format check is removed because the value
  no longer reaches `cn=config`.

## Acceptance

- Given a replicated node (`admin`, `prepare`, `dedicated`), fresh or with a stored
  `interval=`, when it starts, then no `olcSyncrepl` value contains `interval=`.
- Given any `LDAP_REPLICATION_INTERVAL` value, then none of it is stored.

Verified by `test-replication-identity-prepare.sh`, `test-replication-identity-dedicated.sh`
and `test-first-sync.sh` (cell `clientops`), all already in `e2e.yml`. The catch-up timing is
not a CI test: it depends on load and host speed.

## Impact

Image (`entrypoint.sh`), chart template and values comment, image and chart README,
`docs/upgrading.md`, changelogs. No new input, dependency, workflow or privilege. A
`detect-config-drift.sh` baseline shows the changed lines once.

## Not covered

With `LDAP_REPLICATION_ENABLED` turned off, section 4 does not run and stored values (with
`interval=`) stay as they are.
