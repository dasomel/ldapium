# Change: no `interval=`, and `keepalive=`, in olcSyncrepl

- Change class: `D` (replication consumer configuration)
- Related issue: [#536](https://github.com/dasomel/ldapium/issues/536) (the slow catch-up
  part only; returned entries are **not** fixed by this change) and
  [#526](https://github.com/dasomel/ldapium/issues/526) (half-open consumer connections)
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

## Half-open consumer connections (#526)

A consumer only reads. When a provider stops and the end of the connection never arrives
(its container network goes first), the consumer keeps an `ESTABLISHED` socket the provider
does not have, and receives nothing until the kernel keepalive (about two hours) or its own
restart. Measured with rolling restarts under adds: 3 of 4 runs stalled without keepalive,
0 of 10 with it. Dropping `interval=` did not cause it (5 of 11 runs stalled with it, 5 of
10 without).

- **D526-1 - `keepalive=10:3:5` on every consumer** (idle:probes:interval), fixed, no
  setting: a dead peer is noticed after about 25 s. The first-copy consumer already had it
  and now takes it from the rendered value. Cost: a probe every 10 s on an idle connection;
  a link losing every probe for about 15 s is dropped and reconnected. Each reconnect is a
  refresh, which reads the whole directory on the provider and can meet #545. Escape hatch: none
  but another image, since `olcSyncrepl` is rewritten at every start.
- **Limits:** a provider that is frozen while its kernel still answers is not detected, nor a
  consumer that was frozen for longer than the write timeout (#546). If the provider vanishes
  while a request of the consumer is unacknowledged, TCP retransmission decides (minutes).

## Acceptance

- Given a replicated node (`admin`, `prepare`, `dedicated`), fresh or with a stored
  `interval=`, when it starts, then no `olcSyncrepl` value contains `interval=`.
- Given any `LDAP_REPLICATION_INTERVAL` value, then none of it is stored.
- Given a replicated node, then every `olcSyncrepl` value has `keepalive=10:3:5` once.
- Given a consumer whose provider left without closing the connection, when the provider is
  back and takes a write, then the consumer has it within 60 s (`test-wiped-node-resync.sh`).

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
