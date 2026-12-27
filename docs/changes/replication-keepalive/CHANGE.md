# Change: `keepalive=` on every replication consumer

- Change class: `D` (replication consumer configuration)
- Related issue: [#526](https://github.com/dasomel/ldapium/issues/526)
- Status: `Implemented on branch fix/replication-interval; review pending`

## Problem and decision

A consumer only reads. When a provider stops and the end of the connection never arrives
(its container network goes first), the consumer keeps an `ESTABLISHED` socket the provider
does not have, and receives nothing until the kernel keepalive (about two hours) or its own
restart. Measured with rolling restarts under adds, both without `interval=`: 5 of 13 rounds
stalled without keepalive, 0 of 30 with it. A separate comparison without keepalive: 9 of 16
runs stalled with `interval=`, 9 of 15 without. With both `interval=` and keepalive, as
shipped here: 0 of 10 runs.

- **D526-1 - `keepalive=10:3:5` on every consumer** (idle:probes:interval), fixed, no
  setting: a dead peer is noticed after about 25 s. The first-copy consumer already had it
  and now takes it from the rendered value. Cost: a probe every 10 s on an idle connection;
  a link losing every probe for about 15 s is dropped and reconnected. Each reconnect is a
  refresh, which reads the whole directory on the provider and can meet #545. Escape hatch: none
  but another image, since `olcSyncrepl` is rewritten at every start.
- **Limits:** a provider that is frozen while its kernel still answers is not detected, nor a
  consumer that was frozen for longer than the write timeout (#546). If the provider vanishes
  while a request of the consumer is unacknowledged, TCP retransmission decides (minutes).

## `interval=` stays for now

`interval=` has no meaning with `refreshAndPersist`, and its presence makes a node spin while
it catches up under writes (#536). Removing it was part of this change and was taken out: in
tests close to an ordinary restart, silent loss (#545) appeared only without `interval=`
(5 of 37 runs, against 0 of 38 with it; several tests pooled afterwards, so an indication and
no proof that `interval=` is safe: a stalled run can hide a loss, 9 runs in each group
stalled, and with a broken link the loss happens with it too). It will be removed together
with a solution for #545.

## Acceptance

- Given a replicated node (`admin`, `prepare`, `dedicated`), fresh or with stored values
  without `keepalive=`, when it starts, then every `olcSyncrepl` value has
  `keepalive=10:3:5` once; the first-copy consumer too.
- Given a consumer whose provider left without closing the connection, when the provider is
  back and takes a write, then the consumer has it within 60 s (`test-wiped-node-resync.sh`).

Verified by `test-wiped-node-resync.sh`, `test-replication-identity-prepare.sh`,
`test-replication-identity-dedicated.sh` and `test-first-sync.sh` (cell `clientops`), all
already in `e2e.yml`.

## Impact

Image (`entrypoint.sh`), `docs/upgrading.md`, `docs/troubleshooting.md`, changelogs. No new
input, dependency, workflow or privilege. A `detect-config-drift.sh` baseline shows the
changed lines once.

## Not covered

With `LDAP_REPLICATION_ENABLED` turned off, section 4 does not run and stored values stay as
they are.
