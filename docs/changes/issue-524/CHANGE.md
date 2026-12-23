# Change: no syncprov session log in multi-provider replication

- Change class: `D` (replication semantics / data safety)
- Related issue: [#524](https://github.com/dasomel/ldapium/issues/524) (P0)
- Status: `Implemented on branch fix/sessionlog-data-loss; review pending`

## Problem

With `olcSpSessionlog` set, a provider that was down replays the log delete-first; the
delete's CSN raises the consumer's `contextCSN` and the older modify/add that follows is
dropped as "not new enough". The data stays different with equal `contextCSN`, so no
alert fires. ldapium set `olcSpSessionlog: 100` on every replicated node (v0.1.0-0.3.2).
A cluster where the lowest serverID keeps the log and another node does not is worse: the
node deletes its own good copy and both then agree. Root cause and measurements: #524.
The defect is upstream; no OpenLDAP source patch is part of this change.

## Decisions

- **D524-1 - new clusters get no session log.** `LDAP_REPLICATION_SESSIONLOG`
  (default `0`, a positive number keeps a log), chart `replication.sessionlog`.
  Cost: every consumer reconnect is a full refresh (present phase): measured 35-65 ms and
  195 kB for 10,000 entries, 0.2-0.4 s for 100,000 (loopback, #524).
  Escape hatch: set the number on a cluster that accepts the loss.
- **D524-2 - a stored overlay is never changed at start-up.** A difference from the
  configured value is logged as a WARNING. Reason: a rolling restart would create the
  mixed state. Cost: existing clusters stay exposed until the operator migrates.
- **D524-3 - a node creating its overlay matches its peers.** It reads
  `olcSpSessionlog` from each peer's `cn=config` as `cn=admin,cn=config` with the admin
  password (the identity the replication check uses; same in admin, prepare and dedicated
  modes), with `LDAP_TLS_CA_FILE` for `ldaps://`.
  - A peer with a log: follow it, with a WARNING - unless a higher-numbered peer has none
    (then a lower one with a log means the unsafe mix already exists: refuse).
  - "No log" on serverID >= 2: only after every lower-numbered peer answered. It waits up
    to `LDAP_REPLICATION_SESSIONLOG_WAIT` (60 s) and then **exits** (the orchestrator
    restarts it). Refused credentials count as not answered.
  - serverID 1 never waits. A new cluster's first node has nobody to ask, and serverID 1
    without a log while others keep one is the direction in which the measurements show
    no loss.
  - A peer without any syncprov overlay (standalone node before scale-up) is neutral.
  - Escape hatch: `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false` (chart
    `replication.sessionlogPeerCheck`) uses the configured value without asking.
  - Remaining risk: (a) a serverID-1 volume rebuilt while no peer is reachable gets the
    configured value, so it can differ from peers that keep a log (benign direction per
    measurement; it also already mints a second base DIT, D5b); (b) a node rebuilt during
    a half-finished migration while the one peer that is already off is unreachable may
    follow a higher peer that still keeps the log; (c) restoring a pre-migration
    `cn=config` backup, or running an image older than this change on an empty volume,
    brings the log back; (d) if the admin password was rotated but the peers'
    `cn=admin,cn=config` password was not, a rebuilt node of serverID >= 2 refuses;
    (e) in admin mode over `ldap://` with a custom replication bind DN, the admin password
    now crosses the replication network at overlay creation.
- **D524-4 - migration is an explicit operator tool**, `scripts/replication-sessionlog.sh`
  (`status`, `check`, `disable`). `disable` requires every member up and identical, removes
  the attribute online on all nodes lowest serverID first, makes one write to retire the
  in-memory log, and checks again. It never repairs data. Cost: a maintenance window
  without restarts. Escape hatch: it is re-runnable from any halfway state.

## Alternatives

| Alternative | Why not |
|---|---|
| Change the stored value at start-up | A rolling update makes exactly the mix that deletes data |
| Larger session log | Loss still 10/10 with 10,000 (#524) |
| Patch OpenLDAP | Out of scope for this change |
| delta-syncrepl | Topology and storage migration; not evaluated for this defect |
| Refuse every start while unsure (serverID 1 too) | No new cluster could start without operator input |

## Migration

Existing clusters must run `disable` themselves (docs/upgrading.md), before upgrading
(the tool only needs `cn=config`, so it works against older images). Nothing changes for
them automatically.

## Rollback

Reverting the image leaves stored overlays as they are. An older image creates
`olcSpSessionlog: 100` only on an empty volume: do not rebuild a node with it in a
migrated cluster. To turn the log back on (not recommended), add the attribute to every
node, highest serverID first, with all nodes up and identical.

## Acceptance

- AC-1: with the new default, modify/add followed by delete while a node is down leaves
  all nodes identical (2 and 3 nodes); the same script fails on the previous image.
- AC-2: no start-up path creates a mix silently: rolling upgrade (overlay kept), rebuilt
  node joining a cluster with the log (follows), new cluster simultaneous and sequential
  (all off), scale-up.
- AC-3: `disable` succeeds from a healthy cluster; refuses when diverged or a node is
  down; completes when re-run after an interruption; a restart keeps the result.
- AC-4: #206 wiped-node test still passes.
