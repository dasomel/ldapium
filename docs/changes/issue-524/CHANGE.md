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
  - A peer with a log: follow it, with a WARNING.
  - Peers with **and** without a log seen: refuse, in every combination. Some combinations
    are safe to join, but telling them apart depends on peers that may not have answered,
    and the mix itself needs the operator. The message gives the way back in: with
    `PEER_CHECK=false`, a size if any lower-numbered node keeps a log, else 0, then
    `disable` at once.
  - A value that is not 1-7 digits, a missing or broken CA file, or a failed TLS
    verification count as **refused** (never as a number or as an absent peer); a refusing
    peer stops the node whatever its number, unless another peer keeps a log (followed).
  - The image's `ENV LDAPTLS_CACERT` names a file that exists only with TLS material
    mounted. When nobody set `LDAP_TLS_CA_FILE` and that file is absent, the query uses the
    system trust store instead of treating the CA as broken.
  - Every query is bounded by `timeout` (8 s), so a frozen peer cannot hang start-up.
  - An existing overlay is never changed. Where syncrepl already sends the same secret to
    the peers (D524-5), each start also asks them once, in parallel (5 s bound, never
    fatal), and logs a `MIXED` WARNING naming peers that differ. Elsewhere a start with a
    stored overlay asks nobody and says nothing.
  - "No log" on serverID >= 2: only after every lower-numbered peer answered. It waits up
    to `LDAP_REPLICATION_SESSIONLOG_WAIT` (60 s) and then **exits** (the orchestrator
    restarts it). Refused credentials count as not answered.
  - serverID 1 does not wait for absent peers (a new cluster's first node has nobody to
    ask). A peer that answers but refuses (credentials or TLS verification) is not absent:
    serverID 1 waits and exits for it too.
  - A peer without any syncprov overlay (standalone node before scale-up) is neutral.
  - Escape hatch: `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false` (chart
    `replication.sessionlogPeerCheck`) uses the configured value without asking.
  - Remaining risk: (a) **a serverID-1 volume rebuilt while no peer is reachable deletes
    entries on every node**: it creates a new base DIT with new CSNs, and when the peers
    come back good entries are removed everywhere. The previous image does the same; it is
    not fixed here and is tracked in
    [#528](https://github.com/dasomel/ldapium/issues/528). Rule until then: **never start
    serverID 1 on an empty volume unless a healthy peer is reachable**; (b) a node rebuilt
    during a half-finished migration may follow a peer that keeps the log when the peers
    already off do not answer; (c) restoring a pre-migration `cn=config` backup on one
    node, or running an image older than this change on an empty volume, brings the log
    back there; a full restore brings it back everywhere; (d) if the admin password was
    rotated but the peers' `cn=admin,cn=config` password was not, a rebuilt node refuses;
    (e) the start-time `MIXED` look is a warning only, sees only reachable peers, and does
    not run with a `dedicated` or separate replication identity (use `status`).
- **D524-5 - the peer query never widens cleartext exposure of the admin password.** It goes
  over `ldap://` only when syncrepl already sends that very secret to the same peers:
  replication identity not `dedicated`, replication bind DN = `LDAP_ADMIN_DN` and
  replication password = `LDAP_ADMIN_PASSWORD`. `cn=admin,cn=config` and the data rootDN
  get one hash of `LDAP_ADMIN_PASSWORD` at bootstrap (`02-cn-config-admin.ldif`).
  Otherwise an `ldap://` peer (or a value containing whitespace, which `ldapsearch -H`
  reads as a fallback list) is not asked and counts as unknown: unless a peer that could
  be asked keeps a log (followed), the node **refuses to create its overlay** until the
  peers use `ldaps://` or the operator sets `LDAP_REPLICATION_SESSIONLOG` explicitly
  (then used, with a WARNING). The chart renders the variable only when
  `replication.sessionlog` is set. `ldaps://` is always verified
  (`LDAPTLS_REQCERT=demand`, `LDAP_TLS_CA_FILE` when set); a failed verification counts
  as a refusal. The password reaches `ldapsearch` through a 0600 file in the private
  reconcile directory, removed on every exit path. The operator tool refuses `ldap://`
  with `--uri` unless `--allow-cleartext` is given.
  - **The start-time `MIXED` look runs only under the same condition** as `ldap://` above
    (also over `ldaps://`): a warning alone does not justify sending the secret at every
    start. Cost: with a `dedicated` or separate replication identity a mix is not reported
    at start-up; check with `scripts/replication-sessionlog.sh status`.
  - **Over `ldaps://` the decision for a NEW overlay does widen exposure.** With the
    `dedicated` identity or a separate replication bind DN/password, syncrepl never sends
    the admin password to peers, but a node creating its overlay sends the `cn=config`
    admin password (the admin password) to every `ldaps://` peer, because that query
    prevents deletion. Whoever controls a listed peer name, or holds a certificate for it
    that the configured CA accepts, or operates a peer, can obtain it, and with it full
    control of the other providers. To avoid it set
    `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false` (chart
    `replication.sessionlogPeerCheck: false`) and keep every node's setting equal by hand
    (`scripts/replication-sessionlog.sh status`).
  - **CA fallback.** With no CA configured (`LDAP_TLS_CA_FILE` empty and the image's
    default `LDAPTLS_CACERT` path absent) the query verifies against the system trust
    store, not against nothing and not as a failure: syncrepl was measured to do the same
    with an empty `tls.caFile` (#521), so the query accepts exactly the peers replication
    accepts.
  - Cost: a cluster with a separate replication identity over `ldap://` must set the
    variable before a new, rebuilt or added node can start.
  - Behavior change: a new or rebuilt replica (dedicated mode included) no longer sits
    empty while its lower-numbered peers are down; it exits and is restarted. Test
    fixtures that start a lone replica on purpose set `..._PEER_CHECK=false`.
- **D524-6 - what "identical" means.** `check` reads with ManageDsaIT (referral entries) and
  a second search for subentries, reports `DIFFERS` only for a difference that is the same
  in every read (same nodes, entryCSN and content) and `IN FLIGHT` for everything else,
  and cannot tell a missed add from a missed delete. `disable` first deletes its own
  leftover test entries.
- **D524-4 - migration is an explicit operator tool**, `scripts/replication-sessionlog.sh`
  (`status`, `check`, `disable`). `disable` requires every member up and identical, removes
  the attribute online on all nodes lowest serverID first, makes one write to retire the
  in-memory log, and checks again. It never repairs data. Cost: a maintenance window
  without restarts. Escape hatch: it is re-runnable from any halfway state.

## Measured mixed states (3 providers, image before this change, 3 restarts per cell)

State reached online; writer's modify + add before a delete while the victim is down.

| State | Lost changes seen | Entry deleted on every node |
|---|---|---|
| serverID 1 off, 2 and 3 on | writer 1 (to victim 2 and 3) | none |
| serverID 1 and 2 off, 3 on | writer 1 (to victim 2) | none |

So removing the log from serverID 1 alone does not protect its changes: they still get
lost on the way through a peer that keeps one. Only "off everywhere" lost nothing (#524).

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

## Evidence (2026-12-23, local Docker and kind; not a production cluster)

- `test-replication-sessionlog-loss.sh`: fails on an image built before this change
  (node 2 keeps the old value, 2 and 3 providers), passes with it.
- `test-replication-sessionlog-migration.sh`: all cells pass; the legacy and migrate
  groups also with a real pre-change image (`OLD_IMAGE`).
- kind 1.37 with the chart: `status`/`check`/`disable` in `-n`/`-r` mode, rebuild of a
  provider in a migrated and in a legacy cluster, scale 1 to 3.
- A refused node (docs/upgrading.md, "A node that refuses to start"), kind 1.37, 3
  replicas, pod-1 volume lost, both mixes (serverID 1 off; only serverID 1 on), twice each:
  the other pods kept their UID and restart count until `disable` finished, no entry was
  lost. Control: a plain `helm upgrade` with the temporary values, then deleting the stuck
  pod, replaced the other two pods while a log was still stored on one. Docker: cell
  `stuck`. Cell `restart`: no `cn=admin,cn=config` bind at a restart with a separate
  replication identity.
- Not verified: a real multi-node Kubernetes cluster, directories larger than the test
  data, a `disable` killed by a signal or node crash
  mid-change (simulated by the halfway state).
