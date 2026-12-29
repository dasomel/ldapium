# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) — while the project is on 0.x, minor
releases may break compatibility, and the release notes will say so when they do.

A single git tag `vX.Y.Z` publishes the chart and both images under the same
version. `appVersion` is separate: it is the OpenLDAP release being compiled.

## [Unreleased]

### Added

- Alert `LDAPiumClockBehindContextCSN` (critical; replicated installs, with
  `metrics.prometheusRule.enabled`): a provider holds a `contextCSN` that is ahead of its own
  clock (clock set back, a fast clock corrected, or a fast peer), so writes it accepts can be
  lost on the other nodes. It needs both the new image and the new chart, and reports the state
  only: #541 stays open ([what to do](docs/troubleshooting.md#a-clock-was-set-back)).
- The image's metrics exporter reports `openldap_replication_csn_ahead_seconds`, through a third carried
  patch of `openldap_exporter`.
- Alert `LDAPiumReplicationEntryCountDivergence` (replicated installs, with
  `metrics.prometheusRule.enabled`): providers hold different numbers of entries although
  their `contextCSN` values match. It needs both the new image and the new chart. It compares
  counts only and does not prevent the divergence
  ([#536](https://github.com/dasomel/ldapium/issues/536),
  [what it misses](docs/troubleshooting.md#replication)).
- The image's metrics exporter reports `openldap_mdb_entries{context}`, through a carried
  patch of `openldap_exporter` v2.9.32.

### Fixed

- A multi-provider node could crash with SIGSEGV (exit 139) when a replication consumer that
  had waited for another consumer's refresh was later started twice. The image carries
  another patch, `image/patches/openldap-2.6.16-refresh-paused.patch`. Needs the new image.
  Reproduced with scripted peers and a 1 s retry, not with real slapd peers
  ([#566](https://github.com/dasomel/ldapium/issues/566),
  [what to do](docs/troubleshooting.md#replication)).
- On a new cluster the metrics exporter had no `openldap_monitor_replication` and no
  `openldap_replication_delta` for serverID 1 until that node had stored its `contextCSN`, so
  the replication alerts had nothing to evaluate. The image's exporter now reads the value
  without filtering on it (second carried patch). Needs the new image. As a result
  `LDAPiumReplicationPeerMissing` can fire for serverID 1 before its first write
  ([#519](https://github.com/dasomel/ldapium/issues/519)).

### Changed

- **Incompatible: multi-provider clusters refuse writes while a clock is behind**
  ([#541](https://github.com/dasomel/ldapium/issues/541)). A write that the other nodes would
  have ignored, so that it was acknowledged and then lost, now gets result 51 (busy) and nothing
  is changed. That can last as long as the clock was ahead: after a clock was an hour ahead,
  about an hour, and accounts locked on affected entries cannot be unlocked there until then.
  `LDAP_REPLICATION_CLOCK_GUARD=false` (chart `replication.clockGuard`) restores the old
  behaviour, loss included. The image carries another patch,
  `image/patches/openldap-2.6.16-clock-guard.patch`. This mitigates the issue and does not end
  it: nodes on an older image, offline tools, changes not yet received and a node that writes alone
  after a crash are not covered.
  Standalone servers are not affected
  ([what to do](docs/troubleshooting.md#writes-are-refused-with-busy-51)).
- The UI and API answer a busy directory with 503 `directory_busy` (retryable) instead of 500.
- **Incompatible: the server refuses LDAP transactions**
  ([#560](https://github.com/dasomel/ldapium/issues/560)). A change sent inside an RFC 5805
  transaction (for example `ldapmodify -E txn=commit`) now gets result 53 and nothing is
  changed, standalone included and on existing volumes. Send ordinary changes instead.
  Before, a failed transaction kept its changes on the other nodes and could remove or
  change group references, also on a standalone server. The root DSE no longer lists the
  transaction operations. The image carries a fourth patch,
  `image/patches/openldap-2.6.16-no-transactions.patch`; a node that still runs an older
  image still accepts transactions. Data already damaged is not repaired. **If transactions
  may have been used, check for damage before the upgrade**: replacing a node can destroy the
  last good copy ([steps](docs/troubleshooting.md#ldap-transactions)).

## [0.4.1] — 2026-12-28

Data-safety and security update of 0.4.0, no new settings. `appVersion` stays `2.6.16`.

- **From 0.4.0:** multi-provider clusters stop writes for the whole rollout and compare the
  nodes before and after it, because 0.4.0 nodes are not protected yet
  ([steps](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#040--041)). Standalone: no action.
- **From 0.3.3 or older:** the
  [actions for 0.4.0](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#033--040) are required.

### Known issues

- Multi-provider clusters: restarting a node while others are written to, and rarely also
  heavy concurrent writes without any restart, can still bring
  deleted entries back ([#536](https://github.com/dasomel/ldapium/issues/536)) and can still lose
  entries ([#545](https://github.com/dasomel/ldapium/issues/545); one cause is fixed, see
  below), with equal `contextCSN` and no alert. Follow
  [Before you restart a replicated node](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#before-you-restart-a-replicated-node).
- With a session log, deletes from a node that is catching up may not reach a peer
  ([#557](https://github.com/dasomel/ldapium/issues/557)): remove it
  ([guide](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/upgrading.md#replication-session-log-524)).
- slapd can crash when it is stopped while still starting; no data loss is known
  ([#554](https://github.com/dasomel/ldapium/issues/554)).
- A multi-provider node can crash with exit code 139 while its peers reconnect; Kubernetes
  restarts it. Found after the release, fixed in the next one
  ([#566](https://github.com/dasomel/ldapium/issues/566)).
- Multi-provider clusters, open in this and earlier releases:
  - After the clock of any node goes back (also when a clock that was ahead is
    corrected), later writes can be missing on other nodes, with equal `contextCSN`, and a restart
    can delete them on the node that took them ([#541](https://github.com/dasomel/ldapium/issues/541)).
    Keep clocks slewed, never stepped back. After a step: stop writes, do not restart nodes, and
    compare the nodes.
  - Renaming a parent entry with many children while a node restarts can leave children
    missing on a node ([#542](https://github.com/dasomel/ldapium/issues/542)). Avoid it, and
    compare the nodes afterwards.
  - A node that was frozen can stop receiving changes
    ([#546](https://github.com/dasomel/ldapium/issues/546)).
  - A delete and a change of the same entry on two nodes at the same time can leave the nodes
    different ([#548](https://github.com/dasomel/ldapium/issues/548)).
  - With replication identity `admin` (default) or `prepare`, an admin or replication password
    that contains a double quote is written wrongly: use one without.

### Fixed

- **A node that is still catching up no longer tells a peer it is up to date about entries
  it did not send** (one cause of the silent loss of acknowledged entries in #545, which
  stays open). The image carries a third patch,
  `image/patches/openldap-2.6.16-catch-up-claim.patch`. Every node needs the new image, and
  the upgrade itself still runs unpatched nodes: stop writes and compare the nodes as
  [before](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#before-you-restart-a-replicated-node). Entries already
  lost are not repaired; a node restored from an older volume can still miss entries;
  deleted entries can still come back (#536), in two cases also where they did not before;
  a consumer with a size limit may now get error 4. All limits:
  [change record](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/changes/issue-545/CHANGE.md#limits). No change on disk or on the wire.
- A new or rebuilt node of a multi-provider cluster could stay closed after its first copy was
  complete, without a log line, until its container was restarted (#552). The signal that stops
  a temporary slapd was lost when it arrived within milliseconds of that slapd's start. 0.4.0 is
  affected ([what to do](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/troubleshooting.md#an-unfinished-first-synchronisation)). In 0.3.3 a
  container with seed files, stopped at that moment of its very first start, could be killed
  and then refuse to start again.

### Security

- Debian `trixie-slim` base re-pinned to `faa19aa` in both images and the SSSD e2e client. It
  brings the fixes for glibc (CVE-2026-136270), zstd (CVE-2026-124851) and shadow
  (CVE-2026-150246), none known to be reachable from ldapium (#515).
- Security updates of dependencies and base images no longer wait seven days
  ([policy](https://github.com/dasomel/ldapium/blob/v0.4.1/docs/dependency-policy.md#cooling-window)).

## [0.4.0] — 2026-12-27

Security and data-safety release. **Action is required when upgrading from 0.3.3**, and as
the project is on 0.x some behaviour changes (listed below). `appVersion` stays `2.6.16`.

### Upgrade action required

In short, from 0.3.3 ([full steps](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#033--040)):

1. Back up and verify.
2. Multi-provider: stop writes and compare every node's entries (#545, #536, #534). Keep
   writes stopped until step 5 is done.
3. Multi-provider: migrate off the session log **before** the upgrade (#524, below).
4. Replication identity `prepare` or `dedicated`: do step 6 now, then remove unexpected
   `authzTo`/`authzFrom` values, both before the nodes restart.
5. Upgrade, then compare the nodes again.
6. Every existing volume, standalone included: replace the
   [self-service ACL rule](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#access-control-acl) on every node and review
   stored values (Security, below). Without this the old permissions stay.
7. Backup and evidence files are now owner-only: check jobs that read them as another user.

Details:

- **Data loss in multi-provider replication (#524): migrate every existing cluster.** With the
  syncprov session log that releases up to 0.3.3 created, a provider that was down could miss
  changes permanently, with equal `contextCSN` and no alert. Upgrading does not change stored
  settings: **before the upgrade** run
  `scripts/replication-sessionlog.sh` from a `v0.4.0` checkout, and finish before any node
  restarts ([guide](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#replication-session-log-524)). Single-replica installs are not
  affected.
- New clusters get no session log. New `LDAP_REPLICATION_SESSIONLOG` (chart
  `replication.sessionlog`), `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK` and `_WAIT`. A new,
  rebuilt or added node follows its peers' setting and can refuse to start when it cannot
  ask them safely.
- A new overlay is refused when peers disagree about the session log. That query sends the
  admin password to peers (over `ldaps://` also with a `dedicated` identity). Each start
  warns `MIXED` when a stored setting differs from a peer's, only where replication already
  binds with that password; otherwise use `scripts/replication-sessionlog.sh status`.
- A refused node is brought back without restarting the others:
  [guide](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#a-node-that-refuses-to-start). Do not use a plain `helm upgrade` for that.
- **serverID 1 no longer creates a directory while a peer is unproven (#528).** On an empty
  volume it used to read an unreachable peer as "no directory", and the new tree then
  deleted good entries on every node. It now joins a peer with data, creates only when
  every peer is proven empty, and otherwise waits (healthy, no directory). **A new cluster
  is usable only after the last node has started.** A new cluster whose peers cannot start
  is confirmed once with `touch /var/lib/openldap/run/confirm-new-cluster`
  ([guide](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#serverid-1-waits-for-its-peers-before-creating-a-directory-528)).
  `helm test` now waits for the base DN on every replica.
- **A database is no longer removed when its configuration volume is lost (#528).** A
  failed bootstrap used to delete the data directory, including one it had not created.
  Standalone and serverID 1 now refuse such a start
  ([recovery](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/troubleshooting.md#a-database-without-its-configuration)); a bootstrap
  that was killed is cleaned up and retried. A database directory that holds files but
  no `data.mdb` is refused (the files are named) instead of used.
- A node waiting for its peers stays live while it bootstraps and seeds
  (`LDAP_BOOTSTRAP_HEALTH_SECONDS`, default 3600), refuses anonymous directory operations and
  `cn=config` writes, and has the usual connection limits. A non-ASCII root DN works with
  replication.
- **A new or rebuilt node is closed until its first copy is complete (#534).** While it was
  still receiving the data it served clients and peers, and peers could then delete good
  entries, also after a stop or a kill. It now accepts no client operation and replicates to
  nobody until a complete copy is proven, and needs every listed peer to answer before it
  opens. Before upgrading a multi-provider cluster, compare the DN list of every node
  ([guide](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/upgrading.md#a-nodes-first-copy-of-the-data-runs-closed-534)). Data loaded
  offline must be marked with `echo done > .first-sync`.

### Known issues

- Multi-provider clusters: restarting a node while others are written to can
  silently lose acknowledged entries
  ([#545](https://github.com/dasomel/ldapium/issues/545)) or bring deleted ones back
  ([#536](https://github.com/dasomel/ldapium/issues/536)), with equal `contextCSN` and no
  alert. Not fixed yet (#545 tested on 0.3.3, #536 on 0.3.3 inferred): see
  [Before you restart a replicated node](https://github.com/dasomel/ldapium/blob/v0.4.0/docs/troubleshooting.md#before-you-restart-a-replicated-node).
- Multi-provider clusters, found in stress tests and not fixed: a replication consumer that
  stops reading for longer than `LDAP_WRITE_TIMEOUT` (frozen or CPU-starved node) can stop
  receiving changes until it or the provider restarts
  ([#546](https://github.com/dasomel/ldapium/issues/546)); deleting an entry on one node while
  another node changes it can leave the nodes different for good
  ([#548](https://github.com/dasomel/ldapium/issues/548)).
- Multi-provider clusters with replication identity `admin` (the default) or `prepare`: an admin or
  replication password that contains a double quote (`"`) is written wrongly into the replication
  settings, so a node gets no copy or does not start. Use a password without `"`. Also in 0.3.3.

### Security

- A user can no longer write its own `authzTo` or `authzFrom`. Such a value also stopped a node with
  replication identity `prepare` or `dedicated` from starting. **Upgrade:** replace the ACL rule on
  every node (the same rule as for the POSIX attributes below) and check for stored values
  ([guide](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#stored-authzto--authzfrom-values)).
- `mail`, `gecos` and the other profile attributes stay self-writable by design: applications must not
  use them for authorization.
- `export-audit-log.sh` no longer loses records when the log or the accesslog holds bytes that are
  not UTF-8 (on macOS the run aborted part-way). Each such byte now appears as `\udc80`-`\udcff`;
  consumers must accept or replace lone surrogates.
- `detect-config-drift.sh` and `export-incident-evidence.sh` could leave a part of the replication
  password in their output when it contains a double quote, or all of it when it is not ASCII. Take
  new baselines and delete the old ones; check evidence from earlier versions before you share it.
- `detect-config-drift.sh`, the e2e LDAPS probe and `bench-replication.sh` no longer put the admin
  password on a command line; `detect-config-drift.sh` now runs `kubectl exec -i` without `sh -c`.
- The chart's backup CronJob creates its files owner-only. Restore pods run as the same uid (999)
  or root and keep working; a copy job of your own running as another uid does not. Files already on
  the volume keep their mode.
- The local Keycloak helper sends the bind DN password to `kcadm.sh` in a request body on stdin,
  not as a command-line argument.
- The local Keycloak helper gives `cn=keycloak-svc` a new random password on every `up` instead of
  a fixed one from this repository, and replaces that fixed password on an account it created
  earlier. A directory where `up` is not run again keeps it: delete the entry.
- `export-audit-log.sh` (and its conflict `objectId` lookup), `bench-replication.sh` and
  `scripts/dev/keycloak-local.sh` no longer pass an LDAP password with `-w` on a command line; it
  is sent over stdin. `export-audit-log.sh` now runs `kubectl exec -i`.
- A user can no longer write its own `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell`,
  `shadowMin`, `shadowMax`, `shadowWarning`, `shadowInactive`, `shadowExpire` or `shadowFlag`;
  POSIX clients take these as its OS identity and account lifetime. **Upgrade:** bootstrap only, so replace the ACL
  rule by hand on every node of an existing cluster
  ([guide](https://github.com/dasomel/ldapium/blob/v0.4.0/image/README.md#access-control-acl)). Self-service `chsh` over LDAP stops working.
- `scripts/backup.sh` and `scripts/export-incident-evidence.sh` now create their output with
  `umask 077` also when `--password-file` is used (or no password is needed). The files are
  readable by their owner only: run verification, shipping and restore as that user or root, and
  run `chmod -R go-rwx` once on output from earlier runs.
- The audit export parsers now refuse a base64 value containing anything outside the base64
  alphabet before decoding it (`scripts/lib/parse-auditlog.awk`, `parse-accesslog.awk`). Output for
  valid input is unchanged.
- `openldap_exporter` v2.9.32 (was v2.9.18), so the binary in the server image carries
  `golang.org/x/net` v0.64.0 (was v0.57.0) and `golang.org/x/crypto` v0.60.0 (was v0.56.0):
  the 2026-12-17 Trivy scan reported CVE-2026-97047, CVE-2026-97044, CVE-2026-78661 and
  CVE-2026-78669 (HIGH) in the old x/net, among other findings (#514). Reachability from
  the exporter was not established. The separate `golang.org/x/crypto` override in
  `image/Dockerfile` is gone.

### Fixed

- slapd could crash (exit 139) while stopping: the thread pool was closed before its
  threads had ended (#539). No data loss was found. It could also make a node's first copy
  fail, so that the node started over or stayed down. The image carries a second patch,
  `image/patches/openldap-2.6.16-its-pool-join.patch`, derived from upstream's ITS#8901
  change. Releases up to 0.3.3 are affected.
- Monitoring: new alert `LDAPiumReplicationPeerMissing` fires when a provider has writes of its own
  but a configured peer never received any (serverID 1-9). The lag and divergence alerts cannot
  see that case, because the exporter has no series for such a peer (#520).
- Monitoring: the metrics sidecar now verifies `ldaps://` peers against `tls.caFile`. With a
  private CA it could not connect to them, so replication metrics and alerts had no data (#521).
- Monitoring: new alert `LDAPiumReplicationPeerUnreachable` fires when a provider's exporter keeps
  failing to connect or bind for `replicationPeerUnreachableFor` (default 10m). In a network
  partition the exporter keeps the last replication delta, so the lag and divergence alerts stayed
  quiet (#523).
- Replication: a consumer whose provider vanished without closing the connection (for example
  its container network went first, as can happen in a rolling restart) received nothing for
  about two hours. Every `olcSyncrepl` now has `keepalive=10:3:5`, so it reconnects after about
  25 s. A frozen provider whose kernel still answers is not detected (#526), nor a
  consumer that was itself frozen for longer than `LDAP_WRITE_TIMEOUT` (#546).

### Changed

- UI backend: `github.com/coreos/go-oidc/v3` 3.22.0, `github.com/go-jose/go-jose/v4` 4.1.9,
  `github.com/labstack/echo/v4` 4.16.6 and `golang.org/x/oauth2` 0.38.0 (#508). All four were
  published more than seven days ago; `golang.org/x/{crypto,net,text}` releases from 2026-12-09
  wait for the cooling window in `docs/dependency-policy.md`.

### Images

- Debian `trixie-slim` base re-pinned to `8aa5a7b` in both images (#501, #503) and in the
  SSSD e2e client fixture (`tests/sssd-client/Dockerfile`, which Dependabot does not watch).
- UI frontend dependency group refreshed: lucide-react 1.80.0, react-router-dom 7.18.7,
  Vite 8.3.8, Playwright 1.65.1, oxlint 1.95.0 and others (#504).

### Tests and CI

- `scripts/verify-chart-schema.sh` validates every rendered profile against the Kubernetes
  1.37.4 schema as well as 1.32.0 (`KUBERNETES_VERSIONS` overrides the list). The kind e2e
  clusters already run Kubernetes 1.37.0, kind v0.33.0's default node image.
- GitHub Actions updated (#505).

## [0.3.3] — 2026-12-15

Security and maintenance release: the Go toolchain and `golang.org/x/net` fixes below for
five standard-library advisories reachable from the UI backend, plus new troubleshooting and
upgrading guides. No configuration change is required; upgrading from 0.3.2 is an image/chart
version bump. `appVersion` stays `2.6.16`.

### Security

- Go toolchain `golang:1.27.5` (was 1.27.4) for the UI backend and exporter image builders,
  and `go 1.26.12` in `ui/backend/go.mod`: five standard-library advisories that govulncheck
  reports as reachable from `ui/backend` — GO-2026-7037 and GO-2026-7039 (`mime/multipart`
  allocations and header pinning via `ReadForm`), GO-2026-7049 (HTTPS proxy HTTP/2 connection
  pooled under the target authority), GO-2026-7051 (IDNA CPU use) and GO-2026-7052
  (`ReverseProxy` trailer CPU use). Fixed in go1.26.12 / go1.27.5, both tagged 2026-12-08;
  adopted inside the cooling window per `docs/dependency-policy.md`. GO-2026-7052 is also
  reachable through the `golang.org/x/net/http2` module, so `golang.org/x/net` moves to v0.64.0
  (was v0.60.0; carries the same trailer and IDNA fixes), which raises `x/crypto` to v0.60.0,
  `x/sys` to v0.50.0 and `x/text` to v0.44.0.

### Tests and CI

- `govulncheck` gate: removed the GO-2026-6875 and GO-2026-6872 exclusions now that the Go
  vulnerability database records Echo 4.16.3 as the fix (already in use); the gate failed on them
  as stale entries.

### Documentation

- `docs/troubleshooting.md`: a symptom-first index of start-up refusals, TLS, replication,
  backup and restore, UI login and SSO, HTTP API errors, machine bearer auth, Helm and air-gap
  failures, each with the cause, the check and the fix, linking to the detailed docs.
- `docs/upgrading.md`: the image and chart upgrade procedure, preflight, rollback and per-release
  upgrade notes from 0.1.0 to 0.3.2.
- `docs/architecture.md`: sections on the UI backend API, machine bearer access and the scoped
  write path, the replication identity and divergence checks, the chart's replication wiring,
  and audit export and metrics, with Mermaid diagrams.

## [0.3.2] — 2026-11-13

Security and maintenance release: the Go toolchain fix below, OpenLDAP 2.6.16, and refreshed
base images and dependencies. No configuration change is required; upgrading from 0.3.1 is an
image/chart version bump. `appVersion` moves to `2.6.16`.

### Changed

- Dependabot: configure a seven-day cooldown for Go, npm, GitHub Actions and Docker
  version updates; security updates remain immediate. Document manual-update and
  Docker digest coverage limits in `docs/dependency-policy.md`.
- Server image: OpenLDAP 2.6.16 (was 2.6.15; #469). Upstream fixes include the slapo-accesslog
  per-operation info state (ITS#10597), ppolicy and memberof entry-leak fixes, GnuTLS client
  certificate verification (ITS#10616) and bundled LMDB 0.9.37. The syncrepl `retry_diff`
  patch (#432, #434) is still carried, renamed `openldap-2.6.16-its-retry-diff.patch`, because
  2.6.16's `syncrepl.c` is unchanged. Reported upstream as ITS#10664 (2026-11-10, tracked in
  #471 by the new weekly `upstream-its-watch` workflow). The accesslog abort on Password Modify (#398) is also
  still present, so `extended`/`all` stay refused.

### Security

- Go toolchain `golang:1.27.4` (was 1.27.3) for the UI backend and exporter image builders,
  and `go 1.26.11` in `ui/backend/go.mod`: GO-2026-6859 / CVE-2026-97054 (`net/http`
  MaxBytesReader header race can crash an HTTP/1 server), reported reachable by govulncheck,
  so adopted inside the cooling window per `docs/dependency-policy.md`.
- UI backend: `github.com/labstack/echo/v4` 4.16.3, which carries the upstream fix for
  CVE-2026-118651 and CVE-2026-118653 (labstack/echo#3197; neither path was used here, #460),
  and `github.com/go-jose/go-jose/v4` 4.1.8 (#446, #480). The govulncheck exclusions stay until
  the Go vulnerability database records the fixed version.

### Images

- Debian `trixie-slim` base re-pinned to `a72b443` in both images (#473, #474).
- UI frontend dependency group refreshed: React 19.3.1, Vite 8.3.5, the Radix UI packages,
  lucide-react 1.68.0 and others (#465).

### Tests and CI

- `upstream-its-watch`: weekly check of OpenLDAP ITS#10664, upstream `syncrepl.c` and new 2.6
  releases; it comments on #471 when something changes and relays new ITS comments (#472, #477).
- Fixed a flaky backup unit test that read the worker's pid file before it was written (#466).
- GitHub Actions updated (#481).

## [0.3.1] — 2026-11-09

Security and maintenance release: the Go toolchain and Echo fixes below, refreshed
Debian base images, and one opt-in UI feature (context path). No configuration change
is required; upgrading from 0.3.0 is an image/chart version bump.

### Added

- UI: serve under a context path with `UI_BASE_PATH` (chart `ui.basePath`), e.g.
  `https://host/ldapium/`, without an ingress rewrite. Cookies, SSO redirect URIs,
  OpenAPI `servers` and the chart probes follow the prefix; the SSO client's
  redirect URI must include it. Unset keeps today's root behaviour (#462, #463).

### Security

- Go toolchain `golang:1.27.3` (was 1.27.2) for the UI backend and exporter image
  builders, and `go 1.26.10` in `ui/backend/go.mod`: GO-2026-6809 (`crypto/x509`
  distrust of compromised intermediate certificates; #457).
- UI backend: `github.com/labstack/echo/v4` 4.16.1 (CVE-2026-118264, critical; #457). Not reachable in 0.3.0: ldapium does not use
  Echo's Proxy middleware.

### Images

- Debian `trixie-slim` base re-pinned to `f6b08b0` in both images (#452, #454).

### Tests and CI

- `govulncheck` gate (`scripts/govulncheck.sh`): excludes by ID only advisories with no
  upstream fix whose code path is unused, listed in `ui/backend/govulncheck-exclude.txt`
  (GO-2026-6875 / CVE-2026-118651 and GO-2026-6872 / CVE-2026-118653, Echo Proxy and
  RateLimiter middleware, neither used; #460, #461). A stale entry fails the gate.
- Flaky live checks fixed: the machine-write E-22 timeout and T025 drills waited for the
  held write to be dropped before releasing the proxy (#442, #451); the replication
  identity E12 chaos check now polls for converged user counts (#458).
- GitHub Actions updated (#448).

## [0.3.0] — 2026-10-18

Fixes a data-loss race in multi-provider replication and adds an opt-in detector for it.
No configuration change is required; upgrading from 0.2.1 is an image/chart version bump.
The server image's OpenLDAP is now upstream 2.6.15 plus one carried patch, so the
binaries are modified (NOTICE, `docs/legal.md`); `appVersion` stays `2.6.15`.

### Fixed

- Two providers writing the same entry within milliseconds could leave the earlier-CSN
  node with a deleted attribute or missing `entryCSN`/`modifyTimestamp`, and it did not
  heal (#432, #434). The image now carries an OpenLDAP 2.6.15 syncrepl `retry_diff` patch
  (`image/patches/`, also in the image at `/usr/share/doc/openldap/patches/`, label
  `io.ldapium.openldap.patches`; #440). Measured: Password Modify race 46/3000 diverged
  unpatched vs 0/3000 patched, plain replace 9/8400 vs 0/12600; full CI including
  `replication-chaos` and the upgrade E2E passed on the patched image.

### Added

- **Cross-provider divergence detector (#437).** `replication.check.divergence.enabled`
  (default `false`) makes the replication check CronJob compare recently changed entries
  across providers (window `windowMinutes`, default 45; re-read after `graceSeconds`,
  default 5; at most `maxCandidates`, default 500, paged). A real divergence fails the job,
  which fires `LDAPiumReplicationCheckFailed`. It stays useful as a safety net for images
  built without the patch. Runbook: `docs/ha-profile.md`.
- `scripts/test/test-replication-write-race-live.py`: an opt-in two-provider race harness
  (plain replace and Password Modify), not run in CI.

### Tests

- The two-provider unpartitioned M5 race in `machine write measurements` was recorded as
  a measurement while #432 was open (#435) and is a check again (`diverged == 0`) now that
  the image carries the fix (#440).

### Documentation

- Markdown docs brought up to date with 0.2.1, README feature and CI sections (#433);
  the replication write-race change package with the D434 decisions and the patch proof
  (`docs/changes/replication-write-race/`, #436, #439); AGENTS.md and `docs/ha-profile.md`
  describe the race and the fix.

## [0.2.1] — 2026-10-16

Maintenance release: dependency and base-image refreshes, one documentation
correction, and more live proof for the machine password operation. No behaviour or
configuration changes; upgrading from 0.2.0 is an image/chart version bump.

### Images

- Go toolchain in the image builds: `golang:1.27.2` (was 1.27.1) for the exporter
  builder in the server image (#424), and the UI backend builder re-pinned to a new
  `golang:1.27.2-alpine` digest (`f92b6ef`, #420).
- UI backend Go modules: `github.com/go-ldap/ldap/v3` 3.4.15,
  `github.com/prometheus/client_golang` 1.25.0 (#421).
- UI frontend dependencies (#422): the Radix UI primitives (`react-dialog` 1.2.0,
  `react-slot` 1.4.0, `react-tooltip` 1.3.0 and patch releases of the rest),
  `lucide-react` 1.55.0, `vite` 8.3.4, `@vitejs/plugin-react` 6.1.2, `oxlint` 1.87.0,
  `@playwright/test` 1.64.0, `@types/node` 26.6.5.

### Documentation

- **Machine `setPassword` second-set response corrected (#417).** The 0.2.0 notes and
  `docs/api.md` said an account whose password was already set answers 409. A completed
  set clears the pending marker, so a second request is refused 403 by the marker check;
  409 `conflict` only appears for a stuck entry (password present, marker left by a
  failed cleanup). The behaviour is unchanged and was measured through a real Keycloak
  token and the UI image.
- **Machine write v2 follow-ups closed (#417).** Acceptance wording AC-005/AC-010 now
  matches the measured behaviour; maintainer decisions D417-1 (no privileged-group
  `filter=` backstop in `write-lock.ldif`) and D417-2 (nested privileged-group lock
  risk stays accepted; list subgroups in `MACHINE_WRITE_PRIVILEGED_GROUPS`,
  `docs/machine-write-account.md` 4.3) are recorded in the change package.

### Release pipeline and CI

- The `machine write (real Keycloak)` release gate also runs `setPassword` end to end
  through a real Keycloak token, the production UI image configured by environment
  only, and a real slapd, with the plaintext/hash secret scans (#427).
- New non-release-critical job `machine write measurements (E-22, two-provider R-3)`
  repeats the check-to-write window and two-provider replication measurements on
  every change (#428, #430).
- GitHub Actions bumped (#423): `actions/upload-artifact` 7.0.2,
  `actions/download-artifact` 8.0.2, `actions/setup-node` 7.1.0,
  `github/codeql-action` 4.38.3, `step-security/harden-runner` 2.22.1,
  `ossf/scorecard-action` 2.5.0, `helm/kind-action` 1.15.1.

### Note on the dependency policy

The dependency updates (#420–#424) were merged before the seven-day cooling window in
`docs/dependency-policy.md` had elapsed, alongside the 0.2.0 release work.

## [0.2.0] — 2026-10-14

### Breaking / behaviour changes

- **Machine `deleteUser` / modrdn narrowed (Q16).** With the v2c LDAP rules installed,
  machine `deleteUser` and modrdn only reach entries created through `W_data`; other
  entries are refused.
- **ppolicy state attributes are read-only for self (#400).** `pwdReset`,
  `pwdStartTime`, `pwdEndTime` and `pwdAccountLockedTime` can no longer be written by
  the user on its own entry. The ACL is bootstrap-only: existing volumes keep their
  stored `olcAccess` until upgraded in place (see `image/README.md`, in-place upgrade).
- **The image refuses to start with `extended` or `all` in `LDAP_ACCESSLOG_OPS` (#398).**
  Use `writes reads bind`.

### Web UI

- Users and Groups lists page through the cursor API (`limit`/`cursor`/`q`, #253).
  Search is now server-side and matches only `uid`/`cn`/`mail`/`displayName` (users)
  and `cn`/`description` (groups); the old client-side search over `department`,
  `organization` and `organizationalUnit` is gone (accepted in `D215-7`). The list no
  longer shows a total count.

### Image

- The entrypoint now refuses to start when the accesslog overlay is enabled and
  `LDAP_ACCESSLOG_OPS` contains `extended` or `all` (#398, F-7, `D398-1`). OpenLDAP
  2.6.15's accesslog overlay aborts slapd (`accesslog.c:1623`, exit 133) on the first
  Password Modify, including the human `setPassword` path. Use `writes reads bind`;
  there is no override until upstream fixes it.

### API

- **Machine write v2c opened (#379, T-026): machine `setPassword`.** With
  `MACHINE_WRITE_ENABLED` and `MACHINE_WRITE_CRED_ENABLED` on and
  `directory.users.password.write` in a client's ceiling, a machine client sets the
  **initial** password of an account it created itself with `createUser`
  `credentialPending: true` (body exactly `{dn, password}`, `Idempotency-Key`
  required, no `If-Match`, response `{}`; any other target 403, an account whose
  password was already set 409). It runs as the separate `W_cred` identity behind
  the T-028 premise checks. OpenAPI marks it `machineBearer` /
  `x-machine-scope: directory.users.password.write`. A ceiling may now name the
  password scope; with `MACHINE_WRITE_CRED_ENABLED=false` it still starts and the
  request is 403 `scope_denied` without any `W_cred` bind (the emergency block;
  AC-011 (a) is revised to 403, Q19).
  Unlock stays human-only and is the only write scope still refused in a ceiling.
- **Contract narrowing with v2c on (Q16, accepted 2026-10-14):** a deployment that
  installs the v2c LDAP rules narrows machine `deleteUser` (and `W_data`'s direct
  LDAP modrdn; the machine API has no rename operation) to entries `W_data` created; deleting an administrator-made user (any class) or a
  container is refused by the directory (LDAP 50) and answered 403 `forbidden`.
  Groups (v2b `deleteGroup`) and deployments without v2c are unchanged.
- `W_cred` gets a no-lockout password policy (CHANGE.md Q17, decided 2026-10-14):
  guide `docs/machine-write-account.md` 8.1 attaches `wcred-policy.ldif`
  (`pwdLockout FALSE`, no `pwdMaxFailure`), so wrong binds can no longer lock
  `W_cred` and stop `setPassword`; the operator owns brute-force mitigation (long
  random password, network restriction, failed-bind alert). The premise checks
  enforce it (Q18 (b)): at start-up and every 60 s `W_cred`'s policy must exist,
  differ from the default and pending policies and state `pwdLockout: FALSE` with
  no `pwdMaxFailure`/`pwdMaxAge`/`pwdMustChange TRUE`, else start-up is refused /
  `setPassword` answers 503.
- Accepted risk (2026-10-14): with v2c on, a leaked write credential can rename an
  administrator-made user's `mail`/`uid` and give the old value to a new pending
  account; applications that resolve the login name from `mail`/`uid` are at risk
  (bind by `entryUUID` or alert on changes, or keep v2c off).
- Chart: `ui.machineAuth.write.cred.*` renders the `W_cred` identity, the
  configuration reader and the canaries (`MACHINE_WRITE_CRED_*`; passwords are
  Secret references only, every identity and Secret key distinct). It still
  refuses next to `audit.enabled=true` or an accesslog ops list holding
  `extended`/`all`. The chart still grants no write scope in `allowedClients`.
- Machine write v2c (#379, T-020) configuration and start-up validation only; **no
  operation is opened** (`directory.users.password.write` is still refused in a
  ceiling and the password routes stay 403 `scope_denied` with no bind). New
  `MACHINE_WRITE_CRED_ENABLED` (default `false`; when off no other
  `MACHINE_WRITE_CRED_*` is read). When on, start-up requires
  `MACHINE_WRITE_CRED_BIND_DN`/`_PASSWORD` (distinct from every other identity, in
  the protected set), a non-empty `MACHINE_WRITE_PRIVILEGED_GROUPS`,
  `MACHINE_WRITE_CRED_SUBTREES` inside the same client's `MACHINE_WRITE_SUBTREES`,
  and `MACHINE_WRITE_CRED_PENDING_POLICY_DN` (not the default policy); optional
  `MACHINE_WRITE_CRED_MIN_LENGTH` (12–1024, default 12) and
  `MACHINE_WRITE_CRED_POLICY_DNS`. The policy entries join the protected set, so a
  write ceiling holding one fails start-up. The chart is unchanged. See
  [machine-write-account.md](docs/machine-write-account.md) section 8.
- Machine write v2c (#379, T-021) LDAP fragments, opt-in and not yet used by the app: `W_cred`
  (`write-cred.ldif`, initial password on pending `W_data`-made accounts only, cleanup of the marker
  and pending policy values) and the `W_data` v2c rules (`write-data-cred.ldif`). Installing them
  requires `olcAddContentAcl TRUE` on the main database and narrows machine `deleteUser`/modrdn to
  entries `W_data` created, groups excepted (Q16). Guide `docs/machine-write-account.md` section 8; the read-only
  checker gains `--cred-dn`/`--pending-policy-dn`/`--privileged-group`/`--wcred-unpinned`; non-pinned
  providers get `write-cred-deny.ldif`. Image defaults unchanged.
- Machine write v2c (#379, T-023) password limits and audit, still **not opened**:
  new `MACHINE_WRITE_CRED_RATE_LIMIT_RPS` (global password budget, 1–10, default 1,
  read only with `MACHINE_WRITE_CRED_ENABLED=true`) and a per-target serialization
  (`entryUUID`, shared across clients); either refusal is `429 machine_rate_limited`
  with `Retry-After`. Audit lines gain `compartment=cred` (no password field).
- Machine write v2c (#379, T-025) per-compartment emergency-block drill for the password
  compartment, tests and docs only, `setPassword` still closed (T-026 opens it). New
  `scripts/test/test-machine-write-cred-drill.py` and a `live`-tagged Go test measure the
  `MACHINE_WRITE_CRED_ENABLED=false` redeploy, the `W_cred` rotation (old credential refused,
  `W_data`/`W_lock`/read unaffected on running replicas, restarts fail until the new Secret is
  rolled out), the `MACHINE_REQUEST_TIMEOUT` bound of an in-flight request (8.0 s at 10 s, 2.0 s
  at 4 s), the `W_cred` lockout at `pwdMaxFailure` and the Revision 8 manual cleanup of a stuck
  entry, run live. `docs/machine-auth-operations.md` gains "Password compartment emergency
  block". A flag-only redeploy answers 503, not the 403 of AC-011 (a); AC-011 is corrected. The
  `W_cred` lockout policy is an open maintainer decision (CHANGE.md Q17).
- Machine write v2c (#379, T-028) run-time premise checks and sweeps, still **not
  opened** (`setPassword` stays unreachable until T-026). With
  `MACHINE_WRITE_CRED_ENABLED=true` start-up now also requires
  `MACHINE_WRITE_CRED_ACL_READER_DN`/`_PASSWORD` (a `cn=config` reader, distinct from
  every other identity, in the protected set) and `MACHINE_WRITE_CRED_CANARIES` (one
  set of three locked canary entries inside every `MACHINE_WRITE_CRED_SUBTREES` DN), and
  reads `MACHINE_WRITE_CRED_PENDING_TTL` (default `24h`, 1h–720h). The UI then checks,
  at start-up (failure: non-zero exit), before every password write (failure: that
  request 503, no write) and every 60 s (failure: password operations 503 until a
  passing cycle): the main database `olcAccess` against the guide's layout as text,
  `olcAddContentAcl TRUE`, the default and pending policy values against the floor
  (the image's default `pwdMinLength` 8 is below the floor 12: **v2c deployments need
  `LDAP_PASSWORD_MIN_LENGTH>=12`**, an intended operating cost), no `cn=accesslog` child
  readable by `M`, and the canary probes. The 60 s cycle also runs the stuck / TTL /
  orphan / foreign sweeps of the pending policy (W_cred cleans the first three, with a
  re-read retry; a cleanup that still fails closes the password operations and alerts;
  after a failed check the sweep only counts). Start-up sweeps read-only and refuses to
  start on a stuck entry; a cycle older than two periods closes the password operations.
  `MACHINE_WRITE_CRED_POLICY_DNS` has no effect yet (the pre-read admits only the pending
  policy). Only result codes and counts are logged. New
  fixtures `config-reader.ldif`, `config-reader-main.ldif` and guide sections 8.8–8.9
  ([docs/machine-write-account.md](docs/machine-write-account.md)). Chart:
  `ui.machineAuth.write.cred.enabled` (default `false`) exists only to refuse: next to
  `audit.enabled=true` (D379-14), next to an `audit.accessLog.ops` holding `extended`
  or `all` (F-7), and on its own until T-026.
- Machine write v2c (#379, T-024) live proof of the password step, tests only, still
  **not opened**: `scripts/test/test-machine-write-cred-secret-live.py` runs the real
  pipeline (a `live`-tagged test server that adds `setPassword` to its own table) against
  slapd and scans responses, headers, the UI log and audit, the slapd log and
  `cn=accesslog` (rootdn and `M`) for the one-time sentinels and for hash patterns: 0
  in the configuration the chart and T-028 accept; with `audit.enabled` the auditlog
  carries hashes, which the chart refuses. The T-028 check-5 pre-hashed probe is now
  one fixed public constant (`{SSHA}` of `zz`, salt `ldapium!`; it was a random throwaway
  value): its refused Modify still leaves that value in `cn=accesslog` at start-up and
  every 60 s when `writes` is logged, and the scan allowlists exactly it (EVIDENCE.md
  §2k, T024-F1).
- Machine write scope (#285) maintainer decisions, 2026-10-13, docs and one regression
  test only: the closed request-body guard is the sole defence against an objectClass
  value ADD on Modify (#386, option A; the `val.regex` allowlist B is not adopted) and
  against `userPassword` on a `W_data` Add (#390, option (a): slapd checks only
  entry/children on Add). Nested privileged members being lockable, the chart staying
  read-only for write scopes, and over-refusal of non-ASCII `memberOf` are recorded as
  accepted/by-design (#394 items 2, 5, 6). `TestMachineWriteClosedFieldSet` now covers
  `userPassword` spelling variants on every machine write operation. See
  [CHANGE.md](docs/changes/machine-write-scope/CHANGE.md) D17a/D17b/D18.

- Machine write v2b hardening (#394, items 1, 3, 4). **ACL (operators, re-apply on
  every node; roll back the old fragments first, guide section 7):** `write-lock.ldif`
  grants `W_lock` only `add` on `pwdAccountLockedTime`, so a `W_lock` credential can
  set a lock but never delete or replace it (unlock stays human-only at the ACL
  level too); `write-data.ldif` moves `description` into its own rule with
  `filter=(objectClass=groupOfNames)`, so `W_data` cannot write a user's description
  (the fragment now has 9 rules). Machine `lockUser` adds the marker instead of
  replacing it: re-locking is idempotent (204), an account the password policy
  locked with a timestamp answers 409 and keeps that lock. `MACHINE_WRITE_GROUP_SEED_DN`
  must be a direct child of the container that holds `MACHINE_WRITE_DATA_BIND_DN`,
  or start-up fails. `scripts/check-machine-write-acl.sh` reports the old fragments
  as a mismatch.
- Optional LDAP machine-token revocation (#286), **default off**: validated tokens
  are checked against a background snapshot before request budgets or directory
  access. A revoked JTI or client cutoff returns `401 token_invalid`; missing,
  invalid or expired snapshots return `503 unavailable` with `Retry-After` only
  after token verification. The revocation subtree is protected from HTTP reads
  and administrator writes. Initialize the sentinel and schedule the operator
  heartbeat before enabling `MACHINE_REVOCATION_ENABLED` or the chart's
  `ui.machineAuth.revocation.enabled`; keep each replica on a stable LDAP node.
  The healthy propagation bound is `REFRESH + 2×5 s + replication delay`, subject
  to the clock and replication assumptions. A partition eventually refuses
  requests after sentinel freshness and snapshot grace expire. Disabling the
  feature removes these revocations; use the allowlist rollout backstop when
  rolling back. See [operations](docs/machine-auth-operations.md) and the
  [change package](docs/changes/machine-token-revocation/CHANGE.md) for limits,
  migration, evidence and known follow-ups. Live drills (cutoff boundary,
  heartbeat stop, heartbeat-only aging) run in `machine-keycloak-e2e.yml`.
- Optional machine-principal writes (#285, #372, #378), **default off**
  (`MACHINE_WRITE_ENABLED`, a switch separate from `MACHINE_AUTH_ENABLED`). Five
  single-entry operations open to a verified Keycloak client: `createUser`
  (without a password), `patchUser`, `deleteUser` (leaf users only),
  `addGroupMember`, `removeGroupMember`. Each client has a write-subtree ceiling
  (strict descendants only), a group allow-list and a separate write budget;
  `Idempotency-Key` is required (428 `idempotency_key_required`) and all but
  `createUser` need exactly one strong `entryCSN` `If-Match` (428
  `if_match_required`). Writes bind per request as a dedicated LDAP identity
  (`MACHINE_WRITE_DATA_BIND_DN`) behind the ACL in
  [machine-write-account.md](docs/machine-write-account.md); the switch refuses to
  start without idempotency, a single replica and the write identity.
  Emergency block and measured limits: [operations](docs/machine-auth-operations.md).
  Design and evidence: [change package](docs/changes/machine-write-scope/CHANGE.md).
  The idempotency store is in memory, so a restart turns a replay into a
  re-execution (`If-Match` and entry uniqueness remain the second line).
- A machine write whose target no longer exists now returns the cookie path's `404
  not_found` instead of a retryable `503 unavailable` (#385). Only a genuine LDAP
  noSuchObject for the target maps to 404; directory failures stay 503 and a missing
  target outside the client's subtree is still the guard's 403. The audit line carries
  the new `outcome=target_not_found` (`reason=request_rejected`) rather than
  `reason=upstream_error`.
- Chart: new optional `ui.machineAuth.write.groupSeedDN` renders `MACHINE_WRITE_GROUP_SEED_DN`
  (empty by default; the default render is byte-identical). The chart's `allowedClients`
  schema still lists only the read scopes, so write scopes cannot be granted through the chart yet.
- Machine group and lock writes (#379, v2b, accepted 2026-10-12), **default off**:
  with `MACHINE_WRITE_ENABLED=true` (separate switch, default off; off, all of them
  stay 403 `scope_denied` with no bind, byte-identical to before) four more
  operations open, each needing its scope in the client ceiling: `createGroup`
  (`directory.groups.create`; the new group's only initial `member` is the fixed
  placeholder `MACHINE_WRITE_GROUP_SEED_DN`, never the write identity, and it is not
  writable by any machine client until the operator lists its DN in
  `MACHINE_WRITE_GROUPS`), `patchGroup` (`directory.groups.update`, `description`
  only; `cn` is 400), `deleteGroup` (`directory.groups.delete`, allow-listed groups
  only, never a privileged group) and `lockUser` (`directory.users.lock`, separate
  `W_lock` identity, refuses members of `MACHINE_WRITE_PRIVILEGED_GROUPS`; nested
  group membership is an accepted residual risk, see the change package). **Unlock
  stays human-only**: `unlockUser`/`directory.users.unlock` are not opened and a
  machine `POST /api/users/unlock` is 403 with no bind (D379-7). `updateUser`,
  `updateGroup` (PUT) and every password operation stay closed. OpenAPI gains the
  additive `machineBearer`/`x-machine-scope` on the four operations. The T-015 live
  drill (`scripts/test/test-machine-write-v2b-live.py`, real Keycloak and slapd) runs
  in the machine-write E2E workflow. The groundwork notes below describe the
  steps that led here. New optional `MACHINE_WRITE_GROUP_SEED_DN` (read only
  with `MACHINE_WRITE_ENABLED`; canonical DN inside the base, distinct from every
  protected identity, added to the protected set) is the placeholder first member a
  machine-created group will get instead of the `W_data` DN. The group pipeline rows
  (`createGroup`, `patchGroup` description only, `deleteGroup`) exist as catalog data
  and are exercised in tests only. **ACL (operators):** the `W_data` fragment
  (`scripts/test/fixtures/machine-acl/write-data.ldif`, rule `{5}`) now lists
  `description`; re-apply it where `W_data` is installed. Because the ACL cannot tell
  groups from users, `W_data` can then write `description` on user entries too (the
  machine `patchUser` body still excludes it). See
  [change package](docs/changes/machine-write-scope-v2/CHANGE.md).
- Groundwork for machine user locking (#379, v2b), opened by the entry above: the
  `lockUser` pipeline row (`W_lock`, closed body `{dn}`, strong `If-Match`,
  `inetOrgPerson`) was catalog data first. A lock
  refuses a target that is a direct member of a `MACHINE_WRITE_PRIVILEGED_GROUPS`
  group (an `M` read of `memberOf`, before the `W_lock` bind), and a lock ceiling
  with `MACHINE_WRITE_LOCK_ENABLED` off fails startup. Unlocking stays human-only:
  `unlockUser` and `directory.users.unlock` remain unopened (D379-7), so a machine
  token still gets 403 `scope_denied` with no bind on `POST /api/users/unlock`. The
  cookie lock/unlock path is unchanged.
- **Compatibility change (`UI_TRUSTED_PROXIES`):** with an explicit CIDR list, only
  the listed ranges are now trusted for `X-Forwarded-For`. Echo's implicit trust of
  loopback, link-local and private networks used to stay on next to the list, so a
  private peer outside the list could forge `X-Forwarded-For` and take a fresh
  login-limiter/machine-limiter budget per request. The extractor is used by the login
  limiter and the machine limiter only (the machine audit line carries no IP). If you set a CIDR list and relied on the implicit
  private-network trust, list every proxy CIDR explicitly (`private` and `none`
  are unchanged). Related to #214.
- Machine bearer limits: the per-IP reservation now outlives the longest possible
  request (authentication deadline 10 s + `MACHINE_REQUEST_TIMEOUT` + 1 s) and the
  authentication phase has an explicit 10 s deadline that fails closed with `503`
  (change package decision D31).
- The login limiter's per-source state is now bounded (#270): hard cap
  `UI_LOGIN_LIMITER_MAX_ENTRIES` (default 10000), IPv6 clients grouped per /64, an
  amortized expiry sweep, and graded eviction (expired
  first, then the non-blocked source with the fewest stored failures — counts as of
  each source's last update, not time-decayed — oldest on ties; a blocked source is
  never evicted; new sources get the blocked-source `429` only
  when all slots are blocked, which costs cap x limit failed binds). Thresholds,
  window, `Retry-After` and response bodies are unchanged for normal traffic.
- Machine bearer authentication, unit 1 of the staged rollout (#214, change package
  `machine-principal-auth`, **default off**): config parsing and startup validation of
  the `MACHINE_*` environment, a Keycloak service-account token verifier, the JWKS key
  source (refresh budget, single flight, bounded stale use, discovery retry), the pure
  `selectAuth` precedence rules, and the static operation-to-scope allowlist with a
  deny-by-default guard. Additive only: with `MACHINE_AUTH_ENABLED` unset no request,
  response or route changes. OpenAPI gains `securitySchemes.machineBearer` plus
  `security`/`x-machine-scope` on exactly the eight allowed GET operations, and three
  new stable error codes `token_invalid`, `token_expired`, `scope_denied`.
  **Enabling it did not expose any data in unit 1:** an authorized machine request
  ended in a fixed `503` until unit 2 below.
- Machine bearer authentication, unit 2 (#214, **default off**): the machine
  execution identity and its boundaries. An authorized machine request now runs as
  the one dedicated LDAP account `MACHINE_LDAP_BIND_DN`, bound per request and closed
  when the request ends (also on panic, client abort and timeout); the global LDAP
  slot (`MACHINE_MAX_CONCURRENCY`) is taken, non-blocking, before the bind, one
  `MACHINE_REQUEST_TIMEOUT` deadline bounds dial, bind and every search, and a bind
  failure is a `503` with no fallback to another identity. Machine-only boundaries:
  `getEntry`/`listTree` refuse any DN outside `LDAP_BASE_DN` (so cn=accesslog,
  cn=config and cn=Monitor) with `403 scope_denied` before any LDAP connection is
  opened, `listTree` refuses a listing of more than 1000 children with `422
  size_limit_exceeded`, and `getMonitor` reads the accesslog only with the `audit.read`
  scope. List cursors of a machine principal are bound to issuer plus client id (a
  refreshed token keeps paging; cross-client and human/machine replay is `400
  cursor_invalid`). Every request that carries an `Authorization` header while the
  feature is on is exactly one `event=machine_access` log line (see
  `docs/audit-event-schema.md`). The Go interface `Client.MonitorStats` gained an
  `includeAccessLog` parameter (human sessions pass `true`; unchanged behaviour).
  With `MACHINE_AUTH_ENABLED` unset nothing changes. Still later units: the
  operator ACL guide, the rate/concurrency limiters, Helm values and the Keycloak e2e.
- Machine bearer authentication, unit 3 (#214, documentation and proof only, **default
  off**): the operator guide `docs/machine-ldap-account.md` for the dedicated read-only
  LDAP account (strong password, the final `olcAccess` LDIF with the machine rules at
  `{0}`-`{2}` ahead of every existing allow, apply/verify/rotate/rollback commands, the
  derived secret-attribute list, per-node and replication caveats), and the live proof
  `scripts/test/test-machine-acl-readonly-live.py` run in `api-credentials-e2e`: three
  freshly initialised slapd containers (anonymous read base unset, set, operator leading
  allow), `olcAccess` read back in order, the account reads inside its subtree only, never
  sees secrets, cannot write or change its own password, other identities are unchanged,
  and the documented rollback restores the original `olcAccess` byte for byte; three
  deliberately broken variants (including each secret attribute dropped from the deny on its
  own, every one of them seeded with a recognizable value) must fail their expected checks. The committed LDIF's rule `{0}` now also covers
  `pwdHistory`, `pKCS8PrivateKey`, `userPKCS12`, `oathSecret`, `oathEncKey` and
  `oathTokenPIN`. No image, chart or backend change. Known and documented: ACLs are per
  node, the default policy locks the account after 5 bad binds, and the machine rules
  combine with `LDAP_REPLICATION_IDENTITY=prepare` only in the defined order (identity
  rule `{0}`, machine rules `{1}`-`{3}`; D30 / T-034, #277).
- Machine bearer authentication, unit 4 (#214, **default off**): the limits and the
  Helm values. Order per request: `Authorization` grammar, then a per-source **IP
  failure throttle before any signature or JWKS work** (10 failures per sliding 60 s,
  inclusive boundary; in-flight requests hold reservations that are released exactly
  once on every exit path and expire after `MACHINE_REQUEST_TIMEOUT`; `429
  machine_rate_limited` with an exact `Retry-After`), a global authentication
  concurrency cap (`503` + `Retry-After: 1`), verification, then a token bucket and
  concurrency cap per **verified** client (unverified claims never create or drain
  state), then the global LDAP slot. State is bounded: the IP table reuses the bounded
  login-limiter table (`MACHINE_IP_LIMITER_MAX`), per-client state is capped by the
  allowlist. New stable error code `machine_rate_limited` (429, retryable); the audit
  line uses `reason=rate`. Helm gains `ui.machineAuth.*` (off by default; the
  rendered chart is byte-identical when disabled). Limits are per replica.
- Machine bearer authentication, unit 5b (#214, documentation only, **default off**;
  release notes for the feature as a whole). **What it is:** an opt-in way for a
  Keycloak service client (`client_credentials` access token) to call eight read-only
  `GET` operations (`listUsers`, `listGroups`, `listTree`, `getEntry`,
  `listPasswordPolicies`, `getMonitor`, and the opt-in `listAuditActions`,
  `getServerSettings`) as one dedicated read-only LDAP account. Writes, passwords,
  backups, application profiles, `entry/move` and `getMe` are never available to a
  machine. **Compatibility:** with `MACHINE_AUTH_ENABLED` unset (the default, Helm
  `ui.machineAuth.enabled=false`) nothing changes: no `MACHINE_*` variable is read, the
  chart renders byte-identical manifests, and `Authorization` is ignored. Existing
  paths, cookies, sessions and the existing OpenAPI operations are unchanged; the
  OpenAPI additions (`securitySchemes.machineBearer`, `x-machine-scope`) and the four
  new stable error codes (`token_invalid`, `token_expired`, `scope_denied`,
  `machine_rate_limited`) are additive. **Turning it on needs:** the Keycloak client
  settings in `docs/machine-keycloak-client.md` (audience mapper, lightweight access
  token off), the LDAP account and ACL on every LDAP node
  (`docs/machine-ldap-account.md`), and `UI_TRUSTED_PROXIES` set to CIDRs or `none`.
  **Rollback:** `MACHINE_AUTH_ENABLED=false` (or `ui.machineAuth.enabled=false`) and
  replace every replica; there is no persisted state. **Emergency revocation:** remove
  the client from `MACHINE_ALLOWED_CLIENTS` or disable the feature, replace **all**
  replicas and confirm no old pod remains, then disable the Keycloak client.
  Disabling the Keycloak client alone does **not** revoke tokens already issued; they
  stay valid until they expire (at most `MACHINE_TOKEN_MAX_TTL` plus the clock skew).
  Procedure: `docs/machine-auth-operations.md`. **Known limits:** requests the Go HTTP
  server rejects before any handler (431, malformed request line, header timeout,
  TLS/HTTP/2 pre-handler errors) are not audited and leave no log without an ingress
  access log (D25); limits are per replica; the machine ACL combines with
  `LDAP_REPLICATION_IDENTITY=prepare` in the defined order (D30, T-034, #277). **Verification:** the live end-to-end runs against a real Keycloak (both UI modes), the Keycloak client settings checks, the JWKS rotation and flood checks and the emergency revocation drill run in `machine-keycloak-e2e.yml` and gate releases (see the unit 5a note below). **Not verified:** installing the chart with machine auth on a cluster, a real ingress in front of `X-Forwarded-For`, and the ACL on more than one LDAP node (#284).
- Self-service change password with a current password the directory does not
  accept is now `400` with the new stable code `current_password_rejected` and a
  fixed text (#264, `D264-1`..`D264-3`); it used to be `500 internal`. The cause
  is ambiguous by design (slapd answers LDAP result 53 both when the current
  password does not verify and when current-password verification is not
  enabled), so the text does not say the password is wrong. It is 400 like the other
  input and policy rejections, not 401/403. Only the slapd diagnostic
  `unwilling to verify old password` on a request that carries `oldPassword` maps
  to it; result 53 for any other reason (for example `operation restricted` on a
  read-only database), result 53 without `oldPassword` and every other
  unclassified error stay a redacted `500 internal`. If a future slapd rewords
  that diagnostic, this case degrades to 500, never to a wrong 400. The web UI
  shows its translated "ambiguous current password" message for this code.
  Rollback: revert the commit; clients that only read `error` keep working
  either way and older clients just see the text.
- Optional `Idempotency-Key` on the core user/group writes, entry move and backup
  start (change package `api-conditional-writes`, part B, #216). A retry of the
  same request replays the first result (`Idempotent-Replayed: true`) and writes
  nothing again; a different request under the same key is 422
  `idempotency_key_reused`, one in flight is 409 `idempotency_key_conflict`, an
  unknown result is 409 `idempotency_outcome_unknown`. New codes
  `idempotency_key_conflict`, `idempotency_key_reused`,
  `idempotency_outcome_unknown`, `idempotency_capacity` and
  `idempotency_unsupported`. Off by default (`UI_IDEMPOTENCY_ENABLED`, chart
  `ui.idempotency.enabled`); records are in memory and lost on restart, so the
  chart enables it for a single replica only. Backup start keys are stored in the
  durable job record (fingerprint and `key_id` only) and survive restarts; they
  need `UI_IDEMPOTENCY_KEY_FILE`, which the chart sets when backups are enabled.
  `GET /api/server-settings` gains `idempotencyEnabled`.
- Every `/api` error is now one JSON envelope
  `{"error", "message", "code", "requestId", "retryable"}` (change package
  `docs/changes/api-error-envelope`, #218). `error` keeps its text and
  `message` is an identical, deprecated alias, so existing clients keep
  working; new keys are `code` (a closed, append-only set — see
  `docs/api.md`), `requestId` (= `X-Request-Id`) and `retryable`. Bodies that
  used to be `{"message"}` only (sessions, validation, profiles, backups,
  Keycloak, login 429) and router 404/405 now carry all five keys; 5xx
  responses carry a fixed per-code text instead of a handler-chosen one (for
  example `could not save application profile` is now `internal error`; the
  cause is in the server log under the same `requestId`). 429 and retryable
  503 responses carry `Retry-After`. OpenAPI now has one `Error` schema and
  shared error responses.
- 4xx messages no longer carry text derived from LDAP diagnostics, which can
  include DNs. They are replaced by the code's fixed text (for example
  `invalid input`) and the original is logged. Known password-policy texts
  from `ppolicy`/`ppm` still reach the change-password screen; ppm's
  `Password for dn="…"` prefix is dropped, so that screen now reads
  `Password does not pass required number of strength checks (1 of 3)`.
- Rollback: additive for clients that read `error` or `message`; revert the
  commits to restore the old bodies. No configuration, chart or image change.

- User and group writes can now be conditional (opt-in, issue #216 part A).
  List items carry `etag` and `GET /api/entry` an `ETag` header (the entry's
  `entryCSN`); `If-Match` on `PUT`/`PATCH`/`DELETE`, lock/unlock, group member
  add/remove and entry move is enforced by slapd inside the write (RFC 4528
  assertion control), a stale tag is 412 `revision_conflict` with nothing
  written. Requests without the header behave as before. New
  `PATCH /api/users` and `PATCH /api/groups` (JSON Merge Patch) keep fields
  they do not mention; `PUT` is unchanged and still erases omitted optional
  fields. A user creation whose password step fails now removes the entry
  again when it provably is the request's own (the error says the user was
  not created) and otherwise answers 500 `partial_failure` (the one envelope
  that also carries `state` and `dn`) with the entry to check. The
  `ETag` also changes on directory bookkeeping writes (password-policy
  failure records), which can cause a harmless 412 and a re-read, and the
  condition is node-local on multi-provider replication. The ETag only
  reflects attributes written directly to the entry: `memberOf` and refint's
  removal of a deleted member from a group do not change it. Before setting
  the password the new entry is verified as created by this request and
  untouched; otherwise the password is not set and nothing is deleted
  (`state: identity_changed`), and a compensating delete whose outcome is
  not observed is `state: unknown`. Idempotency keys
  are not part of this change (see the Idempotency-Key entry above).

- **Breaking for some non-browser clients:** every state-changing `/api`
  request (`POST`/`PUT`/`PATCH`/`DELETE`, including login and logout) that
  carries an `Origin` header is now refused with 403 `origin_mismatch` before
  any handler runs unless that `Origin` is the server's own origin (change
  package `api-error-envelope`, D218-16, #218). An empty, `null` or repeated
  `Origin` is refused too. Requests without an `Origin` header (curl, scripts,
  services) are unaffected, as are `GET`/`HEAD`/`OPTIONS`. Clients whose HTTP
  library adds an `Origin` header on its own must stop sending it. Behind a
  reverse proxy the server compares against its own scheme (from
  `X-Forwarded-Proto` and friends) and the request `Host`; a proxy that
  rewrites `Host` makes ordinary browser writes 403, one that keeps `Host` and
  forwards the scheme is fine. There is no switch to turn the gate off;
  rollback is reverting the change.
- Opt-in `/metrics` listener (#218): set `METRICS_ADDR` (`host:port`, chart
  `ui.metrics.enabled`) to serve the `ldapium_ui_*` process metrics (request
  rate and latency, API errors per `code`, login failures, directory calls,
  active sessions) on a second port. Unset by default: no listener and no
  collection. The port must differ from the public one, has no authentication
  and answers only `GET /metrics`. On the public port `GET /metrics` is now a
  404 error envelope; the single-page-app fallback used to answer it with
  `index.html`. Adds the Go dependency `github.com/prometheus/client_golang`.
  Remove `METRICS_ADDR` to turn it off again.
- Opt-in CORS for reads (#218): `CORS_ALLOWED_ORIGINS` (comma-separated exact
  `scheme://host[:port]`, chart `ui.cors.allowedOrigins`) lets the listed
  origins read `GET`/`HEAD` responses with credentials and answers their
  preflight for `GET, HEAD, OPTIONS` only. Off by default, in which case no
  `Access-Control-*` header is sent; when on, `Vary: Origin` is on every
  response. It never opens a write path: the Origin gate above ignores the
  list, and the session cookie stays `SameSite=Lax`. The OpenAPI description
  and `llms.txt` no longer claim unconditionally that there are no CORS
  headers.
- Compatibility of the error envelope's `message`: it stays a copy of `error`
  for the whole of `/api/v1`. Removing it needs a separate change package and
  at least one release after the UI stopped reading it (D218-4); new clients
  should read `error`.
- Cursor pagination for `GET /api/users` and `GET /api/groups` (change package
  `api-cursor-pagination`, #215). Sending any of `limit` (1-200, default 50),
  `cursor`, `q` or `sort` selects cursor mode, which walks a directory past the
  5000-entry cap in a fixed order; the response gains `hasMore` and
  `nextCursor` (continue while `hasMore` is true, a page can be short or empty
  while it is). Without those parameters the response is byte-for-byte what it
  was. Cursors are opaque, bound to the login session, the resource and `q`,
  and a re-login invalidates them. New codes: 400 `cursor_invalid`, 422
  `size_limit_exceeded` and `scan_limit_exceeded`, 503 `scan_timeout`
  (retryable, with `Retry-After`). Each page costs a scan of the candidates
  (100000 per request, 30 s deadline); a non-root identity needs read access
  to `entryUUID` on every listed entry. Items carry the same `etag` as in the
  legacy list. See `docs/api.md`. Rollback: additive, revert the commits; no
  stored state. The web UI keeps its client-side paging.
- Backup jobs (change package `backup-job-ids`, #217). `POST
  /api/v1/backups/jobs/{kind}` now answers 202 with `job_id` and a `Location`
  header (the body still has `kind` and `status`). New endpoints:
  `GET /api/v1/backups/jobs`, `GET /api/v1/backups/jobs/{id}` and
  `POST /api/v1/backups/jobs/{id}/cancel`. Compatibility changes:
  `states[kind].status` can now be `cancelled`, so clients that treat it as a
  closed set need updating (job records add `abandoned`, for a run whose
  result could not be established after a restart); the 409 `backup_busy`
  body gains `active_job_id` and `active_kind`; a failure to record a start or
  cancel request is now 503 `persistence_unavailable` (nothing started, no
  signal sent) where it used to be a 422 that also covered other failures,
  which stay 422 `validation_failed`; the `backup_started` log line carries
  `actor_fp` (a one-way fingerprint) instead of `actor` (the DN). New
  `BACKUP_JOB_TIMEOUT_DATA`/`BACKUP_JOB_TIMEOUT_LOGS` (1m-24h, default 2h, chart
  `ui.backups.jobTimeout`) bound a run; cancel and deadline send SIGTERM to the
  worker's process group and SIGKILL after 10 s. Job records are kept in
  `backup-jobs.json` next to the policy file (200 records or 90 days) and the
  worker leaves `<root>/.results/<job_id>.json` (0600) per run. The worker
  ships in the UI image, so the image must be rebuilt and deployed for these to
  work. Rollback: an older version never reads `backup-jobs.json` or
  `.results/`, so both can stay or be deleted; the older version simply shows
  no job history.

### Images

- **Security:** a user can no longer choose its own password policy (#399, F-9). The
  catch-all `to * by self write` covered `pwdPolicySubentry`, so any bound user could
  point its own entry at any `pwdPolicy` subentry (e.g. one without lockout, quality
  check or history). A new rule before the catch-all gives the entry itself only
  `read` on `pwdPolicySubentry` and passes every other identity through unchanged
  (`by * break`); the admin still assigns policies. The catch-all moves from `{2}` to
  `{3}` (`{4}` to `{5}` with `LDAP_ANONYMOUS_READ_BASE`). **Upgrade:** the ACL is
  written at bootstrap only, so existing volumes keep the old behaviour until the rule
  is added by hand (one `ldapmodify`, see image/README.md "Access control"). Other
  ppolicy attributes a user can still write on itself, measured and left as they are:
  `pwdReset`, `pwdStartTime`, `pwdEndTime` (replace and delete) and
  `pwdAccountLockedTime` (add, i.e. locking itself out).
- **Security / behaviour change:** a user can no longer write its own ppolicy state
  (#400, D400-1). The #399 rule's `attrs=` list now also covers `pwdReset`,
  `pwdStartTime`, `pwdEndTime` and `pwdAccountLockedTime`, so the entry itself gets
  `read` only: it can no longer clear its own forced reset, extend its own validity
  window or lock itself. No new rule, so the rule count and every `{n}` position stay
  as they were. The ppolicy overlay's own lock/unlock/reset writes and the admin are
  unaffected (live-verified, including lock/unlock replicating to a second node).
  **Users who relied on self-writing these attributes now get Insufficient access
  (50); there is no escape hatch, an operator who wants self-managed validity windows
  must use an admin identity.** `pwdChangedTime`, `pwdFailureTime`, `pwdGraceUseTime`,
  `pwdLastSuccess` and `pwdHistory` were already refused by the schema
  (NO-USER-MODIFICATION, 19). **Upgrade:** bootstrap only, as for #399; existing
  volumes keep the old behaviour until the rule is replaced by hand (image/README.md
  "Access control").
- A kept config volume with a lost data volume now refuses to start in every mode
  with a message naming the missing database directory and the recovery (delete BOTH
  the data and the config claims; the node refills from its peers). `dedicated` no
  longer reports it as an unreadable stored `olcSyncrepl` (#387). Behaviour is
  otherwise unchanged: exit non-zero, nothing created.
- `LDAP_REPLICATION_IDENTITY` (`admin` default / `prepare` / `dedicated`), unit 1
  of the staged replication-identity change (#229, `docs/changes/replication-identity`,
  T-010). Only `admin` is effective and it changes nothing (`cn=config` and
  `olcSyncrepl` byte-identical). Any other value is validated and then (until
  unit 2 below made `prepare` effective) the
  container refuses to start ("not implemented in this image yet"): an invalid
  value, a non-admin mode without `LDAP_REPLICATION_ENABLED`, `LDAP_ADMIN_DN`
  equal to `cn=replicator,<root>`, `prepare` with an explicit replication
  password, and `dedicated` with a missing or weak replication password (non-printable-ASCII
  or non-ASCII characters, length below 32, fewer than 10 distinct characters, or equal to the admin password;
  a hygiene check, not proof of randomness) are refused with fixed messages.
  Do not set it to anything but `admin` until later units ship.
- `LDAP_REPLICATION_IDENTITY=prepare`, unit 2 of the same change (#229, T-011):
  installs the replication identity's read-only ACL as the FIRST `olcAccess` rule
  (`{0}to * by dn.exact="cn=replicator,<root>" ssf=128 read by dn.exact=... none
  by * break`; slapd renumbers the other rules, so everyone else's rights are
  unchanged) and an `olcLimits` rule (`size=unlimited time=unlimited`) with one
  offline `slapmodify -n 0`, verified by reading `cn=config` back; a second start
  is a no-op. It never creates the identity entry and replication still binds as
  the admin DN. It starts only when the node holds no entry at the reserved DN or
  the rule is already stored, and it refuses (fixed messages, volume untouched):
  an existing entry without the rule, stored `olcAuthzRegexp`/`olcAuthIDRewrite`,
  `olcAuthzPolicy` other than `none`, `olcTLSVerifyClient` other than `never`
  (so `prepare` and `LDAP_TLS_MUTUAL_AUTH` do not combine), any entry with
  `authzTo`/`authzFrom`, a stored `olcRootDN` (any database) or replication bind
  DN equal to the reserved DN, a root DN with quotes/backslashes/non-ASCII, and a
  serverID-1 start on a fresh volume. DNs are compared as slapd normalizes them
  (`slapdn -N`: case, spaces, hex escapes, quoting, multivalued RDN order), and a
  DN that cannot be parsed is refused. The identity's `olcLimits` rule is always
  placed FIRST (limits are first-match) and any other stored rule for the identity
  is replaced, so an earlier `size=1` rule cannot cap it.
  `admin` stays byte-identical; `dedicated` was still refused at this unit
  (unit 3 below). Rollback: an older image or `admin` leaves the rule in place,
  which is harmless while no entry exists at the reserved DN.
- `LDAP_REPLICATION_IDENTITY=dedicated`, unit 3 of the same change (#229, T-012):
  syncrepl binds as `cn=replicator,<root>` (password from
  `LDAP_REPLICATION_PASSWORD(_FILE)`) with `tls_reqcert=demand` and
  `tls_cacert=$LDAP_TLS_CA_FILE`, and EVERY node is consumer-only, serverID 1
  included: no base DIT is created, no peer is probed or waited for, so a wiped
  node, a wrong password or a missing peer leaves the node empty (consumer
  `rc 49` / retry) instead of minting a second tree. It installs the unit-2 ACL
  and shares its refusals. New fixed-message refusals before anything is written:
  `LDAP_TLS_ENABLED` off, no readable `LDAP_TLS_CA_FILE`, a peer list that is not exactly
  `ldaps://<host>[:<port>]` entries (strict grammar: no whitespace, userinfo, path or
  option text, so a smuggled `provider=ldap://...` cannot send the identity's bind in
  clear text; re-checked before `olcSyncrepl` is rendered and read back after), a
  password with a quote or backslash, a retry list or interval outside a strict
  grammar slapd can always load (`retry=+` used to store a config that no offline
  tool could read; a `dedicated` start now removes such an unreadable stored
  `olcSyncrepl` and re-renders it from the corrected environment, only after every
  stored-config refusal has passed (checks run on a throwaway copy) and with a
  crash-safe atomic replace of an already verified file (no clear-text rollback copy is
  ever made); the kept backup is structure only (values withheld, also base64 and
  folded ones; leftovers of a crash are deleted by the next start). Rewriting the config
  cannot erase the old file's disk blocks: rotate the admin password after the switch if
  the old olcSyncrepl held it and the volume may be copied, and encrypt it at rest; the read-back
  check is quote-aware, so a password containing `provider=` starts normally), a `_FILE` secret that is
  read once (never twice, never substituted by the admin password),
  `LDAP_TLS_MUTUAL_AUTH`, a custom `LDAP_REPLICATION_BIND_DN`; stored-config
  refusals (`olcAuthzRegexp`, `olcAuthIDRewrite`, `olcAuthzPolicy`,
  `olcTLSVerifyClient`, `authzTo`/`authzFrom`, rootDN = reserved DN, existing
  entry without the ACL) leave the volume untouched. `admin` and `prepare` stay
  byte-identical. Not yet a supported mode: the identity entry is created by an
  administrator by hand (the `ensure`/`rotate`/`retire` commands, restore.sh
  total-loss, Kubernetes recovery, credential rotation, the checks and the chart
  are later units). A new cluster cannot start in `dedicated`; migrate
  `admin` -> `prepare` -> entry -> `dedicated`. Rollback: restart the node in
  `admin` (re-renders `olcSyncrepl` with the admin DN); `prepare` refuses to start
  on a volume that still stores the identity as its syncrepl bind DN.
- `LDAP_PAGED_TOTAL_LIMIT` (#215), opt-in: lifts the total of a paged search
  for authenticated non-root identities, which `LDAP_SIZE_LIMIT` otherwise caps
  at 10000 however small the pages are (the admin DN is already exempt). Unset
  leaves `cn=config` alone; a number up to 2147483647 or `unlimited` converges
  to one `olcLimits: users size.prtotal=<value>` rule; `off` removes it. It
  weakens `LDAP_SIZE_LIMIT` as a bulk-dump backstop, so leave it unset unless an
  API client must enumerate more than 10000 entries without the admin DN.
  Rollback: set `off` and restart once before moving to an image that predates
  the setting; the rule lives in `cn=config` and an older image would not
  remove it.
- Admin-mode startup now logs a WARNING when `LDAP_REPLICATION_PASSWORD(_FILE)`
  differs from the admin password while replication binds as the admin DN: peers
  reject that bind (rc 49) and replication stalls silently (#355, proposed in
  `docs/changes/replication-identity/CHANGE.md`). A log line only; the start is
  never refused, and `cn=config`/`olcSyncrepl` stay byte-identical (a custom
  `LDAP_REPLICATION_BIND_DN` with a password does not warn).
- Documentation (#354): the replication identity transition (prepare, check,
  ensure, check, dedicated, rollback, total-loss recovery) is in
  `docs/migration.md`; the limits of the contextCSN alerts and the data check are
  in `docs/ha-profile.md`. `rotate`, `rollback-admin` and the periodic check
  remain unimplemented.

### Helm chart

- New values, all off or empty by default: `ui.metrics.enabled` with
  `ui.metrics.port` (9331), `ui.metrics.networkPolicy.from` (required once
  metrics are on; an empty list fails the render) and
  `ui.metrics.serviceMonitor.enabled`/`ui.metrics.podMonitor.enabled` (#218);
  `ui.networkPolicy.httpFrom`; `ui.cors.allowedOrigins` (#218);
  `ldap.limits.pagedTotal` (#215); `ui.backups.jobTimeout.data`/`.logs` (#217).
  Enabling `ui.metrics.enabled` adds a NetworkPolicy that selects the UI pods,
  which makes them default-deny for ingress: the HTTP port stays open to every
  source unless `ui.networkPolicy.httpFrom` narrows it. The metrics port is
  exposed only by a separate `<release>-ldapium-ui-metrics` Service, never by
  the public UI Service.

### CI

- Heavy E2E jobs (anything that builds the OpenLDAP server image and/or
  creates a kind cluster) now share one of three job-level concurrency
  lanes (`heavy-e2e-lane-a`/`b`/`c`, keyed per PR/commit) across
  `e2e.yml`, `backup-restore.yml`, `keycloak-federation-e2e.yml`,
  `metrics-e2e.yml`'s `metrics` job, `replication-chaos-e2e.yml`,
  `security-e2e.yml`, `sssd-e2e.yml`, `ui-e2e.yml`, `upgrade-e2e.yml`, and
  `offline-bundle.yml`'s `offline-e2e` job. A single push previously
  started up to ~16 of these image-build/cluster-create jobs at once; each
  lane now caps that at three concurrent heavy jobs, queued (not
  cancelled) via `queue: max`. Required status check names are unchanged.
- Machine bearer authentication, unit 5a (#214; tests, CI and drills only, no product
  change): the new `machine-keycloak-e2e.yml` workflow (no paths filter; Keycloak
  `quay.io/keycloak/keycloak:26.7.4`) runs four live scripts against a real Keycloak, a real
  slapd and the real UI backend: both UI auth modes with the valid, invalid-token and
  never-allowed-operation matrices (slapd bind counts, JWKS outage, rate limits, secret
  scan of every container log), the Keycloak client settings an operator must apply
  (lightweight tokens, scopes, token exchange incl. the legacy feature, human tokens),
  JWKS key rotation / floods / hostile issuer responses / discovery recovery behind a
  counting proxy, and the emergency revocation and rollback drill across replicas.
  `release.yml` now also requires the job `machine bearer auth (real Keycloak)` to have
  succeeded on the tagged commit. From now on tagging a main commit that predates this
  workflow (no run of that job on the SHA) fails the release gate: re-run the workflow on
  that SHA via `workflow_dispatch` or tag a newer commit; skipped, cancelled or other-SHA
  runs never satisfy it (see `RELEASING.md`).

## [0.1.1] — 2026-09-24

Maintenance release: dependency and base-image refreshes, plus the release
pipeline fix that let 0.1.0's supply-chain evidence run. No behaviour or configuration
changes; upgrading from 0.1.0 is an image/chart version bump.

### Images

- Base images re-pinned to new digests: `debian:trixie-slim` (`a99cfc5`, builder
  and runtime) and `golang:1.27.1-bookworm` (`69a7b97`, exporter builder). Both
  still cover `linux/amd64` and `linux/arm64`.
- UI frontend dependencies: `lucide-react` 1.47.0, `react-router` /
  `react-router-dom` 7.18.4, `@types/node` 26.6.2, `oxlint` 1.83.0.

### Release pipeline and CI

- The supply-chain licence gate installs Go/Node dependencies before running,
  so it no longer regenerates an empty inventory and fails (#191).
- GitHub Actions bumped: `docker/setup-buildx-action` 4.4.1,
  `docker/build-push-action` 7.4.0 (includes an upstream fix for workflow
  command injection through metadata logs), `github/codeql-action` 4.38.1.
- Workflow concurrency groups no longer cancel or get displaced on `main`
  push: a late-starting run for an older commit had cancelled HEAD's
  in-progress E2E after four PRs merged back-to-back (2026-09-24), leaving
  HEAD with no completed E2E. `main`/schedule/dispatch runs are now grouped
  per commit SHA instead of per ref, so they never share a concurrency group
  with another commit's run; `cancel-in-progress` stays scoped to
  `pull_request` only. Docs-only changes (`**.md`, `docs/**`, `research/**`)
  also no longer trigger the non-required E2E suites on push to `main`
  (metrics, replication chaos, security, SSSD, UI); `ci.yml`, `e2e.yml`,
  `backup-restore.yml`, and `upgrade-e2e.yml` still run on every push to
  `main`, since branch protection or `release.yml`'s release-critical checks
  require their results on every commit that could be tagged.

### Note on the dependency policy

These updates were merged before the seven-day cooling window in
`docs/dependency-policy.md` had elapsed, at the maintainer's request, after a
review of each upstream release (see #192–#195).

## [0.1.0] — 2026-08-18

First release, and a prototype: everything below was verified against
something running, but nothing has been run outside its author's environment.
`helm test <release>` is shipped with the chart so an install can be checked
rather than assumed.

### Server image (`ghcr.io/dasomel/ldapium`)

- OpenLDAP **2.6.14** compiled from the upstream tarball, pinned by version and
  sha256, on `debian:trixie-slim`. `linux/amd64` and `linux/arm64`, each built
  on a native runner — OpenLDAP's `configure` uses runtime probes that are not
  reliable under emulation.
- `slapd` runs as PID 1 as uid 999, configured entirely through `cn=config`.
- No sample data and no default admin password. The container refuses to start
  without one; seeding is opt-in through a mounted LDIF directory.
- Overlays enabled by default: `memberof`, `refint`, `ppolicy`, `unique`, and
  `syncprov` when replication is on. Also built and loadable: `accesslog`,
  `auditlog`, `constraint`, `deref`, `dynlist`, `sssvlv`, `otp`.
- `{ARGON2}` password hashing, loaded as a module.
- N-way multi-provider replication, including a cold-start election so several
  nodes booting at once cannot each create their own copy of the base DIT.
- Tuned for large directories: paged results, configurable size/time limits,
  and an explicit file-descriptor limit (slapd reserves memory per descriptor,
  so an inherited 1M-descriptor limit alone cost ~650MB of RSS).

### Management UI (`ghcr.io/dasomel/ldapium-ui`)

- Go backend, React frontend, shipped as one distroless static image running as
  uid 65532.
- DIT browser, user and group CRUD, group membership by search-and-select,
  password set and self-service change, account unlock, `memberOf` display,
  paged listings, and a password-policy view.
- Every request binds as the logged-in user, so the directory's own ACLs decide
  what a session can do. The UI holds no service account.
- Optional Keycloak SSO (OIDC with PKCE), gated on a realm role. The login
  state is bound to the browser that began it, so a state and code obtained
  elsewhere cannot be used to log somebody else's browser into the attacker's
  account. This is the one path that uses a dedicated LDAP service account,
  because a token carries no password to bind with.
- Korean and English throughout, and inline explanations of LDAP terminology
  for people who do not work with directories daily.
- Backup status is read from the directory itself, so the UI needs no
  Kubernetes access to show it.

### Helm chart (`oci://ghcr.io/dasomel/charts/ldapium`)

- StatefulSet with per-replica PVCs, headless Service, PDB, and topology
  spread. `replicaCount: 1` runs standalone; above that, replication turns on
  and the peer list is wired automatically.
- Refuses to render without an admin password.
- Optional UI Deployment, and a backup CronJob that dumps the data tree and
  `cn=config`, prunes by retention, and records each run into `ou=operations`.

### Also in this repo

- `docker-compose.yml` for a non-Kubernetes deployment, and `scripts/backup.sh`
  covering the same ground as the CronJob outside Kubernetes.
- `scripts/get-credentials.sh` for retrieving admin credentials from either a
  Compose or a Kubernetes deployment.

### Known limitations

- **TLS is unverified end to end.** The templates render and the entrypoint
  handles certificates and TLS-protected replication, but no one has watched it
  work against a live cluster. It is off by default. Reports welcome.
- **The settings page lists modules and overlays from configuration, not from
  the server.** Those values live in `cn=config`, which has its own admin
  identity that no UI session can hold, so the list is kept in step with
  `image/Dockerfile` by hand.
- **No upgrade path is promised yet.** 0.1.0 is the first release; there is
  nothing to upgrade from.
- **The e2e workflow has never run.** It installs the chart into a kind
  cluster and runs `helm test`; the test script itself was developed against a
  live directory and its failure modes verified, but the CI wiring around it
  is new.

[0.4.1]: https://github.com/dasomel/ldapium/releases/tag/v0.4.1
[0.4.0]: https://github.com/dasomel/ldapium/releases/tag/v0.4.0
[0.3.3]: https://github.com/dasomel/ldapium/releases/tag/v0.3.3
[0.3.2]: https://github.com/dasomel/ldapium/releases/tag/v0.3.2
[0.3.1]: https://github.com/dasomel/ldapium/releases/tag/v0.3.1
[0.3.0]: https://github.com/dasomel/ldapium/releases/tag/v0.3.0
[0.2.1]: https://github.com/dasomel/ldapium/releases/tag/v0.2.1
[0.2.0]: https://github.com/dasomel/ldapium/releases/tag/v0.2.0
[0.1.1]: https://github.com/dasomel/ldapium/releases/tag/v0.1.1
[0.1.0]: https://github.com/dasomel/ldapium/releases/tag/v0.1.0
