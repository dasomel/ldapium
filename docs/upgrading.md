# Upgrading

How to move an ldapium installation from one release to the next: the general procedure
first, then a section per release that lists only what an operator has to do or know.
Everything else a release changed is in [CHANGELOG.md](../CHANGELOG.md).

The chart README owns the detailed upgrade reference
([Upgrades](../charts/ldapium/README.md#upgrades)); this page puts it in order and adds
the per-release notes. When the two disagree, the chart README wins.

## Which number is which

- **One git tag `vX.Y.Z` publishes the chart and both images under the same version**:
  `oci://ghcr.io/dasomel/charts/ldapium:X.Y.Z`, `ghcr.io/dasomel/ldapium:X.Y.Z` and
  `ghcr.io/dasomel/ldapium-ui:X.Y.Z` ([RELEASING.md](../RELEASING.md)). The chart's
  `image.tag` and `ui.image.tag` default to the chart version when empty, so upgrading the
  chart upgrades both images.
- **`appVersion` is a different fact**: the OpenLDAP release compiled into the server
  image (`2.6.16` in chart 0.4.1). It is never an image tag. The UI reports it, the chart
  never pulls by it.
- While the project is on 0.x, a minor release may break compatibility; the release notes
  say so when it does.

## Before every upgrade

> **Multi-provider clusters: a rolling restart or upgrade under writes can silently lose
> entries or bring deleted ones back, with equal `contextCSN`** (#545, #536; no complete fix).
> Up to 0.4.1 there is no alert; releases after 0.4.1 have one for different entry counts (new
> image and chart, PrometheusRule on), and its silence proves nothing. Stop writes and compare all nodes:
> [Before you restart a replicated node](troubleshooting.md#before-you-restart-a-replicated-node).
> `helm upgrade` moves from pod to pod without comparing them and the chart cannot pause it,
> so keep writes stopped for the whole rollout.

> **If LDAP transactions may have been used on 0.4.1 or older** (standalone too): before you
> upgrade, restart or replace a node, check the logs, back up, compare the nodes and repair
> ([steps](troubleshooting.md#ldap-transactions)). Replacing a node can copy the changes of a
> failed transaction over the last good entries, so `0 differences` afterwards does not
> prove that nothing was damaged.

`.github/workflows/upgrade-e2e.yml` runs these steps as gates, in this order
([Preflight](../charts/ldapium/README.md#preflight)):

1. **Take a backup and verify it.** This is the only step that helps if a rollback is not
   enough.

   ```bash
   kubectl -n <ns> create job --from=cronjob/<fullname>-backup pre-upgrade-backup
   kubectl -n <ns> wait --for=condition=complete job/pre-upgrade-backup --timeout=10m
   kubectl -n <ns> logs job/pre-upgrade-backup | grep 'verified both dumps against it'
   ```

   The CronJob exists only with `backup.enabled=true`. Without it, run
   `scripts/backup.sh` and then `scripts/verify-backup.sh <dir>/manifest-<ts>.sha256`,
   which must print `backup integrity verified`. Keep the backup somewhere other than the
   cluster you are upgrading.

2. **Render the upgrade before applying it** and confirm the image tags you expect are in
   the output:

   ```bash
   helm upgrade <release> oci://ghcr.io/dasomel/charts/ldapium --version <new> \
     -n <ns> -f values.yaml --dry-run=client
   ```

   An offline render cannot look up generated Secrets. If the chart refuses with
   `cannot generate the admin password in an offline render`, pass the credentials
   explicitly or use `--dry-run=server`
   ([GitOps, `helm template` and dry-runs](../charts/ldapium/README.md#gitops-helm-template-and-dry-runs-explicit-credentials-required)).

3. **Check version consistency** when you upgrade from a checkout of this repository:
   `./scripts/check-versions.sh` fails when the chart version, the default image tags,
   `docker-compose.yml` and `appVersion` disagree.

4. **Read the per-release sections below** for every release between the installed
   version and the target.

5. **Know your rollback.** `helm history <release> -n <ns>` shows the revisions;
   `helm rollback <release>` with no revision goes to the previous one.

## Upgrading with Helm

```bash
helm upgrade <release> oci://ghcr.io/dasomel/charts/ldapium --version <new> \
  -n <ns> -f values.yaml
kubectl -n <ns> rollout status statefulset/<fullname>
helm test <release> -n <ns> --logs
```

- **Pass your full values file; do not rely on `--reuse-values`.** It does not pick up
  chart defaults added since the installed revision, so a new setting silently arrives
  empty (`RECORD_TO_DIRECTORY=` in the backup CronJob was a real case). See
  [Three `helm` footguns](../charts/ldapium/README.md#three-helm-footguns-hit-for-real-while-operating-this-chart).
- **With `backup.enabled=true`, wait on the StatefulSet rather than `--wait`**, which can
  hang on the backup PVC under a `WaitForFirstConsumer` storage class.
- **What it costs.** With `replicaCount > 1` the StatefulSet replaces one pod at a time
  behind the PodDisruptionBudget, and the Service keeps a writable endpoint throughout.
  A single-replica install is unavailable for one pod restart; schedule the window
  ([What a rolling upgrade costs](../charts/ldapium/README.md#what-a-rolling-upgrade-costs)).
- **What is tested.** An OpenLDAP patch release inside 2.6.x and a chart version forward
  are upgraded in place on every CI run. A major OpenLDAP jump (2.5.x → 2.6.x) is not
  tested; treat it as a restore. Dropping an overlay or module that the live `cn=config`
  still references stops slapd from starting
  ([What is known to upgrade in place](../charts/ldapium/README.md#what-is-known-to-upgrade-in-place)).
- **Settings that do not follow.** Many server settings are written to `cn=config` at
  first bootstrap only (TLS, size and time limits, password hash, unique attributes,
  password policy, `LDAP_DB_MAX_SIZE`, audit and accesslog settings, anonymous read
  base). Changing their chart values on upgrade changes nothing on an existing volume.
  Hardening and optional-module settings are reconciled on every start
  ([image/README.md](../image/README.md#other-bootstrap-only-settings)).

### Docker Compose

`docker-compose.yml` pins both images through `OPENLDAP_IMAGE` and `UI_IMAGE`
(`ghcr.io/dasomel/ldapium:<version>` and `ghcr.io/dasomel/ldapium-ui:<version>`, overridable
in `.env`; see `.env.example`). To upgrade, take and verify a backup, set both variables to
the new version, then `docker compose pull` and `docker compose up -d`. The `ldap-config`
and `ldap-data` named volumes are kept. The per-release notes below apply to Compose as
they do to Helm, with the environment variable in place of the chart value.

### Air-gapped installs

Build a bundle for the new version and upgrade with the same script
([air-gap.md](air-gap.md#upgrade-and-rollback)):

```bash
scripts/offline-install.sh --bundle ./bundle-<new> --verify-only
scripts/offline-install.sh --bundle ./bundle-<new> --release <release> \
  --namespace <ns> --upgrade ...
```

Rollback needs no network: the previous revision's images are still on the nodes from the
bundle that installed it.

## Rolling back

**A failed upgrade, same data.** `helm rollback <release> -n <ns>` returns the release to
the last deployed revision. With the default `OrderedReady` pod management a pod that
already started on the broken template keeps the StatefulSet waiting, so
`helm rollback --wait` can time out. Delete the server pods still on the bad image and let
the controller recreate them from the restored template, as `upgrade-e2e.yml` does; the
commands are in [troubleshooting.md](troubleshooting.md#helm-install-and-upgrade). This is
the rollback CI tests: back to the previous revision, not to an older release.

**Downgrading the server image is not tested.** A database written by a newer `slapd` is
not guaranteed readable by an older one, and an older image does not ignore attributes a
newer one wrote to `cn=config`. Roll back to an older release by restoring the backup
taken before the upgrade, not by pointing the tag backwards
([Rollback and downgrade](../charts/ldapium/README.md#rollback-and-downgrade)). Two known
cases need a step on the **new** image first:

- `ldap.modules.ppmEnabled` (default `true`, `LDAP_PPM_ENABLED`) and the opt-in modules
  write module paths into `cn=config`. An image without them crash-loops with
  `lt_dlopen ... file not found`. Set `ldap.modules.ppmEnabled=false` and every opt-in
  module to `false`, restart once on the new image, then roll back
  ([image/README.md](../image/README.md#rollback-and-downgrade)).
- `LDAP_PAGED_TOTAL_LIMIT` (`ldap.limits.pagedTotal`, added in 0.2.0) writes an
  `olcLimits` rule that an older image does not remove. Set it to `off` and restart once
  before moving to an image that predates it.

**Restoring.** Offline with `slapadd` into empty volumes: the single-node procedure is
[Restoring](../charts/ldapium/README.md#restoring). On a replicated deployment restore one
node and let the others refill from it ([how](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data)),
never all of them from the same backup
([Restoring a replicated deployment](../charts/ldapium/README.md#restoring-a-replicated-deployment)).
With `replication.identity=dedicated`, reconcile the replication credential after the
restore ([migration.md](migration.md#restore-credential-reconciliation-dedicated-replication)).

## Release notes for upgraders

Each section lists only the changes that need an action or break something that worked
before. "No action required" means the CHANGELOG states that the upgrade is an
image/chart version bump.

### 0.1.0 → 0.1.1

No action required. The CHANGELOG states no behaviour or configuration changes.

### 0.1.x → 0.2.0

This is the release with breaking changes. Read the whole
[0.2.0 entry](../CHANGELOG.md) if you use the HTTP API, machine bearer auth or backups.

**Server and directory**

- **Accesslog operations.** The image refuses to start when the accesslog overlay is
  enabled and `LDAP_ACCESSLOG_OPS` contains `extended` or `all` (#398): OpenLDAP's
  accesslog overlay aborts slapd on the first Password Modify. Change it (chart
  `audit.accessLog.ops`) to `writes reads bind` before upgrading. There is no override.
- **Password-policy ACL (#399, #400) is bootstrap-only.** New installs stop a user from
  choosing its own `pwdPolicySubentry` and from writing its own `pwdReset`,
  `pwdStartTime`, `pwdEndTime` and `pwdAccountLockedTime`. Existing volumes keep their
  stored `olcAccess` until you add or replace the rule by hand with one `ldapmodify` per
  node; see [Access control (ACL)](../image/README.md#access-control-acl). Users who relied
  on writing these attributes on their own entry get Insufficient access (50) once the
  rule is in place; there is no escape hatch.
- **Kept config volume, lost data volume** now refuses to start in every mode with a
  message naming the missing database directory and the recovery: delete both the data
  and the config claim of that node (#387).
- **New opt-in settings, off by default:** `LDAP_PAGED_TOTAL_LIMIT`
  (`ldap.limits.pagedTotal`), `LDAP_REPLICATION_IDENTITY` (`replication.identity`, default
  `admin`, which changes nothing). If you enable `LDAP_PAGED_TOTAL_LIMIT`, note its
  rollback step above.
- **New warning.** In admin replication mode the entrypoint logs a `WARNING:` when
  `LDAP_REPLICATION_PASSWORD` differs from the admin password: peers reject that bind
  (rc 49) and replication stalls. If you see it, unset the variable or set
  `LDAP_REPLICATION_BIND_DN` to a dedicated account.
  Such an account must read every entry and attribute under the base DN on every peer,
  `userPassword` included. With the default ACL it cannot read `userPassword`, and a node
  that copies with it cannot authenticate anyone (the same on earlier releases; since #534 it
  is logged as a `WARNING` when the peers use `ldaps://`). Entries it cannot read are missing on
  such a node and can later be removed from the peers: give it full read access, or use
  `ldaps://` peers so the copy is checked as the admin; see
  [The first copy of the data](../image/README.md#the-first-copy-of-the-data).

**Web UI and HTTP API**

- **Origin gate (breaking for some non-browser clients).** Every state-changing `/api`
  request (`POST`/`PUT`/`PATCH`/`DELETE`, login and logout included) that carries an
  `Origin` header is refused with 403 `origin_mismatch` unless it is the server's own
  origin. Requests without `Origin` are unaffected. Clients whose HTTP library adds
  `Origin` must stop sending it. Behind a reverse proxy, keep `Host` and forward the scheme
  (`X-Forwarded-Proto`); a proxy that rewrites `Host` makes ordinary browser writes fail.
  There is no switch.
- **`UI_TRUSTED_PROXIES` with an explicit CIDR list** now trusts only the listed ranges for
  `X-Forwarded-For`; the implicit trust of loopback, link-local and private networks is
  gone. If you relied on it, list every proxy CIDR (`private` and `none` are unchanged).
- **Users and Groups lists** page through the cursor API. Search is server-side and
  matches only `uid`/`cn`/`mail`/`displayName` (users) and `cn`/`description` (groups);
  the list no longer shows a total count.
- **Backup API compatibility.** `states[kind].status` can be `cancelled`; the 409
  `backup_busy` body gains `active_job_id` and `active_kind`; a failure to record a start
  or cancel request is now 503 `persistence_unavailable` instead of 422; the
  `backup_started` log line carries `actor_fp` instead of `actor`. Update clients and log
  parsers that treat these as closed sets.
- **`GET /metrics` on the public UI port is a 404** (it used to fall through to
  `index.html`). Metrics are served only by the opt-in `METRICS_ADDR` listener (chart
  `ui.metrics.enabled`). Enabling `ui.metrics.enabled` adds a NetworkPolicy that makes the
  UI pods default-deny for ingress; the HTTP port stays open unless
  `ui.networkPolicy.httpFrom` narrows it, and `ui.metrics.networkPolicy.from` must not be
  empty.

**Machine bearer auth (only if you run it)**

- **Re-apply the `W_data` / `W_lock` ACL fragments on every node** (roll back the old
  fragments first, section 7 of [machine-write-account.md](machine-write-account.md)):
  `write-lock.ldif` grants `W_lock` only `add` on `pwdAccountLockedTime`, and
  `write-data.ldif` moves `description` into its own group-only rule.
  `scripts/check-machine-write-acl.sh` reports the old fragments as a mismatch.
- **Machine `deleteUser` and modrdn are narrowed** once the v2c LDAP rules are installed:
  they only reach entries created through `W_data`; anything else is 403 `forbidden`.
- **Machine `setPassword` (v2c) is opt-in** (`MACHINE_WRITE_CRED_ENABLED`) and requires
  `LDAP_PASSWORD_MIN_LENGTH>=12` among its premises; see section 8 of
  [machine-write-account.md](machine-write-account.md).

### 0.2.0 → 0.2.1

No action required. The CHANGELOG states no behaviour or configuration changes.

### 0.2.1 → 0.3.0

No action required: no configuration change. The server image now carries an OpenLDAP
2.6.15 syncrepl `retry_diff` patch for a multi-provider data-loss race (#432, #434), so its
binaries are modified upstream code; `appVersion` stays `2.6.15`. Optional:
`replication.check.divergence.enabled` (default `false`) makes the replication check
CronJob compare recently changed entries across providers; it needs the check itself
(`replication.check.enabled`, which requires `replication.identity=dedicated`). See
[ha-profile.md](ha-profile.md#scheduled-check-helm-cronjob).

### 0.3.0 → 0.3.1

No action required: no configuration change. Optional: `UI_BASE_PATH` (chart
`ui.basePath`) serves the UI under a context path. If you enable it, the proxy must forward
the prefix unchanged, the SSO client's redirect URIs must include the prefix, and session
and SSO cookies are scoped to the prefix
([troubleshooting.md](troubleshooting.md#ui-login-sso-and-ui_base_path)).

### 0.3.1 → 0.3.2

No action required: no configuration change. OpenLDAP moves from 2.6.15 to 2.6.16
(`appVersion` `2.6.16`), a patch release inside 2.6.x, which is the upgrade path CI tests
in place on every run.

### 0.3.2 → 0.3.3

No action required: no configuration change. OpenLDAP stays at 2.6.16; the UI backend and
exporter are rebuilt with Go 1.27.5 and `golang.org/x/net` v0.64.0 for reachable
standard-library advisories.

### 0.3.3 → 0.4.0

**Action required.** `appVersion` stays `2.6.16`. Order of work:

1. Back up and verify. On a multi-provider cluster also stop writes and compare the
   entries of every node ([Before every upgrade](#before-every-upgrade)).
2. Multi-provider: migrate off the [session log](#replication-session-log-524) **before**
   the upgrade, with the script from a `v0.4.0` checkout.
3. With replication identity `prepare` or `dedicated`: look for stored
   [`authzTo` / `authzFrom`](../image/README.md#stored-authzto--authzfrom-values) values
   first, because each node restarts during the upgrade. Replace the ACL rule (step 5) on
   every node before you remove them, or a user can write them again.
4. Upgrade, then compare the nodes again.
5. On every existing volume, standalone included, replace the
   [self-service ACL rule](../image/README.md#access-control-acl) on every node and review
   what users may already have written. This also works before the upgrade.

#### Backup and evidence files are readable by their owner only

`scripts/backup.sh`, `scripts/export-incident-evidence.sh` and the chart's backup CronJob
now create owner-only files. Verify, ship and restore them as the same user (uid 999 for
the CronJob's files) or as root. Files from earlier runs keep their mode: run
`chmod -R go-rwx` once on the script output you keep.

#### Users can no longer change their own POSIX identity

New installs make `uidNumber`, `gidNumber`, `homeDirectory`, `loginShell` and the
`shadowAccount` ageing and expiry attributes (not `shadowLastChange`) read-only for
the entry itself. The ACL is written at bootstrap only, so an
existing volume stays open until you replace the rule with one `ldapmodify` on
every node: see [Access control (ACL)](../image/README.md#access-control-acl).

#### Users can no longer write their own `authzTo` / `authzFrom`

New installs make these proxy authorization attributes admin-only. On an existing
volume, replace the same ACL rule on every node, then search for values already
stored: with replication identity `prepare` or `dedicated`, one value anywhere
stops a node at its next start. Commands and recovery:
[Stored `authzTo` / `authzFrom` values](../image/README.md#stored-authzto--authzfrom-values).

#### `olcSyncrepl` gains `keepalive=10:3:5` (#526)

No action required; stored values are rewritten at each node's next start. A
`scripts/detect-config-drift.sh` baseline taken before the upgrade reports the changed lines
once: take a new one. A consumer now notices a provider that vanished
without closing the connection after about 25 s instead of about two hours. A provider that
is frozen while its kernel still answers is not detected, nor a consumer that was itself
frozen for longer than `LDAP_WRITE_TIMEOUT` (#546).

#### A node's first copy of the data runs closed (#534)

**Before this upgrade, on a multi-provider cluster: compare the entries of every node** (the
DN list, not only the count or `contextCSN`), and rebuild any node that is short while the
others are untouched. The new image recognises a volume that an older image left half
filled only while it stores no `contextCSN`; a half filled volume that was written to or
stopped cleanly looks complete. Until every node runs the new image, keep clients away
from a rebuilt or added node and do not stop it before its DN list matches.

What changes:

- A new or rebuilt node is closed until its copy is complete, and opens only when **every**
  listed peer has answered. One unreachable peer keeps it closed
  ([override](../image/README.md#the-first-copy-of-the-data)).
- A replicated node records its state in `.first-sync` on the data volume. Loading data
  offline needs `echo done > .first-sync` (`restore.sh` does it).
- The chart's readiness probe (replication only) reports a closed pod as not Ready while
  every peer answers. While a peer does not answer it is Ready and in the client Service,
  and refuses clients ([answers](../image/README.md#the-first-copy-of-the-data)). A stuck,
  not Ready pod holds a rolling update:
  [the way out](troubleshooting.md#an-unfinished-first-synchronisation).
- Do not roll a node back to an older image while `.first-sync` is not `done`: delete both
  its volumes first.

#### serverID 1 waits for its peers before creating a directory (#528)

Before this release, serverID 1 (pod 0) started on an empty volume while no peer was
reachable created a new directory, and replication then deleted good entries on every
node. It now creates one only when every listed peer is proven empty, joins any peer
that has data, and otherwise waits. Upgrading changes nothing on nodes that have data;
standalone, `dedicated` and `prepare` behave as before. What changes:

- **A new multi-provider cluster is usable only after the last node has started.** Pod 0
  is Ready before that. Scripts must wait for a search of the base DN, not for Ready. While
  any node runs an older image, compare the entry counts of all nodes
  ([why](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data)).
- A peer that never starts blocks a new cluster until you confirm it
  (`touch /var/lib/openldap/run/confirm-new-cluster` inside node 1, only when no node holds
  data).
- With a separate replication bind DN or password over `ldap://`, a new cluster cannot be
  proven empty: use `ldaps://` or confirm it.
- Standalone and serverID 1 now refuse to start on a data volume that holds a database while
  the configuration volume is empty, instead of loading over it
  ([recovery](troubleshooting.md#a-database-without-its-configuration)).
- A single node started with several peers that do not exist (tests, one node of a
  cluster) now waits.

See [image/README.md](../image/README.md#waiting-for-the-peers).

#### Replication session log (#524)

**Every existing multi-provider cluster must migrate. Nothing is changed automatically.**
Releases 0.1.0 to 0.3.3 created `olcSpSessionlog: 100`: a provider that was down, including
during a rolling restart, can then permanently miss changes, with equal `contextCSN` on all
nodes and, up to 0.4.1, no alert (later releases alert on different entry counts only; silence
proves nothing). Single-replica installs are not affected. New clusters get no session
log; an upgrade keeps the stored setting and logs a `WARNING` on each start.

Do this **before** the upgrade (the tool only uses `cn=config`, so it works with the
running release) and finish it before anything restarts:

1. Stop restarts, upgrades, scaling and node maintenance, and **pause writes** for `check`
   and `disable`. Take and verify a backup.
2. See the setting of each node and compare the data:

   ```bash
   scripts/replication-sessionlog.sh status -n <ns> -r <release>
   scripts/replication-sessionlog.sh check  -n <ns> -r <release>
   ```

3. If `check` lists DNs, nothing is repaired for you. `IN FLIGHT` entries did not show the
   same difference in every read (a write was in progress): pause writes and run it again. For each `DIFFERS` line:
   - **different attributes:** rewrite them on the node with the good copy. A write to the
     stale node copies the old value over the good one.
   - **entry missing on some nodes:** either those nodes missed an add (it should exist:
     change one of its attributes on a node that has it) or the others missed a delete (it
     should not exist: delete it **on a node that still has it**; deleting where it is
     already gone returns 32, "no such object", and changes nothing). The tool cannot tell
     which.
   - referral entries need `ldapmodify -M` / `ldapdelete -M`.
4. With every node up:

   ```bash
   scripts/replication-sessionlog.sh disable -n <ns> -r <release>
   ```

   It refuses unless all members are up and identical, removes the attribute on all nodes
   starting at serverID 1, makes and removes one test entry, and compares again.
5. If it stops halfway, restart nothing, bring every node up, run `check`, repair, and run
   `disable` again. A mixed cluster can delete good data on every node. If a node cannot
   come up because it refuses to start, follow
   [A node that refuses to start](#a-node-that-refuses-to-start); do not use `helm upgrade`.

Without Kubernetes use `--container <name>` once per node (Docker), or `--uri ldaps://...`
once per node with `--admin-password-file`.

Afterwards:

- Do not set `replication.sessionlog` above 0.
- Do not rebuild a node with an image older than this one, and do not restore a `cn=config`
  dump taken before the migration on one node only: both make a mixed cluster.
- After **any restore of an older `cn=config`**, including a full restore that brings the
  log back on all nodes, run `disable` again.
- An image **older** than the #528 fix must never start serverID 1 on an empty volume
  unless a healthy peer is reachable; this release waits instead.
- If replication uses its own bind DN or password over `ldap://`, set
  `replication.sessionlog: 0` explicitly, or new, rebuilt and added pods refuse to start.
- With a `dedicated` or separate replication identity, a start does not look for a mix:
  use `status`. A node **creating** its overlay still asks the peers over `ldaps://` with
  the admin password, which syncrepl does not send. Turn that off with
  `replication.sessionlogPeerCheck: false` if it is not acceptable.
- A returning provider now does a full refresh: about 0.2-0.4 s per 100,000 entries on
  loopback (#524).

#### A node that refuses to start

A new or rebuilt node (empty volume) exits with `session log: MIXED cluster, not joining`,
`session log: cannot tell what these peers use` or `session log: not asking ...`. Waiting
is harmless. **Restarting the other nodes is not**: while the settings differ, a restarted
node can lose changes or delete good data everywhere.

So do **not** run a plain `helm upgrade` with new values, `kubectl rollout restart`, or
delete another pod. With `RollingUpdate`, a changed pod template makes the StatefulSet
restart the other pods (at the latest once the stuck pod is replaced and Ready), and it can
recreate the stuck pod with the old template. The procedure below restarts the stuck node
only.

**1. Read the setting of every running node.** `status` needs all of them up, so ask each:

```bash
kubectl -n <ns> exec <pod> -c openldap -- \
  sh -c "slapcat -n 0 -F /etc/openldap/slapd.d -a '(objectClass=olcSyncProvConfig)' | grep '^olcSp'"
# Docker: docker exec <container> sh -c "<the same command>"
```

A node with an `olcSpSessionlog:` line keeps a log. serverID = pod ordinal + 1.

**2. Choose `X` for the stuck node**: the size shown by a node with a **lower** serverID, if
any of them keeps a log; otherwise `0`.

| Running nodes | `X` | Why |
|---|---|---|
| No **lower** node keeps a log, some higher one does | `0` | There is no lower log to match, and `0` is where the migration ends. The cluster stays mixed until `disable` is done. |
| A lower node other than serverID 1 keeps a log (for example 1 off, 2 on, 3 stuck) | that size (`100`) | Same reason as the next row: match the lower node. |
| serverID 1 keeps a log, others off | its size (`100`) | A node without a log above one that keeps it is the combination that deletes data. |
| The stuck node is serverID 1 | `0` | It has no lower node. A rebuilt serverID 1 joins a reachable peer with data, and waits while none answers. |
| All running nodes agree (`cannot tell`, `refused`) | that value (`0` if none keeps one) | Nothing is mixed; skip `disable`. |

`refused` means the query failed for a reason that replication shares: the admin password
does not open `cn=admin,cn=config` on the peer, or TLS verification failed. Fix that first;
skipping the query does not make replication work.

If the admin password was rotated in the Secret but not on the running nodes, put the old
value back and rotate after this procedure. The refused node has already stored the new
password in its own `cn=config`, so it must also start from empty volumes again: delete the
config **and** data claims of that node only, then its pod. Check the claim names twice, and
do this only for the node that refused to start: it holds no data yet. If it is serverID 1,
it waits until a peer with data answers; do not confirm a new cluster.

**3. Kubernetes.** Suspend GitOps auto-sync for the release, and do not drain nodes until
step 5. `<sts>` is the StatefulSet name.

```bash
# Stop the controller from restarting any pod. This does not restart anything.
kubectl -n <ns> patch statefulset <sts> --type merge \
  -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}'
kubectl -n <ns> get statefulset <sts> -o jsonpath='{.spec.updateStrategy.type}{"\n"}'  # OnDelete

# Temporary settings in the pod template. Nodes with data ignore them.
kubectl -n <ns> set env statefulset/<sts> -c openldap \
  LDAP_REPLICATION_SESSIONLOG=<X> LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false

# Delete the stuck pod only, and wait until it is Ready.
kubectl -n <ns> delete pod <stuck-pod>
kubectl -n <ns> get pod <stuck-pod> -w
```

The chart does not set `updateStrategy`, so a `helm upgrade` leaves `OnDelete` in place;
still, run none until step 5.

**4. Finish the migration** (not needed if nothing was mixed):

```bash
scripts/replication-sessionlog.sh check   -n <ns> -r <release>
scripts/replication-sessionlog.sh disable -n <ns> -r <release>
```

`disable` refuses until every node is up and identical; repair as in the steps above.

**5. Undo the temporary settings, only after `disable` printed `DONE`** (or, with nothing
mixed, after every node is up and identical). Until then keep `OnDelete`.

```bash
kubectl -n <ns> set env statefulset/<sts> -c openldap \
  LDAP_REPLICATION_SESSIONLOG- LDAP_REPLICATION_SESSIONLOG_PEER_CHECK-
kubectl -n <ns> patch statefulset <sts> --type merge \
  -p '{"spec":{"updateStrategy":{"type":"RollingUpdate"}}}'
kubectl -n <ns> get pods -w   # until every pod is Ready; "rollout status" can return early
```

If your values already set `replication.sessionlog` or `replication.sessionlogPeerCheck`
(`helm get values <release>`), set those variables to the chart's values again instead of
removing them. Restoring `RollingUpdate` restarts the pods whose template differs, at least
the recovered one. That is safe once no node keeps a log.

**Docker or Compose.** Nothing restarts other containers unless you ask, so recreate the
stuck one only, with the two variables added to it: with Compose, add them to that service
and run `docker compose up -d --no-deps <service>`; with `docker run`, remove that container
and run it again with `-e` for each and the same volumes. Do not restart the others (or the
Docker daemon). Then run `check` and `disable` with `--container <name>` once per node.

As soon as `disable` printed `DONE`, remove the two variables again (or restore the values you
had) and recreate that one container the same way. Do not leave them in place: if its volume
is ever empty again, the node would start with the old value without asking its peers.

### 0.4.0 → 0.4.1

`appVersion` stays `2.6.16`; no setting changes.

**Coming from 0.3.3 or older:** first follow every step of [0.3.3 → 0.4.0](#033--040), with
0.4.1 as the target version, standalone included (ACL rule). Run the session-log script before
the upgrade, from a `v0.4.0` or `v0.4.1` checkout.

**From 0.4.0, standalone:** no action beyond [Before every upgrade](#before-every-upgrade).

**From 0.4.0, multi-provider:** 0.4.1 removes one cause of silently lost entries (#545), but
only between nodes that run it, so the rollout itself is not protected:

1. Follow [Restarting safely](troubleshooting.md#restarting-safely): back up and keep the copy
   out of reach of the backup retention, stop writes (including logins that write
   password-policy state), and check that the network between all nodes is healthy.
   [Compare the nodes](troubleshooting.md#compare-the-nodes) and
   [repair](troubleshooting.md#repair) differences first: the new image does not bring lost
   entries back.
2. Upgrade and keep writes stopped until every node runs 0.4.1.
3. [Compare the nodes](troubleshooting.md#compare-the-nodes) again, then allow writes.

A node that stays closed on 0.4.0 may have hit #552
([how to tell](troubleshooting.md#an-unfinished-first-synchronisation)). A consumer with a
size limit may now get error 4 (`sizeLimitExceeded`); the image's replication identities have
none.

### 0.4.1 → next release (unreleased)

- **Incompatible, multi-provider only: writes that succeeded before can be refused.** While a
  node's clock is behind, the server answers busy (51), for as long as the clock was ahead
  ([#541](https://github.com/dasomel/ldapium/issues/541),
  [what to do](troubleshooting.md#writes-are-refused-with-busy-51)). Make sure clients retry or
  report 51. Standalone: no action.
- Before the upgrade, check every node's clock and compare its newest `contextCSN` with
  `date -u`. A node that is behind it starts refusing writes as soon as it runs the new image.
- **Nodes that still run the old image are not protected during the rollout.** Stop writes for
  the whole rollout, as for [0.4.0 → 0.4.1](#040--041).
- To keep the old behaviour, set `replication.clockGuard=false`
  (`LDAP_REPLICATION_CLOCK_GUARD=false`); writes can then be lost as before.
- Rollback: run the previous image. The guard changes no format on disk. The loss comes back.

