# ldapium Helm chart

Deploys the `image/` OpenLDAP 2.6.16 server as a StatefulSet, with an optional
management UI (`ui/`). See the repo root [README.md](../../README.md) for why
this project exists. The replication design this chart implements
(N-way multi-provider, peer list injected from `replicaCount`, admin-identity
bind) is described under Replication below.

## Quick start

```bash
# a value in --set is visible in process listings; --set-file reads it from a file
(umask 077; openssl rand -base64 24 | tr -d '\n' > admin.pw)
helm install ldap charts/ldapium \
  --set image.repository=<your-registry>/ldapium \
  --set-file auth.adminPassword=admin.pw
```

There is **no default admin password**: `image/entrypoint.sh` refuses to start
without one. With neither `auth.adminPassword` nor `auth.existingSecret` set, a
live `helm install` generates a 64-character password once into the
`<release>-ldapium-admin` Secret and reuses it on every upgrade (via `lookup`).

### GitOps, `helm template` and dry-runs: explicit credentials required

`lookup` is empty in any offline render (`helm template`, ArgoCD, `--dry-run=client`,
CI previews: anything that renders without reading the live cluster), so generating
there would mint a different password on every sync while the data volume keeps the rootpw hashed at first bootstrap, which
locks the directory out. The chart therefore **fails closed**: when it would
generate and the release namespace cannot be looked up, rendering aborts. Set
`auth.existingSecret` (preferred; the Secret is yours and is never rendered or
deleted by the chart) or `auth.adminPassword`. `helm install/upgrade
--dry-run=server` can look up and works without credentials;
`--dry-run=client` needs them. A **brand-new namespace** (`helm install
--create-namespace`) is not visible to `lookup` either, because Helm renders before
it creates the namespace: create the namespace first or pass the password
explicitly. A namespace-scoped RBAC user that may not read Namespaces gets the same
failure (fail closed, never a generated password).

On **upgrade** the chart also refuses to generate: if the admin Secret is missing
(deleted by hand, or an `existingSecret` deployment upgraded with `--reset-values`),
the data volume still holds the rootpw derived from the original password, so a new
one would lock the directory out. Restore the Secret or pass the ORIGINAL password
via `auth.existingSecret` / `auth.adminPassword`.

The **UI session Secret** (`<release>-ldapium-ui-session`, `ui.enabled=true`) follows
the same offline rule: with no `ui.session.existingSecret` and no `ui.session.secret`,
an offline render fails (same new-namespace caveat), because each render would mint a
new `SESSION_SECRET` and log every user out at every sync. Unlike the admin password
this is never a lockout, so on **upgrade** with the namespace visible but the Secret
missing the chart regenerates it: the only effect is one forced re-login. It carries
no `resource-policy: keep`, so `helm uninstall` deletes it and nothing is orphaned.

The generated Secret carries `helm.sh/resource-policy: keep`, so `helm uninstall`
leaves it, just as it leaves the PVCs. Reinstalling with the **same release name
and namespace** reuses it and the retained data keeps working. The orphaned
Secret is not garbage-collected: delete it (`kubectl delete secret
<release>-ldapium-admin`) together with the PVCs when you want a clean slate. If
you reinstall under a different release name, or lost the Secret, pass the
original password via `auth.existingSecret`/`auth.adminPassword`.

### Three `helm` footguns, hit for real while operating this chart

- **`helm upgrade --reuse-values` does not pick up new chart defaults.**
  Upgrading to a chart version that adds a key (e.g. `backup.recordToDirectory`)
  with `--reuse-values` sends that key down as empty rather than as its new
  default — observed as `RECORD_TO_DIRECTORY=` on the container, which the
  backup CronJob's `[ "$RECORD_TO_DIRECTORY" = "true" ]` check silently
  evaluates to false. Nothing errors, nothing logs a warning; the feature is
  just off. When upgrading, pass `-f values.yaml` (your full values file) or
  set every value explicitly — don't rely on `--reuse-values` to carry
  forward a values file you didn't also pass.
- **`--set` treats a bare comma as a value separator**, including inside a
  DN. `--set ldap.rootDN=dc=example,dc=org` does not set `ldap.rootDN` to
  `dc=example,dc=org` — it sets `ldap.rootDN=dc=example` and then parses
  `dc=org` as a second, unrelated key=value pair (which usually fails to
  parse as a key at all, or silently sets a garbage key). Escape the comma
  and quote the argument, or the shell drops the backslash
  (`--set 'ldap.rootDN=dc=example\,dc=org'`), or, better, put DN-shaped values
  in a `-f values.yaml` file instead of `--set` — this was hit for real and
  put a bad value into a release.
- **`helm install --wait` hangs on a healthy release when `backup.enabled`
  is on.** `--wait` waits for PersistentVolumeClaims to reach `Bound`, and the
  backup PVC has no consumer until the CronJob first fires. On a storage class
  with `volumeBindingMode: WaitForFirstConsumer` — kind's default and most
  cloud defaults — that claim stays `Pending` by design, so `--wait` sits there
  until it times out while every pod is already running and ready. Wait on the
  workload instead: `kubectl -n <ns> rollout status statefulset/<fullname>`.

## HA / replication

Set `replicaCount` > 1 to get a StatefulSet with N pods. Multi-provider
replication (every node accepts writes, CSN-based conflict resolution) is
enabled automatically whenever `replicaCount > 1` — set `replication.enabled`
explicitly to override that inference. The peer list
(`LDAP_REPLICATION_PEERS`) is generated from `replicaCount` and the headless
Service, and passed into the image; the image never has to guess K8s
topology. `PodDisruptionBudget` and `topologySpreadConstraints` are also only
rendered when `replicaCount > 1`.

See [docs/ha-profile.md](../../docs/ha-profile.md) for the binding HA topology
profile (D11–D13), failure modes and recovery matrix, reference RPO/RTO SLAs, and
observability boundaries.

> **Read before any restart or upgrade of a replicated release.** A pod that restarts (also
> by crash, upgrade or eviction) while others are written to can silently lose acknowledged
> entries on some or all pods ([#545](https://github.com/dasomel/ldapium/issues/545)) or
> bring deleted entries back ([#536](https://github.com/dasomel/ldapium/issues/536)).
> `contextCSN` ends up equal. Up to 0.4.1 no alert fires; releases after 0.4.1 have
> [an alert for different entry counts](#alerts-and-what-to-do-when-one-fires) (new image and
> chart, PrometheusRule on), and its silence proves nothing. There is no complete fix: releases up to and
> including 0.4.0 have none, 0.4.1 and later patch one cause of #545
> ([limits](../../docs/changes/issue-545/CHANGE.md#limits)) and not #536. #545 was tested on
> 0.3.3; #536 on 0.3.3 is inferred.
>
> Prevention: take a backup and keep it safe, stop writes (including logins that write
> password-policy state), and restart only while the network between pods is healthy.
> `helm upgrade` replaces pod after pod without comparing them and the chart cannot pause it,
> so keep writes stopped for the whole rollout. Afterwards compare all pods
> (`scripts/replication-sessionlog.sh check -n <ns> -r <release>` from a `main` checkout).
> An entry lost on all pods shows only against a backup. Commands and repair:
> [troubleshooting](../../docs/troubleshooting.md#before-you-restart-a-replicated-node).

### New clusters and empty volumes

`ordinal 0` (serverID 1) creates a new directory only when every other pod has answered
and shown that it is empty; if any pod holds data it joins that one instead, and
otherwise it waits (issue #528). While it waits the pod **is Ready**, so that
`OrderedReady` starts the next one, but binds fail with `49` and its log says
`WAITING` with the reason.

- In a new install the directory appears once the last pod has started, a few seconds
  after it on the other pods. `helm install --wait` returning is not proof that every
  pod has it; `helm test` waits for it (`tests.timeoutSeconds`).
- One pod that cannot be scheduled delays the directory until it starts. Only if this is
  a brand-new cluster with no data anywhere:
  `kubectl -n <ns> exec <fullname>-0 -c openldap -- touch /var/lib/openldap/run/confirm-new-cluster`.
- With `replication.bindDN` or a separate replication password over `ldap://`, emptiness
  cannot be proven: enable TLS, or confirm as above.
- While pod 0 waits, the client Service routes to it: clients get `49`, and backup jobs
  fail until the directory exists.
- Scaling an existing single replica up does not wait: pod 0 already has its data. While
  any pod runs an older image, raise `replicaCount` **by one at a time** and compare entry
  counts before the next
  ([how](../../docs/troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data)).

A new or rebuilt pod stays closed until it holds a complete copy of the data (#534): it
accepts no client operation and no peer replicates from it. While every peer answers, such
a pod is **not Ready**, so the client Service leaves it out. While a peer does not answer
(for example the next pod of a scale-up, which is not created yet) it is Ready, because an
ordered rollout may need that; clients that reach it get `53`, or `49` for a user's bind
([all answers](../../image/README.md#the-first-copy-of-the-data)). A peer that goes away is
noticed after about 15 to 45 seconds; one that vanishes while the copy is being compared
with it only when that query ends, up to 10 minutes. Ready and `helm install --wait` are
not proof that every pod is open.

A pod that is closed and not Ready holds a rolling update
([the way out](../../docs/troubleshooting.md#an-unfinished-first-synchronisation)). A pod
that logs `WAITING` names the reason; only after reading
[The first copy of the data](../../image/README.md#the-first-copy-of-the-data):
`kubectl -n <ns> exec <pod> -c openldap -- touch /var/lib/openldap/run/confirm-first-sync`.

Details: [image/README.md](../../image/README.md#waiting-for-the-peers).

### Replication compatibility matrix

This is the supported and tested boundary, not a claim that every OpenLDAP
topology works with this chart. Re-test a row whenever the image's OpenLDAP
version or the replication configuration changes.

| Layer | Supported / verified combination | Evidence |
|---|---|---|
| OpenLDAP | 2.6.16, compiled from the upstream source tarball plus six carried patches (#432, #539, #545, #560, #566, and the #541 clock guard) | `image/Dockerfile`; the chart's image E2E workflows build that source before install. |
| Database backend | `back-mdb` for the directory data and the optional accesslog database; `auditlog` is an overlay that writes a file, not a database | `image/ldifs/01-cn-config.ldif`; backup/restore preserves MDB operational attributes. |
| Standalone | One StatefulSet provider with replication disabled | `helm test` and the standalone TLS scenario in `.github/workflows/e2e.yml`. |
| HA topology | Three in-cluster StatefulSet providers, N-way multi-provider `syncrepl` with `refreshAndPersist`; every provider accepts writes and same-entry conflicts use OpenLDAP's CSN last-writer-wins behavior (D11) | `.github/workflows/replication-chaos-e2e.yml` verifies failure, partition healing, same-entry conflict observation, and convergence. |
| Peer transport | `ldap://` inside the cluster, or `ldaps://` with a CA mounted and `tls.caFile` configured for strict peer-certificate verification | The TLS E2E verifies that a 3-provider install uses only `ldaps://`, rejects an invalid peer certificate, and converges a write. |
| Bootstrap / recovery | One-provider offline LDIF seed or offline restore into ordinal `-0`, then add providers, which copy while closed, for initial refresh | `replication-chaos-e2e.yml` and `backup-restore.yml` verify seed/restore followed by 3-provider convergence. |

The following combinations are **not supported**: a non-MDB backend; OpenLDAP
versions other than the image-pinned version; Mirror mode, Active-Standby (D11),
single-writer standby fencing, or provider/consumer topologies; independently
bootstrapped data on every provider; and cross-site or multi-DC replication (D13;
supported cross-site DR is backup shipping + offline restore). Do not infer
compatibility from an OpenLDAP feature existing upstream. In particular, a
replicated restore requires the procedure in
[Restoring a replicated deployment](#restoring-a-replicated-deployment), not
loading the same backup into every pod. See [docs/ha-profile.md](../../docs/ha-profile.md)
for details and rationale.

## Scale / Performance

"This holds up to N entries" is a claim; [docs/scale-benchmarks.md](../../docs/scale-benchmarks.md)
is the reproducible measurement behind it — offline `slapadd` load throughput,
search throughput/latency (with the p50/p95/p99 SLO thresholds to judge them
against), and write + multi-provider replication convergence, plus the local
reproduction scripts (`scripts/bench-*.sh`) to re-run all three against your
own hardware. `olcDbMaxSize` (`ldap.dbMaxSize` above) must be sized for your
target entry count before a load benchmark means anything — see that
document for why.

## TLS

`tls.enabled=true` mounts `tls.existingSecret` at `/etc/openldap/tls`, adds an
LDAPS listener on 636, and — on a replicated install — points every
`olcSyncrepl` provider at `ldaps://` instead of `ldap://`. The image sets
`LDAPTLS_REQCERT=demand` (OpenLDAP's own client default), so a certificate that
does not verify against the configured CA fails the connection rather than
quietly falling back to plaintext. `olcTLSProtocolMin: 3.3` (OpenLDAP's own
encoding for TLS 1.2 — not a version of this image) is also set unconditionally
whenever TLS is enabled: an explicit floor this project chose, rather than
whatever the linked OpenSSL build happens to default to. Not configurable —
nothing deploying in 2026 wants it lower.

The Secret is the standard Kubernetes TLS shape plus the CA:

| Key | Required | Used as |
|---|---|---|
| `tls.crt` | yes | `olcTLSCertificateFile` |
| `tls.key` | yes | `olcTLSCertificateKeyFile` |
| `ca.crt` | when `tls.caFile` is set | `olcTLSCACertificateFile` — also what clients and syncrepl verify peers against |

The certificate has to cover both names a peer may connect to: the Service,
`<release>-ldapium.<ns>.svc.<clusterDomain>`, and the per-pod headless name,
`*.<release>-ldapium-headless.<ns>.svc.<clusterDomain>`, which is the one
syncrepl uses.

### Private CA, replication and metrics

A private CA needs `tls.caFile`: with it empty, syncrepl verifies peers
against the image's public roots only and does not read `ca.crt` from the
Secret, so replication fails. With it set, only that CA file is trusted.

The metrics sidecar follows the same rule, so that it can read its peers'
`contextCSN` over `ldaps://`. It gets a copy of the CA file alone (never
`tls.key`); `tls.caFile` must therefore be a key of the TLS Secret
(`/etc/openldap/tls/<key>`) or a file shipped in the image. The exporter is
stricter than OpenLDAP in one way: a peer certificate needs a subject
alternative name, a CN alone is rejected.

The exporter, like `slapd`, loads the CA once: after a CA change, restart the
pods as below.

### Renewing a certificate

`slapd` reads its key material once, at startup. Updating the Secret replaces
the files under `/etc/openldap/tls` but not what is being served, so a renewal
is two steps — update, then restart:

```bash
kubectl -n <ns> create secret generic <tls-secret> \
  --from-file=tls.crt=new.crt \
  --from-file=tls.key=new.key \
  --from-file=ca.crt=ca.crt \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n <ns> rollout restart statefulset/<fullname>
kubectl -n <ns> rollout status statefulset/<fullname>
```

With `replicaCount > 1` that is a rolling restart behind the
`PodDisruptionBudget`: pods leave the Service's endpoints one at a time, so
LDAPS keeps answering throughout. A single-replica install has no second node
to answer, so it is unavailable for the length of one pod restart — schedule it
rather than discovering it.

Replacing the **CA** is two rotations, not one. Publish a `ca.crt` holding both
the old and the new CA and restart, so every pod trusts both; then issue leaf
certificates from the new CA and restart again; then drop the old CA. Done in a
single step it breaks replication, because a pod that has already restarted
presents a certificate the pods that have not restarted do not yet trust.

### What CI verifies

`.github/workflows/sssd-e2e.yml` installs the chart with the UI disabled,
seeds an RFC 2307 POSIX user and group, and runs a disposable client with a
real SSSD NSS daemon. It proves `getent` and `id` identity resolution only;
it does not claim PAM authentication or login-session coverage.

The `tls` job in `.github/workflows/e2e.yml` runs against a standalone and a
3-node install and uploads a `tls-evidence-<scenario>` artifact holding the
served certificate, the `cn=config` TLS attributes, and the rotation samples:

- authenticated LDAPS bind with strict verification
- an unknown CA, a name the certificate does not cover, and an expired
  certificate are each rejected
- the TLS 1.2 floor is actually enforced, not merely present in `cn=config`:
  raising `olcTLSProtocolMin` to TLS 1.3 stops a TLS 1.2 client that worked a
  moment earlier, while TLS 1.3 keeps working throughout
- the `olcTLSCipherSuite` baseline is actually enforced, not merely present
  in `cn=config`: a TLS 1.2 client offering only an ECDHE+AEAD cipher inside
  the configured baseline connects, while one offering only a static-RSA
  cipher outside it is refused
- `olcSyncrepl` uses `ldaps://` and never plaintext `ldap://`
- a write over LDAPS converges on every replica
- a certificate rotation, with LDAPS availability sampled every second from a
  pod outside the StatefulSet for the whole rolling restart, and the served
  serial asserted to have actually changed
- the "Replacing the CA is two rotations, not one" procedure above, in full:
  bundling old+new CA leaves the old-CA leaf certificate still trusted, a
  rolling leaf swap to the new CA is zero-downtime while both are still
  trusted, replication keeps converging throughout, and dropping the old CA
  afterward is verified by confirming a client that trusts *only* the
  retired CA is genuinely refused — not just that the new CA works

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Server replica count. StatefulSet only. |
| `image.repository` | `ghcr.io/dasomel/ldapium` | Placeholder — override before real use. |
| `image.tag` | `""` (→ `.Chart.Version`) | Server image tag. Empty uses the chart version, which is the release tag both images are published under. |
| `image.pullPolicy` | `IfNotPresent` | |
| `imagePullSecrets` | `[]` | |
| `nameOverride` / `fullnameOverride` | `""` | |
| `serviceAccount.create` | `true` | Also gates the UI ServiceAccount when `ui.enabled`. |
| `serviceAccount.name` | `""` | |
| `serviceAccount.annotations` | `{}` | |
| `podAnnotations` / `podLabels` | `{}` | Server pod only. |
| `ldap.rootDN` | `dc=example,dc=org` | → `LDAP_ROOT_DN`. Override for real installs. |
| `ldap.orgName` | `""` | → `LDAP_ORG_NAME` (image derives a default when unset). |
| `ldap.adminDN` | `""` | → `LDAP_ADMIN_DN` (image derives a default when unset). |
| `ldap.anonymousReadBase` | `""` | → `LDAP_ANONYMOUS_READ_BASE`. Empty keeps today's DIT-wide anonymous read of `entry`/`uid`/`objectClass`; set to a DN under `ldap.rootDN` to narrow it to that subtree only (`image/README.md`, "Access control (ACL)"). DN-shaped, so it hits the `--set` comma footgun above — use `--set-string` with an escaped comma (`--set-string 'ldap.anonymousReadBase=ou=people\,dc=example\,dc=org'`) or a values file. |
| `ldap.dbMaxSize` | `""` | → `LDAP_DB_MAX_SIZE` (`olcDbMaxSize`, bytes). Empty derives it from `persistence.data.size`. Applied at first bootstrap only. |
| `ldap.maxOpenFiles` | `4096` | → `LDAP_MAX_OPEN_FILES`: caps slapd's file-descriptor limit and so the connection table it reserves (~680 bytes per fd). Raise `resources.limits.memory` with it. |
| `ldap.logLevel` | `stats` | → `LDAP_LOG_LEVEL`. |
| `ldap.passwordHash` | `{ARGON2}` | → `LDAP_PASSWORD_HASH`. Hash scheme for cleartext password changes and the bootstrap admin hash. Applied at first bootstrap only. |
| `ldap.uniqueAttributes` | `uid,mail` | → `LDAP_UNIQUE_ATTRIBUTES`. Attributes the `unique` overlay enforces; empty omits the overlay at first bootstrap. |
| `ldap.passwordPolicyEnabled` | `true` | → `LDAP_PASSWORD_POLICY_ENABLED`. Creates the default ppolicy entry (lockout, history). |
| `ldap.passwordFailureInterval` | `900` | → `LDAP_PASSWORD_FAILURE_INTERVAL` (seconds until ppolicy forgets failed binds). |
| `ldap.limits.idleTimeout` / `writeTimeout` | `600` / `30` | → `LDAP_IDLE_TIMEOUT` / `LDAP_WRITE_TIMEOUT` (seconds). See [Hardening](#hardening). |
| `ldap.limits.connMaxPending` / `connMaxPendingAuth` | `100` / `1000` | → `LDAP_CONN_MAX_PENDING` / `LDAP_CONN_MAX_PENDING_AUTH`. |
| `ldap.limits.sockbufMaxIncoming` / `sockbufMaxIncomingAuth` | `262143` / `4194303` | → `LDAP_SOCKBUF_MAX_INCOMING` / `LDAP_SOCKBUF_MAX_INCOMING_AUTH` (bytes). |
| `ldap.limits.maxFilterDepth` | `20` | → `LDAP_MAX_FILTER_DEPTH`. |
| `ldap.limits.pagedTotal` | `""` | → `LDAP_PAGED_TOTAL_LIMIT`, rendered only when set. Stateless: `""` = hands off (no `olcLimits` rule is read or changed); a positive integer up to 2147483647 or `unlimited` = exactly one rule `users size.prtotal=<value>` appended after operator rules (an authenticated non-admin identity can then page past `olcSizeLimit` (10000); the admin DN is already exempt); `off` = remove that rule. The selector `users` is reserved while it is on (a `users` rule of another shape aborts startup); operator DN/group rules keep precedence (slapd applies the first match). Any failure to apply or verify aborts the pod start. `values.schema.json` rejects `1.5`, `0`, negatives and larger numbers at render time. Unpaged searches keep the cap and any authenticated user can page through everything their ACLs allow, so leave it empty unless an API client needs a full non-admin enumeration (`GET /api/users?limit=` returns `size_limit_exceeded` without it); set `off` (not just empty) to take the rule away. See the image README, "Paged-search total". |
| `ldap.lastBind.enabled` / `precision` | `false` / `3600` | → `LDAP_LASTBIND_ENABLED` / `LDAP_LASTBIND_PRECISION` (`pwdLastSuccess`; minimum seconds between updates per entry). Opt-in; **keep off with replication** (can revert a password change made during a partition; see [Hardening](#hardening)). Enabling it with replication fails the render unless `ldap.lastBind.allowWithReplication=true`. |
| `ldap.hardening.requireTls` | `false` | → `LDAP_REQUIRE_TLS`. Opt-in; needs `tls.enabled`, conflicts with `metrics.enabled`. |
| `ldap.hardening.disallowAnonBind` | `false` | → `LDAP_DISALLOW_ANON_BIND`. Opt-in; chart fails if `ldap.anonymousReadBase` is set, or if `ui.enabled` with a non-empty `ui.ldap.userSearchFilter`. |
| `ldap.hardening.requireAuthc` | `false` | → `LDAP_REQUIRE_AUTHC`. Opt-in; same guard as `disallowAnonBind`. |
| `tls.ecName` | `""` | → `LDAP_TLS_EC_NAME`, emitted only when non-empty. Pinning one curve can drop clients that lack it (X25519/P-256-only). |
| `ldap.modules.*` | see [Overlay modules](#overlay-modules) | → `LDAP_PPM_*`, `LDAP_DEREF_ENABLED`, `LDAP_CONSTRAINT_*`, `LDAP_NESTGROUP_ENABLED`, `LDAP_DYNLIST_ENABLED`, `LDAP_SSSVLV_MAIN_ENABLED`, `LDAP_OTP_ENABLED`. |
| `networkPolicy.enabled` | `false` | Renders a NetworkPolicy for the server pods. See [Hardening](#hardening). |
| `networkPolicy.ingressFrom` | `[{podSelector: {}}]` | Raw NetworkPolicy `from` peers allowed on 389/636 (default: same namespace). Must be non-empty: `from: []` would mean allow-all, so the chart fails to render instead. |
| `networkPolicy.monitoringNamespaceSelector` | `kubernetes.io/metadata.name: monitoring` | Namespace allowed to scrape port 9330 (only when `metrics.enabled`). |
| `auth.adminPassword` | `""` | → `LDAP_ADMIN_PASSWORD` via a chart-created Secret. Required for offline renders (`helm template`, ArgoCD/Flux) unless `existingSecret` is set; a live install generates and keeps one when empty. |
| `auth.existingSecret` | `""` | Pre-existing Secret name to source the admin password from. |
| `auth.existingSecretKey` | `admin-password` | Key within the Secret. |
| `tls.enabled` | `false` | Serves LDAPS on 636 and moves replication to `ldaps://`. See [TLS](#tls). |
| `tls.existingSecret` | `""` | Secret (standard `tls.crt`/`tls.key`, optional `ca.crt`) mounted at `/etc/openldap/tls`. |
| `tls.certFile` / `tls.keyFile` / `tls.caFile` | see values.yaml | → `LDAP_TLS_CERT_FILE` / `LDAP_TLS_KEY_FILE` / `LDAP_TLS_CA_FILE`. |
| `replication.enabled` | unset (auto: `replicaCount > 1`) | Force replication on/off. |
| `replication.clusterDomain` | `cluster.local` | Used to build peer FQDNs and the UI's default `LDAP_URL`. |
| `replication.retry` | `5 10 30 +` | → `LDAP_REPLICATION_RETRY`. |
| `replication.interval` | `00:00:00:10` | → `LDAP_REPLICATION_INTERVAL`. |
| `replication.sessionlog` | unset (image: `0`, none) | → `LDAP_REPLICATION_SESSIONLOG`, rendered only when set. A session log can lose changes (#524), and deletes a catching-up provider accepted can stay on a peer ([#545 limits](../../docs/changes/issue-545/CHANGE.md#limits)). Never changes an existing overlay: migrate existing clusters ([guide](../../docs/upgrading.md#replication-session-log-524)). Set `0` explicitly when replication uses its own bind DN/password over `ldap://`, or new, rebuilt and added pods refuse to start. If a pod refuses, do not `helm upgrade`: [procedure](../../docs/upgrading.md#a-node-that-refuses-to-start). |
| `replication.sessionlogPeerCheck` | unset (image: `true`) | → `LDAP_REPLICATION_SESSIONLOG_PEER_CHECK`. `false` skips the peer queries (the one for a new overlay sends the admin password to every `ldaps://` peer, also with a `dedicated` identity); only after checking every node. |
| `replication.clockGuard` | unset (image: `true`) | → `LDAP_REPLICATION_CLOCK_GUARD`, rendered only when set and only for replication. While a node's clock is behind, writes the other nodes would ignore are answered with busy (51), for as long as the clock was ahead; `false` accepts them and they can be lost. It does not prevent every loss. Needs an image of the release after 0.4.1 ([what a refusal means](../../docs/troubleshooting.md#writes-are-refused-with-busy-51), #541). |
| `replication.bindDN` | `""` | → `LDAP_REPLICATION_BIND_DN` (defaults to the admin DN in the image — see design contract D3). |
| `replication.existingSecret` / `existingSecretKey` | `""` / `replication-password` | Dedicated-only: the caller-owned Secret with the operator-created replication credential (required when `replication.identity=dedicated`, refused otherwise). |
| `replication.check.enabled` | `false` | Periodic replication identity check CronJob (see "Scheduled replication identity check"). Needs `replication.identity=dedicated` and `replication.check.image.*`. |
| `replication.check.schedule` / `requireConverged` / `canary` | `*/30 * * * *` / `true` / `false` | Cron schedule; strict five-pass convergence gate; opt-in directory write (one throwaway entry per run). |
| `replication.check.divergence.enabled` / `windowMinutes` / `graceSeconds` / `maxCandidates` | `false` / `45` / `5` / `500` | State-based cross-provider divergence detector (#434 / D434-2); inspects recent modifications and missing entryCSNs across providers, re-reading after graceSeconds to skip in-flight syncrepl. windowMinutes must be >= schedule interval + grace. Candidate evaluation uses paged scan and is capped at maxCandidates. |
| `replication.check.image.repository` / `tag` / `pullPolicy` | `""` / `""` / `IfNotPresent` | Required when enabled: an image with `python3` and `ldapsearch`. |
| `seed.enabled` | `false` | Mount `seed.ldifs` as a ConfigMap at `LDAP_SEED_DIR`, applied once on the first bootstrap of the node that creates the base DIT (a failed seed rolls back and retries on the next start; replicas skip seeding and receive the data by replication). This project ships no sample data by default. |
| `seed.ldifs` | `{}` | Map of filename → LDIF content. |
| `persistence.config.size` / `persistence.data.size` | `1Gi` / `2Gi` | PVC sizes for `slapd.d` and `mdb` data respectively. |
| `persistence.*.storageClassName` | `""` | |
| `persistence.*.accessModes` | `[ReadWriteOnce]` | |
| `resources` | requests only, conservative limit | LDAP is memory/mmap-bound; no default cpu limit. |
| `podSecurityContext.fsGroup` | `999` | Matches the image's uid (verified via `docker run ... id`). |
| `securityContext` | non-root, all caps dropped, read-only rootfs | See in-file comments for why `readOnlyRootFilesystem: true` is safe here (emptyDir at `/tmp` and the ldapi run dir). |
| `service.type` | `ClusterIP` | |
| `service.ldapPort` / `service.ldapsPort` | `389` / `636` | `ldaps` only exposed when `tls.enabled`. |
| `pdb.enabled` / `pdb.minAvailable` | `true` / `1` | Only rendered when `replicaCount > 1`. |
| `backup.enabled` | `false` | Renders a CronJob + PVC that dumps the directory via `ldapsearch` on a schedule. Replication is not backup — see in-file comment. |
| `backup.schedule` | `0 2 * * *` | Cron syntax, cluster local time. |
| `backup.retentionDays` | `7` | Backup files older than this are deleted at the end of each successful run. |
| `backup.concurrencyPolicy` | `Forbid` | The backup PVC has a single writer by design. |
| `backup.successfulJobsHistoryLimit` / `failedJobsHistoryLimit` | `3` / `3` | |
| `backup.backoffLimit` | `2` | Caps retries of a wedged/misconfigured run. |
| `backup.activeDeadlineSeconds` | `3600` | Kills a stuck run instead of blocking every future scheduled run under `Forbid`. |
| `backup.recordToDirectory` | `true` | Record each successful backup under `ou=operations` so the UI can show "last backup" via a plain LDAP read. See Backup / Restore below. |
| `backup.persistence.size` / `storageClassName` / `accessModes` | `5Gi` / `""` / `[ReadWriteOnce]` | Separate PVC from `persistence.data` — survives the server's own PVC being lost or recreated. |
| `backup.resources` | small requests + memory limit | |
| `backup.podSecurityContext` / `securityContext` | same shape/uid as the server | Non-root uid/gid 999, all caps dropped, read-only rootfs (writes go to the backup PVC and an `emptyDir` `/tmp`). |
| `topologySpreadConstraints` | `[]` | Sane hostname-spread default injected when empty and `replicaCount > 1`. |
| `nodeSelector` / `tolerations` / `affinity` | `{}` / `[]` / `{}` | |
| `startupProbe` / `livenessProbe` / `readinessProbe` | see values.yaml | All exec `ldapwhoami` over the ldapi socket, matching the image's own `HEALTHCHECK`. |
| `ui.enabled` | `false` | |
| `ui.image.repository` / `ui.image.tag` | `ghcr.io/dasomel/ldapium-ui` / `""` (→ `.Chart.Version`) | UI image; empty tag uses the chart version, like `image.tag`. |
| `ui.replicaCount` | `1` | |
| `ui.service.type` / `ui.service.port` | `ClusterIP` / `8080` | |
| `ui.ldap.url` | `""` (→ this release's server Service) | → `LDAP_URL`. |
| `ui.ldap.baseDN` | `""` (→ `ldap.rootDN`) | → `LDAP_BASE_DN`. |
| `ui.ldap.userSearchBase` / `groupSearchBase` / `userCreateBase` / `groupCreateBase` | `""` | → matching `LDAP_*_BASE` vars. |
| `ui.ldap.userSearchFilter` | `(uid=%s)` | → `LDAP_USER_SEARCH_FILTER`. Set empty for DN-only login. |
| `ui.ldap.startTLS` | `false` | → `LDAP_START_TLS`. |
| `ui.ldap.tlsCACert` | `""` | → `LDAP_TLS_CA_CERT`. |
| `ui.ldap.tlsInsecureSkipVerify` | `false` | → `LDAP_TLS_INSECURE_SKIP_VERIFY`. |
| `ui.session.existingSecret` / `existingSecretKey` / `secret` | `""` / `session-secret` / `""` | → `SESSION_SECRET`. When `existingSecret` and `secret` are unset a live install generates 48 bytes once and reuses them via `lookup`; offline renders (`helm template`, ArgoCD/Flux) fail unless `existingSecret` or `secret` is set. An explicit `secret` must be at least 32 bytes (the UI refuses to start with less). |
| `ui.session.ttl` | `30m` | → `SESSION_TTL`. |
| `ui.session.cookieSecure` | `true` | → `COOKIE_SECURE`. Disable only for local HTTP dev. |
| `ui.session.loginFailureLimit` | `10` | → `UI_LOGIN_FAILURE_LIMIT`. Failed `POST /api/login` attempts per client IP within the window before a `429`; `0` disables. Per pod, not cluster-wide — ppolicy lockout is the backstop across replicas. |
| `ui.session.loginFailureWindow` | `1m` | → `UI_LOGIN_FAILURE_WINDOW`. Sliding window the limit applies over. |
| `ui.session.passwordChangeFailureLimit` | `10` | → `UI_PASSWORD_CHANGE_FAILURE_LIMIT`. Failed `POST /api/users/password` attempts (wrong current password) per session+DN within the window before a `429`; `0` disables. |
| `ui.session.passwordChangeFailureWindow` | `1m` | → `UI_PASSWORD_CHANGE_FAILURE_WINDOW`. Sliding window the limit applies over. |
| `ui.basePath` | `""` | → `UI_BASE_PATH`. Context path the UI is served under (e.g. `/ldapium` behind a shared ingress); empty = origin root. The backend serves the prefix itself (no ingress rewrite) and scopes the session/SSO cookies to it; probes move to `<basePath>/api/auth/config`. Segments of `A-Z a-z 0-9 . _ ~ -` only; an invalid value, or a `ui.ingress` path that does not start with it, fails the render. The SSO client's redirect URI must include the prefix (`https://host/ldapium/api/sso/callback`). |
| `ui.cors.allowedOrigins` | `[]` | → `CORS_ALLOWED_ORIGINS` (comma-joined). Exact `scheme://host[:port]` origins that may read `/api` GET/HEAD responses cross-origin with credentials (`Vary: Origin` on every response, preflight for `GET, HEAD, OPTIONS` only). Read-only: the write Origin gate ignores the list. Wildcards, `null`, paths, userinfo and empty/out-of-range ports refuse to start; default ports are dropped. Same-site use only (the session cookie stays `SameSite=Lax`); writes are never CORS-enabled. Empty = no CORS headers. |
| `ui.metrics.enabled` | `false` | → `METRICS_ADDR=:<port>`. UI process metrics (`ldapium_ui_*`) on a separate container port, served by a dedicated `<release>-ldapium-ui-metrics` Service; the port is never on the public UI Service. Unauthenticated, so reachability is limited by `ui.metrics.networkPolicy.from`. slapd has its own exporter (`metrics.*`). |
| `ui.metrics.port` | `9331` | Metrics container/Service port; must not be `8080` (the UI container's own HTTP listener; the render fails). |
| `ui.metrics.networkPolicy.from` | `[]` | **Required with `ui.metrics.enabled`** (an empty list fails the render): raw NetworkPolicy peers allowed to scrape the metrics port, e.g. `- namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}`. Renders a NetworkPolicy that selects the UI pods, so the HTTP port is admitted explicitly through `ui.networkPolicy.httpFrom` (default empty = every source, as before); your CNI must still let kubelet probes through. |
| `ui.networkPolicy.httpFrom` | `[]` | Peers allowed on the UI HTTP port when the UI NetworkPolicy exists. Empty = no `from` (every source). |
| `ui.metrics.serviceMonitor.enabled` / `ui.metrics.podMonitor.enabled` | `false` | Prometheus Operator monitors for the UI metrics Service / pods (`interval` and `scrapeTimeout` under each). Need `ui.metrics.enabled`. |
| `ui.trustedProxies` | `private` | → `UI_TRUSTED_PROXIES`. How the login limiter resolves a client IP: `private` trusts loopback/link-local/private-net hops (an in-cluster ingress); a comma-separated CIDR list trusts ONLY those listed hops (not a superset of `private`; a peer outside the list, even a private or loopback one, is never trusted, so list every proxy CIDR explicitly); `none` ignores `X-Forwarded-For` and keys on the raw TCP peer (only correct with no proxy in front). A multi-CIDR list hits the `--set` comma footgun above — use a `-f values.yaml` file or escape the commas (`\,`). |
| `ui.idempotency.enabled` | `false` | Opt-in `Idempotency-Key` for the core user/group writes (→ `UI_IDEMPOTENCY_ENABLED`, #216). The records live in the UI process's memory and a restart forgets them (an interrupted request's directory effect cannot be recovered), so the chart renders `strategy: Recreate` and sets the env to `true` only when `ui.replicaCount` is `1`; with 2 or more replicas it stays `false` (keyed writes get `422 idempotency_unsupported`) and `NOTES.txt` warns. Backup start keys do not need this switch: with `ui.backups.enabled` the chart sets `UI_IDEMPOTENCY_KEY_FILE` to a private `.idempotency/key` in the backup PVC (0600/0700, created once) and the key is kept in the durable job record. `If-Match` is node-local: against a multi-provider replicated directory it is evaluated on the receiving node only. |
| `ui.sso.enabled` | `false` | Enables Keycloak OIDC SSO and disables LDAP password login. |
| `ui.sso.issuerURL` | Beluga realm issuer | → `SSO_ISSUER_URL`. Required when SSO is enabled. |
| `ui.sso.clientID` | `""` | Confidential OIDC client ID. Required when SSO is enabled. |
| `ui.sso.adminRole` | `ldap-admin` | Required Keycloak realm role → `SSO_ADMIN_ROLE`. |
| `ui.sso.existingSecret` / `existingSecretKey` | `""` / `oidc-client-secret` | Existing Secret/key holding the confidential OIDC client secret. Required when SSO is enabled. |
| `ui.sso.callbackOrigins` | `[]` | Exact browser origins → `SSO_CALLBACK_ORIGINS`; required when SSO is enabled. |
| `ui.ldapServiceAccount.existingSecret` | `""` | Existing Secret holding the dedicated LDAP UI service account's DN and password. Required when SSO is enabled. |
| `ui.ldapServiceAccount.dnKey` / `passwordKey` | `ldap-service-account-dn` / `ldap-service-account-password` | Keys in `ui.ldapServiceAccount.existingSecret`. |
| `ui.machineAuth.enabled` | `false` | Opt-in machine bearer authentication for the read-only HTTP API (#214; see [Machine bearer authentication](#machine-bearer-authentication)). Off renders nothing: the manifests are byte-identical to a chart without the feature. |
| `ui.machineAuth.issuerURL` / `audience` | `""` / `""` | → `MACHINE_OIDC_ISSUER_URL` (https only; empty with `ui.sso.enabled` inherits the SSO issuer) / `MACHINE_OIDC_AUDIENCE` (required, never `account`). |
| `ui.machineAuth.allowedClients` | `[]` | Required. `- id: svc` + `scopes: [...]` per service client, rendered as `MACHINE_ALLOWED_CLIENTS=id=scope,scope;…`. The schema accepts only the eight known read scopes: the chart is read-only for write scopes by design (#394), so a write-scope client is configured outside the chart. |
| `ui.machineAuth.ldapBindDN` / `existingSecret` / `existingSecretKey` | `""` / `""` / `machine-ldap-bind-password` | Required. The dedicated LDAP account; its password is read from the existing Secret only (the chart never creates or prints it). |
| `ui.machineAuth.extraRootDNs` | `[]` | Added to the derived `MACHINE_LDAP_ROOT_DNS` (`ldap.adminDN`, default `cn=admin,<ldap.rootDN>`, joined with `;`). The monitor/accesslog/config rootdns are built into the application. |
| `ui.machineAuth.tokenMaxTTL` / `clockSkew` / `jwks.*` | `10m` / `30s` / `10m`,`1h`,`30s` | → `MACHINE_TOKEN_MAX_TTL`, `MACHINE_CLOCK_SKEW`, `MACHINE_JWKS_CACHE_TTL`/`_MAX_STALE`/`_MIN_REFRESH`. |
| `ui.machineAuth.authFailureLimit` / `authFailureWindow` / `rateLimit.rps` / `rateLimit.burst` / `clientConcurrency` / `maxConcurrency` / `maxAuthConcurrency` / `ipLimiterMax` | `10` / `1m` / `5` / `10` / `4` / `8` / `16` / `10000` | The limits of `docs/api.md` ("Machine bearer authentication"), per UI pod. |
| `ui.machineAuth.requestTimeoutSeconds` | `10` | → `MACHINE_REQUEST_TIMEOUT` (1-300 s); the pod's `terminationGracePeriodSeconds` becomes `max(30, value+15)` while the feature is on. |
| `ui.machineAuth.write.enabled` | `false` | Opt-in machine write scope (#285, change package `machine-write-scope`) → `MACHINE_WRITE_ENABLED`. Off renders nothing (byte-identical to a chart without it). On **fails the render** unless `ui.machineAuth.enabled`, `ui.idempotency.enabled` and exactly one UI replica (`ui.replicaCount=1`; the idempotency store is process memory, a persistent store is a separate change) hold. The chart has no UI HPA/PDB. It opens no operation by itself. |
| `ui.machineAuth.write.data.bindDN` / `existingSecret` / `existingSecretKey` | `""` / `""` / `machine-ldap-write-data-password` | `W_data` identity → `MACHINE_WRITE_DATA_BIND_DN` / `_BIND_PASSWORD`. Required when write is on; the password is a Secret reference only (no inline value exists). The DN must differ from `ui.machineAuth.ldapBindDN` and the LDAP administrator, and the Secret key must not be reused. |
| `ui.machineAuth.write.lock.enabled` / `bindDN` / `existingSecret` / `existingSecretKey` | `false` / `""` / `""` / `machine-ldap-write-lock-password` | Optional `W_lock` identity → `MACHINE_WRITE_LOCK_*`; distinct from `W_data`, the read identity and the administrator. |
| `ui.machineAuth.write.cred.enabled` | `false` | v2c `W_cred` compartment, machine `setPassword` (#379, T-026) → `MACHINE_WRITE_CRED_ENABLED`. Off renders nothing. On fails the render unless `write.enabled` and every value below except `policyDNs` are set, each identity (cred, reader) differs from the read, data and lock identities and the administrator, and no Secret key is reused; never next to `audit.enabled=true` (D379-14) or an `audit.accessLog.ops` list holding `extended`/`all` (F-7). Needs the LDAP side of `docs/machine-write-account.md` section 8 (including the 8.1 no-lockout policy of `W_cred`). Turning it on narrows machine `deleteUser` (and `W_data`'s direct LDAP modrdn) to entries `W_data` created (Q16). |
| `ui.machineAuth.write.cred.bindDN` / `existingSecret` / `existingSecretKey` | `""` / `""` / `machine-ldap-write-cred-password` | `W_cred` → `MACHINE_WRITE_CRED_BIND_DN` / `_BIND_PASSWORD` (Secret reference only). |
| `ui.machineAuth.write.cred.subtrees` / `pendingPolicyDN` / `policyDNs` | `[]` / `""` / `[]` | → `MACHINE_WRITE_CRED_SUBTREES` (`client=dn\|dn;…`, each client needs a `write.subtrees` entry) / `_PENDING_POLICY_DN` / `_POLICY_DNS` (`;`-joined, omitted when empty). |
| `ui.machineAuth.write.cred.minLength` / `rateLimitRPS` / `pendingTTL` | `12` / `1` / `24h` | → `MACHINE_WRITE_CRED_MIN_LENGTH` (12-1024) / `_RATE_LIMIT_RPS` (1-10) / `_PENDING_TTL`. |
| `ui.machineAuth.write.cred.aclReader.dn` / `existingSecret` / `existingSecretKey` | `""` / `""` / `machine-ldap-cred-acl-reader-password` | The `cn=config` reader of the run-time premise checks (D379-16, guide 8.8) → `MACHINE_WRITE_CRED_ACL_READER_DN` / `_PASSWORD` (Secret reference only). |
| `ui.machineAuth.write.cred.canaries` | `[]` | `- withPassword` / `unmarked` / `pending` per set (guide 8.8), one set inside every cred subtree → `MACHINE_WRITE_CRED_CANARIES` (`a\|b\|c;…`). |
| `ui.machineAuth.write.subtrees` / `groups` | `[]` / `[]` | Required non-empty when write is on. `- client: <id>` + `dns: [...]` per client (a client must be in `allowedClients`; a `groups` client needs a `subtrees` entry) → `MACHINE_WRITE_SUBTREES` / `MACHINE_WRITE_GROUPS` (`client=dn\|dn;…`). |
| `ui.machineAuth.write.privilegedGroups` | `[]` | Required non-empty when write is on → `MACHINE_WRITE_PRIVILEGED_GROUPS` (`;`-joined deny set). |
| `ui.machineAuth.write.groupSeedDN` | `""` | → `MACHINE_WRITE_GROUP_SEED_DN` (v2b `createGroup` placeholder member, D379-3; must be a direct child of the W_data bind DN's container, #394); empty renders nothing. Note: `allowedClients` scopes in this chart are still limited to the read scopes by `values.schema.json`, so the write scopes themselves cannot be granted through the chart yet. |
| `ui.machineAuth.write.limits.rps` / `burst` / `globalSlots` | `1` / `2` / `2` | → `MACHINE_WRITE_RATE_LIMIT_RPS` (1-100) / `_BURST` (1-100) / `MACHINE_WRITE_GLOBAL_SLOTS` (1-64), per UI pod. |
| `ui.ingress.enabled` | `false` | |
| `ui.ingress.className` / `annotations` / `hosts` / `tls` | see values.yaml | Standard `networking.k8s.io/v1` Ingress shape. |

## Machine bearer authentication

`ui.machineAuth.enabled=false` is the default and renders nothing. Turning it on
lets a Keycloak service-account token call the eight read-only GET operations as
one dedicated least-privilege LDAP account (design: `docs/changes/machine-principal-auth`).
The chart only wires configuration; what it does **not** do:

- It never creates, derives or prints a Secret. The bind password is a
  `secretKeyRef` to `ui.machineAuth.existingSecret`. The local-test switch
  `MACHINE_OIDC_INSECURE_HTTP` is not a value, and the values schema rejects
  unknown keys under `ui.machineAuth`.
- It does not create the LDAP account or its ACL (an operator step, see the
  change package); the account must not be the admin, a backup/profile admin or
  the SSO service account, or the UI refuses to start.
- It refuses `ui.trustedProxies=private` (the default) while enabled: set the
  ingress CIDRs or `none`, and make the ingress overwrite any client-supplied
  `X-Forwarded-For`, otherwise a client on the internal network can pick its own
  address and dodge the per-IP failure throttle.
- It adds no NetworkPolicy. If your cluster restricts egress, the UI pods must
  reach the OIDC issuer (discovery and JWKS) in addition to the directory.

Rendering fails, listing everything missing, unless `audience`, `allowedClients`,
`ldapBindDN`, `existingSecret` (and `issuerURL`, unless `ui.sso.enabled` supplies
the issuer) are set. `MACHINE_LDAP_ROOT_DNS` is derived from `ldap.adminDN`
(default `cn=admin,<ldap.rootDN>`), with `;` between entries because a DN
contains commas. Limits are per UI pod. For an emergency block, remove the
client from `allowedClients` (or disable the feature) and replace **every** pod:
revoking the Keycloak client alone does not invalidate tokens already issued.

**Secrets by reference.** The only secret is the machine LDAP bind password, passed as
a `secretKeyRef` to `ui.machineAuth.existingSecret` / `existingSecretKey` (default key
`machine-ldap-bind-password`); create that Secret yourself. Keycloak client secrets
never reach ldapium, which only verifies token signatures with the issuer's public
keys. `MACHINE_OIDC_ALGS`, `MACHINE_SA_USERNAME_PREFIX` and `MACHINE_OIDC_INSECURE_HTTP`
are not chart values (they keep their defaults); the full variable list with bounds is
in [`ui/README.md`](../../ui/README.md#machine-bearer-authentication).

**Ingress logging is required for a complete record.** The application writes one
`event=machine_access` line for every `Authorization`-carrying request that reaches a
handler. Requests the Go HTTP server rejects before a handler (oversized headers 431,
a malformed request line, header read timeouts, TLS or HTTP/2 pre-handler errors, and
anything stopped where TLS terminates at the ingress) are recorded nowhere by the
application, and in a directly exposed deployment nowhere at all
(`docs/audit-event-schema.md`, D25). Turn on access logging on the ingress, load
balancer or proxy in front of the UI if you need that record.

**Pod replacement.** `terminationGracePeriodSeconds` is `max(30, requestTimeoutSeconds+15)`
while the feature is on. The UI server's own graceful shutdown wait is derived from the
same setting: `max(10 s, 10 s auth phase + MACHINE_REQUEST_TIMEOUT + 5 s)` (capped at 315 s) with machine
auth on, 10 s with it off, so it never exceeds the pod's grace period.
Emergency block and rollback procedures, including how to confirm that every old pod
is gone: [`docs/machine-auth-operations.md`](../../docs/machine-auth-operations.md).
Keycloak client requirements: [`docs/machine-keycloak-client.md`](../../docs/machine-keycloak-client.md).

## Hardening

**Group A, on by default.** `ldap.limits.*` are always rendered and the image
reconciles them into `cn=config` on **every** start, so a values change or
chart upgrade takes effect at the next pod restart.
`ldap.passwordFailureInterval` is different: it lands on the default ppolicy
entry at first bootstrap only, so changing it later needs an `ldapmodify` of
`pwdFailureCountInterval` (or a fresh volume). Upgrades do change wire behavior
for older installs: connections idle longer than 600 s are closed (a pooled
client that does not health-check may see one failed request), and filters
nested deeper than 20 are refused. `connMaxPending*` and `sockbufMaxIncoming*`
pin slapd's compiled defaults explicitly rather than newly capping anything.
Values switched off are removed from `cn=config` only when they still hold the
value the image wrote; an operator's own `ldapmodify` value is left alone.
`ldap.lastBind.*` is opt-in (`false`):
when enabled, each successful bind updates `pwdLastSuccess` at most once per
`ldap.lastBind.precision` seconds per entry, and that write replicates.
**WARNING:** keep lastBind disabled on multi-provider deployments. In one
observed run (single run, not repeated) a bind on a partitioned node wrote
`pwdLastSuccess` with a newer `entryCSN`, and after reconnect last-write-wins
reverted a password change made on another node (the new password failed, the
old one worked on both nodes). It can undo password changes and lockouts made
elsewhere during a partition. The chart refuses `ldap.lastBind.enabled=true`
with replication unless `ldap.lastBind.allowWithReplication=true`.
`tls.ecName` is unset by default; pinning a single curve (e.g. `secp384r1`)
can drop clients that only offer X25519 or P-256.

**Group B, opt-in, can break working clients.** All default `false`:

| Flag | Breaks |
|---|---|
| `ldap.hardening.requireTls` | Any plain `ldap://` client, including the chart's metrics exporter sidecar. The chart fails to render unless `tls.enabled=true`, and also when `metrics.enabled=true`. The backup CronJob, `helm test` pod and UI default URL already switch to `ldaps://` when `tls.enabled`. |
| `ldap.hardening.disallowAnonBind` / `requireAuthc` | The anonymous uid-to-DN lookup that SSSD, Keycloak federation and the UI's bare-uid login (`ui.ldap.userSearchFilter`) rely on. The chart fails to render if either is set together with `ldap.anonymousReadBase`, or with `ui.enabled` and a non-empty `ui.ldap.userSearchFilter` (set it to `""` for full-DN login); moving those clients to a bind DN is your responsibility. |

With `requireTls`, the UI needs a TLS connection too. Leaving `ui.ldap.url`
empty gives it `ldaps://` automatically (since `tls.enabled` is required). If
you set `ui.ldap.url` to a plain `ldap://` URL, set `ui.ldap.startTLS=true`
(and `ui.ldap.tlsCACert` if the CA is private) or the chart refuses to render.
See `ui/README.md` (`LDAP_START_TLS`).

**NetworkPolicy.** `networkPolicy.enabled=true` selects the server pods and so
turns on default-deny ingress for them. Allowed: 389/636 from
`networkPolicy.ingressFrom` (default: any pod in the release namespace), from
the chart's own server pods (replication), from the UI pod when `ui.enabled`,
from the backup pods when `backup.enabled`, and 9330 from
`networkPolicy.monitoringNamespaceSelector` when `metrics.enabled`. Egress is
not restricted. It has no effect on a cluster whose CNI does not enforce
NetworkPolicy. If you narrow `ingressFrom`, list every namespace that hosts an
LDAP client (SSSD gateways, Keycloak).

## Overlay modules

`ldap.modules.*` maps one-to-one to image env vars. Toggling one changes
`cn=config` on the next restart.

| Value | Default | Env | Why / when |
|---|---|---|---|
| `ppmEnabled` / `ppmMinClasses` | `true` / `1` | `LDAP_PPM_ENABLED` / `LDAP_PPM_MIN_CLASSES` | Password quality checks; raise `ppmMinClasses` to require more character classes. ppm counts ASCII character classes only, so a Hangul-only passphrase is rejected when `ppmMinClasses` > 1. The chart always sets the env var, so the value is re-applied to the default policy on every start (written offline, per node, not replicated). Downgrading needs `ppmEnabled=false` first, see [Rollback](#rollback-and-downgrade). |
| `derefEnabled` | `true` | `LDAP_DEREF_ENABLED` | Lets clients fetch referenced entries (group members) in one search. |
| `constraintEnabled` / `constraintMailRegex` | `true` / `^[^@[:space:]]+@[^@[:space:]]+$` | `LDAP_CONSTRAINT_ENABLED` / `LDAP_CONSTRAINT_MAIL_REGEX` | Rejects malformed `mail` on write. |
| `nestgroupEnabled` | `false` | `LDAP_NESTGROUP_ENABLED` | Nested-group expansion; interacts with memberof, so verify `memberOf` results before relying on it. |
| `dynlistEnabled` | `false` | `LDAP_DYNLIST_ENABLED` | Dynamic groups: `groupOfURLs` members computed at search time. Fails to render with replication enabled (computed values would enter the syncrepl stream). |
| `sssvlvMainEnabled` | `false` | `LDAP_SSSVLV_MAIN_ENABLED` | Server-side sort / virtual list view; costs memory per sorted search, enable only for clients that need it. |
| `otpEnabled` | `false` | `LDAP_OTP_ENABLED` | OTP overlay; needs its schema and per-user OTP data provisioned. |

## Machine bearer authentication: LDAP account and ACL

`ui.machineAuth.*` wires the UI configuration only; the LDAP side is an operator
step the chart never performs. Machine requests run as one dedicated read-only LDAP
account, which needs three `olcAccess` rules on the main database of **every** LDAP
pod (`cn=config` ACLs are per node and are lost with a fresh `config` volume): follow
[`docs/machine-ldap-account.md`](../../docs/machine-ldap-account.md) and verify the
rule order before enabling the feature. Do not combine it with
`LDAP_REPLICATION_IDENTITY=prepare` on the LDAP image (rule-order conflict, D30; tracked as T-034).

## Keycloak SSO

`ui.sso.enabled=false` is the default and keeps the original LDAP password
form and per-user LDAP bind behavior. Enabling it makes the UI SSO-only:
`POST /api/login` rejects password logins, and every browser starts the
Keycloak authorization-code + PKCE flow.

The chart intentionally uses a **confidential** OIDC client, so
`ui.sso.existingSecret` is mandatory. It also requires a separate
`ui.ldapServiceAccount.existingSecret`; `auth.adminPassword` is never reused
as the UI service account. Rendering fails with an explicit message if any
required SSO value or secret reference is absent. The chart does not create
either Secret and never provisions the LDAP account.

Create a Keycloak client in the Beluga realm with:

- issuer: `https://sso.example.com/realms/example`;
- Standard Flow (authorization code) enabled, confidential client
  authentication enabled, and PKCE method `S256`;
- `openid` and `profile` scopes, so the ID token contains
  `preferred_username`;
- a realm role `ldap-admin` (or the configured `ui.sso.adminRole`);
- an ID-token role mapper providing either an array `roles` claim or
  Keycloak's standard `realm_access.roles`.

Register exact redirect URIs for every origin in `ui.sso.callbackOrigins`.
For forwarded local development, configure both:

```text
http://127.0.0.1:5173/api/sso/callback
http://127.0.0.1:8080/api/sso/callback
```

The backend derives its callback URI from the incoming/forwarded host and
scheme, but accepts it only when its origin exactly matches
`ui.sso.callbackOrigins`; do not configure wildcards.

An SSO user's `preferred_username` is looked up as LDAP `uid` using the
existing `ui.ldap.userSearchBase` and `ui.ldap.userSearchFilter`. The
filter is required in SSO mode, is RFC 4515 escaped by the backend, and
must resolve exactly one LDAP entry. A Keycloak account with no matching
LDAP uid is refused.

The dedicated LDAP account needs ACLs for the full UI feature set: DIT
read/write, user/group CRUD, user password reset, account unlock, and the
searches those views issue. The Keycloak role is the application gate;
LDAP ACLs still limit what the service identity can do. Provision and scope
that identity deliberately—this chart does **not** create it automatically.

Example values (the referenced Secrets must already exist and contain no
values in this file):

```yaml
ui:
  enabled: true
  ldap:
    userSearchBase: ou=people,dc=example,dc=org
    userSearchFilter: "(uid=%s)"
  sso:
    enabled: true
    issuerURL: https://sso.example.com/realms/example
    clientID: ldap-ui
    existingSecret: ldap-ui-oidc
    existingSecretKey: oidc-client-secret
    callbackOrigins:
      - http://127.0.0.1:5173
      - http://127.0.0.1:8080
  ldapServiceAccount:
    existingSecret: ldap-ui-service-account
    dnKey: ldap-service-account-dn
    passwordKey: ldap-service-account-password
```

`POST /api/logout` clears the local UI session and, when Keycloak advertises
an `end_session_endpoint`, uses the server-side ID-token hint for
RP-initiated logout. Register `<origin>/login` (`<origin><ui.basePath>/login`
when `ui.basePath` is set) as a valid post-logout redirect URI for every
`ui.sso.callbackOrigins` entry. If Keycloak does not
advertise an end-session endpoint, logout remains local-only.

### Keycloak LDAP user federation

The above is Keycloak as an OIDC provider the UI relies on. The *other*
direction — Keycloak reading users and groups out of ldapium via its LDAP
user storage SPI — is a separate integration with its own settings, live-
verified end to end (LDAP write -> sync -> Keycloak group -> token `groups`
claim) by `.github/workflows/keycloak-federation-e2e.yml`. This is the same
provider `docs/client-compatibility.md`'s "Kubernetes RBAC group mapping"
section has a Kubernetes API server's `--oidc-groups-claim` ultimately
reading from.

Bind DN: use a dedicated, least-privilege identity — never `<LDAP_ADMIN_DN>`
or `cn=admin,cn=config`. The workflow's `cn=keycloak-svc,<rootDN>` needs no
bespoke ACL grant at all: the default ACL (this file's parent
`image/README.md`, "Access control (ACL)") already gives any authenticated
bind read access to every attribute except `userPassword`, which is exactly
what LDAP federation needs — search `ou=people`/`ou=groups`, read
`mail`/`sn`/`givenName`/`member` — and nothing it doesn't. It uses
`organizationalRole` + `simpleSecurityObject`, the same objectClasses
`<LDAP_ADMIN_DN>` gets, just without rootdn's ACL bypass.

Keycloak realm settings > User federation > Add Ldap providers, or the
equivalent `kcadm.sh`/Admin REST API component, with:

| Setting | Value | Why |
|---|---|---|
| Vendor | `other` | This is OpenLDAP, not one of Keycloak's named vendor presets |
| Connection URL | `ldap://<host>:389` | Plaintext inside a trusted network/namespace; see the LDAPS note below |
| Bind DN | `cn=keycloak-svc,<rootDN>` | Dedicated read-only identity, not the directory or `cn=config` admin |
| Edit mode | `READ_ONLY` | Keycloak never writes back to this directory |
| Users DN | `ou=people,<rootDN>` | |
| Username LDAP attribute | `uid` | |
| RDN LDAP attribute | `uid` | |
| UUID LDAP attribute | `entryUUID` | Operational attribute every entry already has; no schema change needed |
| User object classes | `inetOrgPerson` | |

Group mapper (`group-ldap-mapper`):

| Setting | Value | Why |
|---|---|---|
| Groups DN | `ou=groups,<rootDN>` | |
| Group name LDAP attribute | `cn` | |
| Group object classes | `groupOfNames` | |
| Membership attribute | `member` | This image ships no `memberOf` overlay instance (`memberof.la` loads but is never configured — see "Verifying an install" below); group membership has to be read from the group side |
| Membership attribute type | `DN` | `member` holds full DNs, not bare `uid`s |
| Mode | `READ_ONLY` | |

Plus user attribute mappers (`user-attribute-ldap-mapper`) for `mail` ->
`email`, `givenName` -> `firstName`, `sn` -> `lastName`, all read-only.

A group membership protocol mapper (`oidc-group-membership-mapper`,
`claim.name=groups`) on the client turns the imported groups into the
token's `groups` claim — the same claim `docs/client-compatibility.md`
documents Kubernetes's `--oidc-groups-claim=groups` reading.

**LDAPS**: this workflow deliberately runs plain `ldap://` inside a private
docker network rather than standing up a CA. `e2e.yml`'s TLS job builds one,
but it's scoped to that job's own Kubernetes Service DNS names and isn't
something a separate, non-kind workflow can reuse. TLS transport itself is
independently proven there; what this workflow proves is the federation
*contract* (attribute/group mapping, sync, and the token claim chain), which
is orthogonal to transport encryption. Terminate TLS the same way you would
for any other LDAP client (`tls.enabled=true` + `ldaps://` in Connection
URL) in a real deployment.

Trigger a sync from Keycloak (`kcadm.sh create
"user-storage/<id>/sync?action=triggerFullSync" -r <realm>`, or the realm's
User federation page) after any LDAP-side user/group change — `READ_ONLY`
federation is pull-based, not push-based; nothing in this chart or image
notifies Keycloak of a change.

## Verifying an install

```bash
helm test <release> --namespace <ns>
helm test <release> --logs        # print the report without kubectl
```

The hook runs `files/tests/directory-test.sh` in a pod built from the server
image — used only as an LDAP client, the same way the backup CronJob uses it.
Nothing test-related exists inside the image itself, so what is checked, and
whether the manifests exist at all (`tests.enabled`), is decided at install
time.

What it checks:

| Check | Catches |
|---|---|
| Authenticated root DSE search (admin-bound, so `ldap.hardening.disallowAnonBind` / `requireAuthc` do not fail it) | Service/DNS wiring, server not listening |
| Admin bind | Wrong or unsynchronised admin Secret |
| Root DN exists | Bootstrap never completed |
| Create OU + user + group, then delete | Admin identity cannot write |
| `memberOf` appears on the test user | **The memberof overlay is not actually loaded** — slapd starts happily without it, so nothing else notices |
| Duplicate `uid` and duplicate `mail` are each refused with a constraint violation, and the baseline entry survives | **The unique overlay is not actually loaded** — slapd would accept the duplicate |
| Entry reaches every peer (replicated installs) | Replication configured but not converging |

The write checks create `ou=helm-test,<rootDN>` and remove it again, deleting
any leftovers from an interrupted earlier run first. On a replicated install
they go to one specific pod rather than through the Service: the `memberOf`
assertion has to read back from the node that performed the write, since a
Service read can land on a pod the entry has not reached yet. Propagation to
the other pods is what the replication check covers. Against a directory you
would rather nothing wrote to, `--set tests.write=false` leaves only the
read-only checks. `tests.timeoutSeconds` (default `60`) is the budget for each wait: the server answering, and replication converging on each peer. With `tls.enabled` the test pod connects over `ldaps://` and mounts the TLS Secret.

A failed test pod is deliberately **not** deleted — its log is the entire
report. `helm test` again removes it before creating the next one.

## Upgrades

### Which number is which

A git tag `vX.Y.Z` publishes the chart and both images together, so the chart
version and the image tag are always the same number. `appVersion` is a
different fact — the OpenLDAP release compiled into the server image — and
`scripts/check-versions.sh` fails when those drift apart, because a released
chart once reported OpenLDAP "0.1.0".

### What is known to upgrade in place

| Upgrade | Verdict | On what basis |
|---|---|---|
| OpenLDAP patch release inside 2.6.x | in place | tested on every run: the upgrade job installs the **previous** release, writes data with it, upgrades the image, and asserts the running version changed, the data survived, writes kept working and every replica converged |
| Chart version forward, same OpenLDAP | in place | same job |
| 2.5.x → 2.6.x, or any earlier major | **not tested here** | treat it as a restore, not an upgrade: dump with the old binary, load with the new one |
| Downgrading the server image | **not tested, do not assume** | a database written by a newer `slapd` is not guaranteed readable by an older one. Roll back by restoring a backup, not by pointing the tag backwards |
| Dropping an overlay or module that the live `cn=config` still references | **breaks** | `slapd` refuses to start when `cn=config` names a module the image does not contain, so the pod never becomes ready and the rollout stalls on it |

The chart itself uses only stable APIs — `apps/v1`, `batch/v1`, `policy/v1`,
`networking.k8s.io/v1`, plus `monitoring.coreos.com/v1` when the optional
ServiceMonitor/PrometheusRule are enabled — so there is no Kubernetes version
floor beyond what those require.

### Preflight

`.github/workflows/upgrade-e2e.yml` runs these as gates rather than as advice,
in this order. Do the same:

1. **Take a backup and verify it.** The job triggers the chart's own backup
   CronJob and refuses to continue unless the run reports that it checked both
   dumps against their manifest. This is the only step that helps if the
   rollback below is not enough.
2. **Render the upgrade before applying it** (`helm upgrade --dry-run=client`)
   and confirm the image you expect is in the output. `--reuse-values` does not
   pick up chart defaults added since the installed revision — see the helm
   footguns above.
3. **Check version consistency** (`scripts/check-versions.sh`).
4. **Know which revision you are rolling back to.** `helm rollback <release>`
   with no revision goes to the previous one, which is what you want after a
   failed upgrade. Naming a number gets stale.

### Rollback and downgrade

An older image does **not** ignore attributes a newer image wrote into
`cn=config`. With `ldap.modules.ppmEnabled=true` (the default) the upgraded
volume holds `olcPPolicyCheckModule: /usr/lib/openldap/ppm.so` (and
`nestgroup.la` when enabled); an older image without `ppm.so` fails to start
slapd (`lt_dlopen ... file not found` at config load, crash loop). Before
rolling back to an image that predates these modules: upgrade values to
`ldap.modules.ppmEnabled=false` (and every opt-in module `false`), restart once
on the NEW image so the reconcile removes the wiring, then roll back. Verified
live: the reconcile removes `olcPPolicyCheckModule` from the ppolicy overlay and
`pwdUseCheckModule`/`pwdCheckModuleArg` from the default policy; the older image
then started healthy on the same volume.

### What a rolling upgrade costs

On a replicated release, stop writes first: a rolling restart under writes can silently
lose entries ([details](../../docs/troubleshooting.md#before-you-restart-a-replicated-node)).

`replicaCount > 1` upgrades one pod at a time behind the PodDisruptionBudget,
so the Service keeps a writable endpoint throughout. The upgrade job measures
this rather than asserting it: a probe pod outside the StatefulSet adds and
deletes an entry once a second for the whole rollout, and the run fails if
writes are ever refused for more than five probes in a row — an isolated
rejection as an endpoint drains is expected, a run of them means no pod was
accepting writes. Across a 2.6.13 → 2.6.14 upgrade of three replicas the most
recent CI run accepted 36 of 38 writes with a longest failure run of 1; the
same test locally accepted 52 of 52 with a longest failure run of 0.

A single-replica install has no second endpoint, so it is unavailable for the
length of one pod restart. There is no rolling anything with one pod — schedule
the window.

## Audit

`audit.enabled=true` instantiates the `auditlog` overlay, which writes an LDIF
record for every write — add, modify, modrdn, delete — naming the bound
identity, the source address and the connection:

```
# modify 1787326667 dc=example,dc=org cn=admin,dc=example,dc=org IP=10.244.0.7:51220 conn=1001
dn: uid=alice,ou=people,dc=example,dc=org
changetype: modify
replace: sn
sn: Audited
```

The attribution is the point. A record that says a change happened without
saying who made it is a change log, not an audit log, and
`.github/workflows/security-e2e.yml` asserts the identity is in the record
rather than trusting that it is.

Off by default: every write costs a record, and a directory nobody audits
should not pay for it.

### Where the records go, and why

`olcAuditlogFile` defaults to `/dev/stdout`, so the records land in the
container log.

The overlay can only write to a file, and every on-disk destination available to
a StatefulSet pod is worse than that:

- the **data PVC** is `ReadWriteOnce`, so nothing else can attach to read the
  file while slapd holds it — the log is only reachable by exec'ing into the pod
  that produced it
- an **emptyDir** disappears with the pod, which is the wrong property for an
  audit trail
- **either one grows without bound**. There is no rotation in the overlay, so
  the log fills the volume and takes the directory down with it — an audit
  feature that eventually causes the outage it was meant to explain.

Sending it to stdout hands retention, rotation and shipping to whatever already
collects container logs, which is where those problems are solved properly.
`audit.file` overrides the destination if you have somewhere better and have
thought about rotation.

### Retention and export

Retention is your log stack's, and the number to configure is there rather than
here. What this chart guarantees is that the records reach it.

Extracting them:

```bash
# everything currently in the pod's buffer
kubectl -n <ns> logs <fullname>-0 -c openldap | \
  awk '/^# (add|modify|modrdn|delete) /,/^# end /'

# from a log store, filter on the same markers — the records are LDIF between
# a "# <op> <time> <suffix> <bound-dn> IP=<addr> conn=<n>" line and "# end <op>"
```

On a replicated install each provider audits the writes **it** received, so a
complete picture means collecting from every pod — replication carries the data,
not the audit records. That is also why the bound identity in the record is the
one that connected to *that* provider.

Two limits worth stating plainly:

- **Password changes put the stored password value in the log.** The overlay
  writes the whole modification as LDIF and has no notion of a sensitive
  attribute, so a `userPassword` change is recorded like any other:

  ```
  # modify 1787421351 dc=example,dc=org cn=admin,dc=example,dc=org IP=[::1]:45580 conn=1017
  dn: uid=alice,ou=people,dc=example,dc=org
  changetype: modify
  replace: userPassword
  userPassword:: e0FSR09OMn0kYXJnb24yaWQkdj0xOSRtPTcxNjgsdD01LHA9MSRWUHZ...
  ```

  It is the argon2 hash as stored, not the cleartext, and it arrives base64
  encoded (`::`) because that hash ends in a NUL byte. Adds carry it too, so
  creating a user writes that user's password hash into the log as well.

  Turning audit on therefore moves password hashes into your log pipeline, where
  they are readable by everyone with access to it and are no longer covered by
  the directory's own ACLs. Treat the audit stream at the same classification as
  the directory itself. `.github/workflows/security-e2e.yml` performs a password
  change and asserts the value is in the record, so this stays a checked
  statement rather than a remembered one.
- **The log is only as trustworthy as the pod.** Anyone who can exec into the
  container or edit `cn=config` can turn the overlay off. Ship the records off
  the node promptly if that matters.

### Reads and binds (`accesslog`)

`auditlog` above is a write-only overlay by design — it has nothing to say
about who read what, or who tried (and failed) to authenticate. `audit.
accessLog.enabled=true` instantiates the counterpart: a second `mdb`
database (`cn=accesslog`, its own files on the `data` PVC, its own
`olcRootDN` reusing the directory admin's password the same way
`cn=Monitor` already does) with the `accesslog` overlay on the main
database writing every search and bind into it. Off by default, same
reasoning as `auditlog`: real disk and log volume, and a directory nobody
reads the trail of should not pay for it.

Configured for reads and binds (`olcAccessLogOps: reads bind`) — a write
already lands in `auditlog`, and duplicating it into a second, externally-
bindable database would just be a second unaudited copy of whatever that
write contained, `userPassword` hashes included. Binds are logged
regardless of outcome (`olcAccessLogSuccess: FALSE`) — a rejected bind
attempt against a privileged DN is exactly the evidence this exists to
capture, and would be invisible if only successes were kept.
`audit.accessLog.ops` (`LDAP_ACCESSLOG_OPS`) must not contain `extended` or
`all`: OpenLDAP 2.6.15 and 2.6.16's accesslog overlay aborts slapd on the first Password
Modify, so the image entrypoint refuses to start (#398, F-7, `D398-1`). Use
`writes reads bind`; there is no override until upstream fixes it.
`.github/workflows/security-e2e.yml` asserts all of that: a search shows up
with its binder attributed, a failed bind shows up with `reqResult: 49`
(not silently dropped), and a write does **not** show up a second time.

```
$ ldapsearch -x -D cn=admin,cn=accesslog -y <password-file> -b cn=accesslog \
    "(objectClass=auditSearch)" reqStart reqAuthzID reqDN reqFilter reqResult
dn: reqStart=20260823155413.000004Z,cn=accesslog
reqStart: 20260823155413.000004Z
reqAuthzID: cn=admin,dc=example,dc=org
reqDN: dc=example,dc=org
reqFilter: (objectClass=*)
reqResult: 0

$ ldapsearch -x -D cn=admin,cn=accesslog -y <password-file> -b cn=accesslog \
    "(objectClass=auditBind)" reqStart reqDN reqResult
dn: reqStart=20260823155732.000004Z,cn=accesslog
reqStart: 20260823155732.000004Z
reqDN: cn=admin,dc=example,dc=org
reqResult: 49
```

Records purge themselves — `audit.accessLog.purgeDays` (default 30) —
because unlike `auditlog`'s stdout there is no external log pipeline doing
that for you here; this database lives on the same PVC as the directory
itself and would otherwise grow without bound the same way an unrotated
`auditlog` file would.

### Exporting both, unified

`scripts/export-audit-log.sh` reads `auditlog` writes and raw replication
diagnostics (container logs, every pod), plus `accesslog` reads/binds (an LDAP
bind, every pod, skipped with a warning on any pod where it is not enabled),
and prints one normalized identity-audit event per line — one feed for a
SIEM instead of separate manual procedures. The replication stream is
deliberately undeduplicated: its `CSN too old, ignoring` lines mix genuine
same-entry conflicts with harmless N-way relay duplicates, so no individual
line is confirmed data loss.

```bash
./scripts/export-audit-log.sh -n <namespace> -r <fullname>
{"schemaVersion":"1","source":"auditlog","seq":1,"time":"2026-08-23T15:57:32Z","actor":"cn=admin,dc=example,dc=org","target":"uid=alice,ou=people,dc=example,dc=org","op":"modify","result":"unknown","objectId":null,"correlationId":"auditlog:directory-ldapium-0:1787500652:uid=alice,ou=people,dc=example,dc=org:cn=admin,dc=example,dc=org","privileged":true,"raw":{"pod":"directory-ldapium-0","source":"auditlog","time":"1787500652","actor":"cn=admin,dc=example,dc=org","op":"modify","target":"dc=example,dc=org","entryDn":"uid=alice,ou=people,dc=example,dc=org","entryUUID":"","changedAttrs":["sn"]}}
{"schemaVersion":"1","source":"accesslog","seq":2,"time":"2026-08-23T15:57:32.000004Z","actor":"cn=admin,dc=example,dc=org","target":"dc=example,dc=org","op":"search","result":"success","objectId":null,"correlationId":"accesslog:directory-ldapium-0:118:20260823155732.000004Z","privileged":true,"raw":{"pod":"directory-ldapium-0","source":"accesslog","time":"20260823155732.000004Z","actor":"cn=admin,dc=example,dc=org","op":"search","target":"dc=example,dc=org","filter":"(objectClass=*)","result":"0","reqSession":"118"}}
```

Every record is wrapped in a common envelope — `schemaVersion`, `seq`,
`time` (RFC3339 UTC, normalized from each source's own native format),
`actor`, `target`, `op`, `result`, `objectId`, `correlationId`, and
`privileged` — with the original per-source fields preserved (with search
filters and changed-attribute lists redacted/sanitized where sensitive)
under `raw`. Full field semantics, derivations, and their documented limits
live in [`docs/audit-event-schema.md`](../../docs/audit-event-schema.md);
`--legacy` reproduces the pre-envelope flat shape for scripts that want it,
but is not a byte-for-byte compatibility guarantee — see that document
before relying on it.

The export is not proof against forged lines: its `auditlog` and replication
records come from the same log stream as slapd's own debug text
([known limit](../../docs/audit-event-schema.md#known-limit-the-export-is-not-proof-against-forged-lines)).

On a replicated install this iterates every pod for the same reason the
extraction procedure above does: each provider only has the events it
personally handled.

### Detecting cn=config drift

`cn=config` is rendered once by each pod's own `entrypoint.sh` at bootstrap and
never touched again unless an operator hand-edits it with `ldapmodify` against
`cn=config` directly — nothing else in this project changes it after that.
`scripts/detect-config-drift.sh` snapshots every pod's `cn=config` and diffs a
later snapshot against a saved baseline, so that kind of out-of-band edit
doesn't go unnoticed:

```bash
./scripts/detect-config-drift.sh -n <namespace> -r <fullname> --baseline > baseline.ldif
# ... later, on a cron or before a maintenance window ...
./scripts/detect-config-drift.sh -n <namespace> -r <fullname> --check baseline.ldif
```

Exit code from `--check` is the actual signal (0 = no drift, 1 = drift found
or a pod unreachable) — suitable as a CI/cron gate; the diff itself goes to
stdout for a human to read. It strips `entryUUID`/`entryCSN`/`creatorsName`/
`createTimestamp`/`modifiersName`/`modifyTimestamp` — bootstrap bookkeeping
that differs on every independent bootstrap even when the logical config is
identical — plus `olcRootPW`, which entrypoint.sh re-hashes with a fresh
Argon2 salt every bootstrap regardless of whether the admin password
actually changed (confirmed live: two containers started with the
byte-identical password produced two different `olcRootPW` values). Without
stripping all seven, redeploying onto a fresh PVC with unchanged Helm values
— an ordinary disaster-recovery event, not a config change — would report as
full drift. `olcSyncrepl`'s `credentials="..."` (the cleartext replication
bind password) is masked to a fixed placeholder rather than compared, so it
never reaches the baseline file or a diff line, same principle as the
`userPassword` denylist above.

### Detecting entry-data drift

Directory entries (identities, groups, organizational units) replicate across
providers and change via administrative or self-service actions.
`scripts/detect-entry-drift.sh` exports the subtree as LDIF, strips operational
attributes (`entryCSN`, `entryUUID`, `modifyTimestamp`, `modifiersName`,
`createTimestamp`, `creatorsName`, `contextCSN`, `structuralObjectClass`), redacts
`userPassword` values to a fixed placeholder (`userPassword: <redacted>`),
canonicalizes the LDIF (sorting attributes within each entry and sorting entries
by DN), and diffs against a baseline file:

```bash
./scripts/detect-entry-drift.sh -n <namespace> -r <fullname> --baseline-out baseline.ldif
# ... later, in CI, on a cron schedule, or before maintenance ...
./scripts/detect-entry-drift.sh -n <namespace> -r <fullname> --check baseline.ldif
```

Exit codes:
- `0`: no drift detected
- `1`: drift detected (diff printed to stdout)
- `2`: error (e.g. baseline file missing, connectivity/auth failure, invalid arguments)

## Observability

`metrics.enabled=true` adds an exporter sidecar on port 9330. With Prometheus
Operator installed, `metrics.serviceMonitor.enabled` creates the ServiceMonitor,
`metrics.prometheusRule.enabled` the alert rules, and
`metrics.grafanaDashboard.enabled` a dashboard ConfigMap.
`charts/ldapium/examples/metrics-values.yaml` is a working profile.

### What is exposed

| Metric | Meaning |
|---|---|
| `up{service=<fullname>-metrics}` | the exporter answered a scrape |
| `openldap_monitor_counter_object{dn="cn=Current,cn=Connections,cn=Monitor"}` | connections open right now |
| `openldap_monitor_counter_object{dn="cn=Max File Descriptors,cn=Connections,cn=Monitor"}` | the ceiling those connections run into |
| `openldap_replication_delta{replica=...}` | contextCSN distance from this provider to that peer, in seconds |
| `openldap_pages_used` / `openldap_pages_max` | mdb pages consumed against the map size |
| `openldap_mdb_entries{context=...}` | entries in each mdb database (the base DN, `cn=accesslog`); needs this chart's image from a release after 0.4.1 |
| `openldap_replication_csn_ahead_seconds` | newest `contextCSN` minus the pod's clock; negative on a healthy node. Needs this chart's image from a release after 0.4.1 |
| `kube_job_status_failed` / `kube_job_status_completion_time` | backup Job outcome and age — from kube-state-metrics, not from this chart |

The last row matters when reading the backup alerts: they are the only rules
here whose input comes from somewhere else, so they silently never fire in a
cluster without kube-state-metrics.

### Alerts, and what to do when one fires

Every rule the chart renders by default is exercised by
`tests/prometheus/alerts_test.yaml`, which feeds it the series a real failure
would produce and asserts it fires — and, for several, feeds it a healthy
series and asserts it does not. The rules under test are rendered from this
chart, so the tests cannot drift away from what ships.

The one exception is `LDAPiumTLSCertificateExpiringSoon`, which is not rendered
unless `tlsCertificateExpirationExpr` is set and so cannot be tested from the
default profile. If you set that expression, you are supplying the rule's input
and nothing here has verified it — check it against your own metric.

| Alert | Fires when | First thing to check |
|---|---|---|
| `LDAPiumExporterDown` | no scrape for 5m | Is the pod up at all? The exporter shares the pod, so this is often "the server is gone", not "metrics are gone". `kubectl get pods`, then the container's logs. |
| `LDAPiumReplicationLag` | a peer is more than `replicationLagThreshold` seconds behind for `replicationLagFor` | Compare `contextCSN` on each provider (`ldapsearch -b <rootDN> -s base contextCSN`). A peer that is behind and catching up is different from one that has stopped: check its syncrepl errors in the log. |
| `LDAPiumContextCSNDivergence` | contextCSN delta exceeds `replicationDivergenceThreshold` seconds for `replicationDivergenceFor` | Critical replication desynchronization. Check syncrepl logs on both providers, clock synchronization (NTP), and disk space. |
| `LDAPiumReplicationPeerMissing` | a provider has a `contextCSN` of its own but the exporter has had no delta for it from a configured peer for `replicationPeerMissingFor` (default 15m): that direction has never replicated, or the exporter restarted while the peer was unreachable. With this image the serverID 1 provider of a new cluster is covered before its first write | Compare `contextCSN` on both providers and read the peer's syncrepl errors. Allow for a new or wiped node's first sync. With `tls.enabled`, the exporter trusts what syncrepl trusts (see [TLS](#tls)); unlike OpenLDAP it rejects a certificate that names the peer only in its CN, so peer certificates need SANs. Covers serverID 1-9 only; needs the `service` and `pod` target labels, which Prometheus Operator adds. The exporter keeps the last delta it read from a peer, so a peer that is wiped or stops answering after one successful read does not fire this until the exporter restarts. |
| `LDAPiumReplicationPeerUnreachable` | a provider's exporter keeps failing to connect or bind to an LDAP server (`openldap_dial` / `openldap_bind` `result="fail"` rising) for `replicationPeerUnreachableFor` (default 10m); replicated installs only. This is the partition alert: the deltas freeze at their last value, so the lag and divergence alerts stay quiet | The alert's `pod` is the observer. Neither the counters nor the exporter log name the server, so test each peer from that pod: see [troubleshooting](../../docs/troubleshooting.md#replication). A peer that is simply down fires this too, next to `LDAPiumExporterDown`: it is not suppressed on `up == 0`, because a partition can also cut Prometheus off from one side. A certificate the exporter does not trust counts as a dial failure. Raise the hold time if a rolling restart of the other replicas takes more than about 7 minutes. Keep `serviceMonitor.interval` at 60s or less: the rule looks at 3 minutes of samples and does not fire reliably with a longer interval. Not covered: a peer that accepts the connection and then hangs, because the exporter has no request timeout and all its metrics stop changing. |
| `LDAPiumReplicationEntryCountDivergence` | two providers have had no entry count of the main suffix in common for `replicationEntryDivergenceWindow` (default 10m) while their `contextCSN` values match, then for `replicationEntryDivergenceFor` (default 5m); replicated installs only | Stop writes and [compare the nodes](../../docs/troubleshooting.md#compare-the-nodes). Replication does not repair this by itself. It compares counts only: see [what it misses](../../docs/troubleshooting.md#replication). Needs the `openldap_mdb_entries` metric of this image and the `service` and `pod` target labels, which Prometheus Operator adds. Resolved does not mean repaired: later adds and deletes, or a provider that is down or behind, hide a difference that is still there. |
| `LDAPiumClockBehindContextCSN` | the newest `contextCSN` a provider holds was more than `replicationClockBehindThreshold` seconds (default 5) ahead of its clock within `replicationClockBehindWindow` (default 15m), no hold time; replicated installs only. Writes it accepts then can be lost on other nodes (#541) | Stop writes, do not restart nodes, compare them: [a clock was set back](../../docs/troubleshooting.md#a-clock-was-set-back). Also lists what it cannot see. Needs the `openldap_replication_csn_ahead_seconds` metric of this image and the `service` and `pod` target labels. Resolved means the clock caught up, not that lost writes are back. |
| `LDAPiumConnectionSaturation` | connections exceed `connectionSaturationPercent` of the file-descriptor ceiling for 10m | Who is connecting: `cn=Connections,cn=Monitor`. The ceiling comes from the container's open-file limit (`LDAP_MAX_OPEN_FILES`, `ldap.maxOpenFiles`); raise it only after ruling out a client that never closes connections, which is the more common cause. |
| `LDAPiumBackupFailed` | a backup Job reports failure for `backupFailureFor` | `kubectl logs job/<fullname>-backup-<id>`. The run either could not reach the directory or could not write the PVC; both are in the log. |
| `LDAPiumBackupStale` | the newest completed backup is older than `backupMaxAgeSeconds`, for 10m | The CronJob may be suspended, unschedulable, or failing before it completes. Note this fires on *age*, so it also catches a CronJob that silently stopped being created at all. |
| `LDAPiumReplicationCheckFailed` | the newest replication identity check Job failed (started after the newest successful one) for `replicationCheckFailureFor` (default 5m); **only rendered when `replication.check.enabled`**, needs kube-state-metrics | `kubectl logs job/<fullname>-replication-check-<id>` has the fixed reason (stable entries differ, cross-provider divergence detected, identity configuration, unreachable node). Unit-tested in `tests/prometheus/replication_check_test.yaml`. |
| `LDAPiumTLSCertificateExpiringSoon` | the expiry metric is inside `tlsExpiryWarningSeconds` | Renew and restart — see the TLS section. **Only rendered when `tlsCertificateExpirationExpr` is set**; there is no built-in certificate metric, so leaving it empty means no expiry alerting at all. |
| `LDAPiumMDBUsageHigh` | mdb pages exceed 80% of the map for 15m | `ldap.dbMaxSize` is the map size, and it cannot be grown while slapd is running. Plan the restart before the directory hits the ceiling, because hitting it fails writes outright. |

### Offline use

Everything here travels as files in the repository: the rules come from the
chart, the dashboard from `metrics.grafanaDashboard.enabled` as a ConfigMap,
and this table is the runbook. Nothing needs to be fetched from a hosted
dashboard library at install time. `docs/air-gap.md` covers keeping
vulnerability data current, which is the one part of observability that does
not travel as a file.

### Web console health view

The admin UI's "Health" page reads the same `cn=Monitor` subtree the metrics
exporter above does — connection counts, per-operation-type counters, thread
pool status, and the primary database's LMDB page usage. That is the entire
scope: **the UI backend talks to the directory only over LDAP, with no
Kubernetes ServiceAccount**, so pod resource usage (CPU/memory) and the
server's actual log stream are not reachable from it at all — those need
`kubectl top`/`kubectl logs` directly, the same as any other pod. This page
does not attempt to substitute for them; it exists for what LDAP itself can
answer.

**cn=Monitor grants nothing by default — not even to the directory admin.**
Its ACL (`image/ldifs/01-cn-config.ldif`) is `to * by
dn.exact="cn=monitoring,cn=Monitor" read by * none`: only the metrics
exporter's own dedicated bind identity can read it out of the box.
Confirmed against a running container: binding as `cn=admin,<rootDN>` itself
and searching `cn=Monitor` returns `32 No such object`, not "insufficient
access" — an ACL with no disclose right hides the entry's existence rather
than admitting it exists and denying the read, which is standard LDAP
behavior (RFC 4511), not a bug. The health page treats that response as "not
available to this account" rather than a real 404, but the practical effect
is the same: **the page shows nothing until an operator explicitly grants
read access.**

To grant it to your own admin DN (LDAP-password mode) or the SSO service
account (the DN in `ui.ldapServiceAccount`'s secret — see "Keycloak SSO"
above), add a
`by dn.exact=...read` clause to the monitor database's ACL, online, via
`ldapmodify`. The monitor database's numeric index shifts depending on which
other databases/overlays are enabled (accesslog, for instance, claims its own
index when `audit.accessLog.enabled` is set) — look it up rather than
assuming a fixed value, the same way `.github/workflows/ui-e2e.yml` does in
CI:

```bash
PWF=$(umask 077; mktemp); printf %s "$LDAP_ADMIN_PASSWORD" > "$PWF"   # a password in argv (-w) is visible in process listings; -y reads it from the file
MONITOR_DN=$(ldapsearch -x -LLL -D "cn=admin,cn=config" -y "$PWF" \
  -b cn=config "(olcDatabase=monitor)" dn | sed -n 's/^dn: //p')
cat <<EOF | ldapmodify -x -D "cn=admin,cn=config" -y "$PWF"
dn: $MONITOR_DN
changetype: modify
replace: olcAccess
olcAccess: {0}to * by dn.exact="cn=monitoring,cn=Monitor" read by dn.exact="<your DN>" read by * none
EOF
rm -f "$PWF"
```

Widening this ACL to `by users read` instead of naming a specific DN would
let every authenticated directory user see connection and replication
internals — a real security-scope decision, not something this chart makes
for you by default.

**Logs**, in the sense of an audit trail, are reachable a different way:
`cn=accesslog` (when `audit.accessLog.enabled` is set — see "Audit" above)
records reads and binds as ordinary LDAP entries under its own suffix, with
the identical "own dedicated bind identity, `by * none`" ACL shape as
`cn=Monitor`. `scripts/export-audit-log.sh` already reads it this way for
export. slapd's actual write/error log stream, by contrast, goes to
**container stdout only** — `kubectl logs` is the only way to reach that,
today and for the foreseeable future given the no-ServiceAccount design; the
web console does not and will not show it.

## Backup / Restore

`backup.enabled=true` renders a CronJob that dumps the directory over the
network with `ldapsearch` (both the data tree and `cn=config`), gzips it, and
writes timestamped files to a dedicated PVC. It does **not** touch the
server's own PVCs and does not need to — that's deliberate:

- `slapcat` needs local filesystem access to the `data` PVC, which is
  `ReadWriteOnce` and already held by the running server pod, so a second pod
  can't attach it to run `slapcat` itself.
- `ldapsearch -b <base> ... '*' '+'` gets the same information over the wire
  instead, including operational attributes (`entryUUID`, `entryCSN`,
  `creatorsName`, `modifyTimestamp`, ...) via `'+'`. Those matter: without
  them a restore mints fresh `entryUUID`/CSN values for every entry, which
  isn't a restore, it's a new directory with the same contents — and on a
  replicated deployment, CSN state is exactly what syncrepl uses to decide
  what's newer than what.
- The admin password is passed to `ldapsearch` via `-y <file>` (a file mount
  from the same admin Secret the server uses), never `-w` — `-w` puts the
  password on the command line, visible to any local user via `ps`.

Replication is **not** a substitute for this. Multi-provider syncrepl
propagates a bad delete to every replica within seconds; there is no "the
other node still has it" safety net for that.

### RPO and RTO

**RPO is the backup interval, and nothing shortens it but a shorter interval.**
The CronJob takes a point-in-time dump; everything written since the last
successful run is gone after a restore. At the default
`backup.schedule: "0 2 * * *"` that is up to 24 hours. Replication does not
help here — it copies the mistake, it does not keep an older copy.

The actual exposure is observable rather than assumed: every successful run
stamps `lastSuccessAt` on `cn=backup,ou=operations,<rootDN>` (below), and with
`metrics.prometheusRule` enabled, `LDAPiumBackupStale` fires once the newest
completed backup Job is older than
`metrics.prometheusRule.backupMaxAgeSeconds`, `LDAPiumBackupFailed` on a run
that failed outright.

**RTO is dominated by `slapadd`, not by Kubernetes.** The recovery sequence —
scale to 0, wipe the other ordinals, restore into `-0`, scale back up — is
timed end to end by the `3-node backup → bad delete → restore → resync` job in
`.github/workflows/backup-restore.yml`, which publishes `rto.txt` in its
`dr-3node-evidence` artifact. On a kind cluster holding a handful of entries it
measures **46 seconds**, all three replicas serving the restored entry again.

Read that as a floor, not a promise. It leaves out the time to notice and
decide, image pull on a cold node, and the term that actually grows: `slapadd`
of a real directory, which scales with entry and index count. Measure it
against your own data before writing a number into an SLA.

### Encryption at rest

The backup `CronJob` now connects over `ldaps://` whenever `tls.enabled` is
set — previously it connected over plain `ldap://` regardless, sending the
admin bind and every entry (`userPassword` hashes included) unencrypted even
when TLS was on for every other client. Both the data/config PVCs and the
backup PVC delegate encryption at rest to their `StorageClass`; there is no
chart-level encryption of the volumes or the `.ldif.gz` archives themselves.
See [docs/encryption-at-rest.md](../../docs/encryption-at-rest.md) for the
full boundary — what this chart does and does not do, how to verify a
`StorageClass` actually encrypts, and what the built TLS/password-hashing
crypto does and does not certify against.

### Status recorded in the directory

`backup.recordToDirectory=true` (the default) writes each successful backup's
status into the directory itself, under the data tree — not
Kubernetes-visible state — so `ui/`, which by design never gets a
ServiceAccount and only ever holds an ordinary bound LDAP connection, can
show "last backup" the same way it shows anything else: a plain LDAP read.
The write goes through the CronJob's ClusterIP Service connection like the
dumps do, never a specific pod, so on a replicated deployment it lands
wherever the Service happens to route and reaches every replica via normal
syncrepl.

When this is on, expect exactly two extra entries under `ldap.rootDN`,
created on the first successful run and updated in place after that:

```
dn: ou=operations,<rootDN>
objectClass: organizationalUnit
ou: operations

dn: cn=backup,ou=operations,<rootDN>
objectClass: applicationProcess
cn: backup
description: lastSuccessAt=<UTC ISO 8601 timestamp>
description: dataEntries=<entry count in the data dump>
description: dataFile=<data-<timestamp>.ldif.gz>
description: configFile=<config-<timestamp>.ldif.gz>
```

`applicationProcess` is a stock COSINE objectClass (always loaded — see
`image/ldifs/01-cn-config.ldif`), chosen over a custom attribute/schema
specifically to avoid touching the image, replication, or bootstrap LDIFs
for this. Its `description` is multi-valued and **unordered** — LDAP makes
no promise about the order values come back in — so the four values above
are `key=value` pairs a reader must parse by key, not by position. Any
client reading this (the UI included) needs to split on `=` and match the
key, not assume `description[0]` is `lastSuccessAt`.

This does not violate "no sample data": the two entries above are
operational status, not users, groups, or demo content — the same
distinction the password-policy container entries already make (see the
comment in `image/ldifs/03-base-structure.ldif`).

The write authenticates as `ldap.adminDN` (the directory's `rootDN`, which
bypasses ACLs entirely), so no ACL change was needed for the CronJob to
write it. The baseline ACL already grants any authenticated bind
(`by users read`) — not just admin — read access to everything but
`userPassword`, so a logged-in UI user's own bind can read it without any
new grant either.

A failure to write this status (LDAP unreachable, unexpected ACL, etc.)
never fails the backup Job — the dump having succeeded is what matters, the
directory record is informational on top of it. Set
`backup.recordToDirectory=false` to skip this entirely and keep the
directory free of anything but the data you put there yourself.

**After a restore** (see below), this status entry is part of the data tree
like anything else, so it gets restored along with it — meaning right after
a restore, "last backup" in the UI will show whatever backup was current
*at the time that restore's source dump was taken*, not "never". That's
expected, not a bug: the next scheduled run overwrites it with the truth.

### Restoring

Restore is offline, via `slapadd` — this preserves the operational
attributes captured above, which an online `ldapadd` would not (it would
regenerate them). Do this against a **fresh** volume (existing data would
either conflict or ldapadd is unable to merge conflicting entryUUIDs):

```bash
# 1. Scale the server down so nothing else is writing to the config/data PVCs.
kubectl -n <ns> scale statefulset <fullname> --replicas=0

# 2. Get the backup files onto a machine (or debug pod) that can mount the
#    server's config/data PVCs. One way: a throwaway pod with both PVCs and
#    the backup PVC attached, running the same server image.
kubectl -n <ns> run ldap-restore --rm -it --image=<image.repository>:<image.tag> \
  --overrides='{"spec":{"containers":[{"name":"ldap-restore","image":"<image.repository>:<image.tag>","command":["sleep","3600"],"volumeMounts":[{"name":"config","mountPath":"/etc/openldap/slapd.d"},{"name":"data","mountPath":"/var/lib/openldap/data"},{"name":"backup","mountPath":"/backup"}]}],"volumes":[{"name":"config","persistentVolumeClaim":{"claimName":"config-<fullname>-0"}},{"name":"data","persistentVolumeClaim":{"claimName":"data-<fullname>-0"}},{"name":"backup","persistentVolumeClaim":{"claimName":"<fullname>-backup"}}]}}' \
  -- sh

# Inside that pod:
gunzip -c /backup/config-<timestamp>.ldif.gz > /tmp/config.ldif
gunzip -c /backup/data-<timestamp>.ldif.gz   > /tmp/data.ldif

# 3. Wipe the target volumes — slapadd loads into an EMPTY database, it does
#    not merge. Only do this once you're sure you want to overwrite.
rm -rf /etc/openldap/slapd.d/* /var/lib/openldap/data/mdb
mkdir -p /var/lib/openldap/data/mdb && chmod 700 /var/lib/openldap/data/mdb

# 4. Load cn=config first, then the data tree (same order as bootstrap).
slapadd -n 0 -F /etc/openldap/slapd.d -l /tmp/config.ldif
slapadd -n 1 -F /etc/openldap/slapd.d -l /tmp/data.ldif

# 5. Re-create the bootstrap marker. entrypoint.sh treats a non-empty
#    slapd.d WITHOUT this file as unknown state and refuses to start:
#      "/etc/openldap/slapd.d is non-empty but unmarked — refusing to
#       bootstrap over unknown state"
#    Step 3's `rm -rf .../slapd.d/*` happens to leave it alone (a POSIX sh
#    glob does not match dotfiles), but do not rely on that — a shell with
#    dotglob set, or a slightly different wipe command, turns a successful
#    restore into a server that will not boot.
date -u +%FT%TZ > /etc/openldap/slapd.d/.bootstrapped
#    And record the restored data as complete (#534). `rm -rf dir/*` keeps
#    dotfiles, so an old `pending` there would make the node discard the data.
echo done > /var/lib/openldap/data/.first-sync

# 6. Fix ownership (this throwaway pod may have written as a different uid
#    than the server's fsGroup expects), exit, then scale the server back up.
chown -R 999:999 /etc/openldap/slapd.d /var/lib/openldap/data
exit

# One replica only. For a replicated deployment do NOT return to the original
# count here: follow "Restoring a replicated deployment" below.
kubectl -n <ns> scale statefulset <fullname> --replicas=1
```

### Restoring a replicated deployment

Restoring onto ordinal `-0` alone is **not enough**, and getting this wrong
quietly undoes the restore.

Multi-provider replication has no authority ranking: the surviving replicas
are peers, not followers. If the reason you are restoring is a bad delete,
that delete already reached every replica — so the moment you scale back up,
`-1` and `-2` replicate their (post-delete) state at `-0` and can undo what
you just restored. Which side wins is decided by CSN comparison, not by which
one you restored.

So wipe every replica's volumes, not just `-0`:

```bash
kubectl -n <ns> scale statefulset <fullname> --replicas=0

# Delete the PVCs of every ordinal EXCEPT -0 (which you are restoring into).
# The StatefulSet recreates them empty on scale-up.
kubectl -n <ns> delete pvc config-<fullname>-1 data-<fullname>-1 \
                          config-<fullname>-2 data-<fullname>-2

# ... run the restore procedure above against -0's PVCs ...

# Bring up ONLY -0 first and confirm the data is what you expect.
kubectl -n <ns> scale statefulset <fullname> --replicas=1
# ... verify with ldapsearch ...

# Then scale up. The other ordinals start with empty volumes and, because only
# serverID 1 (= ordinal 0) ever creates the base DIT, they copy from -0 while
# closed instead of minting their own. With an older image add ONE replica at a
# time and compare entry counts (docs/troubleshooting.md, "Adding empty nodes to
# a node that has data").
kubectl -n <ns> scale statefulset <fullname> --replicas=<original>
```

Do not `slapadd` the same backup onto every replica independently — each
would mint its own view of "current" and they would conflict permanently.

Rendered chart manifests are schema-validated by
[`scripts/verify-chart-schema.sh`](../../scripts/verify-chart-schema.sh), which
CI runs for the default, replicated, TLS, and UI profiles against the Kubernetes
1.32.0 and 1.37.4 schemas.

## Known gaps

- Not deployed to a real cluster as part of authoring this chart.

### Optional application SSO permissions

Set `ui.applicationProfiles.enabled=true`, supply `existingClaim` and explicit
`adminDNs`. The existing PVC must allow uid/gid 65532 to write `/var/lib/ldapium`.
The chart requires one UI replica and uses Recreate to prevent concurrent file
writers. Back up the PVC; rollback by disabling the feature preserves its data.
No PVC is implicitly created and no application role is deleted on disablement.

`ui.keycloakAdmin.enabled=true` additionally requires HTTPS `url`, `realm`,
`clientID`, `observeClients`, and `existingSecret`/`secretKey`. Service credentials
are loaded through a Secret reference. Optional `delegateClients` require
`isolatedRealm=true`; `managedGroupIDs` restrict group-role mutations. Use a
dedicated isolated realm and service account as described in [UI README](../../ui/README.md).
Shared-realm delegation and multi-replica profile persistence are unsupported.
Exports are reviewable app configuration artifacts; installation does not apply
native application permissions automatically.

### UI-managed backup policies

Opt-in `ui.backups` adds independent scheduled data/log backup execution and local,
S3, FTP/FTPS and SSH/SFTP destinations. Build the optional `backup-runtime` target
in `ui/Dockerfile`, point `ui.image` at that image, then configure:

```yaml
ui:
  enabled: true
  image:
    repository: your-registry/ldapium-ui-backup
    tag: your-pinned-tag
  backups:
    enabled: true
    runtimeConfirmed: true
    existingClaim: ldapium-backup-archives
    existingSecret: ldapium-backup-operator
    adminDNs: ["cn=admin,dc=example,dc=org"]
    logExistingClaim: "" # optional log-only PVC, never live LDAP MDB
    jobTimeout: { data: 2h, logs: 2h } # per-run limit, Go duration 1m-24h (default 2h)
```

Enabling requires one UI replica and selects Recreate strategy. PVC must be writable
by uid/gid 65532. Secret mounted read-only at /etc/ldapium-backup provides operator.json,
rclone.conf, LDAP password and any SSH keys/known_hosts/CA certificates it references.
Operator root must be /var/lib/ldapium-backups. Optional log claim is mounted read-only
at /var/log/ldapium-backup; register exact file paths there. Logs must be made available
through a log-only claim with suitable access mode/topology, not the live MDB volume.
Use separate remote prefixes and unique stable instance IDs; credentials need limited
read/write/list/delete rights for owned-backup retention. No Secret values are rendered.
The runtimeConfirmed setting is an operator assertion; Helm cannot inspect image contents.

Backups UI policies default disabled. Select one scheduler owner: existing `backup`
CronJob and this controller otherwise operate independently. See [UI operating guide](../../ui/README.md#scheduled-local--s3--ftp--ssh-backups).

### Live machine token revocation

`ui.machineAuth.revocation.enabled` defaults to false and adds no environment while disabled. Prepare the container, machine read ACL and sentinel with [the operations guide](../../docs/machine-auth-operations.md) before enabling it. Missing/stale snapshots fail closed after token verification. The chart creates no revocation entries or writer identity.

| Value under `ui.machineAuth.revocation` | Default | Bounds |
| --- | --- | --- |
| `refreshSeconds` | 5 | 1–60 |
| `maxStaleSeconds` | 15 | refresh + 5 through 600 |
| `sentinelMaxAgeSeconds` | 300 | 30–3600 |
| `baseDN` | empty | `ou=revocations,ou=system,<ldap.rootDN>`; backend validates the DN |
| `maxEntries` | 2000 | 1–2500 |

The base and machine ACL must agree on every LDAP node. Full multi-replica drill acceptance remains pending.

### Dedicated replication identity

`replication.identity` defaults to `admin`; `prepare` installs the read-only identity
ACL while retaining administrator replication. `dedicated` uses the image's reserved
`cn=replicator,<ldap.rootDN>` identity and requires `tls.enabled=true`,
`tls.existingSecret`, `tls.caFile`, and `replication.existingSecret`. The replication
Secret is caller-owned and is never generated by the chart. `replication.bindDN`
must remain empty in dedicated mode because the image determines the DN together
with the mode. The chart has no mTLS configuration path; dedicated mode also
rejects a persisted mTLS/SASL configuration in the image.

Transition an existing cluster through `prepare`, verify the installed ACLs, create
the identity with `replication-identity.sh ensure`, verify permission and data
propagation, then switch nodes to `dedicated`. Chart rendering alone does not prove
these gates, restore safety, credential rotation, or Kubernetes recovery; those
paths remain tracked by #229. Dedicated mode still requires the existing shared
administrator credential constraint until the change package's recovery CI gate
allows its relaxation.

Changing the contents of `replication.existingSecret` does not automatically restart
pods. Install a new accepted identity credential and verify all nodes before a
controlled StatefulSet rollout. During rollback to `admin` or `prepare`, remove
`replication.existingSecret` together with changing `replication.identity`; otherwise
the chart refuses rendering. Existing custom bind-DN deployments that used the
replication Secret must explicitly migrate rather than silently binding the
administrator with the wrong credential. Keep `networkPolicy.ingressFrom` limited
to known clients; its default empty `podSelector` permits every namespace-local pod.

### Scheduled replication identity check

`replication.check.enabled=true` renders a CronJob (`<fullname>-replication-check`, default
every 30 minutes) that runs `scripts/check-replication-identity.sh`'s Python core against every
pod over the headless Service: stable-CSN data comparison between the administrator's and the
dedicated identity's views, the identity configuration predicates, consumer credential
fingerprints and provider membership, with `--require-converged` (set
`replication.check.requireConverged=false` for warn-only). `replication.check.canary=true`
adds a canary write (one `cn=ridcheck-*` entry, replicated and deleted again). `replication.check.divergence.enabled=true`
adds cross-provider state divergence detection for recently modified entries (#434 / D434-2).
`windowMinutes` must be >= schedule interval + grace (default 45m for the default 30m schedule).
Candidate discovery queries `modifyTimestamp`/`createTimestamp` without directory indexes (unindexed
scan cost) using simple paged results (`ldapsearch -E pr=500/noprompt` requesting `dn`) to avoid hitting
`LDAP_SIZE_LIMIT` (default 10,000). Candidate evaluation runs per-candidate per-node read subprocesses
(`O(candidates * nodes)`), bounded by `replication.check.divergence.maxCandidates` (default 500); exceeding
the cap deterministically checks the first N entries and emits a WARN line with exit 0 (D434-2 cap).
Details: [docs/ha-profile.md](../../docs/ha-profile.md).

- Needs `replication.identity=dedicated` (the render fails otherwise) and an image with
  `python3` plus `ldapsearch`. The server image has no Python, so build one:
  `FROM ghcr.io/dasomel/ldapium:<tag>`, `USER root`, `RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*`, `USER 999:999`.
- **The CronJob holds the administrator Secret** (mounted 0400, read with `-y`) as well as the
  replication and TLS Secrets. Restrict RBAC on the namespace; keep `failedJobsHistoryLimit` small.
- **Results:** Job status (`kubectl get jobs`: exit 0 pass, 1 defect, 2 no evidence, non-zero
  fails the Job) and the pod log (counts and fixed messages only). With
  `metrics.prometheusRule.enabled`, `LDAPiumReplicationCheckFailed` fires on a failed run.
- The NetworkPolicy admits the check pod on 636. Run once on demand:
  `kubectl create job --from=cronjob/<fullname>-replication-check manual-1`.
