# Architecture

ldapium packages a current OpenLDAP server, an optional management UI and a Helm chart. The LDAP directory remains the system of record; the UI and operational jobs use normal LDAP interfaces rather than maintaining a second identity database.

## System context

```mermaid
flowchart LR
    C["LDAP clients · IdP · PAM/SSSD"] --> L["OpenLDAP StatefulSet"]
    A["Directory administrator"] --> U["Management UI"]
    U --> L
    J["Backup · restore · tests"] --> L
    L --> V["Persistent config and data"]
    K["Helm / Kubernetes"] -. manages .-> L
    K -. manages .-> U
    K -. schedules .-> J
```

## Runtime components

| Component | Source | Responsibility |
|---|---|---|
| Server image | `image/` | OpenLDAP built from upstream source, overlays, TLS and startup validation |
| UI backend | `ui/backend/` | LDAP-bind authentication, directory operations, optional OIDC integration and opt-in machine bearer access |
| UI frontend | `ui/frontend/` | DIT browsing and user/group administration |
| Helm chart | `charts/ldapium/` | StatefulSet, Services, Secrets, storage, replication, UI and backup jobs |
| Operations | `scripts/` | Backup, restore, air-gap packaging, verification and compatibility tests |

## High-availability profile

```mermaid
flowchart TB
    S["LDAP Service"] --> P1["slapd-0"]
    S --> P2["slapd-1"]
    S --> P3["slapd-2"]
    P1 <--> P2
    P2 <--> P3
    P3 <--> P1
    P1 --> D1["PVC"]
    P2 --> D2["PVC"]
    P3 --> D3["PVC"]
```

With one replica, replication is disabled. With multiple replicas, each pod has persistent data and participates in N-way multi-provider replication. The service offers a stable client endpoint, while strict TLS identity checks protect peer and client connections. Detailed failure assumptions are in the [HA profile](ha-profile.md).

### How the chart wires replication

- Replication turns on automatically when `replicaCount > 1` (`replication.enabled` overrides the inference). The chart generates `LDAP_REPLICATION_PEERS` from `replicaCount` and the headless Service, so the image never guesses the Kubernetes topology. A `PodDisruptionBudget` and `topologySpreadConstraints` are rendered only for more than one replica.
- Each node's `serverID` is its StatefulSet ordinal plus one, derived from the hostname by the entrypoint; outside a StatefulSet `LDAP_SERVER_ID` must be set explicitly.
- Every write is accepted on any provider and replicates by syncrepl; conflicts on the same entry resolve by `entryCSN` last-write-wins. The server image carries one syncrepl patch for a same-entry race between providers (`image/patches/`, see [image/README.md](../image/README.md#carried-patches)). Last-write-wins assumes synchronized clocks: a node whose clock is behind [refuses writes](../image/README.md#writes-are-refused-while-the-clock-is-behind) the others would ignore.
- Startup, liveness and readiness probes run `ldapwhoami` over the local `ldapi://` socket, so they check that slapd answers, not that replication has converged. Convergence is what the alerts and the replication check below cover.
- Each node has two claims, `config-<fullname>-N` (`cn=config`) and `data-<fullname>-N` (the database). A node whose claims are deleted refills from its peers by an initial syncrepl refresh; delete and refill [one node at a time](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data).

```mermaid
flowchart LR
    subgraph sts["Server StatefulSet"]
        P0["pod -0<br/>serverID 1"]
        P1["pod -1<br/>serverID 2"]
        P2["pod -2<br/>serverID 3"]
    end
    SVC["Client Service"] --> P0 & P1 & P2
    HL["Headless Service"] -.->|"per-pod DNS names<br/>in LDAP_REPLICATION_PEERS"| sts
    P0 <-->|syncrepl| P1
    P1 <-->|syncrepl| P2
    P2 <-->|syncrepl| P0
    PDB["PodDisruptionBudget"] -.->|"one pod at a time"| sts
```

## Identity and trust boundaries

- No default directory password or UI session secret is embedded.
- LDAP-bind is the default administrator authentication path.
- Optional Keycloak login is role-gated and uses a dedicated LDAP service account.
- Optional machine bearer access (off by default): a Keycloak service-account token is verified and the request runs as a separate dedicated LDAP identity bound per request; reads use one read-only account, writes (`MACHINE_WRITE_ENABLED`) use separate write identities behind their own ACLs. See [machine-ldap-account.md](machine-ldap-account.md) and [machine-write-account.md](machine-write-account.md).
- Replication binds as the administrator DN by default; the opt-in `LDAP_REPLICATION_IDENTITY=dedicated` mode uses a read-only `cn=replicator` identity over verified LDAPS. See [migration.md](migration.md).
- TLS material is supplied by Secret and requires a rolling restart after renewal.
- Encryption at rest belongs to the storage/platform boundary; see [encryption at rest](encryption-at-rest.md).

## UI backend API

The management UI is a single-page application served by a Go backend (Echo). The browser talks only to the backend's `/api` JSON API; the backend talks LDAP to the directory. Scripts and agents can use the same API. The contract is documented in [api.md](api.md) and [ui-operations.md](ui-operations.md).

```mermaid
flowchart LR
    B["Browser SPA"] -->|"cookie ldapium_session"| G
    S["Script / agent"] -->|"cookie, or opt-in bearer"| G
    subgraph be["UI backend (ui/backend)"]
        G["Origin gate<br/>(state-changing requests)"] --> A["Session or<br/>machine bearer auth"]
        A --> H["Handlers<br/>/api, /api/v1"]
        H --> I["Idempotency store<br/>(process memory)"]
    end
    H -->|"LDAP bind as the caller<br/>(or service account in SSO mode)"| L["slapd"]
```

- **Discovery.** `GET /api/v1/meta` (public) reports the build and the authentication mode. `GET /api/v1/openapi.json` serves the OpenAPI 3.1 contract of the running build; its source is `ui/backend/internal/httpapi/openapi/openapi.json`, and `api_contract_test.go` fails when it and the routes disagree. `GET /llms.txt` is a summary index for agents.
- **Identity.** In LDAP mode every request binds as the logged-in DN, so directory ACLs decide what it may do. In SSO mode the Keycloak user is role-gated (`SSO_ADMIN_ROLE`) and the backend binds as `LDAP_SERVICE_ACCOUNT_DN`. `userPassword` is never returned over HTTP.
- **One error envelope.** Every `/api` error has the same shape with a stable `code`, a `requestId` to find the server log line, and a `retryable` flag.
- **Origin gate.** A state-changing `/api` request that carries an `Origin` header must come from the server's own origin, computed from `Host` and the forwarded scheme, or it is refused with 403 `origin_mismatch` before any handler runs. Requests without `Origin` are unaffected.
- **Conditional writes.** Items carry an `ETag` that is their `entryCSN`. A write with `If-Match` is evaluated by slapd inside the write operation (LDAP Assertion Control, RFC 4528), so two writers with the same tag cannot both succeed; a mismatch is 412 `revision_conflict` and nothing is written. The condition is node-local on multi-provider replication.
- **Idempotency-Key.** An optional header on write routes makes a retried request replay the first outcome instead of writing twice. Records live in process memory (default TTL 24h, `UI_IDEMPOTENCY_TTL`), so the feature needs a single UI replica (`UI_IDEMPOTENCY_ENABLED`, chart `ui.idempotency.enabled`); a server without it answers a keyed request with 422 `idempotency_unsupported`.
- **Cursor pagination.** User and group lists page with `limit`, `cursor`, `q` and `sort`. A cursor is bound to the login session, the resource and `q`, and is HMAC-protected. Each page scans the candidates and then reads `entryUUID`, within limits of 100000 candidates and 30 s per request. `LDAP_SIZE_LIMIT` caps the whole paged search for non-root identities unless `LDAP_PAGED_TOTAL_LIMIT` lifts it.
- **Code layout.** `ui/backend/internal/` holds `httpapi` (routes, envelope, OpenAPI), `ldapclient`, `session`, `keycloak` (SSO), `machineauth`, `idempotency`, `backup`, `metrics`, `schema`, `validate`, `config`, `domain` and `appprofile`.

## Machine bearer access and the scoped write path

Machine bearer access is off by default (`MACHINE_AUTH_ENABLED`, chart `ui.machineAuth.enabled`). When it is on, a Keycloak service-account token is accepted on a fixed set of operations, and the request runs as a dedicated LDAP identity rather than as the token's subject. Operators' guides: [machine-auth-operations.md](machine-auth-operations.md), [machine-keycloak-client.md](machine-keycloak-client.md), [machine-ldap-account.md](machine-ldap-account.md), [machine-write-account.md](machine-write-account.md); contract in [api.md](api.md); configuration in [ui/README.md](../ui/README.md#machine-bearer-authentication).

The diagram shows the checks a bearer request passes and the identity it ends up bound as; it is not a precise ordering of the backend's code. Two orderings are fixed and documented: the Origin gate stays outermost for state-changing requests, and the per-IP failure throttle runs before any signature or JWKS work.

```mermaid
flowchart TB
    R["Request with Authorization: Bearer"] --> O["Origin gate<br/>(state-changing requests)"]
    O --> T["Per-IP failure throttle<br/>(before any signature work)"]
    T --> V["Verify JWT against issuer JWKS<br/>iss, aud, client allow-list, lifetime"]
    V --> RV{"Revocation on?"}
    RV -->|yes| SN["Check LDAP revocation snapshot<br/>(503 when missing or stale)"]
    RV -->|no| SC
    SN --> SC["Scope = token scope ∩ client ceiling<br/>(403 scope_denied before any bind)"]
    SC --> RL["Per-client rate and concurrency"]
    RL --> K{"Read or write?"}
    K -->|"read (8 GET operations)"| MR["Bind as MACHINE_LDAP_BIND_DN<br/>(read-only account)"]
    K -->|"write (MACHINE_WRITE_ENABLED)"| W["Idempotency-Key required<br/>subtree checks"]
    W --> WD["W_data: create, update, delete,<br/>group membership"]
    W --> WL["W_lock: lockUser<br/>(MACHINE_WRITE_LOCK_ENABLED)"]
    W --> WC["W_cred: initial setPassword<br/>(MACHINE_WRITE_CRED_ENABLED)"]
    MR & WD & WL & WC --> AU["One event=machine_access audit line"]
```

- **Read path.** Eight read-only GET operations, run as one dedicated read account (`MACHINE_LDAP_BIND_DN`) that start-up refuses if it equals an administrator, the SSO service account or a rootdn. DNs outside `LDAP_BASE_DN` (`cn=config`, `cn=accesslog`, `cn=Monitor`) are refused before any LDAP connection is opened.
- **Write gates.** Writes have their own switch, also off by default (`MACHINE_WRITE_ENABLED`). Each write class runs as its own LDAP identity behind its own ACL fragment: `W_data` for user and group data, `W_lock` for setting a lock (it may only add `pwdAccountLockedTime`, so it can never unlock), and `W_cred` for the initial password of an account the same client created, behind run-time premise checks. Unlock stays human-only and is refused in any client ceiling. The write path requires idempotency and therefore one UI replica, and every write is limited to the subtrees named in `MACHINE_WRITE_SUBTREES`.
- **Revocation.** Disabling a Keycloak client stops new tokens, not issued ones. With `MACHINE_REVOCATION_ENABLED` the backend checks validated tokens against a background snapshot of `ou=revocations,ou=system,<base>`, which operators maintain with `scripts/machine-revocation.sh` (`init`, `add`, `remove`, `heartbeat`, `prune`, `retention`). A missing or stale snapshot fails closed with 503. Replacing every UI replica with a changed allow-list stays the backstop.
- **Limits are per replica.** Rate, concurrency and the failure throttle are per process. The per-IP key depends on `UI_TRUSTED_PROXIES`, which must be an explicit CIDR list or `none` when machine auth is on.

## Replication identity and divergence checks

Replication binds as the administrator DN by default. `LDAP_REPLICATION_IDENTITY` (chart `replication.identity`) moves an existing cluster to the read-only identity `cn=replicator,<root>`. This mode is a partial implementation; read [IMPLEMENTATION-STATUS.md](IMPLEMENTATION-STATUS.md) before relying on it. The procedure is in [migration.md](migration.md#dedicated-replication-identity-transition-opt-in-partial).

```mermaid
stateDiagram-v2
    [*] --> admin
    admin --> prepare: install identity ACL, still replicate as admin
    prepare --> dedicated: G1, ensure, G2, then bind as cn=replicator
    dedicated --> admin: rollback-admin gate, then switch DN and Secret
```

- **`admin`** (default) changes nothing. **`prepare`** installs the identity's ACL and limits but still replicates as the administrator. **`dedicated`** binds as the identity over verified LDAPS. The image refuses non-admin modes when TLS, the CA, `ldaps://` peers or the credential hygiene check are missing, or when SASL mapping or proxy-authorization configuration is present.
- **Tooling.** `scripts/replication-identity.sh` (`ensure`, `reconcile`, `rotate`, `rollback-admin`, `retire`) manages the identity entry and credential; `scripts/check-replication-identity.sh` checks configuration (G1), permissions and propagation (G2) and data visibility.
- **Why a separate check.** The replication alerts compare `contextCSN`, and one the entry count. They miss two cases: an identity that binds but whose ACL hides an attribute, and two providers holding different versions of one entry while both `contextCSN` values are equal. `replication.check.enabled` runs the check as a CronJob (it requires `dedicated` mode and an image with `python3`), and `replication.check.divergence.enabled` adds a comparison of recently changed entries across providers (`windowMinutes`, `graceSeconds`, `maxCandidates`). A failed run fails the Job, which fires `LDAPiumReplicationCheckFailed`. See [Scheduled check](ha-profile.md#scheduled-check-helm-cronjob).

```mermaid
flowchart LR
    N0["pod -0"]
    N1["pod -1"]
    N2["pod -2"]
    CJ["replication-check CronJob"] -->|"LDAPS via headless Service"| N0 & N1 & N2
    CJ --> J["Job status<br/>exit 0 / 1 / 2"]
    J --> KSM["kube-state-metrics<br/>kube_job_status_failed"]
    KSM --> AL["LDAPiumReplicationCheckFailed"]
```

## Audit, export and metrics

```mermaid
flowchart LR
    subgraph pod["server pod"]
        SL["slapd"] -->|"auditlog overlay<br/>(writes, LDIF)"| OUT["container log<br/>(stdout)"]
        SL -->|"accesslog overlay<br/>(reads, binds)"| AC["cn=accesslog<br/>database"]
        EX["metrics exporter sidecar<br/>:9330"] -->|"cn=Monitor,<br/>contextCSN"| SL
    end
    OUT --> EXP["scripts/export-audit-log.sh"]
    AC --> EXP
    EXP -->|"NDJSON events"| SHIP["scripts/ship-audit-log.sh"] --> SIEM["HTTPS sink"]
    EX --> PR["Prometheus"]
    UIM["UI METRICS_ADDR<br/>:9331 ldapium_ui_*"] --> PR
    PR --> RULES["PrometheusRule alerts"]
```

- **Writes** (`audit.enabled`): the `auditlog` overlay writes an LDIF record per write naming the bound identity, the source address and the connection, to stdout by default so the existing log pipeline handles retention. Each provider audits only the writes it received.
- **Reads and binds** (`audit.accessLog.enabled`): the `accesslog` overlay records searches and binds, failed binds included, into a separate `cn=accesslog` database. Its operations must not include `extended` or `all`.
- **Export.** `scripts/export-audit-log.sh` collects auditlog records, accesslog entries and raw replication diagnostics from every pod into one normalized NDJSON stream (`make k8s-audit-export`); `scripts/ship-audit-log.sh` delivers it to an HTTPS sink at least once. The event schema, including the UI's `event=machine_access` line, is [audit-event-schema.md](audit-event-schema.md); details in the chart's [Audit](../charts/ldapium/README.md#audit) section.
- **Metrics** (`metrics.enabled`): a sidecar exporter on port 9330 reads `cn=Monitor` and the replication state (connections, `openldap_replication_delta`, mdb page usage and entry count, and how far the newest `contextCSN` is ahead of the pod's clock). The UI's process metrics (`ldapium_ui_*`) are served only on the separate `METRICS_ADDR` listener (chart `ui.metrics.enabled`, port 9331), never on the public port.
- **Alerts** (`metrics.prometheusRule.enabled`): `LDAPiumExporterDown`, `LDAPiumReplicationLag`, `LDAPiumContextCSNDivergence`, `LDAPiumReplicationPeerMissing` (replicated installs), `LDAPiumReplicationPeerUnreachable` (replicated installs), `LDAPiumReplicationEntryCountDivergence` (replicated installs), `LDAPiumClockBehindContextCSN` (replicated installs), `LDAPiumConnectionSaturation`, `LDAPiumBackupFailed`, `LDAPiumBackupStale`, `LDAPiumReplicationCheckFailed`, `LDAPiumMDBUsageHigh`, and `LDAPiumTLSCertificateExpiringSoon` when a certificate expiry expression is configured. The backup and replication-check rules read kube-state-metrics series. Runbook: [Alerts, and what to do when one fires](../charts/ldapium/README.md#alerts-and-what-to-do-when-one-fires).

## Deployment profiles

The same server and UI images run under Helm or Docker Compose. Kubernetes adds StatefulSet identity, persistent volumes, health probes, automated replication wiring and CronJob backups. Compose provides a single-node development or standalone profile; it does not emulate Kubernetes HA or scheduling behavior.

For operating these components, see [troubleshooting.md](troubleshooting.md) and [upgrading.md](upgrading.md).
