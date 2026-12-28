# High Availability Profile, Topology Decisions, and RPO/RTO SLA

This document establishes the binding High Availability (HA) topology profile,
disaster recovery architecture, formal RPO/RTO Service Level Agreements (SLAs),
and failover/health observability boundaries for ldapium.

---

## Required: Synchronized Clocks

Replication orders changes by the clock of the node that took them. A node whose clock is
behind can lose writes that it has acknowledged
([#541](https://github.com/dasomel/ldapium/issues/541), open). Images after 0.4.1 refuse most
such writes with busy (51) instead
([clock guard](../image/README.md#writes-are-refused-while-the-clock-is-behind)). That turns the
loss into an outage for writes, for as long as a clock was ahead, so the rules below still apply.

- Synchronize the clocks of all nodes that run a provider (NTP or PTP), and alert on their
  offset in your host monitoring. The smaller the offset, the smaller the risk.
- **A difference of 2 s is enough**, and it is not a lower limit. A change can be lost when it
  follows a change of the same entry on a node that is ahead, within about the difference
  between the clocks. Measured: an entry was changed on a node that is 2 s ahead, and 0.4 s
  later on a node with the right time. The second change was acknowledged, but only that node
  kept it, in 15 of 15 rounds (without the guard). The guard refuses the second change when the
  first has already arrived on that node; a change that has not arrived yet is not seen.
- This applies to passwords too. Measured after a node that was one hour ahead had been
  corrected: the new password worked on one node only, in 3 of 3 runs.
- Send writes for the same entry to the same node where the client allows it. This does not
  cover everything: a failed login (lockout) and `lastBind` also change the user's entry, on
  whichever node served the bind.
- Correct clocks by slewing. Never step one back while writes are allowed, and check the time
  of a resumed or restored virtual machine before its node takes writes. If it has happened:
  [a clock was set back](troubleshooting.md#a-clock-was-set-back).
- `LDAPiumClockBehindContextCSN` fires only above 5 s by default. It does not replace
  monitoring the offset.

Standalone servers are not affected.

## Binding Maintainer Decisions (D11–D13)

These decisions record binding project policy, established by the project
maintainers to resolve architectural scope questions regarding OpenLDAP HA:

### D11: Active-Standby is NOT a supported topology; the only supported HA profile is N-way multi-provider Active-Active.

- **Decision**: ldapium supports exactly two operational profiles: **Standalone**
  (`replicaCount: 1`, replication disabled) and **N-way multi-provider Active-Active**
  (`replicaCount > 1`, multi-provider syncrepl enabled). Active-Standby (single-writer
  with cold/warm standby replicas), Mirror Mode, and provider/consumer single-writer
  topologies are **NOT supported**.
- **Rationale**: Upstream OpenLDAP's `syncrepl` engine with `olcMultiProvider: TRUE`
  provides native multi-master write availability across all nodes. In contrast, an
  Active-Standby architecture with a single designated writer requires cluster-wide
  fencing (STONITH), split-brain prevention, and distributed leader election
  mechanisms to promote a standby when the primary fails. Upstream OpenLDAP does not
  ship these distributed coordination primitives. Per maintainer product boundary
  decision **D1** ([docs/product-boundary.md](product-boundary.md)), ldapium deliberately
  does not ship, and will not invent, a distributed consensus or fencing daemon
  (such as Raft, Paxos, or Corosync/Pacemaker).
- **Role Change Audit Stance**: Because all nodes in an N-way multi-provider mesh
  are peers of equal standing that accept both reads and writes, **there are no node
  roles (active vs. standby) and no role transitions**. Consequently, a "role change
  audit trail" is **not applicable** to ldapium. The equivalent operational integrity
  evidence is:
  1. **Replication conflict resolution observation (observable but not detected)**: Concurrent writes to the same entry
     resolve silently via OpenLDAP entryCSN timestamp arbitration (last-write-wins, which assumes
     [synchronized clocks](#required-synchronized-clocks)) without raising an error or
     generating a dedicated conflict audit record during normal syncrepl convergence (verified in
     `.github/workflows/replication-chaos-e2e.yml`). Discarded update CSNs are observable in raw accesslog records
     (`scripts/export-audit-log.sh`), but as documented in [docs/audit-event-schema.md](audit-event-schema.md)
     (`replication-conflict-raw`), raw discard records mix genuine conflicts with harmless duplicate deliveries over
     N-way relay paths and are not a conflict detector.
  2. **Replication chaos and convergence evidence**: Continuous verification of multi-node
     write acceptance, partition survival, silent conflict convergence, and post-healing agreement published by
     `.github/workflows/replication-chaos-e2e.yml`.

#### Assessment of common OpenLDAP HA alternatives (2026-10-01)

The current product profile remains N-way multi-provider. This matches ldapium's
existing contract that every configured replica accepts writes, and the Helm
chart already wires the peers and verifies a three-provider deployment. It does
not provide quorum or strong consistency: three nodes do not vote on writes,
and a network partition can leave multiple sides accepting conflicting writes.
OpenLDAP resolves those same-entry updates using its replication semantics; it
does not turn the topology into a consensus cluster. Last-write-wins assumes
synchronized clocks; otherwise the nodes can stay different
([Required: Synchronized Clocks](#required-synchronized-clocks)).

| Alternative | What it adds | Assessment for ldapium |
|---|---|---|
| Two-node Mirror Mode | Two providers replicate with `olcMultiProvider`, while a frontend routes writes to only one provider at a time. | Better fit when single-writer consistency is the primary requirement. The frontend must reliably control write routing and failover; Mirror Mode is not a new replication or consensus engine. It changes the supported write contract and needs a separately accepted design package before implementation. |
| `lloadd`, HAProxy, or a VIP | LDAP-aware or network-level request routing and a stable client endpoint. | These can route client traffic, but do not replicate directory data, provide quorum, or by themselves establish that only one provider can accept writes during a partition. `lloadd` can be considered separately if client endpoint/load distribution becomes a requirement. |
| Three-node N-way Multi-Provider | Every provider accepts writes and syncrepl propagates changes among peers. | Keep as the supported ldapium HA profile: it matches current chart behavior and the tested three-node deployment. Operators must accept last-write-wins conflict risks and use backup/restore for recovery; adding a load balancer does not remove those risks. |
| Cross-site live syncrepl | Replication between distant sites. | Remains unsupported under D13; use asynchronous backup shipping and offline restore for cross-site DR. |

This is an assessment of the existing binding D11–D13 decisions, not a topology
change. If a deployment requires a single-writer guarantee, treat Mirror Mode,
its write-routing/fencing behavior, chart/service changes, and its failure tests
as a new design scope rather than enabling it by changing a syncrepl mode field.
References: [OpenLDAP 2.6 Replication](https://www.openldap.org/doc/admin26/replication.html)
and [OpenLDAP 2.6 Load Balancing with lloadd](https://www.openldap.org/doc/admin26/loadbalancer.html).

### D12: Formal RPO/RTO Reference SLA and Acceptance Verification

- **Decision**: ldapium specifies formal reference SLAs measured on standard reference
  infrastructure (Kubernetes / kind, 3 replicas, GitHub-hosted runner storage). Operators must
  treat these as baseline targets and re-measure on their own target infrastructure
  using the automated repository verification workflows.
- **Reference SLA Definitions**:
  - **RPO (Recovery Point Objective)**:
    - *Full-loss disaster recovery (catastrophic cluster/storage loss or logical deletion)*:
      **RPO = Configured Backup Interval**. In the Helm chart (`charts/ldapium/values.yaml`),
      the default backup schedule is `backup.schedule: "0 2 * * *"` (daily at 02:00 UTC),
      yielding an RPO of up to **24 hours**. Operators requiring tighter RPOs (e.g., 1 hour)
      must configure a tighter CronJob schedule. Point-in-time LDIF snapshots define the
      recovery boundary.
    - *Single-node loss under Active-Active*: **RPO ≈ replication lag, bounded but not
      measured in sub-second terms**. `.github/workflows/replication-chaos-e2e.yml` proves
      convergence, not lag magnitude: after a write, it polls each surviving provider's
      `contextCSN` over its `ldapi://` socket every 2 seconds (up to 60 iterations / 120
      seconds) until all providers agree, which shows replication *catches up* but does not
      time how far behind a peer fell while catching up. Unsynced writes on a suddenly
      destroyed node that never reached peers represent the upper bound. Operators who need
      an actual lag measurement under their own write load should alert on
      `LDAPiumReplicationLag` (`charts/ldapium/templates/prometheusrule.yaml`), which is
      sourced from the `openldap_replication_delta` metric and is the supported way to
      observe real replication lag in a running deployment.
  - **RTO (Recovery Time Objective)**:
    - *Full disaster recovery restore*: Reference measurement from run
      [#33817366039](https://github.com/dasomel/ldapium/actions/runs/33817366039) = **47 seconds** on GitHub-hosted kind
      (standard runner disk, no local SSD configured; measured end-to-end by `.github/workflows/backup-restore.yml` in the
      `3-node backup → bad delete → restore → resync` scenario, published in `dr-3node-evidence/rto.txt`).
      The workflow is the acceptance test; thresholds are the operator's. RTO is dominated by `slapadd` database rebuild
      and index generation, which scales with total entry and attribute index volume (see [docs/scale-benchmarks.md](scale-benchmarks.md)).
    - *Single-node failure under Active-Active*: Measured via continuous write probing (1-second `ldapmodify` writes to the
      Service endpoint) in `.github/workflows/replication-chaos-e2e.yml`, running for the full window from the moment the pod
      delete is issued until the replaced pod reports Ready again (not just the few seconds of the follow-up batch-write step,
      which alone is too short a sample to bound anything). The workflow asserts at least 20 in-window write attempts and a
      longest consecutive in-window failure run of no more than 15 seconds, printing the full timestamped sample table as
      evidence; see `write-availability-summary.txt` in the workflow's own run logs for the exact numbers of any given run
      rather than relying on a fixed figure here, since sample count and streak length both depend on how long that run's pod
      replacement took.
- **Acceptance Test Requirement**: Operators verifying SLA compliance must run the
  CI-equivalent scripts (`scripts/backup.sh`, `scripts/restore.sh`, and the chaos
  partition cases in `.github/workflows/replication-chaos-e2e.yml`) against their target
  storage class and hardware to establish their site-specific SLA baseline.

### D13: Cross-Site Disaster Recovery is Supported via Backup Shipping, NOT Cross-Site Replication

- **Decision**: Cross-site, cross-region, or multi-datacenter live replication over WAN
  is **NOT supported**. Supported cross-site Disaster Recovery (DR) is asynchronous
  **backup shipping and offline disaster recovery restore**.
- **Rationale**: OpenLDAP `syncrepl` in `refreshAndPersist` mode relies on persistent,
  low-latency TCP connections and rapid exchange of CSN state. Over WAN connections subject
  to variable latency, packet loss, or transient link failures, syncrepl connections
  frequently break and trigger expensive full refreshes or persistent divergence. Furthermore,
  CSN last-write-wins conflict resolution across multi-second WAN delays drastically increases
  the probability of silent data overwrites.
- **Cross-Site DR Operational Procedure**:
  1. **Automated Primary Backup**: The primary site runs the scheduled backup CronJob
     (`backup.enabled: true` in Helm) or host cron (`scripts/backup.sh -b <rootDN> -o /backups`),
     producing timestamped, compressed, and checksummed archives: `data-<timestamp>.ldif.gz`
     and `config-<timestamp>.ldif.gz`.
  2. **Asynchronous Archive Shipping**: An external log or object storage replication pipeline
     (e.g., AWS S3 Cross-Region Replication, Google Cloud Storage multi-region bucket, or
     secure rsync) continuously mirrors the backup PVC contents to the secondary disaster
     recovery site.
  3. **Disaster Declaration and Secondary Cluster Deployment**: Upon loss of the primary site,
     the operator deploys the ldapium Helm chart to the secondary Kubernetes cluster with the
     final `replicaCount` (e.g. 3) and the primary's `ldap.rootDN`, admin password and TLS
     settings. No `config-*`/`data-*` claim of this release may exist from an earlier install;
     delete any (`kubectl get pvc`). Wait until every pod holds the base DN. That directory is
     thrown away below. Put the shipped files on a volume of this cluster.
  4. **Offline Restore into Ordinal 0**: scale the StatefulSet to 0, delete the `config-*` and
     `data-*` claims of **every ordinal except `-0`**, and run `scripts/restore.sh
     --confirm-offline --force-empty` in a pod or Job (as root) that mounts
     `config-<fullname>-0`, `data-<fullname>-0` and the backup files, with `verify-backup.sh`
     next to it (the `3-node backup → bad delete → restore → resync` job in
     `.github/workflows/backup-restore.yml` shows the Job).
  5. **Scale back up**: scale to 1, check the data on pod `-0`, then raise the replica
     count. The other ordinals start empty and copy from `-0` while closed. With an older
     image add **one replica at a time** and compare entry counts
     ([how](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data)).

  Do **not** use `replicaCount: 1` to start over on an empty ordinal 0 while claims of other
  ordinals still exist. `replicaCount: 1` turns replication off, so an empty pod `-0` creates a
  new directory at once, without asking anyone
  ([#528](https://github.com/dasomel/ldapium/issues/528) protects replicated starts only), and
  scaling up over the old claims then deletes entries. To recover a cluster whose other claims
  still hold data, keep the replicated `replicaCount`: ordinal `-0` then joins them or waits.

  A rebuilt or added node stays closed until it holds a complete copy, and opens only when
  every peer has answered
  ([#534](https://github.com/dasomel/ldapium/issues/534),
  [details](../image/README.md#the-first-copy-of-the-data)). It does not count as a
  surviving provider until then.

---

## Failure Modes, Detection, and Recovery Matrix

The table below catalogs directory failure modes, their detection mechanisms, automated
or manual recovery actions, and whether the path is live-verified in repository CI or
an operational boundary.

| Failure Mode | Detection Mechanism | Automated / Operational Recovery | Verification Status |
|---|---|---|---|
| **Single provider pod crash / deletion** | Kubernetes pod startup/liveness/readiness exec probe failure (`ldapwhoami` over `ldapi://`); `up{namespace=...,service=...-metrics} == 0` on crashed pod; endpoint removed from Service. | StatefulSet automatically recreates pod; `syncrepl` automatically reconnects to peers and replicates changes missed during downtime. Writes continue without interruption on surviving pods. | **Verified** (`.github/workflows/replication-chaos-e2e.yml`: continuous write probe running for the full pod-delete-to-Ready-again window confirms at least 20 in-window write attempts and a longest consecutive in-window failure streak of <= 15s; writes succeed while degraded; full convergence upon restart). |
| **Concurrent same-entry writes on two providers (no partition)** | The replication check divergence mode when enabled (`replication.check.divergence.enabled=true`, alerting via `LDAPiumReplicationCheckFailed`). When disabled, none automatic: both nodes' `contextCSN` cover both writes, so `LDAPiumContextCSNDivergence` does not fire. The earlier-CSN node logs `syncrepl_entry: rid=… be_modify <dn> (122)` followed by `(0)`. | Not last-write-wins: an OpenLDAP 2.6.15 syncrepl retry defect (#432; syncrepl.c unchanged in 2.6.16) leaves the earlier-CSN node with a wrong entry (the modified attribute deleted, or for Password Modify its own `userPassword` without `entryCSN`/`modifyTimestamp`). It stays diverged until the next write to that entry; a restart does not fix it. **Repair runbook:** query both providers with `ldapsearch -b <dn> -s base '*' '+'` to determine the provider holding the later `entryCSN` and intact operational attributes; rewrite the entry from that intact provider via `ldapmodify` (re-writing grants a newer CSN that syncrepl replicates, converging the diverged provider). The shipped `W_cred` password compartment is pinned to one provider and is not exposed; the UI and other LDAP clients reach any provider through the Service and are. | **Fixed in the image** by the carried `retry_diff` patch (`image/patches/`): 0 of 12600 plain-replace and 0 of 3000 Password Modify races diverged, against 9 of 8400 and 46 of 3000 on stock 2.6.15 (#432). The detector and runbook (D434-2) stay as a safety net, and the runbook applies to any image built without the patch. |
| **Clocks of the nodes differ, or a clock goes back** | `LDAPiumClockBehindContextCSN` above 5 s (images and charts after 0.4.1); smaller differences only through host monitoring. `contextCSN` ends equal. | Images after 0.4.1 refuse most affected writes with busy (51) until time catches up ([what to do](troubleshooting.md#writes-are-refused-with-busy-51)). Losses that happened are not repaired: acknowledged writes can stay on one node ([#541](https://github.com/dasomel/ldapium/issues/541)). [Compare the nodes](troubleshooting.md#compare-the-nodes) and follow [a clock was set back](troubleshooting.md#a-clock-was-set-back). | Alert: live-verified in CI (`scripts/test/test-clock-behind-alert.sh`). Guard: live-verified in CI (`scripts/test/test-clock-guard.sh`, two nodes, Docker). Recovery: operational boundary. |
| **Network partition (split-brain isolation)** | `LDAPiumReplicationPeerUnreachable`, on the exporter's failed connections. `LDAPiumReplicationLag` / `LDAPiumContextCSNDivergence` do **not** fire during the partition: the exporter keeps the last delta it read (#523). Syncrepl connection timeout in slapd logs. | Each partition accepts local writes. Upon network healing, syncrepl exchanges CSNs; conflicting updates to identical entries resolve silently via timestamp last-write-wins (which assumes [synchronized clocks](#required-synchronized-clocks)) without error records. Discarded update CSNs are observable in raw accesslog export (see [docs/audit-event-schema.md](audit-event-schema.md)). | **Verified** (`.github/workflows/replication-chaos-e2e.yml`: iptables DROP on FORWARD chain isolates node; writes accepted on both sides; full convergence and silent same-entry conflict resolution verified after unpartition). The alert is covered by promtool cases built on a two-provider test that measured a frozen delta and one failed dial per 30 s (refused) or 60 s (dropped packets) per exporter (#523). |
| **Single-provider storage corruption** | Pod fails startup with MDB initialization error; `CrashLoopBackOff`; exporter scrape failure. | Delete the corrupted PVC (`data-<fullname>-<ordinal>`); restart the pod. The pod starts with a clean empty PVC and performs an initial syncrepl refresh from peer providers to fully rebuild state. Ordinal 0 does the same: it joins a peer that has data, and waits while none answers. More than one lost ordinal: [one at a time](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data). | **Verified** (`.github/workflows/replication-chaos-e2e.yml`: expansion from 1 to 3 pods proves empty PVCs hydrate cleanly via initial syncrepl refresh). |
| **Data volume lost, config volume kept** | Pod crash-loops with `the database directory ... is missing` in its log (exit 1); nothing is created and the peers are untouched. | Delete BOTH the data and the config PVC of that ordinal (`data-<fullname>-<ordinal>` and its config claim); the pod starts empty and refills from the peers. Deleting only one claim does not recover it. | **Verified** (`test-replication-identity.sh` chaos E9 asserts the message and the recovery; Kubernetes K3). |
| **Catastrophic cluster data loss / accidental deletion** | Applications report missing entries; empty search results; directory audit log records unintended mass delete operations. | Disaster recovery execution: scale StatefulSet to 0, wipe PVCs on ordinals 1..N-1, execute offline `slapadd` restore on ordinal `-0` via throwaway pod mounting PVCs, add replicas [one at a time](troubleshooting.md#adding-empty-nodes-to-a-node-that-has-data), comparing entry counts. | **Verified** (`.github/workflows/backup-restore.yml`: 3-node backup, mass delete, offline restore into `-0`, and resync completed in reference run #33817366039 in 47 seconds). |
| **serverID 1 rebuilt on an empty volume while no peer is reachable** | Pod is Ready but binds fail with `49`; log line `WAITING: not creating a new directory`. | It waits without creating anything until a peer with data answers, then joins it ([#528](https://github.com/dasomel/ldapium/issues/528)). Do not confirm a new cluster. | **Verified** by `scripts/test/test-bootstrap-peers.sh` (Docker) and a kind run of a full outage with pod 0's claims deleted. |
| **Provider returns after being down (session log, releases up to 0.3.3)** | None automatic: `contextCSN` ends equal. `scripts/replication-sessionlog.sh check` compares entries. | With `olcSpSessionlog` set, a change made before a delete is dropped by the returning provider (#524); a cluster where only some nodes keep the log can delete good data on every node. New clusters keep none; existing clusters must [migrate](upgrading.md#replication-session-log-524). | **Verified** for the default: `scripts/test/test-replication-sessionlog-loss.sh` (2 and 3 providers) and `test-replication-sessionlog-migration.sh`. Docker only. |
| **Replication synchronization stall / contextCSN drift** | `LDAPiumReplicationLag` (warning at 30s lag) and `LDAPiumContextCSNDivergence` (critical at 300s divergence); Prometheus delta alerts fire with release label. They need the exporter to reach the peer; when it cannot, the delta freezes and only `LDAPiumReplicationPeerUnreachable` reports it. | Investigate slapd replication logs for TLS certificate mismatch, DNS resolution failure, or disk exhaustion. Restarting the lagging pod triggers syncrepl reconnect and resynchronization. | **Verified** (Alert rules verified with synthetic fault injection in `tests/prometheus/alerts_test.yaml` via promtool; lag convergence verified in chaos E2E). |
| **Simultaneous multi-node power / node failure** | All pods unreachable; global LDAP service outage; Kubernetes node failures reported. | Nodes recover; Kubernetes restarts StatefulSet pods mounting existing PVCs. OpenLDAP MDB's copy-on-write architecture guarantees database consistency without journal replay; syncrepl resumes. | **Verified** (Underlying `back-mdb` crash tolerance verified across pod recreate cycles). |
| **TLS Certificate / CA expiration** | `LDAPiumTLSCertificateExpiringSoon` alert (if cert-manager metrics enabled); client TLS handshake errors. | Apply updated TLS secret to Kubernetes; execute rolling restart of the StatefulSet. For CA replacements, follow the two-step CA migration runbook to maintain replication trust. | **Verified** (`.github/workflows/e2e.yml:tls`: rolling certificate renewal and 2-step CA rotation verified with zero LDAPS downtime). |
| **Cross-site datacenter loss** | External health check failure; complete loss of primary cloud region or physical facility. | Declare disaster; invoke D13 offline restore procedure in secondary site using replicated backup archives. Update DNS/load-balancer records to point client applications to secondary site. | **Operational procedure** (Single-cluster DR restore verified in CI; cross-site WAN replication deliberately unsupported per D13). |

---

## Health, Readiness, and Failover Observability

Observability for High Availability in ldapium is implemented through a sidecar-free,
dependency-minimal architecture utilizing standard Kubernetes probes and the built-in
Prometheus metrics exporter (`hm-edu/openldap-exporter`).

### Kubernetes Health Probes

Every StatefulSet pod defines standard probes (`charts/ldapium/templates/statefulset.yaml`):
- **`startupProbe`**: Exec probe running `ldapwhoami -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi`
  over the local Unix domain socket (`periodSeconds: 5`, `failureThreshold: 60`). Accommodates database
  initialization, offline `slapadd`, and optional LDIF seeding on cold boot (up to 300s) before liveness and
  readiness probes take over.
- **`livenessProbe`**: Exec probe running `ldapwhoami -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi`
  over `ldapi://` (`periodSeconds: 10`, `timeoutSeconds: 5`, `failureThreshold: 3`). Verifies internal slapd
  operation execution without network stack overhead, restarting unresponsive or deadlocked processes.
- **`readinessProbe`**: Exec probe running `ldapwhoami -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi`
  over `ldapi://` (`periodSeconds: 10`, `timeoutSeconds: 5`, `failureThreshold: 3`). Ensures pods execute
  directory queries before receiving Service traffic, removing unready pods from endpoints.

### Prometheus Metrics and Replication Health

When `metrics.enabled: true` is configured, each pod runs the OpenLDAP exporter sidecar
on port 9330. For replicated deployments (`replicaCount > 1`), the exporter dynamically
configures peer monitoring flags (`--replication-object` and `--replication-server`),
scraping operational attributes from both local slapd and peer instances.

#### Metrics Exposed by the Exporter

1. **`openldap_replication_delta{replica="<peer-ldap-url>"}`**:
   Calculated by querying the local provider's `contextCSN` for its own server ID and
   comparing it against the peer's reported CSN for that same server ID:
   $$\Delta = t_{\text{local, serverId}} - t_{\text{peer, serverId}} \quad (\text{seconds})$$
   - $\Delta > 0$: The local provider has committed writes that have not yet reached the peer.
   - $\Delta \approx 0$: The peer is synchronized.
   - $\Delta < 0$: The peer reports a timestamp ahead of the local provider.
2. **`openldap_monitor_replication{id="<serverId>", type="gt|count|mod"}`**:
   Exposes the raw Unix timestamp (`type="gt"`), update counter (`type="count"`), and
   modification counter (`type="mod"`) parsed from the root entry's `contextCSN` attribute
   for each provider server ID.
3. **`openldap_dial{result="ok|fail"}`**:
   Tracks the total count of successful and failed TCP dial attempts by the exporter. Note that
   this metric is unlabelled by target (it has no peer identifier) and increments on any dial
   failure (including local slapd dials during scrape).
4. **`openldap_scrape{result="ok|fail"}`** and **`openldap_bind{result="ok|fail"}`**:
   Track overall search query health and administrative bind success against the directory.

#### Replication Alert Rules (`charts/ldapium/templates/prometheusrule.yaml`)

The chart provides production alert rules covering replication degradation, scoped by
`namespace` AND `service` (an install's `service` label alone is only unique within its own
namespace) and labelled with `release`. The rendered expressions below are the exact output of
`helm template alerts charts/ldapium --namespace directory -f charts/ldapium/examples/metrics-values.yaml`
(`<namespace>` = `directory`, `<fullname>` = `alerts-ldapium` in that render):

- **`LDAPiumReplicationLag`** (`severity: warning`):
  Fires when `max by (namespace, service, replica) (openldap_replication_delta{namespace="<namespace>",service="<fullname>-metrics"}) > 30`
  persists for 5 minutes. Indicates that a replication peer has fallen behind normal propagation latency.
  `namespace` stays in the `by` clause so the fired alert's own label set keeps distinguishing two
  same-fullname installs in different namespaces, rather than the aggregation quietly dropping the
  one label that tells them apart.
- **`LDAPiumContextCSNDivergence`** (`severity: critical`):
  Fires when `max by (namespace, service, replica) (abs(openldap_replication_delta{namespace="<namespace>",service="<fullname>-metrics"})) > 300`
  persists for 5 minutes. Indicates severe multi-minute contextCSN desynchronization in either direction,
  signaling a stalled replication consumer or persistent divergence.
- **`LDAPiumReplicationPeerUnreachable`** (`severity: critical`):
  Fires when `sum by (namespace, service, pod) (increase(openldap_dial{namespace="<namespace>",service="<fullname>-metrics",result="fail"}[3m])) > 0`,
  or the same over `openldap_bind`, holds for 10 minutes. The two delta rules above read the last
  value the exporter obtained, so they cannot see a peer that has become unreachable.

### Honest Boundary: What Cannot Be Exposed Without New Components

RFP and enterprise questionnaires frequently ask for "peer-down count", "election state",
or "automatic role failover metrics". The maintainer boundary on these items is explicit
and transparent:

1. **Election State Does Not Exist**: OpenLDAP multi-provider replication uses a master-master
   gossip/replication mesh with CSN timestamp arbitration. There is no Raft/Paxos leader,
   no active/standby election, and no term counter. Any metric purporting to report "election state"
   in OpenLDAP would be fictional.
2. **No Native OpenLDAP Peer Status Counters in `cn=Monitor`**: Upstream OpenLDAP's `back_monitor`
   database exposes thread, connection, and operation counters, but does not maintain an internal
   table or counter of connected syncrepl peers.
3. **No Per-Peer Dial Metric in Exporter**: The upstream `openldap_exporter` records all dial
   attempts into a single `openldap_dial{result="ok|fail"}` counter without peer target labels.
   Alerting on generic dial failures would falsely report local connection hiccups as peer
   unreachability. Therefore, no "peer unreachable" alert is shipped; peer connectivity and
   replication health are observed exclusively through `openldap_replication_delta`
   (`LDAPiumReplicationLag` and `LDAPiumContextCSNDivergence`), which keys on the peer replica identifier.
4. **Sidecar-Free Architecture**: ldapium extracts replication health exclusively from standard
   LDAPv3 operations (`contextCSN` attribute reads via `openldap_exporter`).
   Exposing synthetic cluster membership heartbeats or peer state machines would require
   introducing a dedicated cluster coordination daemon. Per **D1**, ldapium deliberately
   refrains from adding third-party cluster orchestrators.

### Replication identity data visibility check (partial operator primitive)

`scripts/check-replication-identity.sh` compares an administrator view and the
reserved read-only identity view over verified LDAPS. Run it from an operator
host with Python 3 and ldapsearch, or use `--container` to execute ldapsearch in a
local container (file and CA paths then refer to that container):

```sh
scripts/check-replication-identity.sh --container NODE --uri ldaps://NODE:636 \
  --base dc=example,dc=org --admin-password-file /run/secrets/admin \
  --identity-password-file /run/secrets/replication --ca-file /certs/ca.pem
```

It compares only `userPassword objectClass uid cn sn mail` by default. Use an
explicit `--attributes` list to extend that coverage. A stable entryCSN with
missing/different data fails immediately (exit 1); concurrent changes defer the
entry for up to five passes and warn without failing if it remains unstable
(exit 0). Failure to establish evidence returns 2. Errors and counts omit all
attribute values and hashes. Empty administrator views are errors.

This primitive does not inspect cn=config, enforce G1/G2, compare different nodes,
check consumer credential fingerprints, or prove writes are safe. It also misses
ACL faults outside the enumerated attributes, losses already present in the root
view, changes between checks, and discarded multi-provider writes. Run the pending
configuration and propagation gates before changing replication modes or resuming
peers after a restore. The check must not be treated as package acceptance.

Pass `--config-password-file` to also inspect `cn=config` as its administrator.
`--configuration-only` performs that inspection before an identity is created;
`--dedicated` additionally checks each stored consumer's simple bind DN, verified
LDAPS/CA configuration, credential hygiene and SHA-256 fingerprint against the
current identity password file. Raw credentials and fingerprints are never printed.
The inspector requires the identity ACL/limit rules at index zero and refuses
TLS client authentication, authz mappings/rewrite/proxy policy, delegated data
attributes, and any reserved-identity rootDN. Actual LDAP wire reads and a real
runtime proxy-policy injection are exercised in the live test.

This is a conservative configuration predicate, still not the complete G1/G2
procedure. Escaped/quoted, non-ASCII and uncommon/OID DN spellings are refused
instead of guessed; use the full slapdn operator inspection for those deployments.
It checks configured credentials, not credentials retained by already-connected
consumer sessions, and does not prove that each configured peer is reachable or
replicates. The remaining cross-node, canary and restore checks still apply.

Add one `--peer ldaps://PINNED-NODE:636` per additional node to compare each
identity/root view and each selected root snapshot against the `--uri` anchor.
Every URI must resolve to one stable node, such as a StatefulSet Pod DNS name;
load-balanced service URLs cannot prove this sampling contract. Configuration
predicates/fingerprints are checked on each selected node when their flags are
supplied. The supplied credential files must bind on every selected node; shared
administrator credential restriction D43 still applies.

The default remains diagnostic WARN/exit 0 when CSNs keep changing for five
passes. Use `--require-converged` for an explicit operator gate: persistent CSN
mismatch/lag after five passes returns 1. This can also fail a healthy cluster
under sustained writes; retry in a quiet interval. A WARN is never proof that a
restore or rotation gate passed. The tool covers only selected nodes/attributes
and does not prove live session credentials. `--configuration-only` cannot be
combined with the data-convergence flag because configuration predicates do not
establish replication convergence.

**Local read, membership, canary (#375, T-014).** With `--config-password-file` the
check also validates membership: every provider named in a selected node's own
`olcSyncrepl` values must be one of the checked targets, otherwise it fails (exit 1,
count only). A node that is neither passed nor named by any checked node's
configuration stays invisible, so the operator list (or the chart's rendered peer
list) is still the authority. `--local` reads the `--uri` node with `slapcat`
(inside `--container`, as the `ldap` user, else on the host) instead of an
administrator bind; peers are still read over LDAPS and the identity view is always
a bind. `--canary` writes one throwaway `cn=ridcheck-<random>` entry (class
`applicationProcess`, no credentials) on the `--uri` node as the administrator,
requires every selected node to show it and the identity to read it within
`--canary-timeout` seconds (default 30), deletes it and requires the deletion to
reach every node. It is a directory write, off by default; a canary that cannot be
removed prints its DN and returns 2. All three are exercised on three real nodes
by `scripts/test/test-replication-identity-check-cluster.sh`.

### Scheduled check (Helm CronJob)

`replication.check.enabled=true` renders a CronJob (default every 30 minutes, `Forbid`,
`backoffLimit: 0`) that runs the check against every pod over the headless Service
with `--dedicated --config-password-file --require-converged` (and `--canary` when
`replication.check.canary=true`, `--divergence` when
`replication.check.divergence.enabled=true`). Requirements and behavior:

- `replication.identity=dedicated` (the check reads as the identity) and an image that
  has `python3` and `ldapsearch`: set `replication.check.image.repository`/`tag`. The
  server image has no Python and the chart does not change it; derive one:
  `FROM ghcr.io/dasomel/ldapium:<tag>`, `USER root`,
  `RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*`,
  `USER 999:999`.
- The scripts come from a ConfigMap (copies of `scripts/lib/replication_*.py`, kept
  identical by `scripts/test/test-chart-replication-check.sh`).
- **The CronJob mounts the administrator Secret** (`auth.existingSecret` key) next to the
  replication Secret and the TLS Secret, as 0400 files read with `-y`. That is a second
  holder of the administrator credential (D43 unchanged): restrict RBAC on the namespace.
- The NetworkPolicy admits the check pod on 636.
- **Cross-provider state divergence detection (#434 / D434-2):** with
  `replication.check.divergence.enabled=true` (configurable `windowMinutes`, default 45;
  `graceSeconds`, default 5; `maxCandidates`, default 500), the check queries candidate entries
  modified or created within `windowMinutes` (or missing `entryCSN`) across providers under the
  base DIT. `windowMinutes` must be >= the CronJob schedule interval plus grace (default 45 min
  for the default 30-minute schedule) so modifications between runs are not missed.
  Candidate discovery queries evaluate `modifyTimestamp` and `createTimestamp` without directory
  indexes (unindexed scan cost); queries use simple paged results (`ldapsearch -E pr=500/noprompt`
  requesting only `dn`) to avoid exceeding server size limits (`LDAP_SIZE_LIMIT` default 10,000).
  Per-candidate per-node read subprocesses (`O(candidates * nodes)`) are bounded by `maxCandidates`
  (default 500); if candidates exceed this cap, the first N deterministically sorted entries are
  evaluated and a WARN line is emitted (exit 0; D434-2 cap). If candidate entries differ in user attributes
  or `entryCSN`, it pauses for `graceSeconds` to rule out in-flight syncrepl propagation, then re-reads.
  Confirmed divergence causes the check to fail (exit 1) reporting
  `FAIL: divergence detected for dn="...": ...` to stderr (never printing attribute values, only
  DNs, attribute names, and hashes).
- **Where results show:** the Job's status (`kubectl -n NS get jobs`; exit 0 pass, 1 defect,
  2 evidence could not be established, both non-zero fail the Job) and its pod log
  (`kubectl -n NS logs job/NAME`: counts and fixed messages, never values or hashes).
  With `metrics.prometheusRule.enabled`, `LDAPiumReplicationCheckFailed` fires while the
  newest failed run started after the newest successful completion
  (`kube_job_status_failed`/`start_time`/`completion_time`, needs kube-state-metrics);
  the rule is unit-tested with promtool in `tests/prometheus/replication_check_test.yaml`.
- `kubectl -n NS create job --from=cronjob/NAME-replication-check manual-1` runs it on demand.

### Replication identity limits (what the alerts and the check do not cover)

With `LDAP_REPLICATION_IDENTITY=dedicated` the `LDAPiumReplicationLag` and
`LDAPiumContextCSNDivergence` alerts keep their meaning but gain a blind spot: they
compare `contextCSN`, and the reserved identity can be bound successfully while its
ACL hides an attribute, so a consumer can hold an equal `contextCSN` and still lack
data (`userPassword` hashes first). An identity that cannot bind at all (rc 49 after a
wrong Secret, a deleted entry or a restore from before a rotation) stalls replication,
and that does show as lag, but only after writes occur; the exporter has no consumer
state metric. The data visibility check above is the only detector for the first case;
`replication.check.enabled` runs it periodically (see Scheduled check). Not covered by
the check: members that no checked node's configuration names and the operator did not
list, attributes outside the `--attributes` list, writes discarded by last-write-wins,
and credentials held by already-established consumer sessions. The `--local` path has
no Kubernetes plumbing: inside a pod run it with `kubectl exec`, the CronJob always
uses the remote path. Running the check also requires the
administrator credential (D43 is unchanged).
