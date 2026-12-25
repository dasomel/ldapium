# Change: serverID 1 creates a new directory only when every peer is proven empty

- Change class: `D` (replication semantics / data safety)
- Related issue: [#528](https://github.com/dasomel/ldapium/issues/528) (P0); stacked on #527 (#524)
- Status: `Implemented on branch fix/bootstrap-needs-peers; review pending`

## Problem

serverID 1 on an empty volume looks for the suffix on each peer and reads any failure
(unreachable, refused, TLS) as "no directory", then runs `slapadd -n 1`. The new tree has
newer CSNs, so when the peers come back syncrepl removes good entries on every node
(replication-identity evidence E8).

## Decisions

- **D528-1 - three answers per peer.** serverID 1, empty volume, `admin` identity mode,
  asks every other peer for the suffix with a base search. *has data*: success with the
  entry. *empty*: noSuchObject (32) to a bind as the admin rootDN, from a peer whose
  `cn=config` (read as `cn=admin,cn=config`) has `olcServerID` equal to its list position,
  the same suffix and that rootDN. *unknown*: everything else (no answer, 49, TLS failure,
  32 to any other identity, success with 0 entries). The own list position is asked too, but
  only "has data" counts there (this node has none, so it must be another node).
- **D528-2 - create only on proof.** Any peer has data: join as a consumer. All peers
  empty: create with the existing offline `slapadd` and seed path, after a second look
  immediately before. Otherwise wait, with no time limit. A list with no other peer
  creates at once.
- **D528-3 - waiting is a throwaway slapd.** The rendered config with the database
  directories in a temporary directory, no `olcSyncrepl`, no `olcRootPW` on the main
  database (peers get 49, never "empty"; nobody can write), `cn=admin,cn=config`, the
  configured TLS and connection restrictions, the normal ports and health socket. The
  data and config volumes stay untouched. Needed because of `OrderedReady`: pod-0 must
  be Ready or pod-1 never starts. A `WAITING` line is logged when the state changes and
  every 60 s. SIGTERM stops it at once.
- **D528-4 - one-shot override.** `touch /var/lib/openldap/run/confirm-new-cluster` inside
  the running container. Removed at every start and on use. A peer with data still wins.
- **D528-5 - unchanged.** `dedicated`, `prepare`, standalone and already bootstrapped nodes.
- **Credentials (as D524-5).** The admin password goes over `ldap://` only when syncrepl
  already sends that very secret (else such a peer can only be found to have data, with the
  replication identity, never to be empty). `ldaps://` is verified; every query is bounded
  by `timeout`; passwords travel in 0600 files, removed on every exit path.
  One exception to "only where syncrepl sends it": the own list position is asked as well
  (to catch a wrong position), and syncrepl never connects there. Kept on purpose; a wrongly
  resolved own name would receive the password over `ldap://`, and `ldaps://` avoids that.

## Decisions added after review

- **D528-6 - a database is never removed unless this start created it.** Each directory a
  bootstrap creates, and `cn=config`, carry a `.bootstrapping` token; rollback and the
  cleanup after a kill remove only those. Standalone and serverID 1 refuse a database
  without configuration (loading over it failed and then deleted it); serverID 2 and up
  and `dedicated` take it over as before. Escape: the recovery in troubleshooting.
  A database directory is used only if it is absent, empty (a leftover token aside) or
  holds a `data.mdb`; with other files and no `data.mdb` every mode refuses and names
  them, the accesslog directory too when it is enabled. A start that finds the bootstrap
  marker removes leftover tokens first, so a crash right after the marker cannot make a
  later start with a lost marker delete the database.
- **D528-7 - the waiting slapd answers until the real one starts**, so liveness holds while
  a node that is already Ready bootstraps and seeds. Bounded by
  `LDAP_BOOTSTRAP_HEALTH_SECONDS` (3600). No chart or probe change. Cost: two slapd
  processes during that time.
- **D528-8 - the waiting slapd is restricted:** the same global limits as section 3b (one
  function), `olcRequires: authc` on the main database (anonymous search gets 53, not 32; anonymous
  whoami still answers), read-only `cn=config`, and
  the confirmation must be an empty regular file of the slapd user.
- **D528-9 - a rejected separate replication password is retried with a back-off** (1 to 60
  minutes). It slows ppolicy lockout; with no failure count interval it cannot prevent it.

## Costs and limits

- A new cluster has a directory only after the last node has started. With `OrderedReady`
  pod-0 is Ready before the directory exists. One node that cannot be scheduled delays it
  until the override is used.
- A waiting node is Ready and receives client traffic: admin and user binds fail with 49
  and there is no directory to search. No way to keep clients away was found that does not
  also block `OrderedReady` (the same readiness gates both).
- With a separate replication bind DN or password over `ldap://`, a new cluster cannot be
  proven empty: use `ldaps://` or the override.
- All peers must be listed. A node that holds data but is missing from
  `LDAP_REPLICATION_PEERS` is not asked. A wrong own position is seen only when the node
  listed there answers with data.
- The first synchronisation of a node is covered by
  [#534](../issue-534/CHANGE.md), not by this change.
- A node restored or written to between the last look and the start of the new directory
  is not covered (seconds).

## Adding empty nodes (#534, documentation only)

Since [issue-534](../issue-534/CHANGE.md) a new-image node checks its own first copy; the
one-at-a-time order below is needed only while a node runs an older image.

Recovery, restore and scale-up procedures now start the node with data alone and add empty
nodes one at a time, comparing entry counts. Local Docker, 3 nodes, 10 entries:

| Entries written on | Both empty peers running when the data node returns | One at a time |
|---|---|---|
| all three nodes (review) | short in 1 of 2 runs (10/10/8, equal `contextCSN`) | equal in 2 of 2 |
| node 1 only | equal in 3 of 3 | equal in 4 of 4 |

So the shortfall is intermittent, and the runs with entries from node 1 only are weak
evidence. On Kubernetes, adding replicas with Helm (1, 2, 3) gave equal counts once; the
`kubectl scale` steps were not run. A new cluster has the same topology and is only covered
by the advice to compare counts.

## Rollback

Revert the image. No stored format changes. An older image restores the old behaviour:
never start its serverID 1 on an empty volume without a reachable healthy peer.

## Acceptance

`scripts/test/test-bootstrap-peers.sh` (fails on the #527 image), plus kind runs: new
3-replica install, full outage with pod-0's claims deleted, scale 1 to 3.

## Evidence (2026-12-23, local Docker and kind; not a production cluster)

- `test-bootstrap-peers.sh`: all cells pass. On the #527 image the cells outage, late6,
  wrongpw, partial, wronghost, kill9, override and tls fail; new, writes and sepid pass
  there (they guard behaviour that must not change).
- kind 1.37, chart, 3 replicas: new install; full outage with pod 0's data and config
  claims deleted (entries and CSNs unchanged, rechecked after 30 s and 90 s); scale 1 to
  3; pod 0 deleted while not Ready during install (one base entryUUID, twice).
  `helm install --wait` once returned 2 s before pods 1 and 2 held the directory.
- Not verified: a real multi-node Kubernetes cluster; a peer that fills up between the
  two looks (covered only by the second look in code); a disk-full or crash during the
  creation itself.

## Evidence after review (2026-12-24, local Docker and kind; not a production cluster)

- `test-bootstrap-peers.sh`: 23 cells pass (`JOBS=1`, 1240 s). The cells for D528-6 to -9 and
  the base64 and own-position cases fail on the reviewed image (7d406fb).
- The other replication scripts of the e2e and replication-chaos workflows, the replication
  python scripts and `test-machine-acl-with-identity.sh` pass on the same image.
- kind 1.37, chart, 7000 seeded entries with passwords: 3 replicas (seed 81 s, no restart, no
  probe failure after start-up, 7000 on every node) and 1 replica (no restart).
- kind: disaster recovery per `docs/ha-profile.md` (14 entries restored on all 3 nodes,
  none of the throwaway ones, rechecked after 60 s).
- Not verified: the "lost volumes 0 and 1" recovery from an actual `MIXED` state (not
  reproduced in Docker); the kind jobs of the CI workflows after these commits.

