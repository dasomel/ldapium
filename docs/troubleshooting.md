# Troubleshooting

A symptom-first index into the failure modes this repository already documents, fixes or
tests for. Each entry names the likely cause, how to confirm it, and the fix, then links to
the document that owns the detail. Nothing here replaces those documents; when an entry and
its linked document disagree, the linked document wins.

Placeholders used below: `<ns>` is the release namespace, `<release>` the Helm release name,
and `<fullname>` the chart's resource prefix (`<release>-ldapium` by default; CI's release
`directory` gives `directory-ldapium`). The server container is named `openldap`, the UI
container `ui`.

## Contents

- [Before you restart a replicated node](#before-you-restart-a-replicated-node) (silent loss or return of entries)
- [First steps](#first-steps)
- [Server start-up and configuration validation](#server-start-up-and-configuration-validation)
- [TLS](#tls)
- [Replication](#replication)
- [LDAP transactions](#ldap-transactions)
- [Backup, verify and restore](#backup-verify-and-restore)
- [UI login, SSO and `UI_BASE_PATH`](#ui-login-sso-and-ui_base_path)
- [HTTP API errors](#http-api-errors)
- [Machine bearer authentication and write gates](#machine-bearer-authentication-and-write-gates)
- [Helm install and upgrade](#helm-install-and-upgrade)
- [Air-gapped installs](#air-gapped-installs)

## Before you restart a replicated node

**In a multi-provider cluster, restarting one node while others are written to can silently
lose acknowledged entries** on one node or on all of them
([#545](https://github.com/dasomel/ldapium/issues/545)), **or bring deleted entries back**
([#536](https://github.com/dasomel/ldapium/issues/536); a returned account can log in on
that node). **There is no complete fix.** Releases up to and including 0.4.0 have none. 0.4.1 and later carry
a patch against one cause of #545 ([what it does not cover](changes/issue-545/CHANGE.md#limits)):
it must be on every node, repairs nothing that is already lost, and does not address #536.
Restart such a cluster the same way; the upgrade to it still runs unpatched nodes.

Deleted or renamed entries can rarely come back **without any restart** too, when many entries
are changed, renamed and deleted on several nodes at once (#536; seen in 1 of 4 runs on a loaded
test machine). Send bulk deletes and renames to one node, let the others catch up before the next
bulk change, and [compare the nodes](#compare-the-nodes) afterwards.

- **Before a restart:** go to [Restarting safely](#restarting-safely).
- **Nodes already differ, or may differ:** stop writes, copy your backups somewhere the backup
  retention cannot delete them, then [compare the nodes](#compare-the-nodes) and
  [repair](#repair).

- **Affected:** every cluster with replication (`replicaCount` above 1,
  `LDAP_REPLICATION_ENABLED`); not single-node installs. #545 was tested on release 0.3.3:
  with the link between two nodes broken, acknowledged entries were missing in 4 of 5 runs.
  That 0.3.3 also has #536, and that older releases have both, is inferred from the
  replication code.
- **When:** a restart, crash, upgrade, `kubectl rollout restart`, drain or eviction of a
  node while others take writes. A broken network link makes it much more likely but is not
  needed.
- **Little tells you:** `contextCSN` ends up equal on all nodes. Up to 0.4.1 the replication
  alerts stay silent. Releases after 0.4.1 add `LDAPiumReplicationEntryCountDivergence` for
  different entry counts (new image and chart, PrometheusRule on); it misses some differences
  ([what](#replication)), so silence proves nothing.

### Restarting safely

1. Take a backup, verify it, and copy it somewhere the backup retention cannot delete it.
   It is the only copy of an entry that all nodes lose. The chart writes
   `data-<timestamp>.ldif.gz` to the PVC `<fullname>-backup` (`backup.retentionDays`,
   default 7); `scripts/backup.sh` writes to its `-o` directory. **The files contain
   password hashes.**
2. **Stop writes**: applications, sync jobs, UI and API users, and logins that write
   password-policy state (failed binds with lockout, `lastBind`). **This is the only real
   protection.**
3. Do not restart while the network between any two nodes is disturbed.
4. When you restart nodes by hand, take one at a time and [compare](#compare-the-nodes)
   before the next. A `helm upgrade` or `rollout restart` replaces pod after pod by itself
   without comparing, and the chart has no setting to pause it: keep writes stopped for the
   whole rollout, then compare.

Up to release 0.3.3 a replication connection can also stall after a restart
([#526](https://github.com/dasomel/ldapium/issues/526)). That one shows: `contextCSN` differs
and stays different. Stop writes, restart the node that is behind, then compare. 0.4.0 and later
reconnect by themselves, but a node that was frozen can still stall
([#546](https://github.com/dasomel/ldapium/issues/546)).

### Compare the nodes

Stop writes first. From a checkout of `v0.4.0` or later (needs `python3`) this compares every entry and attribute, and prints no values. Use the first
line on Kubernetes, the second on Docker (name **every** node). All nodes must be up.

```bash
scripts/replication-sessionlog.sh check -n <ns> -r <release>
scripts/replication-sessionlog.sh check --container ldap1 --container ldap2 --container ldap3
```

Without it, compare DN and `entryCSN` in bash or zsh. Set **every** node and the base DN:

```bash
set -- ldap1 ldap2 ldap3
BASE=dc=example,dc=org
in_node() { n=$1; shift; docker exec -i "$n" "$@"; }
```

On Kubernetes, use the pod names in `set --` (`<fullname>-0 <fullname>-1 ...`) and this
`in_node`:

```bash
NS=my-namespace
in_node() { n=$1; shift; kubectl -n "$NS" exec -i "$n" -c openldap -- "$@"; }
```

Then:

```bash
dn_csn() { awk '/^dn:/{dn=$0} /^entryCSN:/{csn=$2} /^$/{if(dn!="")print dn "\t" csn; dn=""; csn=""}'; }
compare() {
  d=$(mktemp -d); mkdir "$d/nodes"
  [ $# -ge 2 ] || { echo "ERROR: set the node list first (set -- ...)"; return 1; }
  for n in "$@"; do
    { in_node "$n" slapcat -b "$BASE" -o ldif-wrap=no </dev/null || { echo "ERROR: cannot read $n" >&2; touch "$d/failed"; }; } | dn_csn > "$d/nodes/$n"
    echo "$n: $(grep -c . "$d/nodes/$n") entries"
    [ -s "$d/nodes/$n" ] || touch "$d/failed"
  done
  [ ! -e "$d/failed" ] || { echo "RESULT: INVALID, see above"; return 1; }
  awk -F'\t' -v list="$*" '
    { f=FILENAME; sub(".*/","",f); csn[$1,f]=$2; all[$1]=1 }
    END {
      n=split(list,node," ")
      for (dn in all) {
        on=""; off=""; vals=""; first=""; differs=0
        for (i=1;i<=n;i++) { k=node[i]
          if (!((dn,k) in csn)) { off=off " " k; continue }
          on=on " " k; vals=vals " " k "=" csn[dn,k]
          if (first=="") first=csn[dn,k]; else if (csn[dn,k]!=first) differs=1 }
        if (off!="") { print "MISSING " dn " | on:" on " | not on:" off; found++ }
        if (differs) { print "DIFFERS " dn " |" vals; found++ }
      }
      print "RESULT: compared " list ", " found+0 " differences"
    }' "$d"/nodes/*
}
compare "$@"
```

The nodes agree only if **every** node is listed with its entry count, there is no `ERROR`
line, and the last line says `0 differences`. `dn::` means the DN is base64 (non-ASCII
characters); `echo '<base64>' | base64 -d` shows it.

### Repair

A restart does not repair these differences. Keep writes stopped, and keep the backup from
before the restart out of reach of the backup retention. **Then save the present state of
every node** (the files contain password hashes):

```bash
B=before-repair-$(date +%Y%m%dT%H%M%S)
mkdir -m 700 "$B"
for n in "$@"; do
  (umask 077; in_node "$n" slapcat -b "$BASE" -o ldif-wrap=no </dev/null | gzip > "$B/$n.ldif.gz")
  echo "$n: $(gzip -dc "$B/$n.ldif.gz" | grep -c '^dn:') entries saved"
done
```

Decide for each entry from your application, audit log or backup; the comparison cannot.

| Case | What to do |
|---|---|
| `MISSING`, the entry should exist | Change it on a node listed after `on:` |
| `MISSING`, the entry was deleted and came back | Delete it on each node listed after `on:` that still has it; children before parents |
| `DIFFERS` | Find the correct copy (normally the newer, higher `entryCSN`) and change the entry **on that node only**. The whole entry is sent to the others and overwrites them |
| Lost on **all** nodes (the comparison cannot show this) | [Restore it from a backup](#restore-an-entry-that-all-nodes-lost) |

Set these. `NODE` is the node to write on; `DN` is the text after `dn: ` as printed, commas
such as `\2C` included (for `dn:: <base64>` use `DN=$(echo '<base64>' | base64 -d)`).
`read` takes the admin password without showing it:

```bash
URL=ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi
ADMIN_DN="cn=admin,$BASE"
NODE=ldap1
DN='uid=alice,ou=people,dc=example,dc=org'
read -rs ADMIN_PW
```

`show "$@"` prints the entry as every node has it (exit 32 means "not there"):

```bash
show() {
  for n in "$@"; do
    echo "== $n"
    printf %s "$ADMIN_PW" | in_node "$n" ldapsearch -x -LLL -o ldif-wrap=no -H "$URL" -D "$ADMIN_DN" -y /dev/stdin -b "$DN" -s base '*' entryCSN
    echo "exit $?"
  done
}
show "$@" | grep -v '^userPassword'
```

**Change** (adds a `description` value and removes it again; use another attribute if the
entry cannot have one):

```bash
change() {
  v="resync-$(date +%s)"
  for op in add delete; do
    printf 'dn: %s\nchangetype: modify\n%s: description\ndescription: %s\n' "$DN" "$op" "$v" |
      in_node "$NODE" sh -c 'umask 077; cat > /tmp/fix.ldif'
    printf %s "$ADMIN_PW" | in_node "$NODE" ldapmodify -x -H "$URL" -D "$ADMIN_DN" -y /dev/stdin -f /tmp/fix.ldif
  done
  in_node "$NODE" rm -f /tmp/fix.ldif </dev/null
}
change
```

**Delete** an entry that came back:

```bash
printf %s "$ADMIN_PW" | in_node "$NODE" ldapdelete -x -H "$URL" -D "$ADMIN_DN" -y /dev/stdin "$DN"
```

Afterwards run `compare "$@"` again.

#### Restore an entry that all nodes lost

This lists DNs that are in the backup from before the restart and on **no** node. It does
not run if a node cannot be read. The backup count must not be 0. Entries deleted on purpose
since the backup show up too.

```bash
BACKUP=data-<timestamp>.ldif.gz
compare "$@" && {
  gzip -dc "$BACKUP" | dn_csn | cut -f1 | LC_ALL=C sort -u > "$d/backup"
  cat "$d"/nodes/* | cut -f1 | LC_ALL=C sort -u > "$d/now"
  echo "backup: $(grep -c . "$d/backup") entries"
  LC_ALL=C comm -23 "$d/backup" "$d/now"
}
```

Restore one entry at a time, parents before children. Set `DN`, then run `show "$@"`:
**every node must answer `No such object` (exit 32)**. If one node has the entry, do not
restore it; use the table above. Set `LINE` to the whole line as listed (`dn: ...` or
`dn:: ...`). This copies that entry from the backup without the attributes the server
maintains itself:

```bash
LINE='dn: uid=alice,ou=people,dc=example,dc=org'
(umask 077; gzip -dc "$BACKUP" |
  LINE="$LINE" LC_ALL=C awk 'BEGIN{RS="";FS="\n"} {for(i=1;i<=NF;i++) if($i==ENVIRON["LINE"]) print}' |
  grep -Ev '^(structuralObjectClass|entryUUID|entryCSN|creatorsName|createTimestamp|modifiersName|modifyTimestamp|entryDN|subschemaSubentry|hasSubordinates|contextCSN|memberOf|pwdChangedTime|pwdFailureTime|pwdHistory|pwdGraceUseTime|pwdLastSuccess|pwdAccountTmpLockoutEnd):' > one.ldif)
grep -v '^userPassword:' one.ldif
```

Read the output (the file itself also holds the password hash). It must be that one entry; if it is empty, the
backup has no such line. Then add it:

```bash
in_node "$NODE" sh -c 'umask 077; cat > /tmp/one.ldif' < one.ldif
printf %s "$ADMIN_PW" | in_node "$NODE" ldapadd -x -H "$URL" -D "$ADMIN_DN" -y /dev/stdin -f /tmp/one.ldif
in_node "$NODE" rm -f /tmp/one.ldif </dev/null
rm one.ldif
```

The password, password-policy assignment (`pwdPolicySubentry`) and an account lock are
restored as they were **at the time of the backup**: repeat later password changes and locks.
Password history is not restored, and the password age starts again. Check group memberships. Do not restore a whole backup
for a few entries: that rolls back everything written since.

When you are done: `unset ADMIN_PW; rm -rf "$d"`, and delete the `before-repair-*` directories
once you no longer need them.

### What the scheduled check sees

[`replication.check`](#replication-check-cronjob-and-ldapiumreplicationcheckfailed) is off
by default and needs `replication.identity=dedicated`. It helps, but a passing run is not
proof. Measured with the script the CronJob runs, on a three-node Docker cluster (not with
the CronJob itself):

| State | Result |
|---|---|
| Entry missing on a node other than pod 0 | Fails at any age, with a count only; `divergence.enabled` also names the DN if it was created or changed within `windowMinutes` (45) |
| Older entry that only pods other than pod 0 hold | Fails as `did not converge`; with `requireConverged=false` it only warns and passes |
| Entry gone from all nodes | Passes |

`scripts/detect-entry-drift.sh` compares pod 0 alone with a saved baseline, so it can show a
loss that reached pod 0, but not one on another pod.

## First steps

These four commands answer most "it does not work" reports before anything else:

```bash
kubectl -n <ns> get pods -l app.kubernetes.io/name=ldapium -o wide
kubectl -n <ns> logs <fullname>-0 -c openldap --previous   # a crash-looping server: why it exited
kubectl -n <ns> logs deploy/<fullname>-ui -c ui              # UI start-up refusals and request logs
helm test <release> --namespace <ns> --logs                  # end-to-end directory check
```

- The image's own refusals are printed as `[entrypoint] ERROR: <reason>` and exit 1 before
  slapd starts (`die()` in `image/entrypoint.sh`). `--previous` shows the run that failed.
- `helm test` binds as the admin, writes and deletes a scratch entry, and checks that the
  `memberof` and `unique` overlays are really loaded and that a replicated write reaches
  every pod. A failed test pod is kept on purpose: its log is the report. See
  [Verifying an install](../charts/ldapium/README.md#verifying-an-install).
- For a redacted snapshot of health, replication and backup state to attach to an issue,
  use `scripts/export-incident-evidence.sh` ([incident-evidence.md](incident-evidence.md)).

## Server start-up and configuration validation

The entrypoint validates the whole environment before it touches a volume, so most bad
settings show up as a crash loop with one `[entrypoint] ERROR:` line. The table lists the
refusals operators hit most often; the message text is quoted from `image/entrypoint.sh`.
Every variable is described in [image/README.md](../image/README.md#environment-variables).

| Log line (abridged) | Cause | Fix |
|---|---|---|
| `LDAP_ROOT_DN must start with 'dc='` | Root DN of another shape | Use a `dc=` root DN. |
| `LDAP_ADMIN_DN must sit under LDAP_ROOT_DN ... escape the commas` | Usually `helm --set ldap.adminDN=cn=admin,dc=...`: `--set` split the DN on its commas | Escape the commas (`\,`) or move DN values into a `-f values.yaml` file. |
| `LDAP_ADMIN_DN must use 'cn=' as its RDN attribute` | Admin DN with another RDN attribute | Use `cn=<name>,<root DN>`. |
| `LDAP_REPLICATION_ENABLED requires an explicit shared LDAP_ADMIN_PASSWORD ...` | Replication on, no admin password supplied, so the node would generate its own | Supply one shared admin password to every node (`auth.adminPassword` / `auth.existingSecret`). |
| `existing LDAP configuration requires its original admin password` | Config volume already bootstrapped but no password supplied | Supply the original password. A new one would not match the stored rootpw. |
| `LDAP_ADMIN_PASSWORD_FILE is set but not readable` / `... is empty` | Secret mount missing, wrong key, or empty file | Check the Secret and its key (`auth.existingSecretKey`, default `admin-password`). |
| `LDAP_ACCESSLOG_OPS contains extended or all ...` | The accesslog overlay aborts slapd on the first Password Modify (#398); refused since 0.2.0 | Use `writes reads bind`. There is no override. |
| `LDAP_DISALLOW_ANON_BIND=true contradicts LDAP_ANONYMOUS_READ_BASE` (same for `LDAP_REQUIRE_AUTHC`) | Anonymous read needs anonymous binds/operations | Unset one of the two. |
| `LDAP_REQUIRE_TLS=true requires every LDAP_REPLICATION_PEERS entry to use ldaps://` | Peers would refuse plaintext syncrepl | Enable TLS so the chart renders `ldaps://` peers, or leave `requireTls` off. |
| `cannot auto-derive LDAP_SERVER_ID: hostname '...' does not end in a numeric ordinal` | Replicated container outside a StatefulSet | Set `LDAP_SERVER_ID` explicitly (1..4095). |
| `LDAP_SERVER_ID (N) exceeds the number of entries in LDAP_REPLICATION_PEERS (M)` | serverID must be the node's 1-based position in the peer list | Make the peer list contain every node, self included, in ordinal order. |
| `LDAP_DYNLIST_ENABLED=true is not supported with LDAP_REPLICATION_ENABLED`; `LDAP_NESTGROUP_FLAGS with member-values/memberof-values is not supported ...` | Computed values would enter the syncrepl stream | Disable the overlay or use `member-filter`/`memberof-filter`. |
| `LDAP_TLS_CERT_FILE not readable` / `LDAP_TLS_KEY_FILE not readable` / `LDAP_TLS_CA_FILE not readable` | TLS Secret missing a key or mounted elsewhere | See [TLS](#tls). |
| `LDAP_TLS_EC_NAME is not a curve known to this OpenSSL` | A curve name slapd would fail on at the next boot | Pick one from `openssl ecparam -list_curves`, or leave it empty. |
| `LDAP_PAGED_TOTAL_LIMIT must be a positive number up to 2147483647, 'unlimited', or 'off'`; `an olcLimits rule for the selector 'users' is not the shape this setting manages ...`; `paged-total reconcile failed; refusing to start` | Invalid value, or an operator-written `users` rule the setting cannot own | See [Paged-search total](../image/README.md#paged-search-total-ldap_paged_total_limit). |
| `/etc/openldap/slapd.d is non-empty but unmarked — refusing to bootstrap over unknown state` | Config volume has content but no bootstrap marker, typically after a hand restore that removed the dotfile marker | Re-create the marker as in [Restoring](../charts/ldapium/README.md#restoring), step 5. |
| `the configuration volume (...) is kept but the database directory ... is missing ...` | Data volume lost or replaced while the config volume survived (#387) | Delete **both** the data and the config claim of that ordinal; a replicated node refills from its peers, a standalone node must be restored. See [migration.md](migration.md#data-volume-lost-config-volume-kept). |
| `temporary slapd did not become ready within 30s` / `temporary slapd exited during startup` | First-boot bootstrap could not start slapd | Read the slapd lines above it in the same log. |
| `LDAP_REPLICATION_IDENTITY=... ` or `replication identity ... refused: ...` | Non-admin replication identity mode precondition failed | See [Replication identity refusals](#replication-identity-refusals). |

Other start-up problems that do not produce an `ERROR:` line:

- **A setting has no effect on an existing volume.** TLS settings, `LDAP_SIZE_LIMIT`,
  `LDAP_TIME_LIMIT`, `LDAP_PASSWORD_HASH`, `LDAP_UNIQUE_ATTRIBUTES`, the password-policy
  knobs, `LDAP_DB_MAX_SIZE`, `LDAP_AUDIT_*`, `LDAP_ACCESSLOG_*` and
  `LDAP_ANONYMOUS_READ_BASE` are written at bootstrap only. Changing them later does
  nothing until `cn=config` (or `cn=default,ou=policies,...`) is edited by hand. The
  hardening and optional-module variables, by contrast, are reconciled on every start.
  See [TLS caveat](../image/README.md#tls-caveat) and
  [Other bootstrap-only settings](../image/README.md#other-bootstrap-only-settings).
- **ACL fixes from 0.2.0 are missing on an upgraded volume.** The #399/#400 rules that stop
  a user writing its own `pwdPolicySubentry` and ppolicy state are bootstrap-only. Check
  `olcAccess` and add or replace the rule by hand as shown under
  [Access control (ACL)](../image/README.md#access-control-acl).
- **slapd crash-loops after rolling back to an older image** with
  `lt_dlopen(/usr/lib/openldap/ppm.so) failed: file not found`. The newer image wrote the
  ppm module into `cn=config`. Restart once on the newer image with `LDAP_PPM_ENABLED=false`
  (chart `ldap.modules.ppmEnabled=false`) and every opt-in module off, then roll back; or
  restore a backup. See [Rollback and downgrade](../image/README.md#rollback-and-downgrade).
- **slapd starts but an overlay is not loaded.** slapd does not refuse to start with an
  overlay missing; only `helm test` notices (`memberOf` missing, duplicate `uid`/`mail`
  accepted). The same is true of a module dropped from the image while `cn=config` still
  references it, which instead stops slapd and stalls the rollout
  ([What is known to upgrade in place](../charts/ldapium/README.md#what-is-known-to-upgrade-in-place)).
- **`WARNING: could not set the open-file limit`.** `LDAP_MAX_OPEN_FILES` (chart
  `ldap.maxOpenFiles`) is above the container's hard limit; slapd keeps the inherited one.
- **Writes fail as the directory fills up.** `LDAPiumMDBUsageHigh` fires at 80 % of the map
  size. `ldap.dbMaxSize` cannot be grown while slapd runs; plan a restart
  ([Alerts](../charts/ldapium/README.md#alerts-and-what-to-do-when-one-fires)).

## TLS

Runbook: [charts/ldapium/README.md#tls](../charts/ldapium/README.md#tls).

**Clients or peers fail the handshake after enabling TLS.**

- Cause: certificates are verified strictly (`LDAPTLS_REQCERT=demand`). An unknown CA, an
  expired certificate or a name the certificate does not cover is refused, never downgraded
  to plaintext. The certificate must cover both the Service name
  (`<fullname>.<ns>.svc.<clusterDomain>`) and the per-pod headless name
  (`*.<fullname>-headless.<ns>.svc.<clusterDomain>`), which is what syncrepl uses.
- Check: `openssl x509 -in tls.crt -noout -subject -ext subjectAltName -dates`, and that the
  Secret holds `tls.crt`, `tls.key` and, when `tls.caFile` is set, `ca.crt`.
- Fix: reissue the certificate with both names, update the Secret and restart.

**`tls.enabled=true` on an existing install did nothing.**

- Cause: TLS settings are written to `cn=config` at bootstrap only
  ([TLS caveat](../image/README.md#tls-caveat)).
- Fix: start from a fresh volume with TLS enabled, or edit the `olcTLS*` attributes of
  `cn=config` by hand.

**A renewed certificate is not being served.**

- Cause: slapd reads key material once at start-up; updating the Secret changes the files,
  not the running process.
- Fix: `kubectl -n <ns> rollout restart statefulset/<fullname>` and
  `kubectl -n <ns> rollout status statefulset/<fullname>`. A single-replica install is
  unavailable for one pod restart. See
  [Renewing a certificate](../charts/ldapium/README.md#renewing-a-certificate).

**Replication broke while replacing the CA.**

- Cause: the CA was replaced in one step, so already-restarted pods present certificates
  the others do not trust yet.
- Fix: publish a `ca.crt` holding both CAs and restart, then swap the leaf certificates and
  restart, then drop the old CA (the two-step procedure in the chart README).

**The chart refuses to render with `ldap.hardening.requireTls`.**

- `requires tls.enabled=true (and tls.existingSecret)`: enable TLS first.
- `conflicts with metrics.enabled`: the exporter sidecar binds over plaintext
  `ldap://127.0.0.1:389`. Disable one of the two.
- `with ui.ldap.url on plain ldap:// needs ui.ldap.startTLS=true (or an ldaps:// URL)`.

**Mutual TLS refuses to start.** `LDAP_TLS_MUTUAL_AUTH=true` requires `LDAP_TLS_ENABLED=true`,
`LDAP_TLS_CA_FILE`, and non-empty `LDAP_TLS_AUTHZ_REGEXP`/`LDAP_TLS_AUTHZ_DN`. Use a CA
dedicated to this directory's client certificates
([TLS caveat](../image/README.md#tls-caveat)).

**No certificate expiry alert ever fires.** `LDAPiumTLSCertificateExpiringSoon` is rendered
only when `tlsCertificateExpirationExpr` is set; there is no built-in certificate metric.

## Replication

Design and failure matrix: [ha-profile.md](ha-profile.md#failure-modes-detection-and-recovery-matrix).
Image behaviour: [image/README.md#replication](../image/README.md#replication).

**slapd ends with exit code 139 (SIGSEGV).**

- Cause (fixed in the next release): in a multi-provider node, a consumer that had waited for
  another consumer's refresh could be started twice later, and slapd crashed. The code is
  OpenLDAP 2.6.16's own; releases up to and including 0.4.1 carry it, since which version is
  not known. It was reproduced with scripted peers and a 1 s retry, not with real slapd
  peers. A crash seen in CI with real peers is likely the same, which is not proven
  ([#566](https://github.com/dasomel/ldapium/issues/566)).
- Effect: Kubernetes restarts the container. Without a restart policy the node stays down,
  and empty nodes that wait for it stay closed.
- Check: `kubectl -n <ns> describe pod <fullname>-0` shows `Exit Code: 139` as the last state.
  Exit 139 has other causes too (for example a stop during start-up, #554).
- After it: if the node went down or came back while other nodes were written to, compare the
  nodes ([Before you restart a replicated node](#before-you-restart-a-replicated-node)).

**Replication stalls silently with `rc 49` on the consumer.**

- Cause (admin identity, the default): the replication password differs from the admin
  password while replication still binds as the admin DN. Since 0.2.0 the entrypoint logs
  `WARNING: LDAP_REPLICATION_PASSWORD differs from the admin password while replication
  binds as the admin DN; peers will reject the bind (rc 49) ...` but still starts.
- Cause (`dedicated` identity): the `cn=replicator` entry is missing, or its password does
  not match the replication Secret (for example after restoring a backup taken before a
  rotation). A wrong credential shows as `rc 49` on that consumer, not at start-up.
- Check: grep the server logs for `rc 49` / `WARNING:`; compare `contextCSN` on each node
  with `ldapsearch -b <root DN> -s base contextCSN`.
- Fix: unset `LDAP_REPLICATION_PASSWORD` (or use a dedicated bind DN) in admin mode; in
  `dedicated` mode fix the Secret or run `scripts/replication-identity.sh reconcile`
  ([Restore credential reconciliation](migration.md#restore-credential-reconciliation-dedicated-replication)).

**`LDAPiumReplicationLag` or `LDAPiumContextCSNDivergence` fires.**

- Cause: a peer is behind (warning, 30 s) or `contextCSN` diverged for minutes (critical,
  300 s): TLS mismatch, DNS failure, disk exhaustion, clock skew, or a network partition.
- Check: `contextCSN` on each provider as above; the lagging pod's syncrepl errors in its
  log; NTP on the nodes.
- Fix: correct the underlying fault; restarting the lagging pod makes syncrepl reconnect
  and resynchronize. Stop writes before that restart and
  [compare the nodes](#compare-the-nodes) after it. If a clock is the cause, restart nothing
  before the comparison: [a clock was set back](#a-clock-was-set-back). See [Alerts](../charts/ldapium/README.md#alerts-and-what-to-do-when-one-fires).

**A consumer receives nothing from a provider that restarted, and logs no error.**

- Cause: its connection is half open. The provider stopped without the end of the
  connection reaching the consumer, which only reads (#526). Releases without
  `keepalive=10:3:5` in `olcSyncrepl` wait for the kernel keepalive, about two hours.
- Check, in the container: `slapcat -n 0 -F /etc/openldap/slapd.d -o ldif-wrap=no |
  grep -o 'keepalive=[^ ]*'` should show `keepalive=10:3:5` once per peer (keep the `grep`:
  the full output contains the replication password); an `ESTABLISHED` socket to the provider's LDAP port on the consumer
  (`/proc/net/tcp`) that the provider does not have.
- Fix: restart the consumer when the network is stable and no other node is catching up,
  compare the DN lists of all nodes afterwards (#545), then upgrade. **Not** detected by the
  keepalive: a provider that is frozen while its kernel still answers (restart that
  provider), and a consumer that was itself frozen for longer than `LDAP_WRITE_TIMEOUT`
  (#546; restart that consumer).

**`LDAPiumReplicationPeerMissing` fires.**

- Cause: this provider has a `contextCSN` of its own (from its writes; serverID 1 also from
  creating the directory, so no write is needed), but the exporter never read it from the
  named peer. Either that direction has never replicated, or the exporter
  restarted while the peer was unreachable. With TLS, a peer certificate without a SAN also
  causes it.
- Check: `contextCSN` on both providers as above; the peer's syncrepl errors; `dial failed`
  in the `metrics` container's log.
- Fix: correct the peer's replication or certificate. A new or wiped node clears it once its
  first sync completes.

**`LDAPiumReplicationPeerUnreachable` fires.**

- Cause: this pod's exporter keeps failing to connect or bind: a network partition, a peer that
  is down, a TLS certificate it does not trust (one without a SAN is rejected by the exporter but
  may still work for syncrepl), or a rejected password. Failures against the local server count
  too, so a slow first start can also cause it. `openldap_replication_delta` keeps the
  last value read, so a delta near 0 says nothing while this fires.
- Check: the `metrics` container's log shows `dial failed` or `bind failed` but not which server.
  From the alerting pod, try each peer:
  `kubectl exec -it <pod> -c openldap -- ldapsearch -x -H ldap://<peer>:389 -D <admin DN> -W -b "" -s base`
  (with TLS, `ldaps://<peer>:636` and `LDAPTLS_CACERT=<tls.caFile>`). A hang points to dropped
  packets, an immediate error to a stopped peer, DNS or a refused connection.
  `Invalid credentials (49)` means the peer was reached and rejected the password.
- Fix: restore the network, peer, certificate or password. Both sides of a partition accept
  writes, so afterwards compare `contextCSN` on every provider until they match; if one stays
  behind, check its syncrepl errors and restart that pod
  ([stop writes first](#before-you-restart-a-replicated-node)). Equal `contextCSN` is not
  enough: [compare the nodes](#compare-the-nodes).

**`LDAPiumReplicationEntryCountDivergence` fires.**

- Cause: two providers hold a different number of entries under the main suffix although their
  `contextCSN` values match, so replication considers them in step and will not repair it
  (#524, #536, #545). Entries are missing on one, or deleted entries came back on one. #536 can
  also happen without a restart, under heavy concurrent writes: after bulk deletes or renames (on
  one node, one batch at a time) compare the nodes.
- Check: stop writes first, then [compare the nodes](#compare-the-nodes). The counts are
  `openldap_mdb_entries{context="<base DN>"}` per pod; they say which pod differs, not which
  copy is right.
- Fix: decide per entry which copy is correct and rewrite or delete it on that basis. Do not
  restart or rebuild nodes before the comparison: the good copy may exist on one node only.
- What it misses: the same number of missing and extra entries on a node; entries whose
  attributes differ; a difference smaller than what is added or deleted within the window
  (10 minutes by default), until such writes pause; and any difference while a provider is
  down, still behind, or reports no `contextCSN` metric for one of the serverIDs. It is silent for pods of an older image (no metric). With ten or more
  providers, writes of serverIDs 10-15 have no `contextCSN` metric, so a provider that is
  behind only on those may fire it. Silence is not proof that the nodes agree.
- It fires late by design: about the window plus the hold time (15 minutes by default).

**A provider that was down or restarted lacks changes, with equal `contextCSN`.**

- Cause: the syncprov session log (`olcSpSessionlog`, set by releases up to 0.3.3) replays a
  delete before older changes, which are then ignored (#524). Missing entries change the
  entry count, which `LDAPiumReplicationEntryCountDivergence` compares; missed attribute
  changes raise no alert.
- Check: `scripts/replication-sessionlog.sh status` and `check`
  ([upgrading.md](upgrading.md#replication-session-log-524)); compare entries, not
  `contextCSN`.
- Fix: rewrite the listed entries on the node with the good copy, then `disable`. Never
  remove the attribute from one node only.

**A new or rebuilt node exits with `session log: cannot tell what these peers use` or
`session log: not asking ...`.** It will not guess a setting that could differ from its
peers. Do not run a plain `helm upgrade` or rolling restart; follow
[A node that refuses to start](upgrading.md#a-node-that-refuses-to-start). Bring the named peers up and check the admin password and TLS CA; with a separate
replication identity over `ldap://`, use `ldaps://` or set `LDAP_REPLICATION_SESSIONLOG`
([image README](../image/README.md#session-log)).

**Two providers hold different versions of one entry and no alert fires.**

- Cause: the same entry was written on two providers within milliseconds. Stock OpenLDAP
  2.6.15/2.6.16 can then leave the earlier-CSN node with a wrong entry (upstream ITS#10664,
  #432). Both `contextCSN` values cover both writes, so `LDAPiumContextCSNDivergence` stays
  silent. Since 0.3.0 the image carries a fix (`image/patches/`), so this applies to images
  built without it. Separately, after a partition heals, same-entry conflicts resolve by
  `entryCSN` last-write-wins with no error record.
- Check: the earlier-CSN node logs `syncrepl_entry: rid=… be_modify <dn> (122)` then `(0)`;
  compare `ldapsearch -b <dn> -s base '*' '+'` on both providers. To catch it periodically,
  enable `replication.check.divergence.enabled` (below). Discarded CSNs appear as
  `replication-conflict-raw` records in `scripts/export-audit-log.sh` output
  ([audit-event-schema.md](audit-event-schema.md)).
- Fix: rewrite the entry from the provider holding the later `entryCSN` and intact
  operational attributes; the new write replicates and converges the other node. A restart
  does not fix it. Point writers at one provider where possible.

**A user's password change or lockout made on one node was undone.** With
`LDAP_LASTBIND_ENABLED` (chart `ldap.lastBind.enabled`) a bind writes `pwdLastSuccess`,
whose newer `entryCSN` can win last-write-wins. The chart refuses lastbind together with
replication unless `ldap.lastBind.allowWithReplication=true` accepts that risk; keep it off
on multi-provider deployments.

**A pod crash-loops with an MDB error, or its data volume was lost.** Delete that ordinal's
claims and let it refill from its peers by initial syncrepl refresh. If only the data volume
was lost, delete both the data and the config claim (see the start-up table above). An
empty ordinal 0 waits until a peer with data answers (next item).

**A node serves nothing and logs `first synchronisation` or `WAITING: ... closed`.** It is
taking its first copy of the data ([#534](https://github.com/dasomel/ldapium/issues/534)); see
[An unfinished first synchronisation](#an-unfinished-first-synchronisation).
Meanwhile it refuses user binds with 49 and writes with 53
([all answers](../image/README.md#the-first-copy-of-the-data)): the other nodes' logs show
this until it opens, and it needs no action unless it is the 0.4.0 hang
described there.

**Pod 0 is Ready but every bind fails with `49`; the log says `WAITING: not creating a new
directory`.** serverID 1 is on an empty volume and not every peer is proven empty
([#528](https://github.com/dasomel/ldapium/issues/528)). The line names each unproven
peer and why:

- *no answer / cannot contact*: that node is not running or not resolvable. Start it. In a
  new install this is normal until every pod is up.
- *rc 49*: the admin password differs there, or that node is itself waiting.
- *not sent there in cleartext*: the replication identity differs from the admin's; use
  `ldaps://`.
- *olcServerID is not N*, or *suffix or rootDN differs*: the peer list points at the wrong
  host or cluster.

Only for a brand-new cluster with no data on any node, confirm once:
`touch /var/lib/openldap/run/confirm-new-cluster` inside that container
([image/README.md](../image/README.md#waiting-for-the-peers)).

Anonymous operations on the directory of a waiting node fail with `53` (`authentication required`), so a client
cannot read them as "no such entry".

**The log says `holds files but no database (data.mdb)`.** The database directory (or
`accesslog`) is not empty and holds no `data.mdb`. Nothing was changed. Move the named
files out of the volume, keeping them if they are a renamed or partial copy of a database.
A `lock.mdb` on its own holds no data (an interrupted start leaves it) and can be deleted.
Copy files into a volume only while no `.bootstrapping` file exists on the configuration or
data volume (an unfinished bootstrap): a `data.mdb` copied beside one is deleted at the next
start.

#### Adding empty nodes to a node that has data

For lost volumes, restore and added replicas. **Always start the node that has the data
first.** With this image an empty node copies while closed and checks its copy before it
opens ([An unfinished first synchronisation](#an-unfinished-first-synchronisation)), so
several empty nodes may start together. **While any node runs an older image**, add the
empty nodes **one at a time** and compare **entry counts** (not `contextCSN`) before adding
the next: two empty nodes of an older image that synchronise at the same time can leave one
short although `contextCSN` is equal
([#534](https://github.com/dasomel/ldapium/issues/534)).

```bash
printf %s "$ADMIN_PW" | docker exec -i <container> ldapsearch -x -LLL \
  -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -D <admin DN> -y /dev/stdin \
  -b <root DN> -E pr=500/noprompt 1.1 | grep -c '^dn:'
# Kubernetes: kubectl -n <ns> exec -i <pod> -c openldap -- ldapsearch ... (same arguments)
```

- **Docker, older image:** `docker stop` every empty node (also ones already running) before the node with
  data is up. Start that node, then `docker start` one empty node, wait until its count
  equals the first node's, then start the next. Do not stop a node that has begun to copy.
- **Kubernetes, data on pod `-0`, older image:** the chart starts pods in order but does not compare
  counts, and Ready does not mean synchronised. With auto-sync and writes paused,
  `kubectl -n <ns> scale statefulset <sts> --replicas=1`, delete the claims of the empty
  ordinals, then scale to 2, compare, then to 3, and so on. `kubectl scale` keeps replication
  configured. To add replicas with Helm, raise `replicaCount` by one per upgrade.
- **Kubernetes, data not on pod `-0`:** the StatefulSet cannot start that pod first. Back up
  the node with data and restore it into ordinal `-0`
  ([Restoring a replicated deployment](../charts/ldapium/README.md#restoring-a-replicated-deployment)).

A new cluster does this by itself (nodes 2 and 3 copy from node 1 together). With an older
image, compare the counts of all nodes before you use it, especially with seed files.

#### An unfinished first synchronisation

A replicated node stays closed until its copy is complete
([how it works](../image/README.md#the-first-copy-of-the-data)).

On Kubernetes such a pod is not Ready while every peer answers, and the rolling update
does not go on past it: the StatefulSet does not replace a pod that is not Ready by itself.
To get a changed template onto it, run `helm upgrade` (or `helm rollback <release>
<revision>`) and then delete the stuck pod; it comes back with the new template:

```bash
kubectl -n <ns> delete pod <pod>
```

Settings that are stored when the node is created, such as `ldap.dbMaxSize`, are only
applied to empty volumes. For those, and only for a pod that never finished its copy (its
log says `stays closed`; another node holds the directory), delete its claims too:

```bash
kubectl -n <ns> delete pvc config-<pod> data-<pod> --wait=false
kubectl -n <ns> delete pod <pod>
```

`kubectl exec` works on a pod that is not Ready, also for the confirmation below.

**0.4.0 only:** a node can hang after a complete copy
([#552](https://github.com/dasomel/ldapium/issues/552), rare, fixed in 0.4.1). If a node
stays closed and its log has neither `first synchronisation complete` nor `starting slapd`,
read its state:

```bash
kubectl -n <ns> exec <pod> -- cat /var/lib/openldap/data/.first-sync
```

- `done`, and the node is still closed a minute later: this is the hang. Restart the container
  or delete the pod, but not its claims; the copy is kept.
- `pending`: it is still copying or comparing, which can take long without a log line. Do not
  restart it for this: it would begin the copy again.
- Anything else (`unknown`, no such file): not this hang, go by the log lines below.

By log line:

- *no peer has a complete copy to take*: no peer is running with a complete copy, or each
  rejects the replication password. Start one or fix the reason shown.
- *the replication account ... cannot read N entries*: give that account read access to
  every entry and attribute on every peer, then restart this node.
- *the copy is being brought up to date, it is behind ...*: the node is catching up with
  writes made while it waited; it reconnects by itself.
- *the database reached its size limit*: delete both volumes of this node and create it
  with a larger `LDAP_DB_MAX_SIZE` (chart `ldap.dbMaxSize` or a larger data claim).
- *the data volume is full*: enlarge the volume and restart the node.
- *these peers did not answer*: start them. Confirm with `confirm-first-sync` only if they
  are lost for good; changes made on this node that only they hold are then lost.
- *a peer that is not finished itself holds newer changes*: wait for that node.
- *shows no contextCSN*: that peer serves the directory without replication state (for
  example it runs with replication disabled). Fix that peer.
- *cannot be compared: /tmp has ... free*: give the container more temporary space.
- *the copy does not match its peers*: one node is short or stale although `contextCSN` looks equal.
  Compare the DN lists of all nodes, wipe and rebuild the short one, then restart this node.
  The peer named may instead still hold entries that were deleted elsewhere
  ([#536](https://github.com/dasomel/ldapium/issues/536)): delete the returned entry on the
  node that holds it, and this node opens by itself.
- *the peers change faster than the copy can be compared*, or a confirmation discarded
  because *the reason changed since it was logged*: entries are being renamed or changed on
  the peers. Very frequent renames of parents with children can keep a new node closed until
  they stop (measured with 100,000 entries: one rename every 5 s on both peers kept it
  closed for more than 150 s in 2 of 3 runs, one a minute 40 and 87 s, none 33 to 54 s).
  Pause them until the node has opened.
- *newer than anything ... has: refusing to guess*: this volume was half filled by an older
  image and also holds entries no complete peer has. Nothing was changed. Copy the volume,
  export what you need with `slapcat -n 1`, then delete both volumes of the node.
- *never finished and no replication peer is configured*: restore replication. If the
  peers are gone and you accept a partial directory, run
  `echo done > /var/lib/openldap/data/.first-sync` against the volume.

**The log says `.first-sync is empty, unreadable or not one of done, pending, unknown`.**
Nothing was changed. The image writes this file only by an atomic rename, so something else
edited or damaged it (check the volume). If you know this node's database is complete, run
`echo done > /var/lib/openldap/data/.first-sync` against the volume; otherwise delete both
volumes of the node so that it copies from its peers again.

`mdb.unfinished` in the data volume is the old database of a half filled volume that was
refilled. Delete it after you have compared the nodes. Keeping it needs free space for the
new copy; without it the node refuses to start and changes nothing.

#### A database without its configuration

The log says `already holds a database but /etc/openldap/slapd.d is empty`: standalone or
serverID 1 lost its configuration volume and kept its data volume. Nothing was changed.
**Keep the data volume**: it may be the only copy (copy it before anything else).

- Another node holds the directory (compare entry counts there first): delete **both** volumes
  of this node; it refills from the peers. If more than one node is empty, see
  [Adding empty nodes](#adding-empty-nodes-to-a-node-that-has-data).
- Otherwise make a new configuration for the kept data: start the image once with the same
  settings, `LDAP_REPLICATION_ENABLED=false`, the configuration volume and an **empty
  throwaway** data volume, wait until it is up, stop it, then start the node normally with the
  kept data volume, **with every empty peer stopped**
  ([then add them](#adding-empty-nodes-to-a-node-that-has-data)). Docker:

  ```bash
  docker run -d --name tmp-config -e <same LDAP_* settings> \
    -v <config volume>:/etc/openldap/slapd.d <image>   # anonymous, empty data volume
  docker logs -f tmp-config                            # until "starting slapd"
  docker rm -fv tmp-config                             # -v removes only the throwaway volume
  ```

  Kubernetes: scale the StatefulSet to 0, run that step as a pod that mounts only the config
  claim at `/etc/openldap/slapd.d`, delete the pod, scale to 1, then add the other nodes as in
  [Adding empty nodes](#adding-empty-nodes-to-a-node-that-has-data).

A `cn=config` backup can be restored instead (`charts/ldapium/README.md`, restore). serverID 2
and higher take such a database over by themselves.

#### An unmigrated cluster lost volumes 0 and 1

With the session log still on (#524) and nodes 0 and 1 rebuilt, pod 0 can crash-loop on
`session log: MIXED cluster, not joining`. The data on the surviving node is safe. Follow
[A node that refuses to start](upgrading.md#a-node-that-refuses-to-start): pod 0 has no lower
node, so `X` is `0`; set `LDAP_REPLICATION_SESSIONLOG=0` and
`LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false`, delete only the stuck pod, and run
`disable` as soon as every node is up and identical. Two empty nodes meet the node with data
here: back it up first. While any node runs an older image, compare entry counts on all
nodes before any write or restart ([why](#adding-empty-nodes-to-a-node-that-has-data)).

### A clock was set back

**`LDAPiumClockBehindContextCSN` fires, or you know that a node's clock went back** (also when a
clock that was ahead was corrected, or a virtual machine was resumed or restored).

- Cause: change numbers are made from the clock. While a node holds a `contextCSN` that is
  ahead of its own clock, other nodes can take its new writes for old ones
  ([#541](https://github.com/dasomel/ldapium/issues/541), open). Images after 0.4.1 refuse most
  such writes instead ([below](#writes-are-refused-with-busy-51)); the steps here still apply to
  older images, to a guard that is off and to losses that already happened.
- Symptoms: writes accepted by one node are missing on others, although `contextCSN` is equal
  everywhere and the write succeeded. After a restart they can be gone from that node too.
- Do: stop writes, also the logins that write ([Restarting safely](#restarting-safely)).
  Check the clock of every node and correct the wrong one by slewing. If a
  fast clock has to be stepped back, do that only while writes are stopped; the waiting rule
  below still applies. [Compare the nodes](#compare-the-nodes) and save their state.
  [Repair](#repair) only after real time has passed the newest `contextCSN` of every node, or
  the repair can be lost in the same way. A clock that was an hour ahead means waiting about
  an hour.
- Allow writes again only when all of this is true: every clock is in sync, real time has passed
  the newest `contextCSN` of every node (read it with `ldapsearch ... -b <root DN> -s base
  contextCSN`; it is UTC, compare with `date -u`), and a new comparison, made after any repair,
  ends with `OK` (script) or `0 differences`. That does not show entries that are lost on all nodes:
  check your application or audit log and
  [restore them](#restore-an-entry-that-all-nodes-lost).
- Do not: restart or rebuild nodes before the comparison (a restart can delete the entries from
  the only node that has them), step a clock back while writes are allowed, or allow writes
  because the alert resolved. Resolved means the clock has caught up, not that anything was recovered.
- The alert: `openldap_replication_csn_ahead_seconds` of the pod was above
  `replicationClockBehindThreshold` (5 s) within `replicationClockBehindWindow` (15m). It is the
  newest `contextCSN` of any serverID minus the clock of the pod, read by the exporter every
  30 s. A peer that is ahead makes the *other* pods fire: check the clock of every node.
  `replicationClockBehindThreshold` takes a positive number of seconds,
  `replicationClockBehindWindow` a Prometheus duration (`15m`, `1h`); neither is validated.
- What it misses: a step after which the clock is still ahead of every `contextCSN` the node
  holds (nothing is lost until a newer one arrives); differences below the threshold, although
  [2 s are enough](ha-profile.md#required-synchronized-clocks) to lose a change of an entry that
  was just changed on a node that is ahead; a state
  shorter than the exporter's 30 s read, or than the scrape interval if that is longer;
  standalone servers (not affected); and pods of an older image (no metric).
- While a pod's exporter cannot read its server it keeps the last value: a problem that starts
  then is not seen, and an alert can stay on after the clock has caught up.

### Writes are refused with busy (51)

**A write gets result 51 with `the clock of this server is behind ...`**, or the UI/API answers
503 `directory_busy`. This is the clock guard of images after 0.4.1
([what it refuses](../image/README.md#writes-are-refused-while-the-clock-is-behind)). Nothing was
changed. (`slapd` can answer 51 for other reasons too; the guard's answers carry this text and a
`clock guard:` line in the server log.)

- Why: this node's clock is behind its own newest change (every write is refused), or behind the
  last change of this entry (modify and rename of it are refused). The other nodes would have
  ignored the write. Usual causes: a clock was set back, a fast clock was corrected, a peer's
  clock is ahead.
- Check the clock of **every** node and correct the wrong one by slewing. Then read the number
  in the way and compare it with `date -u` (both are UTC):
  `ldapsearch ... -b <root DN> -s base contextCSN`, or `-b <entry DN> -s base entryCSN`.
  `contextCSN` has one value per serverID. For "behind its own newest change" read this node's
  own value: the third field is the serverID in three hex digits (`#001#`, serverID 10 is
  `#00a#`).
- How long: until real time has passed that number, so as long as the clock was ahead. The log
  line says `can be written in S s`. Then repeat the write; nothing has to be restarted.
- Meanwhile, a node that is not behind its own newest change takes adds and deletes. Modify and
  rename of the affected entries are refused on every node that is behind their last change.
- A scheduled or manual backup can succeed while the write of its status record is refused; the
  job then logs `WARNING: could not record backup status`.
- Locked accounts: an entry that cannot be modified cannot be unlocked by an administrator
  either, until then. One wrong password while a node's clock is ahead is enough: after the
  correction that node refuses all writes until time has caught up.
- **Emergency switch**: `LDAP_REPLICATION_CLOCK_GUARD=false` (chart: `replication.clockGuard=false`)
  accepts the writes again. **Price: they can be lost on the other nodes without any error.**
  Applying it restarts nodes, and a restart can delete entries that only one node has. So stop
  other writes, [compare the nodes](#compare-the-nodes) and [repair](#repair) any difference
  first. In the chart, changing the value restarts **all** pods, one after another. What you
  write with the guard off, an unlock for example, can stay on that node only: check it on every
  node. Turn the guard on again as soon as the clocks are right, and compare again.
- Not covered by the guard: see the
  [list](../image/README.md#writes-are-refused-while-the-clock-is-behind). No refusal does not
  prove that nothing was lost.

#### A clock was ahead by days

Waiting is then not practical. The way out is to reload the database from one node without the
change numbers. **Tested only on Docker, not on Kubernetes; there are no Kubernetes steps here.**
Tested on local Docker with the image of this change: three nodes, one 400 days ahead that had
written and was then corrected, 3 runs. The comparison of step 1, the step 3 block taken from
this page, new volumes for the other two nodes: contents and `entryUUID`s as before (change
numbers are new), and writes were accepted on every node as soon as all three answered and were
then on all nodes. The stops of the block (second run, empty database, damaged one) were run once
each on one node. This is a small directory (about 20 entries), not a production size.

1. Stop writes. [Compare the nodes](#compare-the-nodes), [repair](#repair) what you can and take
   a backup. **Only what node 1 holds survives.**
2. Correct all clocks, then stop all nodes.
3. Reload node 1. Set the first line to node 1's data and configuration volumes and the image it
   runs. The server is not started, and the LDIF files, which contain password hashes, go away
   with the container.

   ```bash
   DATA=<data volume> CFG=<config volume> IMAGE=<image>
   docker run --rm -i --network none --entrypoint bash \
     -v "$DATA":/var/lib/openldap/data -v "$CFG":/etc/openldap/slapd.d "$IMAGE" -s <<'EOF'
   set -euo pipefail; umask 077
   F=/etc/openldap/slapd.d; D=/var/lib/openldap/data/mdb
   [ ! -e $D/before-541 ] || { echo "STOP: $D/before-541 exists, this has run before"; exit 1; }
   slapcat -n 1 -F $F -o ldif-wrap=no > /tmp/all.ldif
   grep -q '^dn:' /tmp/all.ldif || { echo "STOP: the dump has no entries, nothing was changed"; exit 1; }
   grep -vE '^(entryCSN|contextCSN):' /tmp/all.ldif > /tmp/clean.ldif
   n=$(grep -c '^dn:' /tmp/clean.ldif)
   mkdir $D/before-541
   mv $D/data.mdb $D/lock.mdb $D/before-541/
   slapadd -n 1 -q -w -S 1 -F $F -l /tmp/clean.ldif
   m=$(slapcat -n 1 -F $F -o ldif-wrap=no | grep -c '^dn:')
   [ "$m" = "$n" ] || { echo "STOP: $m of $n entries loaded"; exit 1; }
   echo "OK: $n entries"
   EOF
   ```

4. Go on only if the last line is `OK: ...`. Otherwise keep the other nodes' volumes; the
   original database is in `mdb/before-541/` on node 1 if that directory exists (move `data.mdb`
   and `lock.mdb` back before node 1 is started).
5. Delete the data and configuration volumes of the other nodes.
6. Start node 1, then the other nodes, which copy from it
   ([adding empty nodes](#adding-empty-nodes-to-a-node-that-has-data)). Compare the nodes. Remove
   `mdb/before-541/` once you no longer need it; it contains password hashes.

### Replication check CronJob and `LDAPiumReplicationCheckFailed`

Reference: [Scheduled check](ha-profile.md#scheduled-check-helm-cronjob).

- **Rendering fails.** `replication.check.enabled requires replication.identity=dedicated`
  and `requires replication.check.image.repository`. The server image has no `python3`;
  build the derived image described in ha-profile.md.
- **The alert never fires.** It needs `metrics.prometheusRule.enabled` and
  kube-state-metrics (`kube_job_status_failed`). `failedJobsHistoryLimit` must stay at
  least 1 so a failed Job is not pruned before it is scraped.
- **The alert fired.** Read the newest failed Job:
  `kubectl -n <ns> get jobs` then `kubectl -n <ns> logs job/<fullname>-replication-check-<id>`.
  Exit 1 is a defect (stable entries differ, `FAIL: divergence detected for dn="..."`, an
  identity configuration predicate failed); exit 2 means evidence could not be established
  (for example an unreachable node). Logs carry counts, DNs and attribute names, never
  values or hashes.
- **The check fails on a healthy cluster under write load.** `--require-converged`
  (`replication.check.requireConverged`, default `true`) fails when CSNs keep changing for
  five passes; retry in a quiet interval, or set it to `false` to only warn.
- **Divergence candidates are capped.** More than `replication.check.divergence.maxCandidates`
  (default 500) recently changed entries prints a WARN and checks the first N. Keep
  `windowMinutes` at least the schedule interval plus grace (default 45 for `*/30`).
- Run on demand: `kubectl -n <ns> create job --from=cronjob/<fullname>-replication-check manual-1`.
- The CronJob mounts the administrator Secret; restrict RBAC on the namespace.

### Replication identity refusals

`LDAP_REPLICATION_IDENTITY` (`replication.identity`) refuses non-admin modes with fixed
messages before writing anything. The usual ones:

| Message (abridged) | Fix |
|---|---|
| `... requires LDAP_REPLICATION_ENABLED=true` | Only meaningful on a replicated cluster. |
| `LDAP_REPLICATION_IDENTITY=prepare refuses to bootstrap serverID 1 ...` | Start new clusters in `admin`, switch to `prepare` afterwards. |
| `prepare replicates as the admin identity; unset LDAP_REPLICATION_PASSWORD ...` | Remove the replication password in `prepare`. |
| `dedicated requires an explicit LDAP_REPLICATION_PASSWORD ...`; `replication password failed the hygiene check: ...` | Supply the operator-created credential (≥ 32 printable ASCII characters, ≥ 10 distinct, no quote/backslash, different from the admin password). |
| `dedicated requires LDAP_TLS_ENABLED=true` / `requires LDAP_TLS_CA_FILE ...` / `requires LDAP_REPLICATION_PEERS to be ... ldaps://<host>[:<port>] entries` | Replication must run over verified LDAPS. |
| `cannot be combined with LDAP_TLS_MUTUAL_AUTH`; `refused: olcTLSVerifyClient is not 'never'`, `olcAuthzRegexp is stored`, `olcAuthIDRewrite is stored`, `olcAuthzPolicy is not 'none'`, `an entry carries authzTo/authzFrom` | Remove the mapping/proxy configuration first; see the preconditions in [migration.md](migration.md#dedicated-replication-identity-transition-opt-in-partial), and for `authzTo`/`authzFrom` the [recovery steps](../image/README.md#stored-authzto--authzfrom-values). |
| `refused: cn=replicator,... already exists on this node but the identity ACL is not installed` | `scripts/replication-identity.sh retire --yes`, then restart. |

The chart adds its own render-time refusals, for example
`replication.identity=dedicated requires tls.enabled, tls.caFile and tls.existingSecret`
and `replication.existingSecret is dedicated-only; remove it when rolling back identity to
admin/prepare`. This mode is effective but not yet a supported production mode; read the
status in [IMPLEMENTATION-STATUS.md](IMPLEMENTATION-STATUS.md) before using it.

## LDAP transactions

> **If transactions may have been used on 0.4.1 or older, check for damage before you
> upgrade, restart or replace a node.** Replacing a node can destroy the only good copy.
> Measured after a failed transaction (one run each: 0.4.0 to the new image, 0.4.0 to
> 0.4.0, an unpatched build to the new image): two nodes differed in 12 lines, and the node
> the transaction was sent to still had the good entries. After `docker rm -f` of that node
> and a new container on the same volumes, the failed transaction's changes had arrived
> there too: 0 differences, and the good copy was gone. After a `docker restart` the 12
> differences stayed. A graceful stop followed by a replacement was not measured. So
> **`0 differences` after an upgrade or a replacement does not prove that nothing was
> damaged.**

A failed transaction, or a successful one that mixed several kinds of change, may have left
wrong data that a restart does not repair. In this order:

1. **Save the logs of every node, then search them**: a new container starts without the
   old log. `docker logs <container> > <container>.log 2>&1` or
   `kubectl -n <ns> logs <pod> -c openldap > <pod>.log`, then `grep ' TXN ' *.log`
   (`TXN START`, `TXN END`). No match does not prove that none were sent. The audit log
   shows the changes of a failed transaction as if they had happened, so do not use it to
   decide what the data should be.
2. **Stop writes and back up every node.** Keep the copy out of reach of the backup
   retention (the commands under [Repair](#repair) use the node list of
   [Compare the nodes](#compare-the-nodes)).
3. **Replicated: [compare the nodes](#compare-the-nodes) and [repair](#repair)** the
   differences. After a failed transaction the good entries are on the node it was sent to,
   except for the group references of step 4. **Do not pick a copy by its newer `entryCSN`
   here**, as the repair table suggests: the changes of the failed transaction are the newer
   ones.
4. **Every setup, standalone too, on every node:** after a failed transaction with deletes or
   renames, `member`, `owner` or `manager` values may be removed or changed, without a new
   `entryCSN` on the group. This lists values that name no entry; it takes minutes on a
   directory with very many non-ASCII names (set `BASE`; on Kubernetes use
   `kubectl -n <ns> exec <pod> -c openldap --` instead of `docker exec <container>`):

   ```bash
   docker exec <container> slapcat -b "$BASE" -o ldif-wrap=no | awk '
     function val(   cmd, v) {   # "name:: ..." is base64
       if ($1 !~ /::$/) return substr($0, length($1) + 2)
       if ($2 !~ /^[A-Za-z0-9+\/]+=*$/) return "(not base64)"   # it goes to a shell
       cmd = "echo " $2 " | base64 -d"; cmd | getline v; close(cmd); return v }
     /^dn::? / { dn = val(); have[tolower(dn)] = 1; next }
     /^(member|owner|manager)::? / { a = $1; sub(/:+$/, "", a); v = val(); n++; to[n] = tolower(v); line[n] = dn " | " a ": " v }
     END { for (i = 1; i <= n; i++) if (!(to[i] in have)) print line[i] }'
   ```

   Check each line by hand: a value may point outside this directory, or name an existing
   entry written in another form (other escaping, or other case in non-English letters). A
   **removed** value cannot be seen this way; compare the groups with a backup made before
   the transaction.
5. Only then upgrade, restart or replace nodes.

**A client gets result 53, `backend doesn't support transactions`.**

- Cause: the client sends its changes inside an LDAP transaction (RFC 5805, for
  example `ldapmodify -E txn=commit`). This image refuses them
  ([why](../image/README.md#ldap-transactions-are-refused)). Nothing was changed.
- Fix: send ordinary changes (drop `-E txn=...`, or turn transactions off in the
  client). They are applied one by one, so the client must handle a failure in the
  middle of a batch.

## Backup, verify and restore

Procedures: [Backup / Restore](../charts/ldapium/README.md#backup--restore),
[migration.md](migration.md), and `scripts/backup.sh --help` outside Kubernetes.

**Is the last backup usable?**

- Check the Job log: a good run ends with
  `wrote manifest-<ts>.sha256 and verified both dumps against it`.
  `kubectl -n <ns> create job --from=cronjob/<fullname>-backup preflight-backup` takes one on
  demand.
- Check the files where they are: `scripts/verify-backup.sh <dir>/manifest-<ts>.sha256`
  prints `backup integrity verified: ... (N file(s))` or fails on `manifest not found`,
  `manifest contains no SHA-256 entries` or a `sha256sum -c` mismatch. It runs inside the
  server image too (`docker run ... /bin/bash /scripts/verify-backup.sh`, see
  [image/README.md](../image/README.md)).
- The UI and the directory record each run in `ou=operations`; a run whose status could not
  be recorded logs `WARNING: could not record backup status to the directory` but the backup
  itself succeeded.

**`LDAPiumBackupFailed` or `LDAPiumBackupStale` fires, or never fires.** Read
`kubectl -n <ns> logs job/<fullname>-backup-<id>`: the run could not reach the directory or
could not write the PVC. `Stale` also catches a CronJob that stopped being created. Both
rules read kube-state-metrics series and silently never fire without it.

**A backup setting added by a newer chart is silently off.** `helm upgrade --reuse-values`
sends new keys as empty, for example `RECORD_TO_DIRECTORY=`, which the CronJob reads as
false. Pass your full values file instead (see [Helm](#helm-install-and-upgrade)).

**`scripts/restore.sh` refuses.**

| Message | Fix |
|---|---|
| `refusing restore: --confirm-offline is required` | Stop slapd (scale the StatefulSet to 0) and pass `--confirm-offline`. |
| `refusing restore: target config/data is not empty ...` | Restore into empty directories; `--force-empty` only after confirming the target is offline. |
| `backup manifest not found` / `manifest must belong to backup-dir` | Point `--backup-dir` at the directory holding the manifest, or pass `--manifest`. |
| `data backup missing from manifest` / `config backup missing from manifest` | The manifest does not list both dumps; use a complete backup. |
| `restore requires exactly one ldapium dc= data suffix` | The dump is not a single-suffix ldapium backup. |

**A restored replicated cluster lost the restore again.** Restoring ordinal `-0` alone is not
enough: the other replicas still hold the post-incident state and win by CSN. Scale to 0,
delete the claims of every other ordinal, restore `-0`, start `-0` alone and verify, then
add the others ([how](#adding-empty-nodes-to-a-node-that-has-data)). Never load the same
backup into every pod. See
[Restoring a replicated deployment](../charts/ldapium/README.md#restoring-a-replicated-deployment).

**A restored server refuses to boot** with `... non-empty but unmarked`: recreate the
bootstrap marker (start-up table above). With `dedicated` replication, also reconcile the
identity credential before starting peers
([migration.md](migration.md#restore-credential-reconciliation-dedicated-replication)).

## UI login, SSO and `UI_BASE_PATH`

Configuration: [ui/README.md](../ui/README.md#configuration-environment-variables). Provider
and failure policy: [auth-provider-policy.md](auth-provider-policy.md).

**The UI refuses to start.** The UI logs the variable it rejects. Common ones:
`SESSION_SECRET` shorter than 32 bytes (the chart refuses `ui.session.secret` shorter than
that), an unsafe `SESSION_SECRET_STORE` or `UI_IDEMPOTENCY_KEY_FILE` path (it needs a 0700
directory and 0600 file owned by the UI user), an invalid `UI_BASE_PATH` or
`CORS_ALLOWED_ORIGINS`, `METRICS_ADDR` equal to the listen address, and the machine
authentication rules below.

**The UI pod is Ready but nothing works.** The UI readiness probe is `/api/auth/config`,
which never touches LDAP, so the UI reports Ready while the directory is down. Check LDAP
reachability with the unauthenticated `GET /api/health/ldap` (`{"reachable": true|false}`,
HTTP 200/503).

**Bare-uid login fails; full-DN login works.** Resolving a uid uses an anonymous search with
`LDAP_USER_SEARCH_FILTER` under `LDAP_USER_SEARCH_BASE`. It fails when anonymous search is
not allowed on that attribute (for example `LDAP_ANONYMOUS_READ_BASE` excludes the users, or
anonymous binds are disabled; the chart refuses `ldap.hardening.disallowAnonBind` /
`requireAuthc` together with a `ui.ldap.userSearchFilter`).

**Login answers 429 `login_rate_limited` for many users at once.** The limiter is per source
IP. Behind a proxy that `UI_TRUSTED_PROXIES` does not trust, every client shares the proxy's
budget. Since 0.2.0 an explicit CIDR list trusts only the listed ranges (no implicit private
networks); list every proxy CIDR. See
[Login throttling and trusted proxies](../ui/README.md#login-throttling-and-trusted-proxies).

**Saving a user or group fails with 403 `origin_mismatch` (`request origin not allowed`).**
Since 0.2.0 every state-changing `/api` request carrying an `Origin` header must come from
the server's own origin, computed from the request `Host` and scheme (TLS or
`X-Forwarded-Proto`). A proxy that rewrites `Host`, or terminates TLS without forwarding the
scheme, breaks ordinary browser writes. Preserve `Host` and send `X-Forwarded-Proto: https`.
Non-browser clients whose HTTP library adds `Origin` must drop it. There is no switch, and
`CORS_ALLOWED_ORIGINS` does not open writes. See [ui-operations.md](ui-operations.md).

**SSO login returns to `/login?sso_error=<reason>`.** The reason is one of the fixed values
in [auth-provider-policy.md](auth-provider-policy.md): `access_denied`, `not_authorized`
(the Keycloak user lacks `SSO_ADMIN_ROLE`, default `ldap-admin`),
`authentication_failed`, `directory_account_not_found` (`preferred_username` did not
resolve to exactly one LDAP `uid`), `invalid_state`, `invalid_origin` (the origin is not in
`SSO_CALLBACK_ORIGINS` / `ui.sso.callbackOrigins`). Each outcome is also one structured
`{"event":"auth",...}` log line with the same `reason`. An unreachable Keycloak does not
fall back to the password form; LDAP login and SSO are mutually exclusive by configuration.

**SSO works, but UI actions are denied.** SSO mode binds as `LDAP_SERVICE_ACCOUNT_DN`, not as
the Keycloak user, so that account needs ACLs for the full UI scope; the project never
provisions it.

**After setting `UI_BASE_PATH` (`ui.basePath`, 0.3.1+):**

- Everything outside the prefix answers 404 and `<prefix>` redirects (308) to `<prefix>/`.
  The proxy must forward the prefix unchanged; do not strip or rewrite it.
  `X-Forwarded-Prefix` is never used.
- The chart refuses an ingress path outside the prefix
  (`ui.ingress path ... must start with ui.basePath ...`) and a prefix with characters
  other than `A-Z a-z 0-9 . _ ~ -` per segment.
- SSO fails until the IdP's redirect URI includes the prefix
  (`<origin><base-path>/api/sso/callback`) and the post-logout URI is
  `<origin><base-path>/login`.
- Session and SSO cookies are scoped to the prefix.
- The separate `METRICS_ADDR` listener keeps serving plain `/metrics`.

**`GET /metrics` on the UI port returns 404.** By design since 0.2.0: metrics are served
only by the opt-in second listener (`METRICS_ADDR`, chart `ui.metrics.enabled`). Enabling
`ui.metrics.enabled` also adds a NetworkPolicy that makes the UI pods default-deny for
ingress; `ui.networkPolicy.httpFrom` decides who reaches the HTTP port.

## HTTP API errors

Every `/api` error is one envelope with `error`, `code`, `requestId` and `retryable`; look
the `requestId` up in the UI log for the cause. The full code table is in
[api.md](api.md); operator notes in [ui-operations.md](ui-operations.md).

| Status · `code` | Usual cause | What to do |
|---|---|---|
| 412 `revision_conflict` | The entry's `entryCSN` changed since it was read. Failed binds (ppolicy failure records) and, with lastbind on, every bind also change it | Re-read and retry with the new `etag`. A high rate of `ldapium_ui_api_errors_total{code="revision_conflict"}` points at bookkeeping writes. |
| 422 `idempotency_unsupported` | `Idempotency-Key` sent to a server with idempotency off, including a chart with `ui.idempotency.enabled=true` but `ui.replicaCount` above 1 (it then renders off and `NOTES.txt` warns) | Run one UI replica, or stop sending the key. |
| 409 `idempotency_outcome_unknown` | The first attempt's result is unknown, or the fingerprint key file was lost | Read the resource to see what happened. |
| 503 `directory_busy` | The directory answered busy (51) and changed nothing, usually the clock guard | [Writes are refused with busy (51)](#writes-are-refused-with-busy-51). |
| 503 `idempotency_capacity` | Store full (10,000 records, 1,000 per identity) | Retry after `Retry-After`. |
| 422 `size_limit_exceeded` on cursor lists | A non-root identity hit `LDAP_SIZE_LIMIT` (default 10000), which caps the whole paged search | Narrow with `q`, call as the admin DN, or set `LDAP_PAGED_TOTAL_LIMIT` (`ldap.limits.pagedTotal`). |
| 500 `internal` on cursor lists | The identity cannot read `entryUUID` on some listed entry; the log says `entryUUID of "<dn>" is not readable by this identity` | Grant `read` on `entryUUID` (and `entryCSN` for item ETags). |
| 400 `cursor_invalid` | Cursor from another session, resource or `q`, a re-login, or a rotated `SESSION_SECRET` | Restart the traversal. |
| 503 `scan_timeout` / 422 `scan_limit_exceeded` | Cursor scan over 30 s or over 100000 candidates | Narrow with `q`. |
| 400 `current_password_rejected` | slapd answered result 53 to a self password change with `oldPassword`; ambiguous by design | See the code's entry in [api.md](api.md). |
| 409 `backup_busy` | A backup is already running; the body names `active_job_id` | Wait or cancel that job. |

## Machine bearer authentication and write gates

Machine bearer access is **off by default** (`MACHINE_AUTH_ENABLED`, chart
`ui.machineAuth.enabled`), and machine writes have their own switch, also off
(`MACHINE_WRITE_ENABLED`, `ui.machineAuth.write.enabled`). With them off, an
`Authorization` header is ignored. Operator guides:
[machine-auth-operations.md](machine-auth-operations.md),
[machine-keycloak-client.md](machine-keycloak-client.md),
[machine-ldap-account.md](machine-ldap-account.md),
[machine-write-account.md](machine-write-account.md); contract in [api.md](api.md).

**The UI refuses to start after enabling machine auth.** Start-up stops with a message naming
the variable when: `UI_TRUSTED_PROXIES` is the default `private` (set the ingress CIDR list
or `none`); the issuer is not `https`; `MACHINE_OIDC_AUDIENCE` is `account`; the bind DN
matches the admin, the service account or a rootdn; `MACHINE_LDAP_ROOT_DNS` is
comma-joined instead of `;`-separated; a duration is out of bounds;
`MACHINE_ALLOWED_CLIENTS` is malformed or names the SSO browser client. The chart catches
several of these at render time (`ui.machineAuth.enabled=true requires: ...`,
`ui.machineAuth.issuerURL must use https`). An unreachable issuer at start-up is **not**
fatal: it is logged at ERROR and retried.

| Symptom | Likely cause | Check / fix |
|---|---|---|
| Every bearer call is 401 `token_invalid` | No audience mapper, so `aud` is only `account`; `MACHINE_OIDC_ISSUER_URL` differs from the token `iss` byte for byte (a trailing `/` counts); client not in `MACHINE_ALLOWED_CLIENTS` | The audit line's `reason` field says which rule failed ([audit-event-schema.md](audit-event-schema.md)). Fix the Keycloak client per [machine-keycloak-client.md](machine-keycloak-client.md). |
| 401 `token_expired` | Token past `exp` plus `MACHINE_CLOCK_SKEW` | Fetch a new token and retry once. |
| 400 on a bearer call | The request also carried the `ldapium_session` cookie, or sent `Authorization` to a login/logout/SSO path | Do not mix cookies and bearer tokens. |
| 403 `scope_denied` on a write | `MACHINE_WRITE_ENABLED` is off (the default), the operation is never machine-callable (unlock, `PUT`, backups, profiles, `entry/move`, `getMe`), or the scope is missing from token scope ∩ client ceiling | Expected unless writes were deliberately enabled for that client. |
| 403 `scope_denied` on `getEntry`/`listTree` | The DN is outside `LDAP_BASE_DN` (`cn=config`, `cn=accesslog`, `cn=Monitor`) | Machine principals cannot read those. |
| 429 `machine_rate_limited`, even with a valid token | Per-IP failure throttle, checked before any signature work, or the verified client's rate/concurrency budget. Limits are per replica | Wait `Retry-After`. Fix the failing caller. The throttle is `MACHINE_AUTH_FAILURE_LIMIT` / `MACHINE_AUTH_FAILURE_WINDOW` (default `10` / `1m`); a correctly configured `UI_TRUSTED_PROXIES` keeps one client from sharing another's budget. |
| 503 with `Retry-After` | JWKS/discovery unreachable beyond the cache (`MACHINE_JWKS_CACHE_TTL` + `MACHINE_JWKS_MAX_STALE`), global slots exhausted, or the machine LDAP bind failed / timed out (no fallback identity) | Check issuer reachability from the UI pods and the machine account's bind. Cookie login is unaffected. |
| 503 on every authenticated machine call with revocation on | The revocation snapshot is missing or stale: the sentinel was not initialized or heartbeats stopped (`MACHINE_REVOCATION_SENTINEL_MAX_AGE` + `MACHINE_REVOCATION_MAX_STALE`, about 5 m 15 s by default) | Run `scripts/machine-revocation.sh init` once and schedule `heartbeat`; see the revocation section of [machine-auth-operations.md](machine-auth-operations.md). |
| A disabled Keycloak client's token still works | Disabling the client or rotating its secret only stops new tokens; issued tokens stay valid until they expire | Remove the client from `MACHINE_ALLOWED_CLIENTS` (or disable the feature), replace **all** UI replicas, confirm no old pod remains, then act in Keycloak. |

**The machine write switch refuses to start or render.** `MACHINE_WRITE_ENABLED=true`
requires `MACHINE_AUTH_ENABLED`, `UI_IDEMPOTENCY_ENABLED` (so one UI replica), the
`MACHINE_WRITE_DATA_BIND_DN`/`_PASSWORD` identity, the write limits and at least one
`MACHINE_WRITE_SUBTREES` client with a write scope. The chart refuses
`ui.machineAuth.write.enabled=true` without `ui.idempotency.enabled=true` and with
`ui.replicaCount` above 1. A ceiling naming `directory.users.unlock` always fails start-up.

**Machine writes misbehave after upgrading to 0.2.0.** Operators who installed the `W_data` /
`W_lock` ACL fragments must re-apply them on every node (`write-lock.ldif` now grants `add`
only; `write-data.ldif` moved `description` into its own rule). `scripts/check-machine-write-acl.sh`
reports the old fragments as a mismatch. With the v2c rules installed, machine
`deleteUser` only reaches entries `W_data` created (403 `forbidden` otherwise).

**Machine `setPassword` answers 503 or start-up is refused with `MACHINE_WRITE_CRED_ENABLED`.**
The `W_cred` compartment has run-time premise checks, at start-up and every 60 s, that
refuse start-up or answer 503 on password operations when a premise does not hold, for
example the main database lacking `olcAddContentAcl: TRUE`, or the `W_cred` password policy
allowing lockout, failure counting, expiry or forced change (`wcred_policy_*` reasons). v2c
also needs `LDAP_PASSWORD_MIN_LENGTH>=12`. The chart refuses
`ui.machineAuth.write.cred.enabled=true` next to `audit.enabled=true` (the auditlog overlay
would write every password hash to the slapd log) or an `audit.accessLog.ops` holding
`extended`/`all`. See section 8 of [machine-write-account.md](machine-write-account.md).

## Helm install and upgrade

Reference: [charts/ldapium/README.md](../charts/ldapium/README.md) and
[upgrading.md](upgrading.md).

| Symptom | Cause | Fix |
|---|---|---|
| `cannot generate the admin password in an offline render (helm template, ArgoCD/Flux, --dry-run=client ...)` | `lookup` is empty when rendering without the cluster, including `helm install --create-namespace` into a new namespace | Set `auth.existingSecret` or `auth.adminPassword`, or create the namespace first. `--dry-run=server` can look up. |
| `cannot generate the UI session secret in an offline render ...` | Same rule for `<fullname>-ui-session` | Set `ui.session.existingSecret` or `ui.session.secret`. |
| `admin Secret not found on upgrade; refusing to generate a new password ...` | The admin Secret was deleted, or an `existingSecret` release was upgraded with `--reset-values` | Restore the Secret or pass the **original** password. |
| A newly added chart value is silently empty after upgrade | `--reuse-values` does not pick up new defaults | Upgrade with your full `-f values.yaml`. |
| A DN value is truncated or a strange key appears | `--set` splits on bare commas, also inside DNs | Escape commas (`\,`) or use a values file. |
| `helm install --wait` hangs with `backup.enabled=true` | The backup PVC stays `Pending` under `WaitForFirstConsumer` until the CronJob first runs | Wait on `kubectl -n <ns> rollout status statefulset/<fullname>` instead. |
| `networkPolicy.ingressFrom is empty ...` / `ui.metrics.networkPolicy.from is empty ...` | An empty `from` list would allow every source | List the allowed peers or disable the policy. |
| `ldap.lastBind.enabled with replication ...` / `ldap.modules.dynlistEnabled is not supported with replication ...` | Unsafe with multi-provider replication | Disable the option or replication. |
| After `helm reinstall` with a different release name, the admin password does not work | The kept Secret (`helm.sh/resource-policy: keep`) belongs to the old release name | Pass the original password via `auth.existingSecret`/`auth.adminPassword`. |

**A failed upgrade does not roll back; `helm rollback --wait` times out.** With the default
`OrderedReady` pod management, a pod that already tried the broken template keeps the
StatefulSet waiting for it to become Ready. This is what `upgrade-e2e.yml` does:

```bash
helm rollback <release> -n <ns> --timeout 5m          # no revision: the last deployed one
kubectl -n <ns> get pods -l app.kubernetes.io/name=ldapium,app.kubernetes.io/component=server \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.spec.containers[0].image}{"\n"}{end}'
kubectl -n <ns> delete pod <pod-still-on-the-bad-image> --wait=false
kubectl -n <ns> rollout status statefulset/<fullname> --timeout=5m
```

**`helm test` fails.** Its table lists what each check catches: Service/DNS wiring, a wrong
admin Secret, an incomplete bootstrap, an overlay that is not loaded, or replication that is
configured but not converging. `tests.write=false` limits it to read-only checks;
`tests.timeoutSeconds` (default 60) is the wait budget.

## Air-gapped installs

Procedure: [air-gap.md](air-gap.md).

- **`scripts/offline-install.sh --bundle ./bundle --verify-only` fails.** A file no longer
  matches `SHA256SUMS` or is missing; the bundle lacks a chart, an image archive or an SBOM;
  or `bundle-manifest.json` does not name the release, both images and the chart version.
  Rebuild or re-copy the bundle; do not install it.
- **Pods fail to start with an image error after install.** The install uses
  `imagePullPolicy=Never` on purpose, so an archive that did not load fails instead of
  pulling. On clusters whose nodes do not share the local Docker daemon, load the archives
  with the runtime's own tool (`ctr -n k8s.io images import`, `crictl`, a local registry);
  `--kind-cluster NAME` covers kind.
- **A bundle with `"source": "local-build"`.** Built with `--from-local-images`; it carries
  no signed attestations. Do not promote it.
- **Trivy fails on the disconnected host.** Without `--skip-db-update` (and
  `--skip-java-db-update`) it tries to refresh its database and fails closed. Carry the
  cache over as described in air-gap.md and record when it was refreshed.
- **Machine bearer calls answer 503 in the air gap.** The UI pods must reach the issuer's
  discovery document and `jwks_uri` over `https`, and the issuer's certificate must chain to
  a CA already in the UI image's trust store; there is no setting for an extra CA bundle.
  Allow egress from the UI pods to the issuer if the cluster restricts it.
