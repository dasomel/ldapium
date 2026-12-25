#!/usr/bin/env bash
# The cell_* functions and their helpers are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Live cells for issue #524 (docs/changes/issue-524): how a node chooses its syncprov
# session log setting, and scripts/replication-sessionlog.sh on a real cluster.
#
# Usage: scripts/test/test-replication-sessionlog-migration.sh [image]
#   image defaults to ldapium:e2e. Requires Docker, Python 3 and openssl. A "legacy"
#   cluster (session log on) is made with LDAP_REPLICATION_SESSIONLOG=100, or with
#   OLD_IMAGE=<image from before #524> to use a real old one. CELLS (default "boot
#   legacy migrate hidden mixed frozen scale secrets tls restart stuck") selects groups; PREFIX (default ldapium-sl524)
#   names the resources; only "$PREFIX-mig-*-$$" resources are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
old_image="${OLD_IMAGE:-}"
tool="$(cd "$(dirname "$0")/.." && pwd)/replication-sessionlog.sh"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="sessionlogTestPw1"
prefix="${PREFIX:-ldapium-sl524}-mig"
net="${prefix}-net-$$"
certs="${prefix}-certs-$$"
tmp="$(mktemp -d)"
fail=0

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
has() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }
expect() { if has "$1" "$2"; then ok "$3"; else bad "$3 (wanted '$2')"; printf '%s\n' "$1" | tail -15 >&2; fi; }
node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

remove_node() { # n -> container and its volumes
  docker rm -fv "$(node "$1")" >/dev/null 2>&1 || true
  docker volume rm -f "$(node "$1")-cfg" "$(node "$1")-data" >/dev/null 2>&1 || true
}
reset() { local i; for i in 1 2 3; do remove_node "$i"; done; }
# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  reset
  docker volume rm -f "$certs" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

peers() { # node-count [scheme port]
  local i out=""
  for i in $(seq 1 "$1"); do out="${out}${out:+,}${2:-ldap}://$(node "$i"):${3:-389}"; done
  printf '%s' "$out"
}

start() { # n count image [docker run args...]
  local n="$1" count="$2" img="$3"
  shift 3
  docker rm -f "$(node "$n")" >/dev/null 2>&1 || true
  docker run -d --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" \
    -v "$(node "$n")-cfg:/etc/openldap/slapd.d" -v "$(node "$n")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$n" -e LDAP_REPLICATION_PEERS="$(peers "$count")" "$@" "$img" >/dev/null
}

answers() { # n -> the health socket answers (a serverID-1 node waiting for its peers too, #528)
  docker exec "$(node "$1")" ldapwhoami -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi >/dev/null 2>&1
}
wait_up() { # n -> 0 when the real slapd (pid 1) answers, 1 when the container exited
  local w=0 comm
  while [ "$w" -lt 150 ]; do
    comm="$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null || true)"
    [ "$comm" = slapd ] && answers "$1" && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$(node "$1")" 2>/dev/null)" = true ] || return 1
    sleep 1
    w=$((w + 1))
  done
  return 1
}
wait_answers() { local w=0; until answers "$1" || [ "$w" -ge 150 ]; do sleep 1; w=$((w + 1)); done; }
wait_dir() { # n -> the directory is there
  local w=0
  until docker exec "$(node "$1")" ldapsearch -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi \
    -D "$admin" -w "$pw" -b "$base" -s base 1.1 >/dev/null 2>&1; do
    [ "$w" -lt 120 ] || { bad "node $1 never got the directory"; exit 1; }
    sleep 1
    w=$((w + 1))
  done
}
confirm_new() { # n: confirm a new cluster whose peers are not there to be proven empty (#528)
  wait_answers "$1"
  docker exec "$(node "$1")" touch /var/lib/openldap/run/confirm-new-cluster
}
waiting_without_directory() { # n -> waits, and has written nothing
  local w=0 out files
  until out="$(logs "$1")"; has "$out" "WAITING:" || [ "$w" -ge 60 ]; do sleep 1; w=$((w + 1)); done
  sleep 5
  out="$(logs "$1")"
  files="$(docker exec "$(node "$1")" sh -c 'ls -A /etc/openldap/slapd.d' 2>/dev/null || echo gone)"
  has "$out" "WAITING:" && [ -z "$files" ] && ! has "$out" "loading base DN"
}
up() { wait_up "$1" || { bad "node $1 did not start"; docker logs --tail 20 "$(node "$1")" >&2; exit 1; }; }
logs() { docker logs "$(node "$1")" 2>&1; }

modify() { docker exec -i "$(node "$1")" ldapmodify -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -D "$admin" -w "$pw" >/dev/null; }

dump() {
  docker exec "$(node "$1")" ldapsearch -x -LLL -o ldif-wrap=no -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi \
    -D "$admin" -w "$pw" -b "$base" '(objectClass=*)' '*' entryCSN 2>/dev/null |
    awk '/^dn:/{dn=$0; print dn; next} NF{print dn "|" $0}' | sort
}
wait_same() { # node-count
  local w=0 i first same
  while [ "$w" -lt 90 ]; do
    first="$(dump 1 || true)"
    same=1
    for i in $(seq 2 "$1"); do [ "$(dump "$i" || true)" = "$first" ] || same=0; done
    [ "$same" = 1 ] && [ -n "$first" ] && return 0
    sleep 2
    w=$((w + 2))
  done
  return 1
}

# stored setting of one node, read offline-free from the running server
stored() {
  local out
  out="$(docker exec "$(node "$1")" slapcat -n 0 -F /etc/openldap/slapd.d -a '(objectClass=olcSyncProvConfig)')"
  has "$out" "olcSyncProvConfig" || { echo missing; return; }
  out="$(printf '%s\n' "$out" | sed -n 's/^olcSpSessionlog: //p')"
  echo "${out:-off}"
}
settings() { local i out=""; for i in $(seq 1 "$1"); do out="${out}$(stored "$i") "; done; echo "$out"; }

cli() { # command node-count -> output; sets cli_rc
  local c="$1" count="$2" i
  local args=()
  for i in $(seq 1 "$count"); do args+=(--container "$(node "$i")"); done
  cli_rc=0
  cli_out="$("$tool" "$c" "${args[@]}" 2>&1)" || cli_rc=$?
}

boot_cluster() { # count image [args] -> sequential boot, seeded and converged
  local count="$1" img="$2" i
  shift 2
  reset
  for i in $(seq 1 "$count"); do
    start "$i" "$count" "$img" "$@"
    wait_answers "$i"
  done
  for i in $(seq 1 "$count"); do
    up "$i"
    wait_dir "$i"
  done
  for i in $(seq 1 "$count"); do
    printf 'dn: cn=seed%s,%s\nchangetype: add\nobjectClass: device\n' "$i" "$base" | modify "$i"
  done
  wait_same "$count" || { bad "seed data never converged"; exit 1; }
}
legacy_cluster() {
  if [ -n "$old_image" ]; then
    boot_cluster "$1" "$old_image"
  else
    boot_cluster "$1" "$image" -e LDAP_REPLICATION_SESSIONLOG=100
  fi
}

people() { # node tag
  printf 'dn: cn=changed%s,%s\nchangetype: add\nobjectClass: inetOrgPerson\nsn: x\ndescription: old\n\ndn: cn=removed%s,%s\nchangetype: add\nobjectClass: inetOrgPerson\nsn: x\n' \
    "$2" "$base" "$2" "$base" | modify "$1"
}
offline_ops() { # tag: modify + add then delete, on node 1
  printf 'dn: cn=changed%s,%s\nchangetype: modify\nreplace: description\ndescription: new\n\ndn: cn=added%s,%s\nchangetype: add\nobjectClass: device\n\ndn: cn=removed%s,%s\nchangetype: delete\n' \
    "$1" "$base" "$1" "$base" "$1" "$base" | modify 1
}

cell_boot() {
  local i
  boot_cluster 3 "$image"
  expect "$(settings 3)" "off off off " "new cluster, sequential boot: no node keeps a session log"
  reset
  for i in 1 2 3; do start "$i" 3 "$image"; done
  for i in 1 2 3; do up "$i"; wait_dir "$i"; done
  expect "$(settings 3)" "off off off " "new cluster, simultaneous boot: no node keeps a session log"
}

cell_legacy() {
  local before out
  legacy_cluster 3
  expect "$(settings 3)" "100 100 100 " "legacy cluster keeps a session log"
  people 1 A
  wait_same 3 || bad "legacy data did not converge"
  before="$(dump 1)"

  for n in 3 1; do
    remove_node "$n"
    start "$n" 3 "$image"
    up "$n"
    out="$(logs "$n")"
    expect "$(stored "$n")" "100" "rebuilt node $n joining a cluster with the log on follows it"
    expect "$out" "a peer still keeps a syncprov session log" "rebuilt node $n logs a WARNING"
    wait_same 3 || bad "rebuilt node $n: nodes did not converge"
    if [ "$(dump 1)" = "$before" ]; then ok "rebuilt node $n: no entry lost anywhere"; else bad "rebuilt node $n: data changed"; fi
  done
  expect "$(logs 2)" 'BIND dn="cn=admin,cn=config"' "default admin mode asks peers over ldap:// (same secret as syncrepl)"

  start 2 3 "$image"
  up 2
  expect "$(stored 2)" "100" "new image on an existing volume leaves the stored session log"
  expect "$(logs 2)" "it is left unchanged" "and warns about the difference"

  docker stop -t 30 "$(node 1)" >/dev/null
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  # node 2 stays closed until node 1 answers too (#534), so wait for its complete copy
  local w=0
  until has "$(logs 2)" "WAITING: the first copy has arrived" || [ "$w" -ge 150 ]; do sleep 1; w=$((w + 1)); done
  expect "$(logs 2)" "WAITING: the first copy has arrived" "rebuilt node 2 with node 1 down copies from node 3 and stays closed"
  # node 3 still keeps the log, so following it is safe; this must not create "off"
  expect "$(stored 2)" "100" "rebuilt node 2 with node 1 down follows the log node 3 keeps"
  # now no reachable peer can say what node 1 uses
  docker stop -t 30 "$(node 3)" >/dev/null
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  if wait_up 2; then bad "rebuilt node 2 started although no peer answered"; else ok "rebuilt node 2 with every peer down refuses to start"; fi
  expect "$(logs 2)" "cannot tell what these peers use" "and says why"
  start 1 3 "$image"
  start 3 3 "$image"
  up 1
  up 3
  start 2 3 "$image"
  up 2
  wait_same 3 || bad "cluster did not converge after the refused node was retried"
}

cell_migrate() {
  local i before
  legacy_cluster 3
  people 1 B
  wait_same 3 || bad "legacy data did not converge"

  cli status 3
  expect "$cli_out" "sessionlog=100" "status shows the setting"

  docker stop -t 30 "$(node 3)" >/dev/null
  cli disable 3
  expect "$cli_rc:$cli_out" "not every node is up" "disable refuses with a node down"
  [ "$cli_rc" != 0 ] || bad "disable with a node down returned 0"
  docker start "$(node 3)" >/dev/null
  up 3
  expect "$(settings 3)" "100 100 100 " "nothing changed by the refusal"
  cli disable 2
  expect "$cli_out" "list every node" "disable refuses an incomplete node list"

  # diverge for real: the defect itself, with node 2 down
  docker stop -t 30 "$(node 2)" >/dev/null
  offline_ops B
  docker start "$(node 2)" >/dev/null
  up 2
  sleep 20
  cli disable 3
  [ "$cli_rc" != 0 ] || bad "disable on a diverged cluster returned 0"
  expect "$cli_out" "DIFFERS dn=\"cn=changedB,${base}\"" "disable refuses a diverged cluster and names the DN"
  if has "$cli_out" "$pw" || has "$cli_out" "{ARGON2}" || has "$cli_out" "{SSHA}"; then
    bad "tool output carries a secret or hash"
  else
    ok "tool output carries no secret or hash"
  fi
  expect "$(settings 3)" "100 100 100 " "nothing changed by the refusal"

  # repair: a lost modification on the node with the good copy, a missed delete on the
  # node that still has the entry
  expect "$cli_out" "delete it on" "the advice covers a missed delete"
  printf 'dn: cn=changedB,%s\nchangetype: modify\nreplace: description\ndescription: new\n' "$base" | modify 1
  printf 'dn: cn=addedB,%s\nchangetype: modify\nreplace: description\ndescription: repaired\n' "$base" | modify 1
  printf 'dn: cn=removedB,%s\nchangetype: delete\n' "$base" | modify 2 2>/dev/null || true # already gone if n2 got it
  wait_same 3 || bad "repair did not converge"
  # a test entry left behind by an interrupted run is removed, not reported
  printf 'dn: cn=sessionlog-canary-0123456789ab,%s\nchangetype: add\nobjectClass: applicationProcess\n' "$base" | modify 1
  wait_same 3 || bad "leftover canary did not replicate"
  before="$(dump 1 | grep -v sessionlog-canary)"
  cli disable 3
  expect "$cli_rc:$cli_out" "0:" "disable succeeds on a healthy cluster"
  expect "$cli_out" "DONE: no node keeps a session log" "disable reports completion"
  expect "$(settings 3)" "off off off " "every node lost the session log"
  if [ "$(dump 1)" = "$before" ]; then ok "disable left the data as it was (test writes removed)"; else bad "disable changed data"; fi

  # only the returning node restarts: the writer's in-memory log must already be retired
  people 1 C
  wait_same 3 || bad "post-migration data did not converge"
  docker stop -t 30 "$(node 2)" >/dev/null
  offline_ops C
  docker start "$(node 2)" >/dev/null
  up 2
  if wait_same 3; then ok "after migration a returning provider misses nothing (writer never restarted)"; else bad "after migration node 2 still diverges"; fi

  # halfway: the state an interrupted run leaves (serverID 1 done, the rest not)
  for i in 2 3; do
    docker exec -i "$(node "$i")" sh -c 'f=$(mktemp); printf %s "$LDAP_ADMIN_PASSWORD" >"$f"
      dn=$(slapcat -n 0 -F /etc/openldap/slapd.d -a "(objectClass=olcSyncProvConfig)" | sed -n "s/^dn: //p")
      printf "dn: %s\nchangetype: modify\nadd: olcSpSessionlog\nolcSpSessionlog: 100\n" "$dn" |
        ldapmodify -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -D cn=admin,cn=config -y "$f"; rm -f "$f"' >/dev/null
  done
  cli status 3
  expect "$cli_out" "MIXED" "status warns about a mixed cluster"
  cli disable 3
  expect "$cli_rc:$(settings 3)" "0:off off off " "re-run completes an interrupted migration"
  cli disable 3
  expect "$cli_rc:$cli_out" "0:" "re-running on a migrated cluster is safe"

  for i in 1 2 3; do docker restart -t 30 "$(node "$i")" >/dev/null; up "$i"; done
  expect "$(settings 3)" "off off off " "restart after migration keeps it off"
  cli check 3
  expect "$cli_rc:$cli_out" "0:" "check agrees"
}

# modify through ManageDsaIT, for referral entries
manage() { docker exec -i "$(node "$1")" ldapmodify -M -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -D "$admin" -w "$pw" >/dev/null; }

set_log() { # node value|off: change the stored setting online, as cn=admin,cn=config
  local op
  if [ "$2" = off ]; then op="delete: olcSpSessionlog"; else op="replace: olcSpSessionlog
olcSpSessionlog: $2"; fi
  docker exec -i "$(node "$1")" sh -c 'f=$(mktemp); printf %s "$LDAP_ADMIN_PASSWORD" >"$f"
    dn=$(slapcat -n 0 -F /etc/openldap/slapd.d -a "(objectClass=olcSyncProvConfig)" | sed -n "s/^dn: //p")
    printf "dn: %s\nchangetype: modify\n%s\n" "$dn" "$1" |
      ldapmodify -x -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi -D cn=admin,cn=config -y "$f"; rm -f "$f"' sh "$op" >/dev/null
}

cell_hidden() {
  # referral entries and subentries are hidden from a plain search, even for the rootDN
  legacy_cluster 2
  printf 'dn: cn=ref1,%s\nchangetype: add\nobjectClass: referral\nobjectClass: extensibleObject\ncn: ref1\nref: ldap://old.example.org/dc=x\n\ndn: cn=sub1,%s\nchangetype: add\nobjectClass: subentry\nobjectClass: extensibleObject\ncn: sub1\nsubtreeSpecification: {}\ndescription: old\n\ndn: cn=gone,%s\nchangetype: add\nobjectClass: device\n' \
    "$base" "$base" "$base" | manage 1
  sleep 5
  docker stop -t 30 "$(node 2)" >/dev/null
  printf 'dn: cn=ref1,%s\nchangetype: modify\nreplace: ref\nref: ldap://new.example.org/dc=x\n\ndn: cn=ref2,%s\nchangetype: add\nobjectClass: referral\nobjectClass: extensibleObject\ncn: ref2\nref: ldap://two.example.org/dc=x\n\ndn: cn=sub1,%s\nchangetype: modify\nreplace: description\ndescription: new\n\ndn: cn=gone,%s\nchangetype: delete\n' \
    "$base" "$base" "$base" "$base" | manage 1
  printf 'dn:: %s\nchangetype: add\nobjectClass: device\n' "$(printf 'cn=esc\033[31m,%s' "$base" | base64 | tr -d '\n')" | manage 1
  docker start "$(node 2)" >/dev/null
  up 2
  sleep 20
  docker stop -t 30 "$(node 2)" >/dev/null # an entry only node 1 has, with a control character in its DN
  printf 'dn:: %s\nchangetype: add\nobjectClass: device\n' "$(printf 'cn=esc2\033[31m,%s' "$base" | base64 | tr -d '\n')" | manage 1
  printf 'dn: cn=esc2filler,%s\nchangetype: add\nobjectClass: device\n\ndn: cn=esc2filler,%s\nchangetype: delete\n' "$base" "$base" | manage 1
  docker start "$(node 2)" >/dev/null
  up 2
  sleep 20
  cli check 2
  [ "$cli_rc" != 0 ] || bad "check passed although referrals and a subentry differ"
  expect "$cli_out" "cn=ref1,${base}" "check sees a stale referral entry"
  expect "$cli_out" "cn=ref2,${base}" "check sees a missing referral entry"
  expect "$cli_out" "cn=sub1,${base}" "check sees a stale subentry"
  if has "$cli_out" "$(printf '\033')"; then bad "a control character from a DN reached the terminal"; else ok "control characters in DNs are escaped"; fi
}

cell_mixed() {
  local out
  legacy_cluster 3
  set_log 1 off # halfway: serverID 1 done, 2 and 3 still keep the log
  remove_node 2
  start 2 3 "$image"
  if wait_up 2; then bad "rebuilt node 2 silently joined a half-migrated cluster (stored $(stored 2))"; else ok "a new overlay is refused when peers disagree (lower off, higher on)"; fi
  expect "$(logs 2)" "not joining" "and says so"
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG=0 -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
  up 2
  start 3 3 "$image" # this image on the existing volume, so that OLD_IMAGE runs cover it
  up 3
  out="$(logs 3)"
  expect "$out" "MIXED" "a node with a stored overlay warns about a mixed cluster"
  expect "$out" "$(node 1)" "and names the differing node"

  # a value that is not 1-7 digits is never taken as a number
  set_log 3 10000000
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  set_log 1 100
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  set_log 1 10000000
  remove_node 2
  start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  if wait_up 2; then bad "an out-of-range peer value was accepted (stored $(stored 2))"; else ok "an out-of-range peer value counts as refused"; fi
  expect "$(logs 2)" "(refused)" "reported as refused"
}

cell_frozen() {
  local t0 t
  boot_cluster 3 "$image"
  docker pause "$(node 2)" >/dev/null
  t0=$(date +%s)
  docker restart -t 30 "$(node 3)" >/dev/null
  up 3
  t=$(($(date +%s) - t0))
  if [ "$t" -le 30 ]; then ok "restart with a frozen peer took ${t}s"; else bad "restart with a frozen peer took ${t}s"; fi
  remove_node 3
  t0=$(date +%s)
  start 3 3 "$image" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8
  if wait_up 3; then bad "rebuilt node 3 started with a frozen lower peer"; else
    t=$(($(date +%s) - t0))
    if [ "$t" -le 40 ]; then ok "frozen lower peer: gave up after ${t}s"; else bad "frozen lower peer: took ${t}s"; fi
  fi
  docker unpause "$(node 2)" >/dev/null
}

cell_scale() {
  # a standalone server (no syncprov overlay) scaled to three providers
  reset
  start 1 1 "$image" -e LDAP_REPLICATION_ENABLED=false
  up 1
  # nodes 2 and 3 are closed until node 1 replicates and they have copied from it (#534)
  start 2 3 "$image"
  wait_answers 2
  expect "$(logs 2)" "no peer has a syncprov overlay to match" "scale-up: a standalone peer is neutral"
  start 3 3 "$image"
  wait_answers 3
  start 1 3 "$image"
  up 1
  up 2
  up 3
  expect "$(settings 3)" "off off off " "scale-up from standalone: no node keeps a session log"
  wait_same 3 || bad "scaled cluster did not converge"
}

# The separate replication account: without it a new node can copy nothing and never
# serves (#534).
repl_account() { # node
  printf 'dn: cn=repl,%s\nchangetype: add\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: repl\nuserPassword: separateReplPw1\n' "$base" | modify "$1"
}

cell_secrets() {
  # separate replication bind DN and password over ldap://
  local sep=(-e LDAP_REPLICATION_BIND_DN="cn=repl,${base}" -e LDAP_REPLICATION_PASSWORD="separateReplPw1")
  reset
  start 1 2 "$image" "${sep[@]}" -e LDAP_REPLICATION_SESSIONLOG=0
  confirm_new 1
  up 1
  start 2 2 "$image" "${sep[@]}"
  if wait_up 2; then bad "separate identity over ldap:// without an explicit setting started"; else ok "separate identity over ldap://: unknown peers, node refuses to start"; fi
  expect "$(logs 2)" "set LDAP_REPLICATION_SESSIONLOG explicitly" "and tells the operator what to do"
  if has "$(logs 2)" "$pw" || has "$(logs 2)" "separateReplPw1"; then bad "a password reached the log"; else ok "no password in the log"; fi
  remove_node 2
  repl_account 1
  start 2 2 "$image" "${sep[@]}" -e LDAP_REPLICATION_SESSIONLOG=0
  up 2
  expect "$(stored 2)" "off" "explicit setting lets the node start"
  if has "$(logs 1)$(logs 2)" 'BIND dn="cn=admin,cn=config"'; then
    bad "the config admin password was sent to a peer in cleartext"
  else
    ok "no cn=admin,cn=config bind reached a peer"
  fi
}

make_certs() {
  local i san=""
  for i in 1 2; do san="${san}${san:+,}DNS:$(node "$i")"; done
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=sl524-ca -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=sl524-other -keyout "$tmp/other.key" -out "$tmp/wrong.crt" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=sl524 -keyout "$tmp/tls.key" -out "$tmp/tls.csr" 2>/dev/null
  printf 'subjectAltName=%s\n' "$san" >"$tmp/ext"
  openssl x509 -req -days 2 -in "$tmp/tls.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -extfile "$tmp/ext" -out "$tmp/tls.crt" 2>/dev/null
  docker volume create "$certs" >/dev/null
  COPYFILE_DISABLE=1 tar -C "$tmp" -cf - ca.crt wrong.crt tls.crt tls.key |
    docker run --rm -i -u 0 -v "$certs:/certs" --entrypoint sh "$image" -c 'tar -C /certs -xf - && chown ldap:ldap /certs/* && chmod 600 /certs/tls.key'
}

tls_start() { # n ca-file [args]
  local n="$1" ca="$2"
  shift 2
  start "$n" 2 "$image" -v "$certs:/certs:ro" -e LDAP_TLS_ENABLED=true -e LDAP_TLS_CERT_FILE=/certs/tls.crt \
    -e LDAP_TLS_KEY_FILE=/certs/tls.key -e LDAP_TLS_CA_FILE="/certs/$ca" \
    -e LDAP_REPLICATION_PEERS="$(peers 2 ldaps 636)" -e LDAP_REPLICATION_SESSIONLOG_WAIT=8 "$@"
}

cell_tls() {
  make_certs
  reset
  tls_start 1 ca.crt -e LDAP_REPLICATION_SESSIONLOG=100
  confirm_new 1
  up 1
  tls_start 2 wrong.crt -e LDAPTLS_REQCERT=never
  if wait_up 2; then bad "wrong CA: node 2 started (stored $(stored 2))"; else ok "ldaps:// with the wrong CA is unknown: node 2 refuses (inherited LDAPTLS_REQCERT=never ignored)"; fi
  expect "$(logs 2)" "(refused)" "reported as a refused peer"
  if has "$(logs 1)" 'BIND dn="cn=admin,cn=config"'; then bad "a bind was sent despite the failed verification"; else ok "no bind reached the peer"; fi
  remove_node 2
  tls_start 2 ca.crt
  up 2
  expect "$(stored 2)" "100" "ldaps:// with the right CA follows the peer"
  # serverID 1 rebuilt with a CA that cannot verify a live peer must not assume a new cluster
  remove_node 1
  tls_start 1 wrong.crt
  if waiting_without_directory 1; then ok "serverID 1 creates nothing when a live peer cannot be verified"; else bad "serverID 1 with the wrong CA started or wrote"; fi
  # a CA file that is missing, on a node that only uses it as a client
  remove_node 1
  tls_start 1 missing.crt -e LDAP_TLS_ENABLED=false
  if waiting_without_directory 1; then ok "a missing CA file is not taken for an empty or absent peer"; else bad "serverID 1 with a missing CA file started or wrote"; fi
  expect "$(logs 1)" "unusable CA file" "and the CA file is named as the reason"
}

config_binds() { # n -> cn=admin,cn=config bind lines in that node's log
  local out
  out="$(logs "$1")"
  printf '%s\n' "$out" | grep -c 'BIND dn="cn=admin,cn=config"' || true
}

restart_binds() { # [identity args] -> node 2 restarts beside a peer that differs; sets sent, out
  local before
  reset
  tls_start 1 ca.crt "$@" -e LDAP_REPLICATION_SESSIONLOG=0
  wait_answers 1
  tls_start 2 ca.crt "$@"
  up 1
  wait_dir 1
  [ $# = 0 ] || repl_account 1
  up 2
  [ "$(config_binds 1)" -gt 0 ] || bad "creating the overlay did not ask the peer (the bind count proves nothing)"
  set_log 1 100 # now the two differ, so a start-time look would warn
  sleep 2
  before="$(config_binds 1)"
  docker restart -t 30 "$(node 2)" >/dev/null
  up 2
  sleep 5
  sent=$(($(config_binds 1) - before))
  out="$(logs 2)"
}

cell_restart() {
  local sent out
  make_certs
  restart_binds -e LDAP_REPLICATION_BIND_DN="cn=repl,${base}" -e LDAP_REPLICATION_PASSWORD="separateReplPw1"
  if [ "$sent" = 0 ]; then ok "separate identity over ldaps://: a normal restart binds cn=admin,cn=config on no peer"; else bad "separate identity over ldaps://: a restart sent $sent cn=admin,cn=config bind(s) to the peer"; fi
  if has "$out" "MIXED"; then bad "separate identity: a restart warned MIXED, so it asked the peer"; else ok "separate identity: a restart is silent"; fi
  restart_binds
  if [ "$sent" -gt 0 ]; then ok "default mode: a restart still asks the peer ($sent bind)"; else bad "default mode: a restart did not ask the peer"; fi
  expect "$out" "MIXED" "default mode: a restart warns MIXED"
}

started() { docker inspect -f '{{.State.StartedAt}}' "$(node "$1")" "$(node 3)"; }

cell_stuck() { # docs/upgrading.md, "A node that refuses to start": only that node is recreated
  local mix x before data
  for mix in first-off first-on; do
    legacy_cluster 3
    if [ "$mix" = first-off ]; then set_log 1 off; x=0; else set_log 2 off; set_log 3 off; x=100; fi
    data="$(dump 1)"
    before="$(started 1)"
    remove_node 2
    start 2 3 "$image"
    if wait_up 2; then bad "$mix: the empty node 2 did not refuse"; fi
    expect "$(logs 2)" "A node that refuses to start" "$mix: the refusal points at the procedure"
    start 2 3 "$image" -e LDAP_REPLICATION_SESSIONLOG="$x" -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
    up 2
    wait_same 3 || bad "$mix: node 2 did not refill"
    cli disable 3
    expect "$cli_rc:$(settings 3)" "0:off off off " "$mix: node 2 up with $x, disable finishes"
    if [ "$(started 1)" = "$before" ]; then ok "$mix: nodes 1 and 3 never restarted"; else bad "$mix: another node restarted"; fi
    if [ "$(dump 1)" = "$data" ] && wait_same 3; then ok "$mix: no entry lost"; else bad "$mix: data changed"; fi
  done
}

docker network create "$net" >/dev/null
for c in ${CELLS:-boot legacy migrate hidden mixed frozen scale secrets tls restart stuck}; do
  printf -- '--- %s\n' "$c"
  "cell_$c"
done

if [ "$fail" -eq 0 ]; then
  echo "session log migration cells passed"
  exit 0
fi
echo "session log migration cells FAILED" >&2
exit 1
