#!/usr/bin/env bash
# The cell_* functions are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Live cells for issue #528 (docs/changes/issue-528): serverID 1 on an empty volume creates a
# new directory only when every peer is proven empty; otherwise it joins or waits.
#
# Usage: scripts/test/test-bootstrap-peers.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. CELLS selects cells (default: all, see
#   the end of the file); JOBS (default 4) cells run at once, each with its own containers
#   (up to 3 per cell); PREFIX (default ldapium-bp528) names the resources; LATE_LONG
#   (default 200) is the delay of the latelong cell; RECHECK (default "30 90") the seconds
#   after convergence at which the nodes are compared again; SEEDED (default 3000) the
#   entries of the liveness and interrupted cells. Only "$PREFIX-*-$$" resources are
#   removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="bootstrapPeersPw1"
prefix="${PREFIX:-ldapium-bp528}"
late_long="${LATE_LONG:-200}"
recheck="${RECHECK:-30 90}"
jobs_max="${JOBS:-4}"
seeded="${SEEDED:-3000}"
net="${prefix}-net-$$"
certs="${prefix}-certs-$$"
seed="${prefix}-seed-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
override=/var/lib/openldap/run/confirm-new-cluster
tmp="$(mktemp -d)"
all_cells="outage late6 late60 latelong wrongpw partial wronghost sepid kill9 new ordered override tls writes existing interrupted liveness unicode ownpos hardening tmpfiles backoff confirmbackoff foreign staletoken"
fail=0
scheme=ldap
port=389

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
has() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }
node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

remove_node() { # n -> container and its volumes (the "volume lost" case)
  docker rm -fv "$(node "$1")" >/dev/null 2>&1 || true
  docker volume rm -f "$(node "$1")-cfg" "$(node "$1")-data" "$(node "$1")-run" >/dev/null 2>&1 || true
}
reset() { local i; for i in 1 2 3; do remove_node "$i"; done; scheme=ldap; port=389; }
# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  local c
  # shellcheck disable=SC2030,SC2031 # each cell renames its resources in its own subshell
  for c in $all_cells; do (prefix="${prefix}-$c"; reset); done
  docker volume rm -f "$certs" "$seed" "${seed}-many" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

peers() {
  local i out=""
  for i in 1 2 3; do out="${out}${out:+,}${scheme}://$(node "$i"):${port}"; done
  printf '%s' "$out"
}

start() { # n [docker run args...]
  local n="$1"
  shift
  docker rm -f "$(node "$n")" >/dev/null 2>&1 || true
  docker run -d --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" \
    -v "$(node "$n")-cfg:/etc/openldap/slapd.d" -v "$(node "$n")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$n" -e LDAP_REPLICATION_PEERS="$(peers)" "$@" "$image" >/dev/null
}

logs() { docker logs "$(node "$1")" 2>&1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$(node "$1")" 2>/dev/null)" = true ]; }
check() { local label="$1"; shift; if "$@"; then ok "$label"; else bad "$label"; fi; }
peers_have_dir() { has_dir 2 90 && has_dir 3 90; }
# "Ready" as the chart's probes see it: the health socket answers (a waiting node too).
ready() {
  local w=0
  while [ "$w" -lt 120 ]; do
    docker exec "$(node "$1")" ldapwhoami -Y EXTERNAL -H "$ldapi" >/dev/null 2>&1 && return 0
    running "$1" || break
    sleep 1
    w=$((w + 1))
  done
  bad "node $1 never became ready"
  logs "$1" | tail -20 >&2
}
# On a failure: whether each node still runs, and what its entrypoint last said.
node_states() {
  local i l
  for i in 1 2 3; do
    printf 'node %s: %s\n' "$i" "$(docker inspect -f '{{.State.Status}}, exit code {{.State.ExitCode}}, OOMKilled {{.State.OOMKilled}}' "$(node "$i")" 2>&1)" >&2
    l="$(logs "$i" || true)"
    printf '%s\n' "$l" | grep -a entrypoint | tail -20 >&2 || true
  done
}
# rc of an admin base search: 0 has the directory, 32 empty, 49 waiting.
admin_rc() {
  local rc=0
  docker exec "$(node "$1")" ldapsearch -x -H "$ldapi" -D "$admin" -w "$pw" -b "$base" -s base 1.1 >/dev/null 2>&1 || rc=$?
  echo "$rc"
}
serving_now() { case "$(logs "$1")" in *"starting slapd (pid 1)"*) return 0 ;; *) return 1 ;; esac; }
# The directory is there AND the node serves it: a node in its first copy (#534) already
# shows the suffix to the rootDN but refuses writes.
has_dir() { # n seconds
  local w=0
  while [ "$w" -lt "$2" ]; do
    serving_now "$1" && [ "$(admin_rc "$1")" = 0 ] && return 0
    sleep 1
    w=$((w + 1))
  done
  return 1
}
files_on_volumes() { docker exec "$(node "$1")" sh -c 'ls -A /etc/openldap/slapd.d /var/lib/openldap/data | grep -vc -e "^$" -e ":$" || true'; }

# Waiting = no directory, admin bind rejected, nothing on the volumes, WAITING logged.
expect_waiting() { # n label
  local l
  l="$(logs "$1")"
  if [ "$(admin_rc "$1")" = 49 ] && [ "$(files_on_volumes "$1")" = 0 ] && has "$l" "WAITING:" &&
    ! has "$l" "loading base DN"; then
    ok "$2: node $1 is waiting and created nothing"
  else
    bad "$2: node $1 is not waiting (admin rc $(admin_rc "$1"), files $(files_on_volumes "$1"))"
    printf '%s\n' "$l" | grep -a entrypoint | tail -8 >&2
  fi
}

modify() { docker exec -i "$(node "$1")" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null; }
add_device() { printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: device\n' "$2" "$base" | modify "$1"; }

dump() { # node -> one line per attribute incl. entryCSN, then contextCSN, sorted
  docker exec "$(node "$1")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" \
    -b "$base" '(objectClass=*)' '*' entryCSN 2>/dev/null |
    awk '/^dn:/{dn=$0; print dn; next} NF{print dn "|" $0}' | sort || true
  docker exec "$(node "$1")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" \
    -b "$base" -s base contextCSN 2>/dev/null | grep '^contextCSN' | sort || true
}
dns() { printf '%s\n' "$1" | grep '^dn:' | grep -v '|' || true; }

same_on_all() { # -> first node's dump in $same_dump
  local i
  same_dump="$(dump 1)"
  has "$same_dump" "contextCSN:" || return 1
  for i in 2 3; do [ "$(dump "$i")" = "$same_dump" ] || return 1; done
}
converged() { # label: equal DNs, attributes, entryCSN and contextCSN, again after RECHECK
  local w=0 t last=0 i
  while ! same_on_all; do
    if [ "$w" -ge 120 ]; then
      bad "$1: nodes never converged"
      for i in 1 2 3; do printf 'node %s: %s entries\n' "$i" "$(dns "$(dump "$i")" | grep -c . || true)" >&2; done
      node_states
      return 1
    fi
    sleep 2
    w=$((w + 2))
  done
  for t in $recheck; do
    sleep $((t - last))
    last=$t
    same_on_all || { bad "$1: nodes differ ${t}s after converging"; return 1; }
  done
  ok "$1: all 3 nodes equal (DNs, attributes, entryCSN, contextCSN), rechecked after ${recheck}s"
}

# A 3-node cluster with data written on every node. Leaves $before = node 2's dump.
cluster() { # [docker run args...]
  local i
  reset_keep_scheme
  for i in 1 2 3; do start "$i" "$@"; done
  for i in 1 2 3; do ready "$i"; done
  has_dir 1 120 || { bad "cluster: no directory"; logs 1 | tail >&2; exit 1; }
  peers_have_dir || { bad "cluster: peers never got the directory"; node_states; exit 1; }
  for i in 1 2 3; do add_device "$i" "seed$i"; done
  local w=0
  until same_on_all && [ "$(dns "$same_dump" | grep -c 'cn=seed')" = 3 ]; do
    [ "$w" -lt 90 ] || { bad "cluster: seed data never converged"; exit 1; }
    sleep 2
    w=$((w + 2))
  done
  before="$(dump 2)"
}
reset_keep_scheme() { local i; for i in 1 2 3; do remove_node "$i"; done; }

# All nodes down, node 1's volumes lost.
outage_lose_1() {
  docker stop -t 30 "$(node 1)" "$(node 2)" "$(node 3)" >/dev/null
  remove_node 1
}

unchanged() { # label: what the peers held before is still what everybody holds
  local i got
  for i in 1 2 3; do
    got="$(dump "$i")"
    if [ "$got" != "$before" ]; then
      bad "$1: node $i differs from the data before the outage"
      diff <(dns "$before") <(dns "$got") >&2 || true
      return 1
    fi
  done
  ok "$1: every node holds exactly the pre-outage entries and CSNs"
}

# Full outage, serverID 1's volumes lost, ordered start (what OrderedReady does).
outage_run() { # label [docker run args...]
  local label="$1"
  shift
  cluster "$@"
  outage_lose_1
  start 1 "$@"
  ready 1
  sleep 8
  expect_waiting 1 "$label"
  docker start "$(node 2)" >/dev/null
  ready 2
  sleep 5
  docker start "$(node 3)" >/dev/null
  ready 3
  has_dir 1 90 || bad "$label: node 1 never joined"
  converged "$label" || true
  unchanged "$label" || true
  if has "$(logs 1)" "loading base DN"; then bad "$label: node 1 created a directory"; else ok "$label: node 1 created no directory"; fi
}
cell_outage() { outage_run "full outage"; }

late() { # label seconds: a new cluster whose peers come that much later
  reset
  start 1
  ready 1
  sleep "$2"
  expect_waiting 1 "$1"
  start 2
  start 3
  ready 2
  ready 3
  has_dir 1 120 || bad "$1: node 1 never created the directory"
  peers_have_dir || { bad "$1: peers never got the directory"; node_states; }
  add_device 3 late-write
  converged "$1" || true
  if has "$(logs 1)" "loading base DN"; then ok "$1: node 1 created the directory once every peer was up"; else bad "$1: no creation"; fi
}
cell_late6() { late "peers 6 s late" 6; }
cell_late60() { late "peers 60 s late" 60; }
cell_latelong() { late "peers ${late_long} s late" "$late_long"; }

cell_wrongpw() {
  cluster
  outage_lose_1
  docker start "$(node 2)" "$(node 3)" >/dev/null
  ready 2
  ready 3
  before="$(dump 2)"
  # sessionlog=0: the #524 query would otherwise stop the start for its own reason
  start 1 -e LDAP_REPLICATION_PASSWORD=notTheAdminPassword -e LDAP_REPLICATION_SESSIONLOG=0
  ready 1
  sleep 15
  expect_waiting 1 "wrong replication password"
  check "condition met: a peer refused the wrong password" has "$(logs 2)$(logs 3)" "err=49"
  if [ "$(dump 2)" = "$before" ] && [ "$(dump 3)" = "$before" ]; then
    ok "wrong replication password: peers kept their data"
  else
    bad "wrong replication password: peers changed"
  fi
  remove_node 1
  start 1
  has_dir 1 90 || bad "wrong replication password: node 1 never joined with the right one"
  converged "wrong replication password, then the right one" || true
  unchanged "wrong replication password, then the right one" || true
}

cell_partial() {
  reset
  start 1
  start 2
  ready 1
  ready 2
  sleep 15
  expect_waiting 1 "one peer empty, one down"
  check "one peer empty, one down: node 2 stays empty (rc 32)" test "$(admin_rc 2)" = 32
}

# The peer list names node 2 twice: the third position is not proof of an empty third node.
cell_wronghost() {
  reset
  local list
  list="ldap://$(node 1):389,ldap://$(node 2):389,ldap://$(node 2):389"
  start 1 -e LDAP_REPLICATION_PEERS="$list"
  start 2 -e LDAP_REPLICATION_PEERS="$list"
  ready 1
  ready 2
  sleep 10
  expect_waiting 1 "wrong host in the peer list"
  local l
  l="$(logs 1)"
  if has "$l" "olcServerID is not 3"; then ok "wrong host in the peer list: named as the reason"; else bad "wrong host: reason not logged"; fi
}

# A separate replication bind DN over ldap://: the admin password may not be sent, but the
# replication identity still shows that a peer has data.
cell_sepid() {
  cluster
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: repl\nuserPassword: replicaPeersPw1\n' "$base" | modify 2
  sleep 5
  before="$(dump 2)"
  outage_lose_1
  docker start "$(node 2)" "$(node 3)" >/dev/null
  ready 2
  ready 3
  start 1 -e LDAP_REPLICATION_BIND_DN="uid=repl,$base" -e LDAP_REPLICATION_PASSWORD=replicaPeersPw1 -e LDAP_REPLICATION_SESSIONLOG=0
  ready 1
  sleep 10
  local l
  l="$(logs 1)"
  if has "$l" "peer already has the base DIT" && ! has "$l" "loading base DN"; then
    ok "separate replication identity: the data peer is found, no new directory"
  else
    bad "separate replication identity: node 1 did not join"
    printf '%s\n' "$l" | grep -a entrypoint | tail -8 >&2
  fi
  if [ "$(dump 2)" = "$before" ] && [ "$(dump 3)" = "$before" ]; then ok "separate replication identity: peers kept their data"; else bad "separate identity: peers changed"; fi
}

started_at() { docker inspect -f '{{.State.StartedAt}}' "$(node "$1")" 2>/dev/null; }
cell_kill9() {
  reset
  start 1
  ready 1
  sleep 8
  expect_waiting 1 "before kill -9"
  local started
  started="$(started_at 1)"
  docker kill -s KILL "$(node 1)" >/dev/null
  local n
  n="$(docker run --rm --entrypoint sh -v "$(node 1)-cfg:/c" -v "$(node 1)-data:/d" "$image" -c 'find /c /d -mindepth 1 | wc -l' | tr -d ' ')"
  check "kill -9 while waiting: config and data volumes are empty (${n} files)" test "$n" = 0
  docker start "$(node 1)" >/dev/null
  ready 1
  sleep 8
  check "condition met: the node was killed and started again" test "$(started_at 1)" != "$started"
  expect_waiting 1 "restarted after kill -9"
  local t0 t1
  t0=$(date +%s)
  docker stop -t 30 "$(node 1)" >/dev/null
  t1=$(date +%s)
  check "docker stop of a waiting node is immediate ($((t1 - t0))s)" test $((t1 - t0)) -lt 8
  docker start "$(node 1)" >/dev/null
  start 2
  start 3
  has_dir 1 120 || bad "kill -9: node 1 never created the directory after recovery"
  peers_have_dir || bad "kill -9: peers never got the directory"
  converged "kill -9 then recovery" || true
}

new_cluster() { # label ordered(0|1)
  reset
  local i
  for i in 1 2 3; do
    start "$i" -v "${seed}:/opt/ldifs:ro"
    [ "$2" = 0 ] || ready "$i"
  done
  for i in 1 2 3; do ready "$i"; done
  has_dir 1 120 || bad "$1: no directory"
  peers_have_dir || bad "$1: peers never got the directory"
  converged "$1" || true
  if has "$same_dump" "dn: ou=seeded,$base"; then ok "$1: seed applied on every node"; else bad "$1: seed missing"; fi
}
cell_new() { new_cluster "new cluster, simultaneous start, seeds" 0; }
cell_ordered() { new_cluster "new cluster, ordered start, seeds" 1; }

cell_override() {
  reset
  start 1
  ready 1
  sleep 8
  # a confirmation left from before a restart is dropped, not used
  docker exec "$(node 1)" touch "$override"
  docker kill -s KILL "$(node 1)" >/dev/null
  docker start "$(node 1)" >/dev/null
  ready 1
  sleep 8
  expect_waiting 1 "confirmation left over from before a restart"
  docker exec "$(node 1)" touch "$override"
  check "override: directory created with no peer" has_dir 1 60
  if docker exec "$(node 1)" test -e "$override"; then bad "override: file still there"; else ok "override: file removed on use"; fi
  if has "$(logs 1)" "not proven empty"; then ok "override: warned"; else bad "override: no warning"; fi
  docker restart -t 30 "$(node 1)" >/dev/null
  ready 1
  check "override: directory still there after a restart" test "$(admin_rc 1)" = 0
  if docker exec "$(node 1)" test -e "$override"; then bad "override: file back after restart"; else ok "override: gone after a restart"; fi

  # refused while a peer has data: confirmation and data arrive before the next look
  cluster
  outage_lose_1
  start 1 -v "$(node 1)-run:/var/lib/openldap/run"
  ready 1
  sleep 8
  expect_waiting 1 "override with a data peer"
  docker pause "$(node 1)" >/dev/null
  docker start "$(node 2)" >/dev/null
  ready 2
  docker run --rm -v "$(node 1)-run:/r" --entrypoint touch "$image" /r/confirm-new-cluster
  docker unpause "$(node 1)" >/dev/null
  # node 1 has joined; it opens only once node 3 answers too (#534)
  local w=0
  until [ "$(admin_rc 1)" = 0 ] || [ "$w" -ge 90 ]; do sleep 1; w=$((w + 1)); done
  [ "$(admin_rc 1)" = 0 ] || bad "override with a data peer: node 1 never joined"
  docker start "$(node 3)" >/dev/null
  ready 3
  has_dir 1 90 || bad "override with a data peer: node 1 never served"
  converged "override with a data peer" || true
  unchanged "override with a data peer" || true
  local l
  l="$(logs 1)"
  if has "$l" "confirmation is ignored: a peer has data" && ! has "$l" "loading base DN"; then
    ok "override with a data peer: ignored, joined as consumer"
  else
    bad "override with a data peer: not ignored"
    printf '%s\n' "$l" | grep -a entrypoint | tail -8 >&2
  fi
}

make_certs() {
  local san="DNS:localhost" i
  for i in 1 2 3; do san="${san},DNS:$(node "$i")"; done
  docker volume create "$certs" >/dev/null
  docker run --rm --user 0 -v "${certs}:/c" --entrypoint sh -e SAN="$san" "$image" -c '
    set -e; cd /c
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=bp528-ca -keyout ca.key -out ca.crt \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    openssl req -newkey rsa:2048 -nodes -subj /CN=bp528-node -keyout tls.key -out tls.csr
    printf "subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n" "$SAN" > ext
    openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out tls.crt
    chown 999:999 tls.key tls.crt ca.crt; chmod 600 tls.key' >/dev/null 2>&1
}
cell_tls() {
  reset
  make_certs
  scheme=ldaps
  port=636
  outage_run "TLS (ldaps peers, LDAP_REQUIRE_TLS)" -v "${certs}:/etc/openldap/tls:ro" -e LDAP_TLS_ENABLED=true \
    -e LDAP_TLS_CERT_FILE=/etc/openldap/tls/tls.crt -e LDAP_TLS_KEY_FILE=/etc/openldap/tls/tls.key \
    -e LDAP_TLS_CA_FILE=/etc/openldap/tls/ca.crt -e LDAP_REQUIRE_TLS=true
}

cell_writes() {
  local i k=0
  cluster
  outage_lose_1
  docker start "$(node 2)" "$(node 3)" >/dev/null
  ready 2
  ready 3
  : > "$tmp/written"
  # writes on the peers before, during and after serverID 1's join
  (
    while [ ! -f "$tmp/stop" ] && [ "$k" -lt 200 ]; do
      k=$((k + 1))
      for i in 2 3; do
        if add_device "$i" "w${i}-${k}" 2>/dev/null; then echo "dn: cn=w${i}-${k},$base" >> "$tmp/written"; fi
      done
      printf 'dn: cn=seed1,%s\nchangetype: modify\nreplace: description\ndescription: v%s\n' "$base" "$k" | modify 2 2>/dev/null || true
      sleep 0.3
    done
  ) &
  local writer=$!
  sleep 3
  local n0 n1
  n0="$(wc -l < "$tmp/written" | tr -d ' ')"
  start 1
  has_dir 1 90 || bad "writes while joining: node 1 never joined"
  n1="$(wc -l < "$tmp/written" | tr -d ' ')"
  check "condition met: writes landed before the join (${n0}) and during it ($((n1 - n0)))" test "$n0" -gt 0 -a "$n1" -gt "$n0"
  sleep 5
  touch "$tmp/stop"
  wait "$writer"
  rm -f "$tmp/stop"
  converged "writes on the peers while serverID 1 joins" || true
  local want got
  want="$( { dns "$before"; cat "$tmp/written"; } | sort)"
  got="$(dns "$same_dump" | sort)"
  if [ "$want" = "$got" ]; then
    ok "writes while joining: every node holds the old entries and all $(wc -l < "$tmp/written" | tr -d ' ') new ones"
  else
    bad "writes while joining: DN set differs from what was written"
    diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") | head >&2 || true
  fi
}

data_sum() { # n -> checksum of the database file on node n's data volume
  docker run --rm --entrypoint sh -v "$(node "$1")-data:/d" "$image" -c 'sha256sum /d/mdb/data.mdb 2>/dev/null || echo gone'
}
wipe_config() { # n: the configuration volume is lost, the data volume is kept
  docker rm -f "$(node "$1")" >/dev/null
  docker volume rm -f "$(node "$1")-cfg" >/dev/null
}
exit_of() { # n seconds -> exit code, or "running"
  local w=0
  while running "$1" && [ "$w" -lt "$2" ]; do sleep 1; w=$((w + 1)); done
  if running "$1"; then echo running; else docker inspect -f '{{.State.ExitCode}}' "$(node "$1")"; fi
}
solo() { start "$1" -e LDAP_REPLICATION_ENABLED=false "${@:2}"; }

# refuses <label> <node>: it exits, says why, and the database file is byte-identical.
refuses() {
  local rc l
  rc="$(exit_of "$2" 60)"
  l="$(logs "$2")"
  if [ "$rc" != running ] && [ "$rc" != 0 ] && has "$l" "already holds a database" && [ "$(data_sum "$2")" = "$sum" ]; then
    ok "$1: refused, database untouched"
  else
    bad "$1: not refused or database changed (exit $rc, now $(data_sum "$2"))"
    printf '%s\n' "$l" | grep -a entrypoint | tail -8 >&2
  fi
}

# A database whose configuration volume is lost must survive every mode.
cell_existing() {
  local sum i
  solo 1
  has_dir 1 90 || { bad "existing: no directory"; return; }
  add_device 1 precious
  docker stop -t 30 "$(node 1)" >/dev/null
  sum="$(data_sum 1)"
  wipe_config 1
  solo 1
  refuses "standalone, config volume lost" 1
  docker start "$(node 1)" >/dev/null
  refuses "standalone, second start" 1
  docker rm -f "$(node 1)" >/dev/null
  start 1
  refuses "serverID 1, peers unreachable" 1
  # (no session log look: serverID 2 and up would otherwise wait for the refusing node 1)
  start 2 -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
  start 3 -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
  ready 2
  ready 3
  start 1
  refuses "serverID 1, peers empty" 1

  # The documented recovery: a configuration made with a throwaway data volume, then the
  # kept data volume.
  docker rm -f "$(node 1)" >/dev/null
  docker run -d --name "$(node 1)" -v "$(node 1)-cfg:/etc/openldap/slapd.d" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" "$image" >/dev/null
  has_dir 1 90 || bad "recovery: throwaway start failed"
  docker rm -fv "$(node 1)" >/dev/null
  solo 1
  has_dir 1 90 || bad "recovery: node never came up"
  check "recovery: the kept entry is back" docker exec "$(node 1)" ldapsearch -x -H "$ldapi" -D "$admin" -w "$pw" -b "cn=precious,$base" -s base

  # serverID 2 takes the database over (unchanged), and a failing attempt keeps it.
  reset
  solo 2
  has_dir 2 90 || { bad "existing: no directory"; return; }
  add_device 2 precious
  docker stop -t 30 "$(node 2)" >/dev/null
  sum="$(data_sum 2)"
  wipe_config 2
  start 2 -e LDAP_UNIQUE_ATTRIBUTES=noSuchAttribute528
  i="$(exit_of 2 60)"
  if [ "$i" != running ] && [ "$i" != 0 ] && has "$(logs 2)" "discarding" && [ "$(data_sum 2)" = "$sum" ]; then
    ok "serverID 2, failing bootstrap: database untouched"
  else
    bad "serverID 2, failing bootstrap (exit $i): $(data_sum 2)"
  fi
  start 2 -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
  has_dir 2 90 || bad "serverID 2: did not take the database over"
  check "serverID 2 takes over its database" docker exec "$(node 2)" ldapsearch -x -H "$ldapi" -D "$admin" -w "$pw" -b "cn=precious,$base" -s base
}

many_seed() { # volume with $seeded entries with passwords (hashed on add: slow on purpose)
  docker volume create "${seed}-many" >/dev/null
  awk -v n="$seeded" -v b="$base" 'BEGIN {
    printf "dn: ou=many,%s\nobjectClass: organizationalUnit\nou: many\n\n", b
    for (i = 1; i <= n; i++) printf "dn: uid=u%d,ou=many,%s\nobjectClass: inetOrgPerson\nuid: u%d\ncn: u%d\nsn: u\nuserPassword: Seeded-password-%d\n\n", i, b, i, i, i
  }' | docker run --rm -i --user 0 -v "${seed}-many:/s" --entrypoint sh "$image" -c 'cat > /s/10-many.ldif; chmod 644 /s/10-many.ldif'
}
count_many() { # n
  docker exec "$(node "$1")" ldapsearch -x -LLL -H "$ldapi" -D "$admin" -w "$pw" -b "ou=many,$base" -s one -E pr=500/noprompt 1.1 2>/dev/null | grep -c '^dn:' || true
}
seeding() { # n: wait until the seed is being applied
  local w=0
  until has "$(logs "$1")" "applying seed file"; do
    [ "$w" -lt 90 ] || return 1
    sleep 1
    w=$((w + 1))
  done
}

# SIGKILL in the middle of the seed: the next start cleans up what it made and retries.
cell_interrupted() {
  local sum
  many_seed
  solo 1 -v "${seed}-many:/opt/ldifs:ro"
  seeding 1 || bad "interrupted: seeding never started"
  sleep 1
  docker kill -s KILL "$(node 1)" >/dev/null
  docker start "$(node 1)" >/dev/null
  if has_dir 1 300 && [ "$(count_many 1)" = "$seeded" ] && has "$(logs 1)" "was interrupted"; then
    ok "killed during the seed: retried, all $seeded entries"
  else
    bad "killed during the seed: no recovery ($(count_many 1) of $seeded)"
    logs 1 | grep -a entrypoint | tail -8 >&2
  fi
  # a database put there after the kill is not the bootstrap's own: never removed
  reset
  solo 2
  has_dir 2 90 || bad "interrupted: no donor"
  docker stop -t 30 "$(node 2)" >/dev/null
  solo 1 -v "${seed}-many:/opt/ldifs:ro"
  seeding 1 || bad "interrupted: seeding never started"
  docker kill -s KILL "$(node 1)" >/dev/null
  docker run --rm --user 0 -v "$(node 2)-data:/from:ro" -v "$(node 1)-data:/to" --entrypoint sh "$image" -c 'rm -rf /to/* && cp -a /from/. /to/'
  sum="$(data_sum 1)"
  docker start "$(node 1)" >/dev/null
  refuses "foreign database after an interrupted bootstrap" 1
}

# The chart's liveness probe (every 10 s, 3 failures) must not fail while a node that was
# waiting, and so already Ready, bootstraps and seeds.
live_until_started() { # n -> sets live_max (longest run of failed probes, seconds), live_secs
  # and live_probes (probes made while the seed was being applied)
  local t0 now fail_since=0
  t0=$(date +%s)
  live_max=0
  live_probes=0
  while ! has "$(logs "$1")" "starting slapd (pid 1)"; do
    now=$(date +%s)
    ! has "$(logs "$1")" "applying seed file" || live_probes=$((live_probes + 1))
    if docker exec "$(node "$1")" ldapwhoami -Y EXTERNAL -H "$ldapi" >/dev/null 2>&1; then
      fail_since=0
    else
      [ "$fail_since" -ne 0 ] || fail_since=$now
      [ $((now - fail_since)) -le "$live_max" ] || live_max=$((now - fail_since))
    fi
    running "$1" || break
    [ $((now - t0)) -lt 600 ] || break
    sleep 1
  done
  live_secs=$(($(date +%s) - t0))
}
cell_liveness() {
  many_seed
  local i
  start 1 -v "${seed}-many:/opt/ldifs:ro"
  ready 1
  sleep 5
  expect_waiting 1 "liveness"
  start 2
  start 3
  live_until_started 1
  check "condition met: probed ${live_probes} time(s) while the seed was applied" test "$live_probes" -ge 3
  check "waiting node answers the probe while it bootstraps (longest failure ${live_max}s of ${live_secs}s)" test "$live_max" -lt 20
  has_dir 1 120 || bad "liveness: no directory"
  check "liveness: all $seeded seeded entries" test "$(count_many 1)" = "$seeded"
  if docker exec "$(node 1)" sh -c 'ls /tmp/ldapium-wait.* >/dev/null 2>&1'; then bad "liveness: temporary slapd directory left"; else ok "liveness: temporary slapd gone"; fi
  i="$(docker exec "$(node 1)" sh -c 'cat /proc/[0-9]*/comm' | grep -c '^slapd$' || true)"
  check "liveness: one slapd process is left (${i})" test "$i" = 1
}

cell_unicode() {
  local base="dc=example,o=회사" admin i
  admin="cn=admin,${base}"
  for i in 1 2 3; do start "$i" -e LDAP_ROOT_DN="$base"; done
  for i in 1 2 3; do ready "$i"; done
  if has_dir 1 120 && has_dir 2 90 && has_dir 3 90; then
    ok "non-ASCII suffix: a new cluster gets its directory"
  else
    bad "non-ASCII suffix: no directory"
    logs 1 | grep -a entrypoint | tail -5 >&2
  fi
}

# serverID 1 is listed nowhere and position 1 holds another node with data.
cell_ownpos() {
  local list
  solo 2
  has_dir 2 90 || { bad "own position: no directory"; return; }
  list="ldap://$(node 2):389,ldap://$(node 3):389"
  start 3 -e LDAP_SERVER_ID=2 -e LDAP_REPLICATION_PEERS="$list"
  ready 3
  start 1 -e LDAP_REPLICATION_PEERS="$list"
  sleep 15
  local l
  l="$(logs 1)"
  if has "$l" "own position" && ! has "$l" "loading base DN"; then
    ok "own position holds another node's data: no new directory"
  else
    bad "own position holds another node's data: not detected"
    printf '%s\n' "$l" | grep -a entrypoint | tail -5 >&2
  fi
}

refused_rc() { # expected label cmd...
  local want="$1" label="$2" rc=0
  shift 2
  "$@" >/dev/null 2>&1 || rc=$?
  check "$label (rc $rc)" test "$rc" = "$want"
}

# The temporary slapd: restricted like the real one, anonymous and cn=config writes
# refused, only a real `touch` confirms, and password files do not survive a kill.
cell_hardening() {
  local n a cfg
  start 1
  ready 1
  sleep 5
  n="$(node 1)"
  refused_rc 53 "waiting: anonymous search is refused, not 'no such object'" \
    docker exec "$n" ldapsearch -x -H ldap://localhost -b "$base" -s base
  check "waiting: anonymous whoami still answers (health checks)" docker exec "$n" ldapwhoami -x -H ldap://localhost
  cfg="$(docker exec "$n" ldapsearch -x -LLL -H ldap://localhost -D cn=admin,cn=config -w "$pw" -b cn=config -s base)"
  for a in olcIdleTimeout olcWriteTimeout olcConnMaxPending olcConnMaxPendingAuth olcSockbufMaxIncoming olcSockbufMaxIncomingAuth olcMaxFilterDepth; do
    if has "$cfg" "$a: "; then ok "waiting: $a is set"; else bad "waiting: $a is not set"; fi
  done
  refused_rc 53 "waiting: cn=config is read-only over the network" \
    docker exec "$n" sh -c "printf 'dn: cn=config\nchangetype: modify\nreplace: olcLogFile\nolcLogFile: $override\n' | ldapmodify -x -H ldap://localhost -D cn=admin,cn=config -w $pw"
  local kind before_count after_count
  for kind in non-empty symlinked root-owned; do
    before_count="$(logs 1 | grep -c "ignoring $override" || true)"
    case "$kind" in
      non-empty) docker exec "$n" sh -c "echo x > $override" ;;
      symlinked) docker exec "$n" ln -s /dev/null "$override" ;;
      root-owned) docker exec -u 0 "$n" touch "$override" ;;
    esac
    sleep 6
    after_count="$(logs 1 | grep -c "ignoring $override" || true)"
    check "waiting: a $kind confirmation file is seen and ignored" test "$after_count" -gt "$before_count"
  done
  expect_waiting 1 "non-empty, symlinked and root-owned confirmation files"
}

# A SIGKILL skips every trap: the next start must still remove the password files.
cell_tmpfiles() {
  local n count
  start 1
  ready 1
  sleep 5
  n="$(node 1)"
  count="$(docker exec "$n" find /tmp -name peer-admin-pw | wc -l | tr -d ' ')"
  check "condition met: a password file exists before the kill (${count})" test "$count" = 1
  local started
  started="$(started_at 1)"
  docker kill -s KILL "$n" >/dev/null
  docker start "$n" >/dev/null
  ready 1
  sleep 5
  check "condition met: the node was killed and started again" test "$(started_at 1)" != "$started"
  count="$(docker exec "$n" find /tmp -name peer-admin-pw | wc -l | tr -d ' ')"
  check "kill -9: only the running start's password files are in /tmp (${count})" test "$count" = 1
}

cell_backoff() {
  # a wrong password for a separate replication account must not be retried every round
  local i binds
  solo 2
  has_dir 2 90 || { bad "backoff: no directory"; return; }
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: repl\nuserPassword: replicaPeersPw1\n' "$base" | modify 2
  i="ldap://$(node 1):389,ldap://$(node 2):389"
  start 1 -e LDAP_REPLICATION_PEERS="$i" -e LDAP_ADMIN_PASSWORD=otherAdminPw1 -e LDAP_REPLICATION_BIND_DN="uid=repl,$base" \
    -e LDAP_REPLICATION_PASSWORD=wrongReplPw1 -e LDAP_REPLICATION_SESSIONLOG=0
  ready 1
  sleep 40
  binds="$(logs 2 | grep -c "BIND dn=\"uid=repl,$base\" method" || true)"
  check "rejected replication password: ${binds} bind(s) in 40s" test "$binds" -ge 1 -a "$binds" -le 2
}

# A back-off is only for the idle wait: a decision to create asks every peer again. The
# replication password is wrong on the peer, then corrected, then the operator confirms.
cell_confirmbackoff() {
  local list l
  solo 2
  has_dir 2 90 || { bad "confirm in back-off: no directory"; return; }
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: repl\nuserPassword: notYetThePassword1\n' "$base" | modify 2
  list="ldap://$(node 1):389,ldap://$(node 2):389"
  start 1 -e LDAP_REPLICATION_PEERS="$list" -e LDAP_ADMIN_PASSWORD=otherAdminPw1 -e LDAP_REPLICATION_BIND_DN="uid=repl,$base" \
    -e LDAP_REPLICATION_PASSWORD=replicaPeersPw1 -e LDAP_REPLICATION_SESSIONLOG=0
  ready 1
  sleep 8
  check "confirm in back-off: node 1 waits" has "$(logs 1)" "WAITING:"
  check "condition met: the peer rejected the password, so node 1 is backing off" has "$(logs 2)" "err=49"
  printf 'dn: uid=repl,%s\nchangetype: modify\nreplace: userPassword\nuserPassword: replicaPeersPw1\n' "$base" | modify 2
  docker exec "$(node 1)" touch "$override"
  sleep 10
  l="$(logs 1)"
  if has "$l" "peer already has the base DIT" && ! has "$l" "loading base DN"; then
    ok "confirm in back-off: the peer is asked again, node 1 joins"
  else
    bad "confirm in back-off: node 1 did not join"
    printf '%s\n' "$l" | grep -a entrypoint | tail -5 >&2
  fi
}

in_volumes() { # n shell-command: run it on node n's volumes, mounted at /c and /d
  docker run --rm --user 0 -v "$(node "$1")-cfg:/c" -v "$(node "$1")-data:/d" --entrypoint sh "$image" -c "$2"
}

# Files that are not a database are not the bootstrap's to remove, also when it fails.
cell_foreign() {
  local d rc
  for d in mdb accesslog; do
    reset
    in_volumes 1 "mkdir /d/$d && echo keep > /d/$d/data.mdb.bak && chown -R ldap:ldap /d"
    solo 1 -e LDAP_ACCESSLOG_ENABLED=true -e LDAP_UNIQUE_ATTRIBUTES=noSuchAttribute528
    rc="$(exit_of 1 60)"
    check "foreign file in $d/ survives a failed bootstrap" test "$(in_volumes 1 "cat /d/$d/data.mdb.bak 2>/dev/null || echo gone")" = keep
    if [ "$rc" != running ] && [ "$rc" != 0 ] && has "$(logs 1)" "refusing to use it" && has "$(logs 1)" "data.mdb.bak"; then
      ok "foreign file in $d/: refused, the file is named"
    else
      bad "foreign file in $d/: not refused (exit $rc)"
      logs 1 | grep -a entrypoint | tail -5 >&2
    fi
  done
  # killed between the directory token and the configuration token: only our token is there
  reset
  in_volumes 1 'mkdir /d/mdb && echo t0 > /d/mdb/.bootstrapping && chown -R ldap:ldap /d'
  solo 1
  check "a directory holding only a leftover token is used" has_dir 1 90
}

# A crash between writing the marker and removing the tokens: if the marker is lost later,
# the tokens must not let the database be removed.
cell_staletoken() {
  local sum rc
  solo 1 -e LDAP_ACCESSLOG_ENABLED=true
  has_dir 1 90 || { bad "stale token: no directory"; return; }
  add_device 1 precious
  docker stop -t 30 "$(node 1)" >/dev/null
  # shellcheck disable=SC2016 # expanded by the shell in the container
  in_volumes 1 'for f in /c/.bootstrapping /d/mdb/.bootstrapping /d/accesslog/.bootstrapping; do echo t1 > $f && chown ldap:ldap $f; done'
  check "condition met: the three leftover tokens are there" test "$(in_volumes 1 'find /c /d -name .bootstrapping | wc -l' | tr -d ' ')" = 3
  docker start "$(node 1)" >/dev/null
  has_dir 1 90 || bad "stale token: node did not come back"
  docker stop -t 30 "$(node 1)" >/dev/null
  check "stale token: removed at a start with the marker" test "$(in_volumes 1 'find /c /d -name .bootstrapping | wc -l' | tr -d ' ')" = 0
  sum="$(data_sum 1)"
  in_volumes 1 'rm /c/.bootstrapped'
  docker start "$(node 1)" >/dev/null
  rc="$(exit_of 1 60)"
  check "stale token, marker lost: database untouched (exit $rc)" test "$(data_sum 1)" = "$sum"
}

docker network create "$net" >/dev/null
docker volume create "$seed" >/dev/null
printf 'dn: ou=seeded,%s\nobjectClass: organizationalUnit\nou: seeded\n' "$base" |
  docker run --rm -i --user 0 -v "${seed}:/s" --entrypoint sh "$image" -c 'cat > /s/10-seed.ldif; chmod 644 /s/10-seed.ldif'

# Every cell has its own containers and temporary files, so they run side by side.
run_cell() {
  local t0
  t0=$(date +%s)
  # shellcheck disable=SC2030,SC2031
  prefix="${prefix}-$1"
  tmp="${tmp}/$1"
  mkdir -p "$tmp"
  trap reset EXIT
  reset
  "cell_$1"
  printf 'cell %s took %ss\n' "$1" $(($(date +%s) - t0))
  exit "$fail"
}
cells="${CELLS:-$all_cells}"
pids=()
for cell in $cells; do
  while [ "$(jobs -rp | wc -l)" -ge "$jobs_max" ]; do sleep 2; done
  echo "== start cell $cell"
  (run_cell "$cell") > "$tmp/$cell.log" 2>&1 &
  pids+=("$!")
done
i=0
for cell in $cells; do
  wait "${pids[$i]}" || fail=1
  i=$((i + 1))
  echo "== cell $cell"
  cat "$tmp/$cell.log"
done

if [ "$fail" -eq 0 ]; then
  echo "bootstrap peer checks passed"
  exit 0
fi
echo "bootstrap peer checks FAILED" >&2
exit 1
