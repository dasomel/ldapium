#!/usr/bin/env bash
# The cell_* functions are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Regression test for issue #545 (docs/changes/issue-545): a provider that is itself
# catching up holds entries its contextCSN does not cover, and must not tell a consumer it
# is up to date without sending them.
#
# Usage: scripts/test/test-catch-up-claim.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. CELLS selects cells (default: provider
#   live). PREFIX (default ldapium-cu545) names the resources; only "$PREFIX-*-$$" resources
#   are removed on exit.
#
# provider: one slapd with a database loaded offline; sync requests with chosen cookies,
#   without and with a session log.
# live: three nodes; node 3 holds entries it has not finished catching up on and node 2,
#   cut from their author (node 1), refreshes from node 3; node 3 then finishes. Neither
#   cell is a race: both fail on an image without the patch.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="catchUpClaimPw1"
prefix="${PREFIX:-ldapium-cu545}"
net="${prefix}-net-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
provider="${prefix}-provider-$$"
entries=50
fail=0

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

cleanup() {
  local i
  docker rm -fv "$provider" >/dev/null 2>&1 || true
  for i in 1 2 3; do
    docker rm -fv "$(node "$i")" >/dev/null 2>&1 || true
    docker volume rm -f "$(node "$i")-cfg" "$(node "$i")-data" >/dev/null 2>&1 || true
  done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --- provider ---------------------------------------------------------------------------

# Runs inside the image. $1 = sessionlog size (0: none). The database: contextCSN of
# serverID 1 up to 00:01:00, of 2 up to 00:03:00, of 3 (the provider) up to 00:02:00.
# e1..e9 of serverID 1 (00:02:10..18) and u9 of serverID 9, which no contextCSN names, are
# held but not covered, as while catching up. Two writes (w1, w2) follow on the provider.
# Prints "<case> <present|delete> <names sent>" per cookie.
# shellcheck disable=SC2016 # expanded by the shell in the container
provider_script='
set -eu
sl=$1
d=/tmp/sl$sl
mkdir -p "$d/db"
cd "$d"
url=ldap://127.0.0.1:$((3890 + (sl > 0)))
{
  for s in core cosine; do echo "include /etc/openldap/schema/$s.schema"; done
  printf "%s\n" "modulepath /usr/lib/openldap" "moduleload back_mdb.so" "moduleload syncprov.so" \
    "serverID 3" "pidfile $d/pid" "database mdb" "suffix dc=x" "rootdn cn=admin,dc=x" "rootpw p" \
    "directory $d/db" "index entryCSN,entryUUID,objectClass eq" "overlay syncprov"
  [ "$sl" = 0 ] || echo "syncprov-sessionlog $sl"
} > slapd.conf
awk "
function csn(t, s) { return \"20260101\" t \".000000Z#000000#00\" s \"#000000\" }
function entry(dn, body, t, s) {
  printf \"dn: %s\n%s\nentryUUID: 00000000-0000-1000-8000-%012d\nentryCSN: %s\n\n\", dn, body, ++n, csn(t, s)
}
function person(cn, t, s) {
  entry(\"cn=\" cn \",dc=x\", \"objectClass: person\nstructuralObjectClass: person\ncn: \" cn \"\nsn: x\", t, s)
}
BEGIN {
  entry(\"dc=x\", \"objectClass: domain\nstructuralObjectClass: domain\ndc: x\ncontextCSN: \" csn(\"000100\", 1) \
    \"\ncontextCSN: \" csn(\"000300\", 2) \"\ncontextCSN: \" csn(\"000200\", 3), \"000010\", 1)
  person(\"o1\", \"000050\", 1)
  person(\"n1\", \"000130\", 2)
  person(\"m2\", \"000300\", 2)
  person(\"m3\", \"000200\", 3)
  for (i = 1; i <= 9; i++) person(\"e\" i, \"00021\" (i - 1), 1)
  person(\"u9\", \"000040\", 9)
}" > db.ldif
slapadd -q -f slapd.conf -l db.ldif
/usr/lib/slapd -f slapd.conf -h "$url" -d sync > slapd.log 2>&1 &
slapd=$!
i=0
until ldapsearch -x -H "$url" -s base -b dc=x 1.1 >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 100 ] || { tail -20 slapd.log >&2; exit 1; }
  sleep 0.1
done

c() { printf "20260101%s.000000Z#000000#00%s#000000" "$1" "$2"; }
# ask <case> <csn of serverID 1> <of 2> <of 3>
ask() {
  stdbuf -oL ldapsearch -x -o ldif-wrap=no -H "$url" -D cn=admin,dc=x -w p -b dc=x \
    -E "sync=rp/rid=001,sid=002,csn=$2;$3;$4" 1.1 > "$1.out" 2>&1 &
  search=$!
  i=0
  until grep -q "refresh done" "$1.out"; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || { echo "$1: the refresh did not finish" >&2; cat "$1.out" >&2; exit 1; }
    sleep 0.1
  done
  kill "$search"
  wait "$search" 2>/dev/null || true
  mode=$(sed -n "s/^# SyncInfo Received: refresh \(present\|delete\)$/\1/p" "$1.out")
  names=$(sed -n "s/^dn: cn=\([^,]*\),dc=x$/\1/p" "$1.out" | LC_ALL=C sort | tr "\n" " ")
  echo "$1 $mode ${names% }"
}
ctx() { ldapsearch -x -LLL -o ldif-wrap=no -H "$url" -D cn=admin,dc=x -w p -s base -b dc=x contextCSN |
  sed -n "s/^contextCSN: \(.*#003#.*\)$/\1/p"; }
add() { printf "dn: cn=%s,dc=x\nobjectClass: person\ncn: %s\nsn: x\n" "$1" "$1" |
  ldapadd -x -H "$url" -D cn=admin,dc=x -w p >/dev/null; }

[ "$sl" != 0 ] || ask current "$(c 000100 1)" "$(c 000300 2)" "$(c 000200 3)"
add w1
w1=$(ctx)
add w2
w2=$(ctx)
ask all-but-w2 "$(c 000100 1)" "$(c 000300 2)" "$w1"
ask behind-sid2 "$(c 000100 1)" "$(c 000250 2)" "$w1"
ask covers-e1-e5 "$(c 000214 1)" "$(c 000300 2)" "$w1"
ask nothing-new "$(c 000100 1)" "$(c 000300 2)" "$w2"
kill "$slapd"
wait "$slapd" 2>/dev/null || true
'

cell_provider() {
  local sl kind mode m got want line name current e="e1 e2 e3 e4 e5 e6 e7 e8 e9"
  docker run -d --name "$provider" --entrypoint sleep "$image" 600 >/dev/null
  for sl in 0 100; do
    # A log provider answers from its log (refresh delete), the other in a present phase.
    if [ "$sl" = 0 ]; then kind="no session log" mode=present; else kind="session log" mode=delete; fi
    current=""
    [ "$sl" != 0 ] || current="current $e u9
"
    if ! got="$(docker exec "$provider" sh -c "$provider_script" _ "$sl")"; then
      bad "provider, ${kind}: the probe failed"
      continue
    fi
    while read -r name want; do
      m=$mode
      # this cookie is older than the log: a present phase with or without one
      [ "$name" != behind-sid2 ] || m=present
      line="$(printf '%s\n' "$got" | grep "^${name} " || true)"
      if [ "$line" = "${name} ${m} ${want}" ]; then
        ok "provider, ${kind}: ${name}: sent exactly ${want}"
      else
        bad "provider, ${kind}: ${name}: want '${m} ${want}', got '${line#"${name}" }'"
      fi
    # "current", the provider's own contextCSN, is asked before the writes: a log is empty then
    done <<EOF
${current}all-but-w2 $e u9 w2
behind-sid2 $e m2 u9 w2
covers-e1-e5 e6 e7 e8 e9 u9 w2
nothing-new $e u9
EOF
  done
}

# --- live -------------------------------------------------------------------------------

start() { # n [docker run args...]
  local n="$1"
  shift
  docker rm -f "$(node "$n")" >/dev/null 2>&1 || true
  docker run -d --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" \
    -v "$(node "$n")-cfg:/etc/openldap/slapd.d" -v "$(node "$n")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$n" \
    -e LDAP_REPLICATION_PEERS="ldap://$(node 1):389,ldap://$(node 2):389,ldap://$(node 3):389" \
    "$@" "$image" >/dev/null
}
# The link between nodes 1 and 2 is down while each resolves the other to an unreachable
# address (TEST-NET-1); starting them again without it brings it back.
cut() { start "$1" --add-host "$(node "$2"):192.0.2.1"; }
search() { # n args...
  local n="$1"
  shift
  docker exec "$(node "$n")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
serving() { # n
  local w=0
  while [ "$w" -lt 180 ]; do
    [ "$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null)" = slapd ] &&
      search "$1" -b "$base" -s base 1.1 >/dev/null 2>&1 && return 0
    sleep 1
    w=$((w + 1))
  done
  bad "node $1 is not serving"
  docker logs "$(node "$1")" 2>&1 | grep -a entrypoint | tail -8 >&2
  return 1
}
count() { { search "$1" -b "$base" "$2" 1.1 2>/dev/null || true; } | grep -c '^dn:' || true; } # n filter
wait_count() { # n filter want seconds
  local w=0
  until [ "$(count "$1" "$2")" = "$3" ]; do
    [ "$w" -lt "$4" ] || return 1
    sleep 2
    w=$((w + 2))
  done
}
contextcsn() { search "$1" -b "$base" -s base contextCSN | grep '^contextCSN' | LC_ALL=C sort; }
dns() { search "$1" -b "$base" 1.1 | grep '^dn:' | LC_ALL=C sort; }
add() { printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: device\n\n' "$2" "$base" |
  docker exec -i "$(node "$1")" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null; }
# offline <n> <command>: the stopped node's volumes, without a server
offline() {
  docker run --rm -i --network none --entrypoint sh -v "$(node "$1")-cfg:/etc/openldap/slapd.d" \
    -v "$(node "$1")-data:/var/lib/openldap/data" "$image" -c "$2"
}

# node 2 has sent node 3 a sync request since the given time
asked() {
  local log
  log="$(docker logs --since "$1" "$(node 3)" 2>&1)"
  [[ "$log" == *"got a persistent search with a cookie=rid="*",sid=002"* ]]
}
cell_live() {
  local i k want held ctx got w since
  docker network create "$net" >/dev/null
  for i in 1 2 3; do start "$i"; done
  for i in 1 2 3; do serving "$i"; done
  for i in 1 2 3; do add "$i" "seed$i"; done
  for i in 1 2 3; do
    wait_count "$i" '(cn=seed*)' 3 90 || { bad "node $i: the seed entries did not arrive"; return; }
  done

  # Node 1 takes writes alone, then node 3 gets them as an interrupted catch-up leaves them:
  # the entries are there, its contextCSN does not cover them. (slapadd without -w.)
  docker stop -t 30 "$(node 2)" "$(node 3)" >/dev/null
  for ((k = 1; k <= entries; k++)); do
    printf 'dn: cn=a%03d,%s\nchangetype: add\nobjectClass: device\n\n' "$k" "$base"
  done | docker exec -i "$(node 1)" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null
  # everything acknowledged so far; "late" follows
  want="$({ dns 1; printf 'dn: cn=late,%s\n' "$base"; } | LC_ALL=C sort)"
  docker stop -t 30 "$(node 1)" >/dev/null
  offline 1 "slapcat -b $base -a '(cn=a0*)' -o ldif-wrap=no" | offline 3 "slapadd -q -b $base"
  got="$(offline 3 "slapcat -b $base -a '(cn=a0*)' -o ldif-wrap=no" | grep -c '^dn:' || true)"
  ctx="$(offline 3 "slapcat -b $base -s $base -o ldif-wrap=no" | grep -c '^contextCSN: .*#001#' || true)"
  held="$(offline 3 "slapcat -b $base -o ldif-wrap=no" |
    awk '/^contextCSN: .*#001#/ { c = $2 } /^dn: cn=a001,/ { a = 1 } a && /^entryCSN:/ { e = $2; a = 0 } END { print (e > c) ? "uncovered" : "covered" }')"
  if [ "$got" = "$entries" ] && [ "$ctx" = 1 ] && [ "$held" = uncovered ]; then
    ok "condition met: node 3 holds ${entries} entries of node 1 that its contextCSN does not cover"
  else
    bad "condition not met: node 3 holds $got entries ($held)"
    return
  fi

  # A later write on node 2 while it is alone, so that node 2's state is past those entries.
  cut 2 1
  serving 2
  add 2 late
  [ "$(count 2 '(cn=a0*)')" = 0 ] || { bad "condition not met: node 2 already holds the entries"; return; }
  # Docker's log keeps the earlier run of node 3, in which node 2 asked it too: count only
  # what follows the stop (the daemon's time, not this host's).
  since="$(docker inspect -f '{{.State.FinishedAt}}' "$(node 3)")"
  if asked "$since"; then bad "condition proves nothing: it holds before node 3 starts"; return; fi
  docker start "$(node 3)" >/dev/null
  serving 3
  # Nothing is written on node 3: a state there that is newer than node 2's would by itself
  # make node 3 search from further back.
  w=0
  until asked "$since"; do
    [ "$w" -lt 180 ] || { bad "condition not met: node 2 never asked node 3"; return; }
    sleep 2
    w=$((w + 2))
  done
  ok "condition met: node 2 refreshed from node 3 while node 1 was down"
  if wait_count 2 '(cn=a0*)' "$entries" 90; then
    ok "node 2 got all ${entries} entries through node 3"
  else
    bad "node 2 has $(count 2 '(cn=a0*)') of ${entries} acknowledged entries, although node 3 holds them"
  fi


  # Node 3 finishes catching up from node 1 and passes the new contextCSN on to node 2,
  # which is still cut from node 1.
  cut 1 2
  serving 1
  w=0
  until [ "$(contextcsn 3 | grep '#001#')" = "$(contextcsn 1 | grep '#001#')" ] &&
    [ "$(contextcsn 2 | grep '#001#')" = "$(contextcsn 1 | grep '#001#')" ]; do
    [ "$w" -lt 180 ] || { bad "condition not met: node 1's contextCSN never reached node 2"; return; }
    sleep 3
    w=$((w + 3))
  done
  ok "condition met: node 2, still cut from node 1, has node 1's contextCSN through node 3"

  # the link is back
  for i in 1 2; do docker stop -t 30 "$(node "$i")" >/dev/null; start "$i"; done
  for i in 1 2; do serving "$i"; done
  w=0
  until [ "$(contextcsn 1)" = "$(contextcsn 2)" ] && [ "$(contextcsn 1)" = "$(contextcsn 3)" ]; do
    [ "$w" -lt 180 ] || { bad "contextCSN never became equal"; return; }
    sleep 3
    w=$((w + 3))
  done
  sleep 15
  # everything that was acknowledged, on every node
  for i in 1 2 3; do
    got="$(dns "$i")"
    if [ "$got" = "$want" ]; then
      ok "node $i holds every acknowledged entry, contextCSN equal on all nodes"
    else
      bad "node $i: $(printf '%s\n' "$got" | grep -c .) entries instead of $(printf '%s\n' "$want" | grep -c .), contextCSN equal on all nodes"
    fi
  done
}

for c in ${CELLS:-provider live}; do
  printf '== cell %s\n' "$c"
  "cell_$c"
done
exit "$fail"
