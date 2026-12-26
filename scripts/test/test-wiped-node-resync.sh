#!/usr/bin/env bash
# Live regression test for issue #206: wiping the data/config volumes of the
# serverID-1 node of a two-node multi-provider cluster must not make peers
# delete entries that were written after the initial sync. After the wiped
# node restarts, every entry that existed before the wipe must be present on
# BOTH nodes. It then makes node 2's connection to node 1 half open and requires node 2
# to notice and receive a new entry (#526).
#
# Usage: scripts/test/test-wiped-node-resync.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. WIPED_NODE_TIMEOUT
#   (seconds, default 120) bounds each convergence wait. Resources are named
#   ldapium-hv206-* ($$-suffixed) and only those are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
timeout_s="${WIPED_NODE_TIMEOUT:-120}"
pw="wipedNodeTestPw1"
suffix="$$"
net="ldapium-hv206-net-${suffix}"
n1="ldapium-hv206-n1-${suffix}"
n2="ldapium-hv206-n2-${suffix}"
vols=("${n1}-cfg" "${n1}-data" "${n2}-cfg" "${n2}-data")
base="dc=example,dc=org"
admin="cn=admin,${base}"

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  local x
  docker rm -f "$n1" "$n2" >/dev/null 2>&1 || true
  for x in "${vols[@]}"; do docker volume rm -f "$x" >/dev/null 2>&1 || true; done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start_node() { # name sid
  docker run -d --name "$1" --network "$net" --hostname "$1" \
    -v "$1-cfg:/etc/openldap/slapd.d" -v "$1-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" \
    -e LDAP_REPLICATION_ENABLED=true -e LDAP_SERVER_ID="$2" \
    -e LDAP_REPLICATION_PEERS="ldap://${n1}:389,ldap://${n2}:389" \
    "$image" >/dev/null
}

wait_ready() {
  local w=0
  while [ "$w" -lt "$timeout_s" ]; do
    docker exec "$1" ldapwhoami -x -H ldap://localhost >/dev/null 2>&1 && return 0
    sleep 1
    w=$((w + 1))
  done
  return 1
}

uids() { # node -> sorted uid list (empty on error)
  docker exec "$1" ldapsearch -x -LLL -H ldap://localhost -D "$admin" -w "$pw" \
    -b "$base" '(objectClass=inetOrgPerson)' uid 2>/dev/null | sed -n 's/^uid: //p' | sort | tr '\n' ' ' || true
}

wait_uids_base() { # node -> 0 once the admin can read the suffix
  local w=0
  while [ "$w" -lt "$timeout_s" ]; do
    docker exec "$1" ldapsearch -x -H ldap://localhost -D "$admin" -w "$pw" -b "$base" -s base 1.1 >/dev/null 2>&1 && return 0
    sleep 1
    w=$((w + 1))
  done
  return 1
}

# A new node shows its entries while it is still closed to writes (#534): wait until the
# normal slapd runs.
wait_serving() { # node
  local w=0
  while [ "$w" -lt "$timeout_s" ]; do
    case "$(docker logs "$1" 2>&1)" in *"starting slapd (pid 1)"*) wait_uids_base "$1" && return 0 ;; esac
    sleep 1
    w=$((w + 1))
  done
  return 1
}

add_user() { # node uid
  docker exec -i "$1" ldapadd -x -H ldap://localhost -D "$admin" -w "$pw" >/dev/null <<LDIF
dn: uid=$2,${base}
objectClass: inetOrgPerson
uid: $2
cn: $2
sn: $2
LDIF
}

wait_uids() { # node "expected list" -> 0 when equal
  local w=0 got
  while [ "$w" -lt "$timeout_s" ]; do
    got="$(uids "$1")"
    [ "$got" = "$2" ] && return 0
    sleep 2
    w=$((w + 2))
  done
  return 1
}

docker network create "$net" >/dev/null
for v in "${vols[@]}"; do docker volume create "$v" >/dev/null; done

# Node 1 creates the base DIT only once node 2 has answered that it is empty (#528).
start_node "$n1" 1
wait_ready "$n1" || { bad "node1 never became ready"; exit 1; }
start_node "$n2" 2
wait_ready "$n2" || { bad "node2 never became ready"; exit 1; }
wait_uids_base "$n1" || { bad "node1 never created the directory"; exit 1; }
add_user "$n1" alice
want="alice bob eve "
wait_uids "$n2" "alice " || bad "initial sync: alice did not reach node2"
wait_serving "$n2" || { bad "node2 never served"; exit 1; }
add_user "$n1" bob
add_user "$n2" eve
wait_uids "$n1" "$want" || bad "pre-wipe: bob/eve did not reach node1"
wait_uids "$n2" "$want" || bad "pre-wipe: node2 missing entries"
[ "$fail" -eq 0 ] || exit 1
ok "pre-wipe: both nodes hold: ${want}"

# Wipe node 1 (the serverID-1 node): remove container and both volumes.
docker rm -f "$n1" >/dev/null
docker volume rm -f "${n1}-cfg" "${n1}-data" >/dev/null
docker volume create "${n1}-cfg" >/dev/null
docker volume create "${n1}-data" >/dev/null
start_node "$n1" 1
wait_ready "$n1" || { bad "wiped node1 never became ready"; docker logs --tail 30 "$n1" >&2; exit 1; }

# Give replication time to converge (or to destroy data), then assert.
for n in "$n1" "$n2"; do
  if wait_uids "$n" "$want"; then
    ok "post-wipe: ${n} holds every pre-wipe entry"
  else
    bad "post-wipe: ${n} has '$(uids "$n")', expected '${want}'"
  fi
done
sleep 15 # let any late peer-driven deletion surface, then re-check
for n in "$n1" "$n2"; do
  [ "$(uids "$n")" = "$want" ] || bad "post-wipe (settled): ${n} has '$(uids "$n")', expected '${want}'"
done

# Second boot of an already-bootstrapped replicated node (offline replication
# reconcile runs again against an existing config) must still come up intact.
docker restart "$n2" >/dev/null
if wait_ready "$n2" && wait_uids "$n2" "$want"; then
  ok "restart: ${n2} came back with every entry"
else
  bad "restart: ${n2} did not come back intact"
fi

# Issue #526: node 2's consumer connection dies without a word. Node 1 loses its network
# before it stops, so neither FIN nor RST reaches node 2, which only reads.
n1_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$n1")"
IFS=. read -r o1 o2 o3 o4 <<<"$n1_ip"
n1_hex="$(printf '%02X%02X%02X%02X:0185' "$o4" "$o3" "$o2" "$o1")" # as /proc/net/tcp prints it
to_n1() { # established connections of node 2 to node 1's LDAP port
  docker exec "$n2" cat /proc/net/tcp | awk -v a="$n1_hex" '$3 == a && $4 == "01" { c++ } END { print c + 0 }'
}
[ "$(to_n1)" = 1 ] || bad "half open: setup: node 2 does not follow node 1 over one connection"
docker network disconnect "$net" "$n1"
docker stop -t 30 "$n1" >/dev/null
if [ "$(to_n1)" = 1 ]; then ok "half open: node 1 is gone and node 2 still holds the connection"; else bad "condition not met: node 2 learnt that node 1 left"; fi
docker network connect "$net" "$n1"
docker start "$n1" >/dev/null
wait_uids_base "$n1" || { bad "half open: node1 never came back"; exit 1; }
add_user "$n1" frank
if timeout_s=60 wait_uids "$n2" "alice bob eve frank "; then
  ok "half open: node 2 noticed the dead connection and received the new entry (#526)"
else
  bad "half open: node 2 did not receive the new entry within 60s: '$(uids "$n2")' (#526)"
fi

if [ "$fail" -eq 0 ]; then
  echo "wiped-node resync test passed"
  exit 0
fi
echo "wiped-node resync test FAILED" >&2
docker logs --tail 40 "$n1" >&2 2>&1 || true
exit 1
