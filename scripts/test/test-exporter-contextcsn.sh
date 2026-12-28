#!/usr/bin/env bash
# #519, live: on a new two-node cluster, before any write, the exporter of serverID 1 has both
# replication metrics, although the suffix does not match (contextCSN=*) there yet.
#
# Usage: scripts/test/test-exporter-contextcsn.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. PREFIX (default ldapium-ec519) names the
#   resources; only "$PREFIX-*-$$" resources are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
base="dc=example,dc=org"
pw="exporterCsnPw1"
prefix="${PREFIX:-ldapium-ec519}"
net="${prefix}-net-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"

node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }
exporter="${prefix}-x1-$$"
ok() { printf 'PASS: %s\n' "$1"; }
die() {
  printf 'FAIL: %s\n' "$1" >&2
  docker logs "$exporter" 2>&1 | tail -n 20 >&2 || true
  local i
  for i in 1 2; do
    printf -- '--- node %s\n' "$i" >&2
    docker logs "$(node "$i")" 2>&1 | tail -n 20 >&2 || true
  done
  exit 1
}
cleanup() {
  docker rm -fv "$exporter" "$(node 1)" "$(node 2)" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# suffix n filter: the contextCSN lines of a base search as the exporter's identity; fails
# while the node does not answer
suffix() {
  docker exec "$(node "$1")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" \
    -D cn=monitoring,cn=Monitor -w "$pw" -b "$base" -s base "$2" contextCSN 2>/dev/null
}

docker network create "$net" >/dev/null
for i in 1 2; do
  docker run -d --name "$(node "$i")" --hostname "$(node "$i")" --network "$net" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$i" \
    -e LDAP_REPLICATION_PEERS="ldap://$(node 1):389,ldap://$(node 2):389" "$image" >/dev/null
done
# node 2 has the copy once it shows a contextCSN; node 1 is then past its bootstrap
for i in 2 1; do
  w=0
  until [[ "$(suffix "$i" '(objectClass=*)' || true)" == *"contextCSN: "*"#001#"* ]]; do
    [ "$w" -lt 120 ] || die "node $i shows no contextCSN of serverID 1"
    sleep 1
    w=$((w + 1))
  done
done
# the state under test: without it a pass would prove nothing
unstored() {
  local out
  out=$(suffix 1 '(contextCSN=*)') || die "the (contextCSN=*) search failed on node 1"
  [ -z "$out" ] || die "node 1 already matches (contextCSN=*): the condition under test is gone"
}
unstored
ok "node 1 does not match (contextCSN=*) yet"

# in node 1's network namespace, as the sidecar is in the pod
docker run -d --name "$exporter" --network "container:$(node 1)" \
  --entrypoint /usr/local/bin/openldap_exporter "$image" --ldap-addr=ldap://127.0.0.1:389 \
  --ldap-user=cn=monitoring,cn=Monitor --ldap-pass="$pw" --replication-object="$base" \
  --replication-server="ldap://$(node 2):389" --server-id=1 --interval=1s >/dev/null

# the image has no HTTP client
scrape() {
  docker exec "$(node 1)" bash -c \
    'exec 3<>/dev/tcp/127.0.0.1/9330 && printf "GET /metrics HTTP/1.0\r\n\r\n" >&3 && cat <&3'
}
gt='openldap_monitor_replication{id="001",type="gt"} '
delta="openldap_replication_delta{replica=\"ldap://$(node 2):389\"} 0"
w=0
until metrics=$(scrape 2>/dev/null) && [[ "$metrics" == *$'\n'"$gt"* && "$metrics" == *$'\n'"$delta"$'\n'* ]]; do
  [ "$w" -lt 20 ] || die "no replication metrics for serverID 1 before the first write:
$(grep -E '^openldap_(monitor_replication|replication_delta|scrape)' <<<"$metrics" || true)"
  sleep 1
  w=$((w + 1))
done
unstored
ok "serverID 1 has openldap_monitor_replication and openldap_replication_delta (0) before any write"
