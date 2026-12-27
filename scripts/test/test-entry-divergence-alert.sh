#!/usr/bin/env bash
# LDAPiumReplicationEntryCountDivergence (#536), live: three nodes, the image's own exporter
# beside each, and Prometheus running the rules rendered from the chart. A busy healthy
# cluster stays silent; one entry deleted offline on one node, so that contextCSN stays equal,
# fires the alert.
#
# Usage: scripts/test/test-entry-divergence-alert.sh [image]
#   image defaults to ldapium:e2e. Requires Docker, helm, jq. The rule's window and hold time
#   are shortened through the chart values (WINDOW, FOR); the rule itself is the shipped one.
#   PREFIX (default ldapium-ed536) names the resources; only "$PREFIX-*-$$" resources are
#   removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
image="${1:-ldapium:e2e}"
prometheus="${PROMETHEUS_IMAGE:-prom/prometheus:v3.7.3}"
window="${WINDOW:-1m}"
hold="${FOR:-20s}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="entryDivergencePw1"
prefix="${PREFIX:-ldapium-ed536}"
net="${prefix}-net-$$"
prom="${prefix}-prom-$$"
offline="${prefix}-offline-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
alert=LDAPiumReplicationEntryCountDivergence
# the chart's names for release "alerts": the rules select on them
service="alerts-ldapium-metrics"
work=$(mktemp -d)

node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }
exporter() { printf '%s-x%s-%s' "$prefix" "$1" "$$"; }
ok() { printf 'PASS: %s\n' "$1"; }
die() {
  printf 'FAIL: %s\n' "$1" >&2
  docker exec "$prom" wget -qO- http://localhost:9090/api/v1/alerts >&2 || true
  exit 1
}

cleanup() {
  local i
  rm -rf "$work"
  docker rm -fv "$prom" "$offline" >/dev/null 2>&1 || true
  for i in 1 2 3; do
    docker rm -fv "$(exporter "$i")" "$(node "$i")" >/dev/null 2>&1 || true
    docker volume rm -f "$(node "$i")-cfg" "$(node "$i")-data" >/dev/null 2>&1 || true
  done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start_node() { # n
  docker run -d --name "$(node "$1")" --hostname "$(node "$1")" --network "$net" \
    -v "$(node "$1")-cfg:/etc/openldap/slapd.d" -v "$(node "$1")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$1" -e LDAP_ACCESSLOG_ENABLED=true \
    -e LDAP_REPLICATION_PEERS="ldap://$(node 1):389,ldap://$(node 2):389,ldap://$(node 3):389" \
    "$image" >/dev/null
}
# In the node's network namespace, as the sidecar is in the pod.
start_exporter() { # n
  docker run -d --name "$(exporter "$1")" --network "container:$(node "$1")" \
    --entrypoint /usr/local/bin/openldap_exporter "$image" --ldap-addr=ldap://127.0.0.1:389 \
    --ldap-user=cn=monitoring,cn=Monitor --ldap-pass="$pw" --replication-object="$base" \
    --server-id="$1" --interval=5s >/dev/null
}
search() { # n args...
  local n="$1"
  shift
  docker exec "$(node "$n")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
serving() { # n
  local w=0
  until [ "$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null)" = slapd ] &&
    search "$1" -b "$base" -s base 1.1 >/dev/null 2>&1; do
    [ "$w" -lt 180 ] || die "node $1 is not serving"
    sleep 1
    w=$((w + 1))
  done
}
write() { docker exec -i "$(node 1)" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null; }
# one instant query; prints the number of result series
series() { docker exec "$prom" wget -qO- "http://localhost:9090/api/v1/query?query=$1" | jq '.data.result | length'; }
alert_state() { # prints "firing", "pending" or nothing
  docker exec "$prom" wget -qO- http://localhost:9090/api/v1/alerts |
    jq -r --arg a "$alert" '.data.alerts[] | select(.labels.alertname == $a) | .state'
}
# Writes on node 1 for $1 seconds, an add and a modification a second or so; the alert must
# not fire meanwhile. With $2 = mod only the modifications, which keep the counts constant.
# `busy ... || die` turns `set -e` off in here, so every step checks its own result.
added=0
busy() {
  local end=$((SECONDS + $1)) k=0 state
  while [ "$SECONDS" -lt "$end" ]; do
    k=$((k + 1))
    printf 'dn: cn=m,%s\nchangetype: modify\nreplace: description\ndescription: %s-%s\n\n' "$base" "$SECONDS" "$k" |
      write || die "a modification failed"
    if [ "${2:-}" != mod ]; then
      printf 'dn: cn=w%s-%s,%s\nchangetype: add\nobjectClass: device\n\n' "$SECONDS" "$k" "$base" |
        write || die "an add failed"
      added=$((added + 1))
    fi
    sleep 0.5
    state=$(alert_state) || die "cannot read the alerts from Prometheus"
    if [ "${3:-silent}" = silent ]; then
      [ "$state" != firing ] || die "$alert fired on a healthy cluster"
    elif [ "$state" = firing ]; then
      return 0
    fi
  done
  [ "${3:-silent}" = silent ]
}

docker network create "$net" >/dev/null
for i in 1 2 3; do start_node "$i"; done
for i in 1 2 3; do serving "$i"; done
printf 'dn: cn=m,%s\nchangetype: add\nobjectClass: device\n\ndn: cn=victim,%s\nchangetype: add\nobjectClass: device\n\n' \
  "$base" "$base" | write
for i in 1 2 3; do start_exporter "$i"; done

helm template alerts "${repo_root}/charts/ldapium" --namespace directory \
  --values "${repo_root}/charts/ldapium/examples/metrics-values.yaml" \
  --set auth.adminPassword=render-only --set replicaCount=3 \
  --set metrics.prometheusRule.replicationEntryDivergenceWindow="$window" \
  --set metrics.prometheusRule.replicationEntryDivergenceFor="$hold" \
  --show-only templates/prometheusrule.yaml |
  sed -n '/^spec:/,$p' | tail -n +2 | sed 's/^  //' >"$work/rules.yaml"
{
  printf 'global:\n  scrape_interval: 5s\n  evaluation_interval: 5s\nrule_files: [/etc/prometheus/rules.yaml]\n'
  printf 'scrape_configs:\n  - job_name: ldapium\n    static_configs:\n'
  for i in 1 2 3; do
    printf '      - targets: ["%s:9330"]\n        labels: {namespace: directory, service: %s, pod: alerts-ldapium-%s}\n' \
      "$(node "$i")" "$service" "$((i - 1))"
  done
} >"$work/prometheus.yml"
# copied in, not mounted: a VM-backed Docker does not see every host directory
docker create --name "$prom" --network "$net" "$prometheus" \
  --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus >/dev/null
chmod 644 "$work/prometheus.yml" "$work/rules.yaml"
docker cp "$work/prometheus.yml" "$prom:/etc/prometheus/prometheus.yml"
docker cp "$work/rules.yaml" "$prom:/etc/prometheus/rules.yaml"
docker start "$prom" >/dev/null

# Silence means something only if the rule is loaded and all three providers report a count.
metric="openldap_mdb_entries%7Bcontext%3D%22dc%3Dexample%2Cdc%3Dorg%22%7D"
w=0
until [ "$(series "$metric" 2>/dev/null)" = 3 ]; do
  [ "$w" -lt 60 ] || die "openldap_mdb_entries is not exported by all three nodes"
  sleep 2
  w=$((w + 2))
done
ok "all three exporters report openldap_mdb_entries"
rules=$(docker exec "$prom" wget -qO- http://localhost:9090/api/v1/rules)
[[ "$rules" == *"\"$alert\""* ]] || die "the chart renders no $alert rule"
ok "Prometheus loaded $alert (window $window, for $hold)"

# longer than window + for, so that a false condition would have fired
healthy="${HEALTHY_SECONDS:-120}"
busy "$healthy"
ok "silent on a healthy cluster under steady adds and modifications"

docker rm -f "$(exporter 3)" >/dev/null
docker stop -t 30 "$(node 3)" >/dev/null
printf 'dn: cn=victim,%s\nchangetype: delete\n\n' "$base" |
  docker run --rm -i --name "$offline" --network none --entrypoint slapmodify -v "$(node 3)-cfg:/etc/openldap/slapd.d" \
    -v "$(node 3)-data:/var/lib/openldap/data" "$image" -b "$base"
docker start "$(node 3)" >/dev/null
start_exporter 3
serving 3
victim() { search "$1" -b "$base" '(cn=victim)' 1.1; }
if [ -n "$(victim 3)" ] || [ -z "$(victim 1)" ]; then
  die "condition not met: cn=victim should be missing on node 3 only"
fi
ok "condition met: node 3 lacks one entry that node 1 holds"

busy "${DETECT_SECONDS:-240}" mod firing || die "$alert did not fire for a missing entry"
ok "$alert fires for one missing entry while the cluster is being written to"
csn() { search "$1" -b "$base" -s base contextCSN | grep '^contextCSN' | LC_ALL=C sort; }
[ "$(csn 1)" = "$(csn 3)" ] || die "contextCSN differs: the alert did not show a silent divergence"
ok "with equal contextCSN on nodes 1 and 3"

# The silence above means nothing without the writes: every add must be on every node.
[ "$added" -ge $((healthy / 4)) ] || die "only $added adds in $healthy s: the cluster was not busy"
for i in 1 2 3; do
  w=0
  until [ "$(search "$i" -b "$base" '(cn=w*)' 1.1 | grep -c '^dn:' || true)" = "$added" ]; do
    [ "$w" -lt 60 ] || die "node $i does not hold the $added entries that were added"
    sleep 2
    w=$((w + 2))
  done
done
ok "all $added added entries are on every node"
