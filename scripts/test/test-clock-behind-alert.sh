#!/usr/bin/env bash
# LDAPiumClockBehindContextCSN (#541), live: three nodes, the image's own exporter beside each and
# Prometheus running the rules rendered from the chart.
#
# Only slapd's clock is shifted (a preloaded library in that container; the host and the VM keep
# their time). The exporter is a static Go binary that ignores it, so the two states shown are the
# ones in which a pod's clock is right again: a peer is ahead, and this node was ahead and has
# been corrected. A clock that is simply set back reads the same to the rule (newest contextCSN
# ahead of the clock) and is covered by tests/prometheus/alerts_test.yaml only.
#
# The third node is given serverID 10, hex 00a in a contextCSN, and it makes the future write:
# its value is neither the first one listed nor readable as a decimal number.
#
# Node 1 is first cut off from its peers (not from Prometheus), so the condition is true on the
# nodes that hold the future contextCSN and false on the one that does not.
#
# Usage: scripts/test/test-clock-behind-alert.sh [image]
#   image defaults to ldapium:e2e. Requires Docker, helm, jq. PREFIX (default ldapium-cb541)
#   names the resources; only "$PREFIX-*-$$" resources are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
image="${1:-ldapium:e2e}"
prometheus="${PROMETHEUS_IMAGE:-prom/prometheus:v3.7.3}"
# the Dockerfile's exporter builder, pinned by digest there; it has a C compiler
compiler=$(awk '/^FROM golang:/ {print $2; exit}' "${repo_root}/image/Dockerfile")
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="clockBehindPw1"
prefix="${PREFIX:-ldapium-cb541}"
net="${prefix}-net-$$" # replication: only here do the peer names n1..n3 resolve
mon="${prefix}-mon-$$" # scraping
prom="${prefix}-prom-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
alert=LDAPiumClockBehindContextCSN
metric=openldap_replication_csn_ahead_seconds
# the chart's names for release "alerts": the rules select on them
service="alerts-ldapium-metrics"
ahead=3600
work=$(mktemp -d)

node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }
exporter() { printf '%s-x%s-%s' "$prefix" "$1" "$$"; }
ok() { printf 'PASS: %s\n' "$1"; }
die() {
  local i
  printf 'FAIL: %s\n' "$1" >&2
  docker exec "$prom" wget -qO- http://localhost:9090/api/v1/alerts >&2 || true
  for i in 1 2 3; do
    printf '\n--- node %s\n' "$i" >&2
    docker logs "$(node "$i")" 2>&1 | tail -n 15 >&2 || true
    printf -- '--- exporter %s\n' "$i" >&2
    docker logs "$(exporter "$i")" 2>&1 | tail -n 10 >&2 || true
  done
  exit 1
}

cleanup() {
  local i
  rm -rf "$work"
  docker rm -fv "$prom" >/dev/null 2>&1 || true
  for i in 1 2 3; do docker rm -fv "$(exporter "$i")" "$(node "$i")" >/dev/null 2>&1 || true; done
  docker network rm "$net" "$mon" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start_node() { # n
  docker create --name "$(node "$1")" --hostname "$(node "$1")" --network "$net" --network-alias "n$1" \
    -e LD_PRELOAD=/usr/local/lib/clockshift.so \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$1" -e LDAP_REPLICATION_PEERS="ldap://n1:389,ldap://n2:389,ldap://n3:389" \
    "$image" >/dev/null
  docker cp "$work/clockshift.so" "$(node "$1"):/usr/local/lib/clockshift.so"
  docker network connect "$mon" "$(node "$1")"
  docker start "$(node "$1")" >/dev/null
}
# In the node's network namespace, as the sidecar is in the pod.
start_exporter() { # n
  docker run -d --name "$(exporter "$1")" --network "container:$(node "$1")" \
    --entrypoint /usr/local/bin/openldap_exporter "$image" --ldap-addr=ldap://127.0.0.1:389 \
    --ldap-user=cn=monitoring,cn=Monitor --ldap-pass="$pw" --replication-object="$base" \
    --server-id="$([ "$1" = 3 ] && echo 10 || echo "$1")" --interval=1s >/dev/null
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
add() { # n cn
  printf 'dn: cn=%s,%s\nobjectClass: device\n' "$2" "$base" |
    docker exec -i "$(node "$1")" ldapadd -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null
}
wait_entry() { # n cn
  local w=0
  until search "$1" -b "cn=$2,$base" -s base 1.1 >/dev/null 2>&1; do
    [ "$w" -lt 90 ] || die "node $1 did not receive cn=$2"
    sleep 1
    w=$((w + 1))
  done
}
offset() { docker exec "$(node "$1")" bash -c "echo $2 >/tmp/clock-offset"; }
clock() { docker exec "$(node "$1")" date +%s; }
# the newest contextCSN of node n, in Unix seconds
newest_csn() {
  local t
  t=$(search "$1" -b "$base" -s base contextCSN | sed -n 's/^contextCSN: \([0-9]\{14\}\).*/\1/p' | sort | tail -n 1)
  [ -n "$t" ] || return 1
  jq -rn --arg t "$t" '$t | strptime("%Y%m%d%H%M%S") | mktime'
}
# the gauge as node n's exporter serves it; the image has no HTTP client
gauge() {
  local out
  out=$(docker exec "$(node "$1")" bash -c \
    'exec 3<>/dev/tcp/127.0.0.1/9330 && printf "GET /metrics HTTP/1.0\r\n\r\n" >&3 && cat <&3') || return 1
  awk -v m="$metric" '$1 == m {print $2; found = 1} END {exit !found}' <<<"$out"
}
# waits until node n's gauge agrees with its own newest contextCSN and clock, within 5 s
gauge_matches() { # n
  local w=0 g="" want=""
  while [ "$w" -lt 30 ]; do
    if g=$(gauge "$1" 2>/dev/null) && want=$(newest_csn "$1") && want=$((want - $(clock "$1"))) &&
      awk -v g="$g" -v w="$want" 'BEGIN {d = g - w; exit !(d < 5 && d > -5)}'; then
      printf 'node %s: gauge %s, newest contextCSN - container clock %s\n' "$1" "$g" "$want"
      return 0
    fi
    sleep 1
    w=$((w + 1))
  done
  die "node $1: gauge '$g' does not match contextCSN - clock '$want'"
}
# the pods for which the alert is firing, e.g. "alerts-ldapium-0 alerts-ldapium-1 "
firing() {
  docker exec "$prom" wget -qO- http://localhost:9090/api/v1/alerts |
    jq -r --arg a "$alert" '[.data.alerts[] | select(.labels.alertname == $a and .state == "firing") | .labels.pod] | sort | map(. + " ") | add // ""'
}
wait_firing() { # expected
  local w=0 got=""
  until got=$(firing) && [ "$got" = "$1" ]; do
    [ "$w" -lt 40 ] || die "$alert: expected firing pods '$1', got '$got'"
    sleep 1
    w=$((w + 1))
  done
}

# compiled in a container, streamed both ways: a VM-backed Docker does not see every host directory
docker run --rm -i --name "${prefix}-cc-$$" "$compiler" sh -c \
  'cat >/tmp/c.c && gcc -shared -fPIC -O2 -Wall -Werror -o /tmp/c.so /tmp/c.c && cat /tmp/c.so' \
  <"${repo_root}/scripts/test/fixtures/clockshift/clockshift.c" >"$work/clockshift.so"
chmod 644 "$work/clockshift.so"

docker network create "$net" >/dev/null
docker network create "$mon" >/dev/null
for i in 1 2 3; do start_node "$i"; done
for i in 1 2 3; do serving "$i"; done
# The chart's serverID is the ordinal plus one, so 10 would take ten providers: set it in
# cn=config instead, before this node has written anything.
printf 'dn: cn=config\nchangetype: modify\nreplace: olcServerID\nolcServerID: 10\n' |
  docker exec -i "$(node 3)" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null || die "cannot set serverID 10"
# every node writes once, so each holds a contextCSN of its own serverID too
for i in 1 2 3; do add "$i" "before$i"; done
for i in 1 2 3; do for j in 1 2 3; do wait_entry "$i" "before$j"; done; done
for i in 1 2 3; do start_exporter "$i"; done

helm template alerts "${repo_root}/charts/ldapium" --namespace directory \
  --values "${repo_root}/charts/ldapium/examples/metrics-values.yaml" \
  --set auth.adminPassword=render-only --set replicaCount=3 \
  --show-only templates/prometheusrule.yaml |
  sed -n '/^spec:/,$p' | tail -n +2 | sed 's/^  //' >"$work/rules.yaml"
{
  printf 'global:\n  scrape_interval: 2s\n  evaluation_interval: 2s\nrule_files: [/etc/prometheus/rules.yaml]\n'
  printf 'scrape_configs:\n  - job_name: ldapium\n    static_configs:\n'
  for i in 1 2 3; do
    printf '      - targets: ["%s:9330"]\n        labels: {namespace: directory, service: %s, pod: alerts-ldapium-%s}\n' \
      "$(node "$i")" "$service" "$((i - 1))"
  done
} >"$work/prometheus.yml"
docker create --name "$prom" --network "$mon" "$prometheus" \
  --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus >/dev/null
chmod 644 "$work/prometheus.yml" "$work/rules.yaml"
docker cp "$work/prometheus.yml" "$prom:/etc/prometheus/prometheus.yml"
docker cp "$work/rules.yaml" "$prom:/etc/prometheus/rules.yaml"
docker start "$prom" >/dev/null

# Silence means something only if the rule is loaded and all three providers report the gauge.
w=0
until [ "$(docker exec "$prom" wget -qO- "http://localhost:9090/api/v1/query?query=$metric" 2>/dev/null |
  jq '.data.result | length')" = 3 ]; do
  [ "$w" -lt 60 ] || die "$metric is not exported by all three nodes"
  sleep 2
  w=$((w + 2))
done
for i in 1 2 3; do gauge_matches "$i"; done
ok "all three exporters report $metric, equal to newest contextCSN - clock"
rules=$(docker exec "$prom" wget -qO- http://localhost:9090/api/v1/rules)
[[ "$rules" == *"\"$alert\""* ]] || die "the chart renders no $alert rule"
sleep 10 # several evaluations
got=$(firing) || die "cannot read the alerts from Prometheus"
[ -z "$got" ] || die "$alert fires on a healthy cluster: $got"
ok "silent while the clocks are right"

docker network disconnect "$net" "$(node 1)"
offset 3 "$ahead"
drift=$(($(clock 3) - $(clock 2)))
[ "$drift" -ge $((ahead - 5)) ] || die "condition not met: node 3's clock is $drift s ahead, not $ahead"
add 3 future
wait_entry 2 future
! search 1 -b "cn=future,$base" -s base 1.1 >/dev/null 2>&1 || die "condition not met: node 1 is not cut off"
csn=$(search 2 -b "$base" -s base contextCSN | grep '^contextCSN' | LC_ALL=C sort | tail -n 1)
[[ "$csn" == *"#00a#"* ]] || die "condition not met: the newest contextCSN is not of serverID 10: $csn"
ok "condition met: serverID 10 wrote with a clock $drift s ahead, node 2 holds the entry, node 1 is cut off"
gauge_matches 2
# node 3 counts here only because its exporter keeps the right time; in a pod it would not
wait_firing "alerts-ldapium-1 alerts-ldapium-2 "
ok "node 2 (peer ahead) is firing and node 1 (without that contextCSN) is not"

offset 3 0
drift=$(($(clock 3) - $(clock 2)))
if [ "$drift" -gt 5 ] || [ "$drift" -lt -5 ]; then die "node 3's clock was not corrected ($drift s)"; fi
gauge_matches 3
ok "node 3's gauge shows the future contextCSN after its clock was corrected"
g=$(gauge 1) || die "node 1 has no gauge"
awk -v g="$g" 'BEGIN {exit !(g < 5)}' || die "node 1 is behind without having received the contextCSN: $g"

docker network connect --alias n1 "$net" "$(node 1)"
wait_entry 1 future
gauge_matches 1
wait_firing "alerts-ldapium-0 alerts-ldapium-1 alerts-ldapium-2 "
ok "node 1 fires once it has received the contextCSN"
