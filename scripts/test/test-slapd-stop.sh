#!/usr/bin/env bash
# Live regression test for issue #539: slapd must not crash while it stops. A shim
# (fixtures/slapd-stop/slowexit.c) preloaded into the image delays the ending of each
# worker thread, so that a slapd which does not wait for its threads dies with SIGSEGV
# (exit 139) instead of doing so once in thousands of stops. Checked: docker stop of a
# serving node, ROUNDS times, and the stop inside a node's first copy of the data.
#
# Usage: scripts/test/test-slapd-stop.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. ROUNDS (default 10) stops;
#   SLOWEXIT_US (default 2500) the longest delay of a thread's end; CPUS (default 0.5)
#   for the node under test; PREFIX (default ldapium-stop539) names the resources.
#   Only "$PREFIX-*-$$" resources are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

here="$(cd "$(dirname "$0")" && pwd)"
image="${1:-ldapium:e2e}"
rounds="${ROUNDS:-10}"
slow="${SLOWEXIT_US:-2500}"
cpus="${CPUS:-0.5}"
prefix="${PREFIX:-ldapium-stop539}"
pw="slapdStopTestPw1"
base="dc=example,dc=org"
admin="cn=admin,${base}"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
net="${prefix}-net-$$"
shim="${prefix}-shim-$$"
solo="${prefix}-solo-$$"
n1="${prefix}-n1-$$"
n2="${prefix}-n2-$$"
fired="slowexit: LMDB reader destructor"

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  docker rm -fv "$solo" "$n1" "$n2" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker image rm "$shim" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The shim is compiled on the Debian release the image is built on.
debian="$(awk '/^FROM debian:/ { print $2; exit }' "$here/../../image/Dockerfile")"
docker build -q -t "$shim" --build-arg DEBIAN="$debian" --build-arg IMAGE="$image" -f - "$here/fixtures/slapd-stop" >/dev/null <<'DOCKERFILE'
ARG DEBIAN
ARG IMAGE
FROM ${DEBIAN} AS shim
RUN apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y --no-install-recommends gcc libc6-dev
COPY slowexit.c /slowexit.c
RUN gcc -shared -fPIC -O2 -Wall -Werror -o /slowexit.so /slowexit.c
FROM ${IMAGE}
COPY --from=shim /slowexit.so /usr/local/lib/slowexit.so
DOCKERFILE
shim_env=(--cpus "$cpus" -e LD_PRELOAD=/usr/local/lib/slowexit.so -e "SLOWEXIT_US=${slow}")

logs() { docker logs "$1" 2>&1; }
count() { logs "$1" | grep -c "$2" || true; } # container pattern
state() { docker inspect -f "{{.State.$2}}" "$1"; }
search() { # container args...
  local c="$1"
  shift
  docker exec "$c" ldapsearch -x -LLL -H "$ldapi" -D "$admin" -w "$pw" -b "$base" "$@" >/dev/null 2>&1
}
serving() { # container: the normal slapd (pid 1) answers
  local w=0
  while [ "$w" -lt 180 ]; do
    [ "$(docker exec "$1" cat /proc/1/comm 2>/dev/null)" = slapd ] && search "$1" -s base 1.1 && return 0
    [ "$(state "$1" Running)" = true ] || break
    sleep 1
    w=$((w + 1))
  done
  bad "$1 is not serving"
  logs "$1" | tail -20 >&2
  return 1
}

# 1. Stopping a serving node.
docker run -d --name "$solo" "${shim_env[@]}" -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" "$shim" >/dev/null
codes="" clean=0 exercised=0
for ((i = 1; i <= rounds; i++)); do
  docker start "$solo" >/dev/null
  serving "$solo" || break
  docker exec "$solo" sh -c 'for i in 1 2 3 4 5 6 7 8; do
    ldapsearch -x -H "$1" -D "$2" -w "$3" -b "$4" >/dev/null 2>&1 & done; wait' _ "$ldapi" "$admin" "$pw" "$base"
  before="$(count "$solo" "$fired")"
  docker stop -t 30 "$solo" >/dev/null
  code="$(state "$solo" ExitCode)"
  codes="$codes $code"
  [ "$code" != 0 ] || clean=$((clean + 1))
  [ "$(count "$solo" "$fired")" -le "$before" ] || exercised=$((exercised + 1))
done
printf 'exit codes of the stops:%s\n' "$codes"
if [ "$exercised" = "$rounds" ]; then ok "condition met: threads ended late in all ${rounds} stops"; else bad "condition not met: the shim ran in ${exercised} of ${rounds} stops"; fi
if [ "$clean" = "$rounds" ]; then ok "all ${rounds} stops exited 0"; else bad "${clean} of ${rounds} stops exited 0"; fi

# 2. The first copy: the entrypoint stops its temporary slapd and accepts only exit 0.
docker network create "$net" >/dev/null
start_node() { # name serverID image [docker run args...]
  local name="$1" sid="$2" img="$3"
  shift 3
  docker run -d --name "$name" --hostname "$name" --network "$net" "$@" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$sid" -e LDAP_REPLICATION_PEERS="ldap://${n1}:389,ldap://${n2}:389" "$img" >/dev/null
}
start_node "$n1" 1 "$image"
start_node "$n2" 2 "$shim" "${shim_env[@]}"
if serving "$n2"; then
  out="$(logs "$n2")"
  case "$out" in
    *"the copy has arrived"*"first synchronisation complete"*) ok "first copy: completed" ;;
    *) bad "condition not met: node 2 did not copy from node 1" ;;
  esac
  n="$(printf '%s\n' "$out" | awk -v f="$fired" '/first synchronisation complete/ { exit } index($0, f) { n++ } END { print n + 0 }')"
  if [ "$n" -gt 0 ]; then ok "condition met: threads ended late during the first copy (${n})"; else bad "condition not met: the shim did not run during the first copy"; fi
else
  logs "$n2" | grep -a '^\[entrypoint\]' | tail -3 >&2
fi
exit "$fail"
