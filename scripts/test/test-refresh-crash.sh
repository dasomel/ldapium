#!/usr/bin/env bash
# Live regression test for issue #566 (docs/changes/issue-566): slapd must not crash when
# a consumer that once waited for its refresh turn takes a later turn by itself.
#
# One slapd of the image consumes from scripted providers (fixtures/refresh-crash) that let
# it reconnect often; a preloaded shim makes its clock of retries run faster. It must still
# run after DURATION seconds, and its log must show that the situation occurred: a paused
# consumer that started a refresh without being rescheduled. An unpatched slapd ends with
# SIGSEGV (exit 139) at such a turn or a later one.
#
# Usage: scripts/test/test-refresh-crash.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. DURATION (default 150) seconds; SPEED
#   (default 50) times faster; PEERS (default 4) providers; FLOOR (default 250) such turns
#   required; PREFIX (default ldapium-refresh566) names the resources; only "$PREFIX-*-$$"
#   resources are removed on exit.
# Fails on an image built with --build-arg APPLY_REFRESH_PAUSED_PATCH=false.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

here="$(cd "$(dirname "$0")" && pwd)"
image="${1:-ldapium:e2e}"
duration="${DURATION:-150}"
speed="${SPEED:-50}"
peers="${PEERS:-4}"
floor="${FLOOR:-250}"
prefix="${PREFIX:-ldapium-refresh566}"
shim="${prefix}-shim-$$"
node="${prefix}-node-$$"
fake="${prefix}-peers-$$"
python="python:3.12-slim@sha256:b18b261e1b4974b4f321451ad5251ded85abb22c2b8b262da527dda1d031ab30"
log="$(mktemp)"

for v in "$duration" "$speed" "$peers" "$floor"; do
  case "$v" in '' | *[!0-9]*) echo "DURATION, SPEED, PEERS and FLOOR must be whole numbers" >&2; exit 2 ;; esac
done

# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  docker rm -fv "$fake" "$node" >/dev/null 2>&1 || true
  docker image rm "$shim" >/dev/null 2>&1 || true
  rm -f "$log"
}
trap cleanup EXIT

# The shim is compiled on the Debian release the image is built on.
debian="$(awk '/^FROM debian:/ { print $2; exit }' "$here/../../image/Dockerfile")"
docker build -q -t "$shim" --build-arg DEBIAN="$debian" --build-arg IMAGE="$image" -f - "$here/fixtures/refresh-crash" >/dev/null <<'DOCKERFILE'
ARG DEBIAN
ARG IMAGE
FROM ${DEBIAN} AS shim
RUN apt-get -o Acquire::Retries=3 update && apt-get -o Acquire::Retries=3 install -y --no-install-recommends gcc libc6-dev
COPY fasttime.c /fasttime.c
RUN gcc -shared -fPIC -O2 -Wall -Werror -o /fasttime.so /fasttime.c
FROM ${IMAGE}
COPY --from=shim /fasttime.so /usr/local/lib/fasttime.so
COPY --chmod=0755 slapd.sh /usr/local/bin/refresh-slapd.sh
DOCKERFILE

for i in 1 2 3; do docker pull -q "$python" >/dev/null && break; [ "$i" = 3 ] || sleep 10; done
# The peers join the node's network namespace, so the node waits for them to listen.
docker run -d --name "$node" --network none -e SPEED="$speed" -e PEERS="$peers" \
  --entrypoint sh "$shim" -c 'sleep 3; exec /usr/local/bin/refresh-slapd.sh' >/dev/null
docker create --name "$fake" --network "container:$node" -e PEERS="$peers" "$python" python -I /peers.py >/dev/null
docker cp -q "$here/fixtures/refresh-crash/peers.py" "$fake:/peers.py"
docker start "$fake" >/dev/null

running() { [ "$(docker inspect -f '{{.State.Running}}' "$1")" = true ]; }
end=$((SECONDS + 3 + duration))
t0=$SECONDS
while [ "$SECONDS" -lt "$end" ] && running "$node"; do sleep 1; done
took=$((SECONDS - t0))

docker logs "$node" > "$log" 2>&1
# A paused consumer keeps its mark until another one reschedules it. A refresh it starts
# while the mark is set is a turn it took by itself. A reschedule of a consumer that no longer
# waits is the defect itself, also when slapd happens to survive it.
read -r pauses resched self stale <<EOF
$(awk '
  / start_refresh: rid=[0-9]+ a refresh on .* pausing/ { match($0, /start_refresh: rid=[0-9]+/); r = substr($0, RSTART + 15, RLENGTH - 15); m[r] = 1; p++ }
  / rescheduling refresh on rid=/ { match($0, /refresh on rid=[0-9]+/); r = substr($0, RSTART + 11, RLENGTH - 11); if (!(r in m)) d++; delete m[r]; s++ }
  / ldap_sync_search: rid=[0-9]+ starting refresh/ { match($0, /ldap_sync_search: rid=[0-9]+/); r = substr($0, RSTART + 18, RLENGTH - 18); if (r in m) { t++; delete m[r] } }
  END { print p + 0, s + 0, t + 0, d + 0 }' "$log")
EOF
printf 'ran %s s: %s pauses, %s reschedules (%s of a consumer that did not wait), %s turns taken by a paused consumer itself\n' \
  "$took" "$pauses" "$resched" "$stale" "$self"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  echo "last lines of slapd:" >&2
  tail -20 "$log" | cut -c1-200 >&2
  echo "peers:" >&2
  docker logs "$fake" 2>&1 | tail -10 >&2
  exit 1
}
running "$node" || fail "slapd ended after ${took} s with exit code $(docker inspect -f '{{.State.ExitCode}}' "$node")"
running "$fake" || fail "the scripted peers ended"
[ "$stale" = 0 ] || fail "${stale} times a consumer was started again that did not wait any more"
[ "$self" -ge "$floor" ] || fail "the situation hardly occurred: ${self} turns, at least ${floor} are needed"
printf 'PASS: slapd still runs after %s s\n' "$duration"
