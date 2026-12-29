#!/usr/bin/env bash
# #541 chart switch: real Helm renders, no cluster mutation.
set -euo pipefail
chart=charts/ldapium
render() { helm template cgtest "$chart" --set auth.adminPassword=chart-test-password "$@"; }
fail() { echo "FAIL $1" >&2; exit 1; }
expect() { # label wanted-value helm-args...
  local out got
  # assigned on its own so that a failing render fails the test, also where nothing is wanted
  out=$(render "${@:3}") || fail "$1: the render failed"
  [[ "$out" == *'kind: StatefulSet'* ]] || fail "$1: no StatefulSet rendered"
  # the line after the variable's name is its value
  got=$(awk '/name: LDAP_REPLICATION_CLOCK_GUARD$/ { getline; print $2 }' <<<"$out")
  [ "$got" = "$2" ] || fail "$1: got '$got', want '$2'"
}
expect 'the default leaves the switch to the image (on)' '' --set replicaCount=3
expect 'false is rendered' '"false"' --set replicaCount=3 --set replication.clockGuard=false
expect 'true is rendered' '"true"' --set replicaCount=3 --set replication.clockGuard=true
expect 'a standalone server does not get the switch' '' --set replication.clockGuard=false
if render --set replicaCount=3 --set-string replication.clockGuard=off >/dev/null 2>&1; then fail 'a non-boolean was accepted'; fi
echo 'ALL PASS: replication.clockGuard renders'
