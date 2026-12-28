#!/usr/bin/env bash
# #541 chart switch: real Helm renders, no cluster mutation.
set -euo pipefail
chart=charts/ldapium
render() { helm template cgtest "$chart" --set auth.adminPassword=chart-test-password "$@"; }
fail() { echo "FAIL $1" >&2; exit 1; }
# the line after the variable's name is its value
value() { awk '/name: LDAP_REPLICATION_CLOCK_GUARD$/ { getline; print $2 }' <<<"$1"; }
[[ $(value "$(render --set replicaCount=3)") == "" ]] || fail 'the default must leave the switch to the image (on)'
[[ $(value "$(render --set replicaCount=3 --set replication.clockGuard=false)") == '"false"' ]] || fail 'false is not rendered'
[[ $(value "$(render --set replicaCount=3 --set replication.clockGuard=true)") == '"true"' ]] || fail 'true is not rendered'
[[ $(value "$(render --set replication.clockGuard=false)") == "" ]] || fail 'a standalone server must not get the switch'
if render --set replicaCount=3 --set-string replication.clockGuard=off >/dev/null 2>&1; then fail 'a non-boolean was accepted'; fi
echo 'ALL PASS: replication.clockGuard renders'
