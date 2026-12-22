#!/usr/bin/env bash
# #520: when LDAPiumReplicationPeerMissing is rendered, and for which pod/peer pairs. Helm renders only.
# The rule's behaviour is covered by tests/prometheus/alerts_test.yaml.
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/../.." && pwd)

# A failed render must fail the script, not count as zero rules.
render() {
  helm template alerts "${repo_root}/charts/ldapium" --namespace directory \
    --set auth.adminPassword=render-only --set metrics.enabled=true \
    --set metrics.prometheusRule.enabled=true "$@" \
    --show-only templates/prometheusrule.yaml
}

check() {
  local name="$1" want="$2" out got
  shift 2
  out=$(render "$@")
  got=$(grep -c 'alert: LDAPiumReplicationPeerMissing' <<<"$out" || true)
  [[ "$got" == "$want" ]] || { echo "FAIL: $name: want $want rules, got $got" >&2; exit 1; }
  echo "PASS: $name ($got)"
}

check "single replica" 0 --set replicaCount=1
check "replication disabled" 0 --set replicaCount=3 --set replication.enabled=false
check "TLS replication" 0 --set replicaCount=3 --set tls.enabled=true --set tls.existingSecret=t
check "two providers" 2 --set replicaCount=2
check "three providers" 6 --set replicaCount=3
check "serverID 10 and up are not subjects" 90 --set replicaCount=11
