#!/usr/bin/env bash
# Helm renders only, for the exporter's view of its replication peers.
# #520: when LDAPiumReplicationPeerMissing is rendered, and for which pod/peer pairs (the rule's
# behaviour is covered by tests/prometheus/alerts_test.yaml).
# #521: what the metrics sidecar trusts for ldaps:// peers. It must match slapd's syncrepl:
# tls.caFile when set and only that, otherwise the image's system roots; never the private key.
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
check "TLS replication" 6 --set replicaCount=3 --set tls.enabled=true --set tls.existingSecret=t
check "two providers" 2 --set replicaCount=2
check "three providers" 6 --set replicaCount=3
check "serverID 10 and up are not subjects" 90 --set replicaCount=11

# #523: one rule per install, whatever the replica count, and only with replication.
unreachable() {
  local name="$1" want="$2" out got
  shift 2
  out=$(render "$@")
  got=$(grep -c 'alert: LDAPiumReplicationPeerUnreachable' <<<"$out" || true)
  [[ "$got" == "$want" ]] || { echo "FAIL: unreachable, $name: want $want rules, got $got" >&2; exit 1; }
  echo "PASS: unreachable, $name ($got)"
}

unreachable "single replica" 0 --set replicaCount=1
unreachable "replication disabled" 0 --set replicaCount=3 --set replication.enabled=false
unreachable "three providers" 1 --set replicaCount=3
unreachable "TLS replication" 1 --set replicaCount=3 --set tls.enabled=true --set tls.existingSecret=t
unreachable "11 providers" 1 --set replicaCount=11
out=$(render --set replicaCount=3 --namespace other-directory --set metrics.prometheusRule.replicationPeerUnreachableFor=20m |
  grep -A8 'alert: LDAPiumReplicationPeerUnreachable')
[[ "$out" == *'namespace="other-directory"'* && "$out" != *'namespace="directory"'* && "$out" == *'for: 20m'* ]] ||
  { echo "FAIL: unreachable, namespace and hold time: $out" >&2; exit 1; }
echo "PASS: unreachable, namespace and hold time follow the release"

# #536: the entry count rule, only with replication, and for the main suffix only.
entries() {
  local name="$1" want="$2" out got
  shift 2
  out=$(render "$@")
  got=$(grep -c 'alert: LDAPiumReplicationEntryCountDivergence' <<<"$out" || true)
  [[ "$got" == "$want" ]] || { echo "FAIL: entry count, $name: want $want rules, got $got" >&2; exit 1; }
  echo "PASS: entry count, $name ($got)"
}
entries "single replica" 0 --set replicaCount=1
entries "replication disabled" 0 --set replicaCount=3 --set replication.enabled=false
entries "three providers" 1 --set replicaCount=3
out=$(render --set replicaCount=3 --set-string 'ldap.rootDN=dc=my\,  dc=org' \
  --set metrics.prometheusRule.replicationEntryDivergenceWindow=1m --set metrics.prometheusRule.replicationEntryDivergenceFor=30s |
  grep -A30 'alert: LDAPiumReplicationEntryCountDivergence')
[[ "$out" == *'context=~"(?i)dc=my,dc=org"'* && "$out" == *'[1m]'* && "$out" != *'[10m]'* && "$out" == *'for: 30s'* ]] ||
  { echo "FAIL: entry count, suffix, window and hold time: $out" >&2; exit 1; }
echo "PASS: entry count, the suffix, window and hold time follow the values"
out=$(render --set replicaCount=3 --set-string 'ldap.rootDN=dc=ex\, o = Sp  Ace \,dc=org')
[[ "$out" == *'context=~"(?i)dc=ex,o=Sp  Ace,dc=org"'* ]] ||
  { echo "FAIL: entry count, spaces around = and , in the suffix" >&2; exit 1; }
echo "PASS: entry count, spaces around = and , are dropped, those in a value stay"

# #541: the clock rule, only with replication.
clock() {
  local name="$1" want="$2" out got
  shift 2
  out=$(render "$@")
  got=$(grep -c 'alert: LDAPiumClockBehindContextCSN' <<<"$out" || true)
  [[ "$got" == "$want" ]] || { echo "FAIL: clock, $name: want $want rules, got $got" >&2; exit 1; }
  echo "PASS: clock, $name ($got)"
}
clock "single replica" 0 --set replicaCount=1
clock "replication disabled" 0 --set replicaCount=3 --set replication.enabled=false
clock "three providers" 1 --set replicaCount=3
out=$(render --set replicaCount=3 | grep -A12 'alert: LDAPiumClockBehindContextCSN')
[[ "$out" == *'[15m]'*'> 5'* && "$out" == *'severity: critical'* && "$out" != *'for:'* ]] ||
  { echo "FAIL: clock, default threshold and window: $out" >&2; exit 1; }
out=$(render --set replicaCount=3 --namespace other-directory --set metrics.prometheusRule.replicationClockBehindThreshold=30 \
  --set metrics.prometheusRule.replicationClockBehindWindow=1h | grep -A12 'alert: LDAPiumClockBehindContextCSN')
[[ "$out" == *'namespace="other-directory"'* && "$out" == *'[1h]'*'> 30'* && "$out" != *'[15m]'* ]] ||
  { echo "FAIL: clock, namespace, threshold and window: $out" >&2; exit 1; }
echo "PASS: clock, namespace, threshold and window follow the values"

# The metrics container and the pod volumes of the StatefulSet, as JSON.
sidecar() {
  helm template alerts "${repo_root}/charts/ldapium" --namespace directory \
    --set auth.adminPassword=render-only --set metrics.enabled=true --set replicaCount=3 "$@" \
    --show-only templates/statefulset.yaml |
    yq -o=json -I=0 '.spec.template.spec | {
      "env": [.containers[] | select(.name == "metrics") | .env[] | select(.name == "SSL_*") | .name + "=" + .value],
      "mounts": [.containers[] | select(.name == "metrics") | .volumeMounts // [] | .[] | .name + ":" + .mountPath],
      "ca": [.volumes[] | select(.name == "metrics-ca") | .secret | .secretName + " " + (.optional | tostring) + " " + (.items[] | .key + ">" + .path)]
    }'
}

trust() {
  local name="$1" want="$2" got
  shift 2
  got=$(sidecar "$@")
  [[ "$got" == "$want" ]] || { echo "FAIL: $name: want $want, got $got" >&2; exit 1; }
  echo "PASS: $name"
}

tls=(--set tls.enabled=true --set tls.existingSecret=server-tls)
none='{"env":[],"mounts":[],"ca":[]}'
only='"SSL_CERT_DIR=/nonexistent"'
trust "TLS off: nothing added" "$none" --set tls.caFile=/etc/openldap/tls/ca.crt
trust "no caFile: system roots, as syncrepl" "$none" "${tls[@]}"
trust "single replica: nothing added" "$none" "${tls[@]}" --set tls.caFile=/etc/openldap/tls/ca.crt --set replicaCount=1
trust "replication off: nothing added" "$none" "${tls[@]}" --set tls.caFile=/etc/openldap/tls/ca.crt --set replication.enabled=false
trust "caFile in the Secret: that key only" \
  "{\"env\":[\"SSL_CERT_FILE=/etc/openldap/tls-ca/ca.crt\",$only],\"mounts\":[\"metrics-ca:/etc/openldap/tls-ca\"],\"ca\":[\"server-tls true ca.crt>ca.crt\"]}" \
  "${tls[@]}" --set tls.caFile=/etc/openldap/tls/ca.crt
trust "caFile under another key" \
  "{\"env\":[\"SSL_CERT_FILE=/etc/openldap/tls-ca/ca.crt\",$only],\"mounts\":[\"metrics-ca:/etc/openldap/tls-ca\"],\"ca\":[\"server-tls true root.pem>ca.crt\"]}" \
  "${tls[@]}" --set tls.caFile=/etc/openldap/tls/root.pem
trust "caFile shipped in the image: no mount" \
  "{\"env\":[\"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\",$only],\"mounts\":[],\"ca\":[]}" \
  "${tls[@]}" --set tls.caFile=/etc/ssl/certs/ca-certificates.crt
out=$(sidecar "${tls[@]}" --set tls.caFile=/etc/openldap/tls/ca.crt --set metrics.enabled=false)
[[ "$out" == "$none" ]] || { echo "FAIL: metrics off: got $out" >&2; exit 1; }
echo "PASS: metrics off: no sidecar, no CA volume"
for key in tls.key server.key; do
  if err=$(sidecar "${tls[@]}" --set tls.keyFile="/etc/openldap/tls/$key" --set tls.caFile="/etc/openldap/tls/$key" 2>&1); then
    echo "FAIL: caFile set to the private key ($key) rendered" >&2; exit 1
  fi
  [[ "$err" == *"points at the private key"* ]] || { echo "FAIL: $key: unexpected error: $err" >&2; exit 1; }
done
echo "PASS: caFile set to the private key is refused"
