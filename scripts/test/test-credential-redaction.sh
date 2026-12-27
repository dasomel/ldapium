#!/usr/bin/env bash
# No part of a replication password may survive the redaction of olcSyncrepl.
set -euo pipefail
cd "$(dirname "$0")/../.."
rules=scripts/lib/redact-syncrepl.sed
fails=0
check() { # name, input line, expected output
  local got
  got=$(printf '%s\n' "$2" | LC_ALL=C sed -E -f "$rules")
  if [ "$got" = "$3" ]; then echo "PASS: $1"; else
    echo "FAIL: $1: got: $got"; fails=$((fails + 1)); fi
}
head='olcSyncrepl: {0}rid=002 provider=ldap://n2 binddn="cn=a" '
tail=' searchbase="dc=example,dc=org" type=refreshAndPersist'
want="${head}credentials=\"<redacted>\"${tail}"
quoted="${head}credentials=\"<redacted, holds a double quote>\"${tail}"
check "plain password" "${head}credentials=\"MARK\"${tail}" "$want"
check "password with a double quote" "${head}credentials=\"MARK\"MARK\"${tail}" "$quoted"
check "password that looks like another key" "${head}credentials=\"MARK\" tls=MARK\"${tail}" "$quoted"
check "setting inserted behind the password" "${head}credentials=\"MARK\" tls_reqcert=never searchbase=\"x\"" \
  "${head}credentials=<redacted>"
check "quoted setting inserted behind the password" "${head}credentials=\"MARK\" tls_reqcert=\"never\"${tail}" "$quoted"
check "redacting twice, plain" "$want" "$want"
check "redacting twice, quote" "$quoted" "$quoted"
check "password bytes that are not UTF-8" "${head}credentials=\"MARK"$'\xff'"MARK\"${tail}" "$want"
check "password in the last position" "${head}credentials=\"MARK\"MARK\"" "${head}credentials=<redacted>"
check "unquoted password" "${head}credentials=MARK" "${head}credentials=<redacted>"
check "base64 value" "olcSyncrepl:: TUFSSw==" "olcSyncrepl:: <redacted>"
check "other lines" "olcAccess: {0}to * by self write" "olcAccess: {0}to * by self write"
for script in scripts/detect-config-drift.sh scripts/export-incident-evidence.sh; do
  if grep -q 'lib/redact-syncrepl.sed' "$script" && ! grep -qF 'credentials=")[^"]*' "$script"; then
    echo "PASS: $script uses the shared rules"
  else echo "FAIL: $script does not use $rules"; fails=$((fails + 1)); fi
done
[ "$fails" -eq 0 ]
