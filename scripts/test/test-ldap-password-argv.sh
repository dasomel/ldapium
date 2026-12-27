#!/usr/bin/env bash
# The directory admin password must never be on a command line: process lists
# show it to other users on the operator host and inside the pod.
#
# No cluster involved: export-audit-log.sh runs from a temp copy against a stub
# kubectl (and a stub get-credentials.sh) that record what they are given.
#
# Run: ./scripts/test/test-ldap-password-argv.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

secret=argv-probe-secret
mkdir "${work}/bin" "${work}/scripts"
cp "${here}/../export-audit-log.sh" "${work}/scripts/"
cp -R "${here}/../lib" "${work}/scripts/lib"
printf '#!/bin/sh\nprintf %%s %s\n' "$secret" > "${work}/scripts/get-credentials.sh"
cat > "${work}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_DIR/argv"
case "$*" in
  *' logs '*) cat "$STUB_LOG" ;;
  *' exec '*)
    case "$*" in *'/dev/stdin'*)
      cat > "$STUB_DIR/stdin"
      printf '%s\n' "$(cat "$STUB_DIR/stdin")" >> "$STUB_DIR/passwords"
      wc -c < "$STUB_DIR/stdin" | tr -d ' ' >> "$STUB_DIR/sizes" ;;
    esac
    printf 'dn: x\nentryUUID: 99999999-0000-0000-0000-111122223333\n' ;;
  *spec.replicas*) echo 1 ;;
  *LDAP_ADMIN_DN*) printf 'cn=admin,dc=example,dc=org' ;;
esac
STUB
chmod +x "${work}/bin/kubectl" "${work}/scripts/"*.sh

STUB_DIR="$work" STUB_LOG="${here}/fixtures/replication-container.log" PATH="${work}/bin:${PATH}" \
  "${work}/scripts/export-audit-log.sh" -n stub -r stub >"${work}/out" 2>"${work}/err" \
  || { bad "export-audit-log.sh failed against the stub"; cat "${work}/err" >&2; }

if grep -q 'cn=accesslog' "${work}/argv" && grep -q 'entryUUID' "${work}/argv"; then
  ok "both LDAP lookups (accesslog export and conflict objectId) ran"
else
  bad "an LDAP lookup did not run; the check below would prove nothing"
fi
if grep -q "$secret" "${work}/argv"; then
  bad "the admin password is on a command line: $(grep -m1 "$secret" "${work}/argv" | sed "s/${secret}/<password>/g")"
else
  ok "the admin password is on no kubectl or ldapsearch command line"
fi
# ldapsearch -y takes the whole input, so a trailing newline would break the bind.
if [ -f "${work}/passwords" ] && ! grep -qvx "$secret" "${work}/passwords" \
   && ! grep -qvx "${#secret}" "${work}/sizes"; then
  ok "the password arrives on standard input with no trailing newline"
else
  bad "the password did not arrive exactly on standard input"
fi

# Siblings: no script hands a password variable to -w.
hits=$(grep -rnE --include='*.sh' --include='*.py' --exclude-dir=test \
  -e '-w +"?\$\{?[A-Za-z_]*(password|PASSWORD|PW|pw)' "${here}/.." || true)
if [ -z "$hits" ]; then
  ok "no script passes a password variable to -w"
else
  bad "password variables passed with -w:"
  printf '%s\n' "$hits" >&2
fi

exit "$fail"
