#!/usr/bin/env bash
# Whatever way the admin password is supplied, what backup.sh and
# export-incident-evidence.sh create must be private to the caller: a backup
# holds password hashes and cn=config secrets. The same goes for what the
# chart's backup CronJob writes to its volume (needs helm).
#
# No directory server involved: ldapsearch/ldapadd/ldapmodify are stubs.
#
# Run: ./scripts/test/test-backup-umask.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

mkdir "${work}/bin"
cat > "${work}/bin/ldapsearch" <<'STUB'
#!/bin/sh
printf 'dn: dc=example,dc=org\nobjectClass: dcObject\n\n'
STUB
printf '#!/bin/sh\nexit 0\n' > "${work}/bin/ldapadd"
cp "${work}/bin/ldapadd" "${work}/bin/ldapmodify"
chmod +x "${work}/bin/"*
printf 'stub-password' > "${work}/pwfile"

# open_to_others <path>: everything at or below it that group/other can access.
open_to_others() {
  find "$1" \( -perm -040 -o -perm -020 -o -perm -010 -o -perm -004 -o -perm -002 -o -perm -001 \) -print
}

for mode in file env; do
  out="${work}/backup-${mode}"
  if [ "$mode" = file ]; then
    args=(--password-file "${work}/pwfile")
  else
    args=()
  fi
  (umask 022; PATH="${work}/bin:${PATH}" LDAP_ADMIN_PASSWORD=stub-password \
    "${here}/../backup.sh" -b dc=example,dc=org -o "$out" ${args[@]+"${args[@]}"}) >"${work}/${mode}.log" 2>&1 \
    || { bad "backup.sh (password from ${mode}) failed"; cat "${work}/${mode}.log" >&2; continue; }
  open=$(open_to_others "$out")
  if [ -z "$open" ]; then
    ok "backup.sh (password from ${mode}) creates private output"
  else
    bad "backup.sh (password from ${mode}) left group/other access on: ${open//$'\n'/ }"
  fi
done

ev="${work}/evidence"
if (umask 022; PATH="${work}/bin:${PATH}" "${here}/../export-incident-evidence.sh" \
    -b dc=example,dc=org --password-file "${work}/pwfile" --skip-health -o "$ev") >"${work}/evidence.log" 2>&1; then
  open=$(open_to_others "$ev")
  if [ -z "$open" ]; then
    ok "export-incident-evidence.sh --password-file creates a private bundle"
  else
    bad "export-incident-evidence.sh --password-file left group/other access on: ${open//$'\n'/ }"
  fi
else
  bad "export-incident-evidence.sh failed"
  cat "${work}/evidence.log" >&2
fi

# The CronJob's own script, as the chart renders it, with its two fixed paths
# moved into the work directory.
mkdir "${work}/volume" "${work}/tmp"
helm template t "${here}/../../charts/ldapium" --set auth.adminPassword=render-only \
  --set backup.enabled=true --show-only templates/backup-cronjob.yaml |
  awk '/^ +- \|$/ { body = 1; next }
       body && /^ {0,14}[^ ]/ { exit }
       body { sub(/^ {18}/, ""); print }' |
  sed -e "s|^backup_dir=.*|backup_dir=${work}/volume|" -e "s|^work_dir=.*|work_dir=${work}/tmp|" \
  >"${work}/cronjob.sh"
if grep -q "^backup_dir=${work}/volume" "${work}/cronjob.sh" &&
   (umask 022; PATH="${work}/bin:${PATH}" LDAP_URL=ldap://stub LDAP_ROOT_DN=dc=example,dc=org \
     LDAP_ADMIN_DN=cn=admin,dc=example,dc=org RETENTION_DAYS=7 RECORD_TO_DIRECTORY=false \
     sh "${work}/cronjob.sh") >"${work}/cronjob.log" 2>&1 &&
   [ "$(find "${work}/volume" -type f | wc -l)" -eq 3 ]; then
  open=$(find "${work}/volume" -type f \( -perm -040 -o -perm -020 -o -perm -004 -o -perm -002 \) -print)
  if [ -z "$open" ]; then
    ok "the backup CronJob creates private files"
  else
    bad "the backup CronJob left group/other access on: ${open//$'\n'/ }"
  fi
else
  bad "the rendered CronJob script did not produce a backup"
  cat "${work}/cronjob.log" >&2 || true
fi

exit "$fail"
