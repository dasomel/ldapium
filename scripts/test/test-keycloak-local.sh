#!/usr/bin/env bash
# The local Keycloak helper creates a bind account in the developer's running
# directory, so its password must not be one published in this repository.
#
# No Docker or Keycloak involved: docker and curl are stubs that keep just
# enough state (the bind entry's password, whether the realm exists).
#
# Run: ./scripts/test/test-keycloak-local.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# The constant earlier versions of the helper set on the account.
published=keycloak-local-only-pw-1

mkdir "${work}/bin"
printf '#!/bin/sh\nexit 0\n' > "${work}/bin/curl"
# Host tools the helper may hand data to: record their arguments too.
real_jq=$(command -v jq) || { echo "jq is required" >&2; exit 1; }
# shellcheck disable=SC2016 # $* and $STUB_DIR belong to the generated stub.
printf '#!/bin/sh\nprintf "jq %%s\\n" "$*" >> "$STUB_DIR/argv"\nexec %s "$@"\n' "$real_jq" > "${work}/bin/jq"
cat > "${work}/bin/docker" <<'STUB'
#!/usr/bin/env bash
s="$STUB_DIR"
printf 'docker %s\n' "$*" >> "$s/argv"
case "$1" in
  inspect) case "$*" in *Running*) echo true ;; *) echo 'ldapium-local ' ;; esac; exit 0 ;;
  network) exit 0 ;;
esac
case "$*" in
  *printenv\ LDAP_ADMIN_PASSWORD) echo admin-pw; exit 0 ;;
  *printenv*) exit 0 ;;
  *kcadm.sh*)
    case "$*" in *'-f -'*) cat >> "$s/kcbody" ;; esac
    case "$*" in
      *'get components/p1'*)
        echo '{"id":"p1","name":"ldapium","config":{"editMode":["READ_ONLY"],"bindCredential":["**********"],"custom":["kept"]}}' ;;
      *'get realms/'*) [ -e "$s/realm" ] ;;
      *'create realms'*) : > "$s/realm" ;;
      *'get components'*parent=*) echo '[{"id":"m1","providerId":"group-ldap-mapper"}]' ;;
      *'get components'*) echo p1 ;;
      *) echo id1 ;;
    esac
    exit ;;
esac
# ldap_as: docker exec -i CONTAINER sh -c SNIPPET sh TOOL ARGS...
while [ "$1" != sh ] || [ "$2" = -c ]; do
  shift || { echo "docker stub: unexpected call" >&2; exit 1; }
done
shift
tool="$1"
IFS= read -r pw
ldif=$(cat)
new=$(printf '%s\n' "$ldif" | sed -n 's/^userPassword: //p')
case "$tool" in
  ldapsearch)
    case "$*" in
      *cn=keycloak-svc*)
        [ -e "$s/svcpw" ] && printf 'dn: cn=keycloak-svc,dc=example,dc=org\ndescription: %s\n' "$(cat "$s/desc")" ;;
      *) echo 'dn: ou=x' ;;
    esac ;;
  ldapadd)
    printf '%s' "$new" > "$s/svcpw"
    printf '%s\n' "$ldif" | sed -n 's/^description: //p' > "$s/desc" ;;
  ldapmodify) printf '%s' "$new" > "$s/svcpw" ;;
  ldapwhoami) [ "$pw" = "$(cat "$s/svcpw")" ] ;;
esac
STUB
chmod +x "${work}/bin/"*

# A docker call the stub does not know must fail the test, not hang it.
mkdir "${work}/unknown"
rc=0
STUB_DIR="${work}/unknown" timeout 10 "${work}/bin/docker" exec some-container true </dev/null >/dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then
  ok "the docker stub fails on a call it does not know"
else
  bad "the docker stub did not fail cleanly on an unknown call (rc ${rc}; 124 is a hang)"
fi

up() { # up <state dir>
  STUB_DIR="$1" PATH="${work}/bin:${PATH}" LDAP_ROOT_DN=dc=example,dc=org \
    KC_LDAP_BASE_DN=dc=example,dc=org bash "${here}/../dev/keycloak-local.sh" up >"$1/out" 2>&1
}

fresh="${work}/fresh"; mkdir "$fresh"
up "$fresh" || { bad "first up failed"; cat "$fresh/out" >&2; }
first=$(cat "$fresh/svcpw")
if [ "$first" != "$published" ] && [ "${#first}" -ge 24 ]; then
  ok "the bind account gets a generated password"
else
  bad "the bind account password is published or short"
fi
# given <dir> <password>: Keycloak received it, in a request body.
given() { [ -f "$1/kcbody" ] && grep -qF "\"$2\"" "$1/kcbody"; }
# in_argv <dir> <password>
in_argv() { grep -qF -- "$2" "$1/argv"; }
if in_argv "$fresh" "$first"; then
  bad "the first up put the password on a command line"
else
  ok "the first up puts the password on no command line"
fi
if given "$fresh" "$first"; then
  ok "Keycloak is configured with that password"
else
  bad "Keycloak was not given the account's password"
fi

: > "$fresh/kcbody"
up "$fresh" || { bad "second up failed"; cat "$fresh/out" >&2; }
second=$(cat "$fresh/svcpw")
if in_argv "$fresh" "$second"; then
  bad "a repeated up put the password on a command line"
else
  ok "a repeated up puts the password on no command line"
fi
if grep -qF '"kept"' "$fresh/kcbody" && grep -qF '"editMode"' "$fresh/kcbody"; then
  ok "a repeated up keeps the provider's other settings"
else
  bad "a repeated up dropped provider settings"
fi
if [ "$second" != "$first" ] && given "$fresh" "$second"; then
  ok "a repeated up rotates the password and updates the existing realm"
else
  bad "a repeated up left Keycloak and the directory out of step or did not rotate"
fi

old="${work}/old"; mkdir "$old"
cp "$fresh/desc" "$old/desc"
printf '%s' "$published" > "$old/svcpw"
up "$old" || { bad "up on an account from an earlier version failed"; cat "$old/out" >&2; }
if [ "$(cat "$old/svcpw")" != "$published" ]; then
  ok "up replaces the published password on an existing account"
else
  bad "an existing account keeps the published password"
fi

foreign="${work}/foreign"; mkdir "$foreign"
echo "someone else's account" > "$foreign/desc"
printf 'theirs' > "$foreign/svcpw"
if ! up "$foreign" && [ "$(cat "$foreign/svcpw")" = theirs ]; then
  ok "an account the helper did not create is left alone"
else
  bad "the helper changed an account it did not create"
fi

exit "$fail"
