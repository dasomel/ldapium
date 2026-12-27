#!/usr/bin/env bash
# A user must not choose its own OS identity or group membership: uidNumber,
# gidNumber, homeDirectory and loginShell are read-only for self in both ACL
# branches (memberOf already is, by its schema), while ordinary self service
# keeps working. The same holds for the shadowAccount ageing and expiry
# attributes, except shadowLastChange, and for authzTo/authzFrom.
#
# Needs Docker and an ldapium image; not part of `make check`.
#
# Run: ./scripts/test/test-self-identity-acl-live.sh IMAGE
set -euo pipefail

image="${1:?usage: $0 IMAGE}"
c="${NAME_PREFIX:-ldapium-test-}selfid-$$"
base=dc=example,dc=org
admin="cn=admin,${base}"
pw=selfid-test-password
upw=UserPassword1!
bob="uid=bob,ou=people,${base}"
eve="uid=eve,ou=people,${base}"
url=ldap://127.0.0.1:389
trap 'docker rm -f -v "$c" >/dev/null 2>&1 || true' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# modify <bind DN> <password> <target DN> <LDIF change lines>
modify() {
  printf 'dn: %s\nchangetype: modify\n%b\n' "$3" "$4" |
    docker exec -i "$c" ldapmodify -x -H "$url" -D "$1" -w "$2" 2>&1
}
search() { # search <bind DN> <password> <target DN> <attr>
  docker exec "$c" ldapsearch -LLL -o ldif-wrap=no -x -H "$url" -D "$1" -w "$2" -b "$3" -s base "$4" 2>&1 || true
}
refused() { # refused <description> <LDIF change lines>
  local out rc=0
  out=$(modify "$bob" "$upw" "$bob" "$2") || rc=$?
  if [ "$rc" = 50 ]; then ok "[$branch] self $1 refused (50)"
  else bad "[$branch] self $1 was not refused (rc ${rc}): ${out//$'\n'/ }"; fi
}

for branch in default scoped; do
  docker rm -f -v "$c" >/dev/null 2>&1 || true
  env_args=(-e "LDAP_ROOT_DN=${base}" -e "LDAP_ADMIN_PASSWORD=${pw}")
  [ "$branch" = default ] || env_args+=(-e "LDAP_ANONYMOUS_READ_BASE=ou=people,${base}")
  docker run -d --name "$c" --cpus 1 "${env_args[@]}" "$image" >/dev/null
  for _ in $(seq 60); do
    docker exec "$c" ldapwhoami -x -H "$url" -D "$admin" -w "$pw" >/dev/null 2>&1 && break
    sleep 1
  done

  docker exec -i "$c" ldapadd -x -H "$url" -D "$admin" -w "$pw" >/dev/null <<LDIF
dn: ou=people,${base}
objectClass: organizationalUnit
ou: people

dn: ${bob}
objectClass: inetOrgPerson
objectClass: posixAccount
objectClass: shadowAccount
uid: bob
cn: Bob
sn: Tester
uidNumber: 10001
gidNumber: 10001
homeDirectory: /home/bob
loginShell: /bin/sh
shadowLastChange: 19000
shadowMin: 1
shadowMax: 90
shadowWarning: 7
shadowInactive: 14
shadowExpire: 20000
shadowFlag: 1
userPassword: ${upw}

dn: ${eve}
objectClass: inetOrgPerson
uid: eve
cn: Eve
sn: Other
userPassword: ${upw}

dn: cn=admins,${base}
objectClass: groupOfNames
cn: admins
member: ${eve}
LDIF

  refused "uidNumber replace" "replace: uidNumber\nuidNumber: 0"
  refused "gidNumber replace" "replace: gidNumber\ngidNumber: 0"
  refused "homeDirectory replace" "replace: homeDirectory\nhomeDirectory: /root"
  refused "loginShell replace" "replace: loginShell\nloginShell: /bin/bash"
  refused "loginShell delete" "delete: loginShell"
  for spec in "shadowExpire 99999" "shadowInactive 9999" "shadowMax 99999" "shadowMin 0" "shadowWarning 0" "shadowFlag 0"; do
    attr=${spec% *}
    refused "${attr} replace" "replace: ${attr}\n${attr}: ${spec#* }"
    refused "${attr} delete" "delete: ${attr}"
  done

  # Proxy authorization attributes, saslAuthzTo being the alias of authzTo. They
  # also make a node with dedicated replication refuse to start.
  # Distinct values, so a write that got through cannot hide the next one.
  for spec in "authzTo ${eve}" "saslAuthzTo ${admin}" "authzFrom ${eve}"; do
    attr=${spec% *}
    refused "${attr} add" "add: ${attr}\n${attr}: dn:${spec#* }"
  done
  if modify "$admin" "$pw" "$bob" "replace: authzTo\nauthzTo: dn:${eve}\n-\nreplace: authzFrom\nauthzFrom: dn:${eve}" >/dev/null; then
    ok "[$branch] the admin still sets authzTo and authzFrom"
  else
    bad "[$branch] the admin can no longer set authzTo/authzFrom"
  fi
  refused "authzTo delete" "delete: authzTo"
  refused "authzFrom delete" "delete: authzFrom"

  rc=0
  modify "$bob" "$upw" "$bob" "add: memberOf\nmemberOf: cn=admins,${base}" >/dev/null || rc=$?
  if [ "$rc" = 19 ]; then ok "[$branch] self memberOf add refused by the schema (19)"
  else bad "[$branch] self memberOf add returned ${rc}, expected 19"; fi

  read_back=$(search "$bob" "$upw" "$bob" '*')
  if [[ "$read_back" == *"uidNumber: 10001"* && "$read_back" == *"loginShell: /bin/sh"* ]]; then
    ok "[$branch] a user still reads its own POSIX attributes"
  else
    bad "[$branch] a user cannot read its own POSIX attributes: ${read_back//$'\n'/ }"
  fi
  if [[ "$(search "$eve" "$upw" "$bob" uidNumber)" == *"uidNumber: 10001"* ]]; then
    ok "[$branch] another user still reads them"
  else
    bad "[$branch] another user can no longer read uidNumber"
  fi
  if [[ "$(docker exec "$c" ldapsearch -LLL -x -H "$url" -b "$bob" -s base uidNumber 2>&1 || true)" == *"uidNumber:"* ]]; then
    bad "[$branch] anonymous reads uidNumber"
  else
    ok "[$branch] anonymous still cannot read them"
  fi
  if modify "$bob" "$upw" "$bob" "replace: sn\nsn: SelfService" >/dev/null &&
     docker exec "$c" ldappasswd -x -H "$url" -D "$bob" -w "$upw" -a "$upw" -s "${upw}x" >/dev/null 2>&1; then
    ok "[$branch] a user still writes sn and userPassword"
  else
    bad "[$branch] ordinary self service stopped working"
  fi
  # shadowLastChange stays self-writable: slapd does not maintain it on a
  # password change, so a shadow-aware client must write it as the user.
  if [[ "$(search "$admin" "$pw" "$bob" shadowLastChange)" == *"shadowLastChange: 19000"* ]] &&
     modify "$bob" "${upw}x" "$bob" "replace: shadowLastChange\nshadowLastChange: 20500" >/dev/null; then
    ok "[$branch] a password change leaves shadowLastChange alone; the user can still set it"
  else
    bad "[$branch] shadowLastChange after a password change is not as expected"
  fi
  if modify "$admin" "$pw" "$bob" "replace: uidNumber\nuidNumber: 10002" >/dev/null &&
     modify "$admin" "$pw" "cn=admins,${base}" "add: member\nmember: ${bob}" >/dev/null &&
     [[ "$(search "$admin" "$pw" "$bob" memberOf)" == *"cn=admins,${base}"* ]]; then
    ok "[$branch] the admin still manages uidNumber and group membership"
  else
    bad "[$branch] the admin can no longer manage uidNumber or membership"
  fi
done

exit "$fail"
