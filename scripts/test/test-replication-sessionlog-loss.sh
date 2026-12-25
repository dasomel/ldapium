#!/usr/bin/env bash
# Live regression test for issue #524: a provider that was down must not miss a change
# made before a delete. Sync, stop node 2, modify + add then delete on node 1, start
# node 2, and after SETTLE seconds compare every attribute and entryCSN on all nodes.
# Run for 2 and 3 providers with the image's defaults. Fails on an image that keeps a
# syncprov session log.
#
# Usage: scripts/test/test-replication-sessionlog-loss.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. SETTLE (default 30), NODE_COUNTS
#   (default "2 3") and PREFIX (default ldapium-sl524) may be overridden. Only
#   "$PREFIX-*-$$" containers and networks are removed on exit.
set -euo pipefail

image="${1:-ldapium:e2e}"
settle="${SETTLE:-30}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="sessionlogTestPw1"
prefix="${PREFIX:-ldapium-sl524}-loss"
fail=0
count=0
net=""

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# shellcheck disable=SC2317,SC2329 # invoked via the EXIT trap below
cleanup() {
  local i
  for i in 1 2 3; do docker rm -fv "${prefix}-n${i}-$$" >/dev/null 2>&1 || true; done
  [ -z "$net" ] || docker network rm "$net" >/dev/null 2>&1 || true
  net=""
}
trap cleanup EXIT

node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

ready() {
  local w=0
  while [ "$w" -lt 120 ]; do
    # serving, not only holding the suffix: a node in its first copy refuses writes (#534)
    case "$(docker logs "$(node "$1")" 2>&1)" in
      *"starting slapd (pid 1)"*)
        docker exec "$(node "$1")" ldapsearch -x -H ldap://localhost -D "$admin" -w "$pw" -b "$base" -s base 1.1 >/dev/null 2>&1 && return 0 ;;
    esac
    sleep 1
    w=$((w + 1))
  done
  echo "node $1 never held the suffix" >&2
  docker logs --tail 30 "$(node "$1")" >&2 || true
  exit 1
}

modify() { docker exec -i "$(node "$1")" ldapmodify -x -H ldap://localhost -D "$admin" -w "$pw" >/dev/null; }

dump() { # node -> one line per attribute, "dn|attr: value", sorted
  docker exec "$(node "$1")" ldapsearch -x -LLL -o ldif-wrap=no -H ldap://localhost -D "$admin" -w "$pw" \
    -b "$base" '(objectClass=*)' '*' entryCSN |
    awk '/^dn:/{dn=$0; print dn; next} NF{print dn "|" $0}' | sort
}

same_on_all() { # node-count
  local i first
  first="$(dump 1)"
  for i in $(seq 2 "$1"); do [ "$(dump "$i")" = "$first" ] || return 1; done
}

wait_same() {
  local w=0
  while [ "$w" -lt 60 ]; do
    same_on_all "$1" && return 0
    sleep 2
    w=$((w + 2))
  done
  return 1
}

for count in ${NODE_COUNTS:-2 3}; do
  net="${prefix}-net-$$"
  docker network create "$net" >/dev/null
  peers=""
  for i in $(seq 1 "$count"); do peers="${peers}${peers:+,}ldap://$(node "$i"):389"; done
  for i in $(seq 1 "$count"); do
    docker run -d --name "$(node "$i")" --hostname "$(node "$i")" --network "$net" \
      -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
      -e LDAP_SERVER_ID="$i" -e LDAP_REPLICATION_PEERS="$peers" "$image" >/dev/null
  done
  # node 1 creates the directory only after every peer is up (#528)
  for i in $(seq 1 "$count"); do ready "$i"; done

  modify 1 <<LDIF
dn: cn=changed,${base}
changetype: add
objectClass: inetOrgPerson
sn: x
description: old

dn: cn=removed,${base}
changetype: add
objectClass: inetOrgPerson
sn: x
LDIF
  # one write per provider, so every serverID is present in contextCSN
  for i in $(seq 1 "$count"); do
    printf 'dn: cn=seed%s,%s\nchangetype: add\nobjectClass: device\n' "$i" "$base" | modify "$i"
  done
  wait_same "$count" || { bad "${count} nodes: seed data never converged"; exit 1; }

  docker stop -t 30 "$(node 2)" >/dev/null
  modify 1 <<LDIF
dn: cn=changed,${base}
changetype: modify
replace: description
description: new

dn: cn=added,${base}
changetype: add
objectClass: device

dn: cn=removed,${base}
changetype: delete
LDIF
  docker start "$(node 2)" >/dev/null
  ready 2
  sleep "$settle"

  expected="$(dump 1)"
  case "$expected" in
    *"description: new"*) ;;
    *) bad "${count} nodes: node 1 lost its own modification" ;;
  esac
  case "$expected" in *"cn=added,"*) ;; *) bad "${count} nodes: node 1 lost its own added entry" ;; esac
  case "$expected" in *"cn=removed,"*) bad "${count} nodes: node 1 still has the deleted entry" ;; esac
  for i in $(seq 2 "$count"); do
    got="$(dump "$i")"
    if [ "$got" = "$expected" ]; then
      ok "${count} nodes: node ${i} matches node 1 (attributes and entryCSN)"
    else
      bad "${count} nodes: node ${i} differs from node 1 after ${settle}s"
      diff <(printf '%s\n' "$expected") <(printf '%s\n' "$got") | grep -E 'description|^[<>] dn:' >&2 || true
    fi
  done
  cleanup
done

if [ "$fail" -eq 0 ]; then
  echo "session log loss regression passed"
  exit 0
fi
echo "session log loss regression FAILED" >&2
exit 1
