#!/usr/bin/env bash
# The cell_* functions are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Regression test for issue #560 (docs/changes/issue-560): the server refuses LDAP
# transactions, because a failed one left changes on other nodes and damaged group
# references.
#
# Usage: scripts/test/test-transactions-refused.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. CELLS selects cells (default: standalone
#   replicated). PREFIX (default ldapium-txn560) names the resources; only "$PREFIX-*-$$"
#   resources are removed on exit.
#
# standalone: one node. replicated: two nodes, the transactions are sent to node 1.
# Fails on an image built with --build-arg APPLY_NO_TRANSACTIONS_PATCH=false.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="transactionsRefusedPw1"
prefix="${PREFIX:-ldapium-txn560}"
net="${prefix}-net-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
fail=0

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
node() { printf '%s-%s-%s' "$prefix" "$1" "$$"; }

cleanup() {
  local n
  for n in s n1 n2; do
    docker rm -fv "$(node "$n")" >/dev/null 2>&1 || true
    docker volume rm -f "$(node "$n")-cfg" "$(node "$n")-data" >/dev/null 2>&1 || true
  done
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

start() { # node [docker run args...]
  local n="$1"
  shift
  docker run -d --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" \
    -v "$(node "$n")-cfg:/etc/openldap/slapd.d" -v "$(node "$n")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" "$@" "$image" >/dev/null
}
search() { # node args...
  local n="$1"
  shift
  docker exec "$(node "$n")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
modify() { # node [ldapmodify args...]; LDIF on stdin
  local n="$1"
  shift
  docker exec -i "$(node "$n")" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
# wait_for <seconds> <command...>
wait_for() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.2
  done
}
serving() { # node
  [ "$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null)" = slapd ] &&
    search "$1" -b "$base" -s base 1.1 >/dev/null 2>&1
}
has() { search "$1" -b "$2" -s base 1.1 >/dev/null 2>&1; } # node dn
# every entry under a DN, one "dn | attribute: value" line each, sorted
dump() { # node dn
  search "$1" -b "$2" '*' entryUUID entryCSN memberOf |
    awk '/^dn:/ { d = substr($0, 5); print "ENTRY " d; next } /^userPassword/ { next } NF { print d " | " $0 }' |
    LC_ALL=C sort
}
# A write of its own after what is to be checked: a peer that has it has handled everything
# the author sent before it.
marks=0
mark() { # author peer
  marks=$((marks + 1))
  printf 'dn: cn=mark%s,%s\nchangetype: add\nobjectClass: device\n\n' "$marks" "$base" |
    modify "$1" >/dev/null
  wait_for 60 has "$2" "cn=mark${marks},${base}" || { bad "node $2 never got mark${marks}"; return 1; }
}
same() { [ "$(dump n1 "$1")" = "$(dump n2 "$1")" ]; } # dn

person() { # cn ou-dn
  printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: inetOrgPerson\ncn: %s\nsn: x\ndescription: old\n\n' "$1" "$2" "$1"
}
seed() { # node ou
  local d="ou=$2,$base" u
  {
    printf 'dn: %s\nchangetype: add\nobjectClass: organizationalUnit\nou: %s\n\n' "$d" "$2"
    for u in u1 u2 u3 u4; do person "$u" "$d"; done
    printf 'dn: cn=g1,%s\nchangetype: add\nobjectClass: groupOfNames\ncn: g1\n' "$d"
    printf 'member: cn=u1,%s\nmember: cn=u2,%s\nowner: cn=u3,%s\n\n' "$d" "$d" "$d"
  } | modify "$1" >/dev/null
}
# an add, a change, a rename, a delete and a group change; every one of them can succeed
mix() { # ou-dn
  person n1 "$1"
  printf 'dn: cn=u2,%s\nchangetype: modify\nreplace: description\ndescription: new\n\n' "$1"
  printf 'dn: cn=u3,%s\nchangetype: modrdn\nnewrdn: cn=r3\ndeleteoldrdn: 1\n\n' "$1"
  printf 'dn: cn=u1,%s\nchangetype: delete\n\n' "$1"
  printf 'dn: cn=g1,%s\nchangetype: modify\nadd: member\nmember: cn=u4,%s\n\n' "$1" "$1"
}

# refused <author> <peer or ""> <label> <want exit status> <fails: 0|1> <ldapmodify args...>
refused() {
  local n="$1" peer="$2" label="$3" want="$4" fails="$5" ou d before rc=0 out text=""
  shift 5
  ou="t$((marks + 1))"
  d="ou=${ou},${base}"
  seed "$n" "$ou"
  if [ -n "$peer" ]; then
    mark "$n" "$peer" || return
    wait_for 60 same "$d" || { bad "${label}: the seed entries differ"; return; }
  else
    marks=$((marks + 1))
  fi
  before="$(dump "$n" "$d")"
  out="$({
    mix "$d"
    [ "$fails" = 0 ] || printf 'dn: cn=doesnotexist,%s\nchangetype: delete\n\n' "$d"
  } | modify "$n" "$@" 2>&1)" || rc=$?
  [ "$want" != 53 ] || text="backend doesn't support transactions"
  if [ "$rc" = "$want" ] && [[ "$out" == *"$text"* ]]; then
    ok "${label}: refused with ${want}"
  else
    bad "${label}: want exit ${want}, got ${rc}: $(printf '%s\n' "$out" | grep -v '^$' | tr '\n' ' ')"
  fi
  if [ -n "$peer" ]; then mark "$n" "$peer" || return; fi
  for n in "$n" $peer; do
    if [ "$(dump "$n" "$d")" = "$before" ]; then
      ok "${label}: nothing changed on ${n}"
    else
      bad "${label}: ${n} changed"
    fi
  done
}

# Password Modify takes no transaction control (12, with or without the patch).
password_change() { # author peer
  local a="$1" p="$2" u="cn=pw,${base}" out n
  person pw "$base" | modify "$a" >/dev/null
  docker exec "$(node "$a")" ldappasswd -x -H "$ldapi" -D "$admin" -w "$pw" -s oldUserPw1 "$u" >/dev/null
  # ldappasswd exits 1 for every error: the result code is in its output, without passwords
  out="$(docker exec "$(node "$a")" ldappasswd -x -H "$ldapi" -D "$admin" -w "$pw" -s newUserPw2 \
    -e '!1.3.6.1.1.21.2=' "$u" 2>&1)" || true
  if [[ "$out" == *"(12)"* ]]; then
    ok "password change in a transaction: refused with 12"
  else
    bad "password change in a transaction: want 12, got: ${out}"
  fi
  if [ -n "$p" ]; then mark "$a" "$p" || return; fi
  for n in "$a" $p; do
    if docker exec "$(node "$n")" ldapwhoami -x -H "$ldapi" -D "$u" -w oldUserPw1 >/dev/null 2>&1; then
      ok "password change in a transaction: old password still works on ${n}"
    else
      bad "password change in a transaction: old password fails on ${n}"
    fi
  done
}

# The peer is "" on a standalone node.
transactions() { # author peer
  local a="$1" p="$2" dse
  dse="$(search "$a" -b "" -s base supportedExtension)"
  if [[ "$dse" == *"1.3.6.1.1.21."* ]]; then
    bad "the root DSE announces transactions"
  else
    ok "the root DSE does not announce transactions"
  fi
  refused "$a" "$p" "failing commit" 53 1 -E txn=commit
  refused "$a" "$p" "commit" 53 0 -E txn=commit
  refused "$a" "$p" "critical commit" 53 0 -E '!txn=commit'
  refused "$a" "$p" "abort" 53 0 -E txn=abort
  refused "$a" "$p" "critical abort" 53 0 -E '!txn=abort'
  # -c sends every operation after the first refusal: each one is refused
  refused "$a" "$p" "commit, continuing on errors" 53 0 -c -E txn=commit
  # a transaction control the client did not mark critical: protocol error
  refused "$a" "$p" "non-critical control" 2 0 -e 1.3.6.1.1.21.2=
  password_change "$a" "$p"
}

# An ordinary change still works, and the group references follow it.
ordinary() { # author peer
  local a="$1" p="$2" d="ou=plain,${base}" got
  seed "$a" plain
  mix "$d" | modify "$a" >/dev/null || { bad "ordinary changes were refused"; return; }
  # refint rewrites the references after the client's answer
  followed() {
    got="$(search "$a" -b "cn=g1,$d" -s base member owner)"
    [[ "$got" != *"cn=u1,"* && "$got" == *"member: cn=u4,"* && "$got" == *"owner: cn=r3,"* ]]
  }
  if wait_for 60 followed; then ok "ordinary changes applied on ${a}"; else bad "ordinary changes: group of ${a}: ${got}"; fi
  [ -n "$p" ] || return 0
  mark "$a" "$p" || return
  if wait_for 60 same "$d"; then ok "ordinary changes replicated to ${p}"; else bad "ordinary changes differ on ${p}"; fi
}

cell_standalone() {
  start s
  wait_for 120 serving s || { bad "the node is not serving"; return; }
  transactions s ""
  ordinary s ""
}

cell_replicated() {
  local n peers
  peers="ldap://$(node n1):389,ldap://$(node n2):389"
  for n in n1 n2; do
    start "$n" -e LDAP_REPLICATION_ENABLED=true -e LDAP_SERVER_ID="${n#n}" -e LDAP_REPLICATION_PEERS="$peers"
  done
  for n in n1 n2; do wait_for 120 serving "$n" || { bad "node $n is not serving"; return; }; done
  mark n1 n2 || return
  mark n2 n1 || return
  transactions n1 n2
  ordinary n1 n2
}

docker network create "$net" >/dev/null
for c in ${CELLS:-standalone replicated}; do
  printf '== cell %s\n' "$c"
  "cell_$c"
done
exit "$fail"
