#!/usr/bin/env bash
# The cell_* functions are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Regression test for issue #541: a write that the other nodes would ignore, because this node's
# clock is behind, is refused with busy (51) instead of being acknowledged and lost.
#
# Usage: scripts/test/test-clock-guard.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. CELLS selects cells (default: all, see
#   below). PREFIX (default ldapium-cg541) names the resources; only "$PREFIX-*-$$" resources
#   are removed on exit.
#
# Only slapd's clock is shifted, by a preloaded library (fixtures/clockshift); the host and the
# VM keep their time. The same library makes "the clock steps back" and "a newer change arrives"
# happen at an exact moment of a write, so those cells do not depend on luck.
#
# Two nodes; node 1 is written to, node 2 is its peer.
# back     clock back 60 s: every kind of write is refused, and accepted once time has passed
# step     the clock goes back just before or just after the change number is made
# arrive   a newer change of the entry arrives between a write's start and its transaction
# noaccess a user without write access gets 50, whatever the clocks do
# failed   a failed write at a moment when the clock is ahead does not block the node
# login    password policy and last login on an entry that is ahead: nobody waits or is turned away
# normal   clocks right, or 20 ms apart: no write is refused
# crash    killed right after a delete: the node still knows its newest change number
# burst    killed after two deletes of the same second, clock 0.3 s behind the second one:
#          refused; a restart with a right clock refuses nothing and moves no change number
# wrong    one wrong password while the clock is ahead: writes are refused until that time passed
# restore  data put back from an older copy, peers up: the newest own number is learned from them
# off      LDAP_REPLICATION_CLOCK_GUARD=false: old behaviour, with a warning
# single   a node without peers is not affected
#
# Built with --build-arg APPLY_CLOCK_GUARD_PATCH=false the cells back, step, arrive, noaccess and login
# (their last checks), crash, burst, wrong and restore fail; the others guard against side effects.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

repo_root=$(cd "$(dirname "$0")/../.." && pwd)
image="${1:-ldapium:e2e}"
# the Dockerfile's exporter builder, pinned by digest there; it has a C compiler
compiler=$(awk '/^FROM golang:/ {print $2; exit}' "${repo_root}/image/Dockerfile")
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="clockGuardPw1"
userpw="clockUserPw1"
prefix="${PREFIX:-ldapium-cg541}"
net="${prefix}-net-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
work=$(mktemp -d)
fail=0

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
die() { bad "$1"; exit 1; }
node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

remove_nodes() {
  local i
  for i in 1 2 wrong vol; do docker rm -fv "$(node "$i")" >/dev/null 2>&1 || true; done
}
cleanup() {
  rm -rf "$work"
  remove_nodes
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT

wait_for() { # seconds command...
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.2
  done
}
search() { # n args...
  local n="$1"
  shift
  docker exec "$(node "$n")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
serving() { # n
  [ "$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null)" = slapd ] &&
    search "$1" -b "$base" -s base 1.1 >/dev/null 2>&1
}
start() { # n [docker args...]
  local n="$1"
  shift
  docker create --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" --network-alias "n$n" \
    -e LD_PRELOAD=/usr/local/lib/clockshift.so -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" \
    "$@" "$image" >/dev/null
  docker cp -q "$work/clockshift.so" "$(node "$n"):/usr/local/lib/clockshift.so"
  docker start "$(node "$n")" >/dev/null
}
cluster() { # [docker args...], for both nodes
  local i
  remove_nodes
  for i in 1 2; do
    start "$i" -e LDAP_REPLICATION_ENABLED=true -e LDAP_SERVER_ID="$i" \
      -e LDAP_REPLICATION_PEERS="ldap://n1:389,ldap://n2:389" "$@"
  done
  for i in 1 2; do wait_for 120 serving "$i" || die "node $i is not serving"; done
  for i in 1 2; do add "before$i" | write "$i" >/dev/null; done
  wait_for 60 has 2 before1 || die "node 2 does not follow node 1"
  wait_for 60 has 1 before2 || die "node 1 does not follow node 2"
}
in_node() { docker exec "$(node "$1")" bash -c "$2"; } # n script
offset() { in_node "$1" "echo $2 >/tmp/.o && mv /tmp/.o /tmp/clock-offset"; } # n seconds

add() { printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: person\nsn: x\ndescription: old\n\n' "$1" "$base"; }
user() { printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: person\nsn: x\ndescription: old\nuserPassword: %s\n\n' "$1" "$base" "$userpw"; }
change() { printf 'dn: cn=%s,%s\nchangetype: modify\nreplace: description\ndescription: %s\n\n' "$1" "$base" "$2"; }
delete() { printf 'dn: cn=%s,%s\nchangetype: delete\n\n' "$1" "$base"; }
rename() { printf 'dn: cn=%s,%s\nchangetype: modrdn\nnewrdn: cn=%s\ndeleteoldrdn: 1\n\n' "$1" "$base" "$2"; }
# LDIF on stdin; prints the LDAP result code of every failed write ("" when all succeeded)
write() { # n [bind dn]
  local out dn="${2:-$admin}" p="$pw"
  [ "$dn" = "$admin" ] || p="$userpw"
  out=$(docker exec -i "$(node "$1")" ldapmodify -c -x -H "$ldapi" -D "$dn" -w "$p" 2>&1) || true
  printf '%s\n' "$out" >>"$work/write.log"
  printf '%s\n' "$out" | sed -n 's/^ldap_[a-z]*: .*(\([0-9]*\))$/\1/p' | tr '\n' ' ' | sed 's/ $//'
}
has() { search "$1" -b "cn=$2,$base" -s base 1.1 >/dev/null 2>&1; } # n cn
says() { # n cn description
  local out
  out=$(search "$1" -b "cn=$2,$base" -s base description 2>/dev/null) || return 1
  [[ "$out" == *"description: $3"* ]]
}
dump() { search "$1" -b "$base" '*' entryUUID entryCSN | grep -v '^userPassword' | LC_ALL=C sort; } # n
same() { [ "$(dump 1)" = "$(dump 2)" ]; }
got() { # label want result
  if [ "$2" = "$3" ]; then ok "$1: ${2:-accepted}"; else bad "$1: want '${2:-accepted}', got '${3:-accepted}'"; fi
}
equal() { # label
  if wait_for 60 same; then ok "$1: both nodes are equal"; else bad "$1: the nodes differ"; fi
}

cell_back() {
  local t before out
  cluster
  { add e1; add e2; add e3; user u1; } | write 1 >/dev/null
  wait_for 60 has 2 u1 || die "u1 did not arrive"
  before=$(dump 1)
  offset 1 -60
  t=$SECONDS
  got "add with the clock 60 s back" 51 "$(add new1 | write 1)"
  got "modify" 51 "$(change e1 new | write 1)"
  got "delete" 51 "$(delete e2 | write 1)"
  got "modrdn" 51 "$(rename e3 r3 | write 1)"
  out=$(docker exec "$(node 1)" ldappasswd -x -H "$ldapi" -D "$admin" -w "$pw" -s newUserPw2 "cn=u1,$base" 2>&1) || true
  if [[ "$out" == *"(51)"* ]]; then ok "password change: 51"; else bad "password change: want 51"; fi
  if [ "$(dump 1)" = "$before" ]; then ok "nothing was stored"; else bad "a refused write changed node 1"; fi
  if [[ "$(cat "$work/write.log")" == *"the clock of this server is behind"* ]]; then
    ok "the client is told why"
  else
    bad "the answer does not name the clock"
  fi
  out=$(docker logs "$(node 1)" 2>&1 | grep 'clock guard:' || true)
  if [ "$(printf '%s\n' "$out" | grep -c .)" = 1 ]; then ok "one log line"; else bad "want one log line, got: $out"; fi
  got "node 2, whose clock is right, takes writes" "" "$(add other | write 2)"
  if wait_for 30 has 1 other; then ok "replicated writes are not refused"; else bad "node 1 refused a replicated write"; fi
  accepted() { [ -z "$(add new1 | write 1)" ]; }
  if wait_for 90 accepted; then ok "accepted again after $((SECONDS - t)) s"; else bad "still refused after 90 s"; fi
  got "the other writes, repeated" "" "$({ change e1 new; delete e2; rename e3 r3; } | write 1)"
  equal "after the repeated writes"
  if has 2 new1 && says 2 e1 new && ! has 2 e2 && has 2 r3; then ok "node 2 has them all"; else bad "node 2 lacks a repeated write"; fi
}

cell_step() {
  cluster
  got "a write before the step" "" "$(add s0 | write 1)"
  in_node 1 'echo -30 >/tmp/step-at-csn'
  got "add while the clock steps back 30 s" 51 "$(add s1 | write 1)"
  in_node 1 'test ! -e /tmp/step-at-csn' || die "condition not met: the clock did not step"
  offset 1 0
  got "the same add with the clock right" "" "$(add s1 | write 1)"
  in_node 1 'echo -30 >/tmp/step-at-csn'
  got "modify while the clock steps back 30 s" 51 "$(change s0 new | write 1)"
  offset 1 0
  # the number that was compared must be the one that is stored, not a second look at the clock
  in_node 1 'echo -30 >/tmp/step-after-csn'
  got "add with the step right after its number was made" "" "$(add s2 | write 1)"
  in_node 1 'test ! -e /tmp/step-after-csn' || die "condition not met: the clock did not step"
  offset 1 0
  equal "after the steps"
}

cell_arrive() {
  local rc
  cluster
  add a1 | write 1 >/dev/null
  wait_for 60 has 2 a1 || die "a1 did not arrive"
  offset 2 20
  in_node 1 'echo x >/tmp/hold-next-txn'
  change a1 from1 | write 1 >"$work/rc" &
  wait_for 20 in_node 1 'test -e /tmp/txn-held' || die "condition not met: the write is not held"
  change a1 from2 | write 2 >/dev/null
  wait_for 20 says 1 a1 from2 || die "condition not met: the newer change did not arrive during the write"
  in_node 1 'echo x >/tmp/release-txn'
  wait $!
  rc=$(cat "$work/rc")
  got "modify overtaken by a newer change of the entry" 51 "$rc"
  equal "after the overtaken change"
}

cell_noaccess() {
  local round
  cluster
  { user nobody1; add fresh; add stale; } | write 1 >/dev/null
  wait_for 60 has 2 stale || die "stale did not arrive"
  for round in "right clocks" "the entry changed by a node 1 h ahead" "own clock 60 s back"; do
    case "$round" in
      the*) offset 2 3600; change fresh ahead | write 2 >/dev/null; wait_for 30 says 1 fresh ahead || die "the change did not arrive" ;;
      own*) offset 1 -60 ;;
    esac
    got "no write access, $round: modify" 50 "$(change fresh x | write 1 "cn=nobody1,$base")"
    got "no write access, $round: modify of an old entry" 50 "$(change stale x | write 1 "cn=nobody1,$base")"
    got "no write access, $round: add, delete, modrdn" "50 50 50" \
      "$({ add n9; delete fresh; rename fresh n8; } | write 1 "cn=nobody1,$base")"
  done
  got "with write access the entry that is ahead is refused" 51 "$(change fresh x | write 1)"
}

cell_failed() {
  cluster
  offset 1 3600
  got "add of an existing entry, clock 1 h ahead" 68 "$(add before1 | write 1)"
  got "change of a missing entry" 32 "$(change missing x | write 1)"
  offset 1 0
  got "add after the clock was corrected" "" "$(add f1 | write 1)"
  equal "after the correction"
}

cell_login() {
  local ms out csn
  cluster -e LDAP_LASTBIND_ENABLED=true -e LDAP_LASTBIND_PRECISION=0
  user u1 | write 1 >/dev/null
  wait_for 60 has 2 u1 || die "u1 did not arrive"
  offset 2 3600
  change u1 ahead | write 2 >/dev/null
  wait_for 30 says 1 u1 ahead || die "the change did not arrive"
  csn=$(search 1 -b "cn=u1,$base" -s base entryCSN)
  login() { # password; prints "<exit> <ms>"
    in_node 1 "a=\$(date +%s%N); ldapwhoami -x -H '$ldapi' -D 'cn=u1,$base' -w '$1' >/dev/null 2>&1; r=\$?; echo \$r \$(((\$(date +%s%N)-a)/1000000))"
  }
  out=$(login "$userpw")
  ms=${out#* }
  if [ "${out% *}" = 0 ] && [ "$ms" -lt 1000 ]; then ok "login on an entry that is 1 h ahead: $ms ms"; else bad "login: exit and ms $out"; fi
  out=$(login wrongpassword)
  ms=${out#* }
  if [ "${out% *}" = 49 ] && [ "$ms" -lt 1000 ]; then ok "wrong password: 49 after $ms ms"; else bad "wrong password: exit and ms $out"; fi
  out=$(search 1 -b "cn=u1,$base" -s base pwdLastSuccess pwdFailureTime)
  if [[ "$out" == *pwdLastSuccess* && "$out" == *pwdFailureTime* ]]; then ok "both are recorded on node 1"; else bad "not recorded: $out"; fi
  if [ "$(search 1 -b "cn=u1,$base" -s base entryCSN)" = "$csn" ]; then
    ok "the entry keeps its newer change number"
  else
    bad "a login gave the entry an older change number"
  fi
}

cell_normal() {
  local k out
  cluster
  load() { # tag: 4 clients on each node, 50 adds and 50 changes each
    local n
    for n in 1 2; do
      for k in 1 2 3 4; do
        awk -v p="$1$n$k" -v s="$base" 'BEGIN {
          for (i = 1; i <= 50; i++) printf "dn: cn=%s-%d,%s\nchangetype: add\nobjectClass: person\nsn: x\n\n", p, i, s
          for (i = 1; i <= 50; i++) printf "dn: cn=%s-%d,%s\nchangetype: modify\nreplace: description\ndescription: new\n\n", p, i, s
        }' | write "$n" >"$work/load.$n.$k" &
      done
    done
    # one entry, changed on both nodes in turn
    for k in $(seq 1 15); do change before1 "$1-$k-1" | write 1; change before1 "$1-$k-2" | write 2; done >"$work/load.x"
    wait
    out=$(cat "$work"/load.*)
    rm -f "$work"/load.*
  }
  load a
  got "800 writes and 30 changes of one entry, clocks right" "" "$out"
  offset 2 0.02
  load b
  got "the same with the clocks 20 ms apart" "" "$out"
  offset 1 -0.02
  load c
  got "the same after the clock went back 20 ms" "" "$out"
  # the clock goes back between two writes that follow each other at once
  offset 1 0
  sleep 0.1
  in_node 1 'echo -0.045 >/tmp/step-after-csn'
  got "20 adds, the clock goes back 45 ms after the first" "" "$(for k in $(seq 1 20); do add "g$k"; done | write 1)"
  equal "after the load"
}

cell_crash() {
  cluster
  # two writes start the ten minutes in which syncprov does not store contextCSN again, so 5
  # minutes ahead: only the delete itself can have stored it
  { add d1; add d0; } | write 1 >/dev/null
  wait_for 60 has 2 d1 || die "d1 did not arrive"
  offset 1 300
  got "delete, clock 5 minutes ahead" "" "$(delete d1 | write 1)"
  gone() { ! has 2 d1; }
  wait_for 30 gone || die "the delete did not arrive"
  docker kill -s KILL "$(node 1)" >/dev/null
  docker stop -t 20 "$(node 2)" >/dev/null
  docker start "$(node 1)" >/dev/null
  offset 1 0
  wait_for 120 serving 1 || die "node 1 does not serve after the kill"
  got "add after SIGKILL, alone, clock corrected" 51 "$(add d2 | write 1)"
}

# the newest contextCSN of serverID 1 that a node holds
csn1() { search "$1" -b "$base" -s base contextCSN | sed -n 's/^contextCSN: \(.*#001#.*\)$/\1/p'; }
kill_n1() { docker kill -s KILL "$(node 1)" >/dev/null && docker start "$(node 1)" >/dev/null && wait_for 120 serving 1; }

cell_burst() {
  local stored last
  cluster
  { add d1; add d2; } | write 1 >/dev/null
  wait_for 60 has 2 d2 || die "d2 did not arrive"
  # both deletes within one second, 0.6 s apart: only the first one stores contextCSN
  docker exec -e A="$(delete d1)" -e B="$(delete d2)" "$(node 1)" bash -c \
    "while [ \$(date +%-N) -gt 100000000 ]; do sleep 0.01; done
     { printf '%s\n\n' \"\$A\"; sleep 0.6; printf '%s\n\n' \"\$B\"; } | ldapmodify -x -H '$ldapi' -D '$admin' -w '$pw'" >/dev/null
  gone() { ! has 2 d2; }
  wait_for 30 gone || die "the deletes did not arrive"
  last=$(csn1 2)
  docker stop -t 20 "$(node 2)" >/dev/null
  kill_n1 || die "node 1 does not serve after the kill"
  stored=$(csn1 1)
  # without the guard nothing stores a delete at once, and the condition cannot be set up
  [ "${stored:0:14}" = "${last:0:14}" ] || { bad "condition not met: stored $stored, last delete $last"; return 0; }
  printf 'stored after SIGKILL %s, last delete %s\n' "$stored" "$last"
  # slapd's clock 0.3 s before the last delete, later than the stored number
  in_node 1 "t=\$(date -u -d '${last:0:4}-${last:4:2}-${last:6:2} ${last:8:2}:${last:10:2}:${last:12:2}.${last:15:6}' +%s.%N)
    awk -v t=\$t -v n=\$(date +%s.%N) 'BEGIN { printf \"%.6f\\n\", t - n - 0.3 }' >/tmp/.o && mv /tmp/.o /tmp/clock-offset"
  got "add 0.3 s before the last delete, alone after SIGKILL" 51 "$(add d3 | write 1)"
  offset 1 0
  docker start "$(node 2)" >/dev/null
  wait_for 120 serving 2 || die "node 2 is not serving"
  got "the same add with the clock right" "" "$(add d3 | write 1)"
  equal "after the burst"
  # restarts move nothing and, more than a second after the last change, refuse nothing
  stored=$(csn1 1)
  for _ in 1 2; do kill_n1 || die "node 1 does not serve after the kills"; done
  docker restart -t 20 "$(node 1)" >/dev/null
  wait_for 120 serving 1 || die "node 1 does not serve after the restart"
  got "the newest number after two kills and a restart, idle" "$stored" "$(csn1 1)"
  got "add right after them" "" "$(add d4 | write 1)"
  equal "after the restarts"
}

cell_wrong() {
  local rc=0 t
  cluster
  user u1 | write 1 >/dev/null
  wait_for 60 has 2 u1 || die "u1 did not arrive"
  offset 1 20
  t=$SECONDS
  docker exec "$(node 1)" ldapwhoami -x -H "$ldapi" -D "cn=u1,$base" -w wrongpassword >/dev/null 2>&1 || rc=$?
  got "a wrong password, clock 20 s ahead" 49 "$rc"
  offset 1 0
  got "add on that node after the correction" 51 "$(add w1 | write 1)"
  got "add on the other node" "" "$(add w2 | write 2)"
  accepted() { [ -z "$(add w1 | write 1)" ]; }
  if wait_for 90 accepted; then ok "accepted again after $((SECONDS - t)) s"; else bad "still refused after 90 s"; fi
  equal "after the wrong password"
}

# run a shell command on node 1's data while that node is stopped
on_data() {
  docker run --rm --name "$(node vol)" --network none --volumes-from "$(node 1)" --entrypoint sh "$image" \
    -c "cd /var/lib/openldap/data && $1"
}

cell_restore() {
  local rc newest
  cluster
  add r1 | write 1 >/dev/null
  wait_for 60 has 2 r1 || die "r1 did not arrive"
  docker stop -t 20 "$(node 1)" >/dev/null
  on_data 'cp -a mdb .backup'
  docker start "$(node 1)" >/dev/null
  wait_for 120 serving 1 || die "node 1 does not serve"
  # its newest changes after the copy, 5 minutes ahead, are an add and a delete of the same entry: the
  # restored node is sent no entry for them and can learn that number only from the contextCSN of its peer
  offset 1 300
  got "add and delete after the copy, clock 5 minutes ahead" "" "$({ add gone1; delete gone1; } | write 1)"
  newest=$(csn1 1)
  sent() { [ "$(csn1 2)" = "$newest" ]; }
  wait_for 30 sent || die "node 2 did not get the delete"
  offset 1 0
  docker stop -t 20 "$(node 1)" >/dev/null
  on_data 'rm -f mdb/*.mdb && cp -a .backup/. mdb/'
  # A newer change of node 2 makes node 2's number the one the restored node records the whole
  # catch-up under; without it, node 1's own number would be noted on that path as well
  offset 2 600
  got "a later change on node 2, clock 10 minutes ahead" "" "$(add ahead2 | write 2)"
  offset 2 0
  docker start "$(node 1)" >/dev/null
  wait_for 120 serving 1 || die "node 1 does not serve after the restore"
  caught_up() { [ "$(csn1 1)" = "$newest" ]; }
  wait_for 60 caught_up || die "node 1 did not catch up"
  wait_for 30 has 1 ahead2 || die "node 1 did not get the change of node 2"
  rc=$(add r2 | write 1)
  got "add on the restored node, behind its own number held by the peer" 51 "$rc"
  if [ -z "$rc" ]; then
    wait_for 30 has 2 r2 || bad "the accepted add is LOST on node 2"
  fi
}

cell_off() {
  local out
  cluster -e LDAP_REPLICATION_CLOCK_GUARD=0
  out=$(docker logs "$(node 1)" 2>&1 | grep 'WARNING: LDAP_REPLICATION_CLOCK_GUARD=false' || true)
  if [ -n "$out" ]; then ok "the log warns"; else bad "no warning in the log"; fi
  offset 1 -60
  got "add with the clock 60 s back and the guard off" "" "$(add o1 | write 1)"
  got "a later write of node 2" "" "$(add o2 | write 2)"
  wait_for 30 has 1 o2 || bad "o2 did not arrive"
  if has 2 o1; then bad "condition not met: the write was not lost, so the guard-off path shows nothing"; else ok "it is lost on node 2, as without the patch"; fi
  docker run -d --name "$(node wrong)" -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" \
    -e LDAP_REPLICATION_ENABLED=true -e LDAP_SERVER_ID=1 -e LDAP_REPLICATION_PEERS="ldap://n1:389,ldap://n2:389" \
    -e LDAP_REPLICATION_CLOCK_GUARD=maybe "$image" >/dev/null
  stopped() { [ "$(docker inspect -f '{{.State.Running}}' "$(node wrong)")" = false ]; }
  wait_for 30 stopped || bad "a wrong value was accepted"
  out=$(docker logs "$(node wrong)" 2>&1)
  if [[ "$out" == *"LDAP_REPLICATION_CLOCK_GUARD must be true, false, 1 or 0"* ]]; then ok "a wrong value is named"; else bad "wrong value: $(printf '%s\n' "$out" | tail -n 1)"; fi
}

cell_single() {
  remove_nodes
  start 1
  wait_for 120 serving 1 || die "the node is not serving"
  add x1 | write 1 >/dev/null
  offset 1 -60
  got "single node, clock 60 s back" "" "$({ add x2; change x1 new; delete x2; } | write 1)"
}

# compiled in a container, streamed both ways: a VM-backed Docker does not see every host directory
tar --no-xattrs -C "${repo_root}/scripts/test/fixtures/clockshift" -cf - clockshift.c clockguard.c |
  docker run --rm -i --name "${prefix}-cc-$$" "$compiler" sh -c \
    'cd /tmp && tar xf - && gcc -shared -fPIC -O2 -Wall -Werror -o c.so clockshift.c clockguard.c -ldl && cat c.so' \
    >"$work/clockshift.so"
chmod 644 "$work/clockshift.so"

docker network create "$net" >/dev/null
for c in ${CELLS:-back step arrive noaccess failed login normal crash burst wrong restore off single}; do
  printf '== cell %s\n' "$c"
  : >"$work/write.log"
  "cell_$c"
done
exit "$fail"
