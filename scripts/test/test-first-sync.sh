#!/usr/bin/env bash
# The cell_* functions are dispatched by name at the bottom.
# shellcheck disable=SC2317,SC2329
# Live cells for issue #534 (docs/changes/issue-534): a node's first copy of the data runs
# closed, survives interruptions and never costs the peers an entry.
#
# Usage: scripts/test/test-first-sync.sh [image]
#   image defaults to ldapium:e2e. Requires Docker. SHARD (long|short) or CELLS selects cells (default: all, see
#   the end of the file); JOBS (default 4) cells run at once, each with its own containers
#   (3 per cell, "grow" has 5); PREFIX (default ldapium-fs534) names the resources; PER_NODE
#   (default 1500) the entries written on each of the 3 nodes of the template; VICTIM_CPUS
#   (default 0.3) slows the node under test so that it can be caught mid-copy; RECHECK
#   (default "30 90") the seconds after convergence at which the nodes are compared again.
#   A cell that runs CELL_DEADLINE seconds (default 900), or is still running SUITE_DEADLINE
#   seconds after the script started (default 0: no such limit), fails: its log and the state
#   of its nodes are printed and it is ended (#566).
#   Only "$PREFIX-*-$$" resources are removed on exit.
set -euo pipefail
# Never pipe into `grep -q` (SIGPIPE + pipefail): match captured variables.

image="${1:-ldapium:e2e}"
base="dc=example,dc=org"
admin="cn=admin,${base}"
pw="firstSyncAdminPw1"
idpw="Zq7-Wm4_Lk9.Rt2+Xv5=Bn8~Hc3!Jd6%Fg1^Sa0"
prefix="${PREFIX:-ldapium-fs534}"
root_prefix="$prefix"
recheck="${RECHECK:-30 90}"
jobs_max="${JOBS:-4}"
per_node="${PER_NODE:-1500}"
victim_cpus="${VICTIM_CPUS:-0.3}"
cell_deadline="${CELL_DEADLINE:-900}"
suite_deadline="${SUITE_DEADLINE:-0}"
for v in "$cell_deadline" "$suite_deadline"; do
  case "$v" in '' | *[!0-9]*) echo "CELL_DEADLINE and SUITE_DEADLINE must be whole numbers of seconds" >&2; exit 2 ;; esac
done
net="${prefix}-net-$$"
certs="${prefix}-certs-$$"
tpl="${prefix}-tpl-$$"
ldapi="ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi"
override=/var/lib/openldap/run/confirm-first-sync
tmp="$(mktemp -d)"
all_cells="kill1 stop1 kill2 stop2 clientops noise bounce shortpeer unlisted unseen unnamed unnamedcut older nocsn flapping flapgap restricted twodedicated gate badstate maplimit renamed hidden renamecopy peerglue endlessrename busy pwfile rejectedadmin behindpeer behinddown crowded skew shrink empty2 empty4 lost frozen lag override two atdone restarts legacy legacykill legacyrefuse legacywait standalone dedicated tls grow marker notready earlystop"
fail=0
scheme=ldap
port=389
nodes=3

ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }
has() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }
node() { printf '%s-n%s-%s' "$prefix" "$1" "$$"; }

# Every container carries the labels of this run and of its cell, so that the helpers of an
# ended cell, which have no name, can be removed too.
docker() {
  if [ "${1:-}" = run ]; then
    shift
    command docker run --label "ldapium.test.run=${root_prefix}-$$" --label "ldapium.test.cell=${prefix}-$$" "$@"
  else
    command docker "$@"
  fi
}
remove_labelled() { # label=value
  local ids
  ids="$(docker ps -aq --filter "label=$1" || true)"
  # word splitting of the id list is intended
  # shellcheck disable=SC2086
  [ -z "$ids" ] || docker rm -fv $ids >/dev/null 2>&1 || true
}
remove_node() {
  docker rm -fv "$(node "$1")" >/dev/null 2>&1 || true
  docker volume rm -f "$(node "$1")-cfg" "$(node "$1")-data" "$(node "$1")-run" >/dev/null 2>&1 || true
}
reset() { local i; for i in 1 2 3 4 5; do remove_node "$i"; done; }
cleanup() {
  local c
  remove_labelled "ldapium.test.run=${root_prefix}-$$"
  # shellcheck disable=SC2030,SC2031 # each cell renames its resources in its own subshell
  for c in $all_cells tpl; do (prefix="${root_prefix}-$c"; reset); done
  for c in $all_cells; do docker volume rm -f "${root_prefix}-$c-certs-$$" "${root_prefix}-$c-slow-$$" >/dev/null 2>&1 || true; done
  docker volume rm -f "$tpl" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

peers() {
  local i out=""
  for ((i = 1; i <= nodes; i++)); do out="${out}${out:+,}${scheme}://$(node "$i"):${port}"; done
  printf '%s' "$out"
}
start() { # n [docker run args...]
  local n="$1"
  shift
  docker rm -f "$(node "$n")" >/dev/null 2>&1 || true
  docker run -d --name "$(node "$n")" --hostname "$(node "$n")" --network "$net" \
    -v "$(node "$n")-cfg:/etc/openldap/slapd.d" -v "$(node "$n")-data:/var/lib/openldap/data" \
    -e LDAP_ROOT_DN="$base" -e LDAP_ADMIN_PASSWORD="$pw" -e LDAP_REPLICATION_ENABLED=true \
    -e LDAP_SERVER_ID="$n" -e LDAP_REPLICATION_PEERS="$(peers)" "$@" "$image" >/dev/null
}
logs() { docker logs "$(node "$1")" 2>&1; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$(node "$1")" 2>/dev/null)" = true ]; }
health() { docker exec "$(node "$1")" ldapwhoami -Y EXTERNAL -H "$ldapi" >/dev/null 2>&1; }
ready() { # n
  local w=0
  while [ "$w" -lt 180 ]; do
    health "$1" && return 0
    sleep 1
    w=$((w + 1))
  done
  bad "node $1 never answered the health probe"
  logs "$1" | tail -20 >&2
  return 1
}
search() { # n args...
  local n="$1"
  shift
  docker exec "$(node "$n")" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -D "$admin" -w "$pw" "$@"
}
count() { { search "$1" -b "$base" 1.1 2>/dev/null || true; } | grep -c '^dn:' || true; }
# bounded <seconds> <command...>: the command is killed when it does not answer in time.
bounded() {
  local s="$1" p w=0
  shift
  # env: the process to kill is the command itself, not a subshell of the docker function
  env "$@" 2>&1 &
  p=$!
  while kill -0 "$p" 2>/dev/null; do
    if [ "$w" -ge $((s * 10)) ]; then
      kill -KILL "$p" 2>/dev/null || true
      echo "(no answer within ${s}s)"
      break
    fi
    sleep 0.1
    w=$((w + 1))
  done
  wait "$p" 2>/dev/null
}
redact() { # text
  local out="$1" s
  for s in "$pw" "$idpw" "replPassword534 retry=" replPassword534 alicePassword534 anotherAdminPw534; do
    out="${out//"$s"/<redacted>}"
  done
  printf '%s\n' "$out" | sed -E 's/(userPassword|credentials|olcRootPW)(::|:|=) *("[^"]*"|[^ ]+)/\1\2<redacted>/g'
}
# What each node of the cell is doing (#566). Every command is bounded and none is fatal.
# shellcheck disable=SC2030,SC2031 # prefix is that of the cell's subshell
diagnose() {
  local i n st out all first procs db
  # run in the node: only counts and contextCSN leave the dump, never an entry
  # shellcheck disable=SC2016
  db='{ slapcat -n 1 -F /etc/openldap/slapd.d -o ldif-wrap=no 2>/dev/null || echo "rc $?"; } |
    awk "/^dn:/{n++} /^contextCSN:/{print} /^rc /{e=\$2} END{print \"entries: \" n+0 (e ? \" (slapcat failed, rc \" e \")\" : \"\")}"'
  # shellcheck disable=SC2016
  procs='up=$(cut -d. -f1 /proc/uptime); hz=$(getconf CLK_TCK); echo "pid 1 comm: $(cat /proc/1/comm)"
    for p in /proc/[0-9]*; do
      [ "$p" != "/proc/$$" ] && s=$(sed "s/.*) //" "$p/stat" 2>/dev/null) && [ -n "$s" ] || continue
      set -- $s
      echo "pid ${p#/proc/} ppid $2 state $1 for $((up - ${20} / hz))s: $(tr "\0" " " 2>/dev/null < "$p/cmdline")"
    done'
  printf -- '--- diagnose %s, %s\n' "$prefix" "$(date -u +%H:%M:%SZ)"
  for i in 1 2 3 4 5; do
    n="$(node "$i")"
    st="$(bounded 5 docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} oomkilled={{.State.OOMKilled}} started={{.State.StartedAt}} finished={{.State.FinishedAt}}' "$n")"
    case "$st" in *"No such"* | *"no such"*) continue ;; esac
    out="$(
      printf 'state: %s\n' "$st"
      first="$(bounded 5 docker cp "$n:/var/lib/openldap/data/.first-sync" - | tar -xOf - 2>/dev/null)"
      printf '.first-sync: %s\n' "${first:-(not read)}"
      case "$st" in
        (exited* | created* | dead*) # bash 3.2 needs the "(" inside $( )
          bounded 10 docker run --rm --label "ldapium.test.run=${root_prefix}-$$" --label "ldapium.test.cell=${prefix}-$$" --name "$n-diag" --network none --entrypoint sh \
            -v "$n-cfg:/etc/openldap/slapd.d" -v "$n-data:/var/lib/openldap/data" "$image" -c "$db"
          bounded 5 docker rm -f "$n-diag" >/dev/null ;;
        (*)
          bounded 5 docker exec "$n" sh -c "$procs"
          bounded 10 docker exec "$n" sh -c "$db" ;;
      esac
      all="$(bounded 10 docker logs -t "$n")"
      echo "last entrypoint lines:"
      printf '%s\n' "$all" | grep -a '\[entrypoint\]' | tail -20
      echo "last log lines:"
      printf '%s\n' "$all" | tail -20
    )"
    # redacted as whole lines: a password cut in two would not be found
    redact "$out" | cut -c1-500 | sed "s/^/[${prefix#"$root_prefix"-} n$i] /"
  done
  printf -- '--- end of diagnose %s\n' "$prefix"
}
# ended <n...> -> name and status of those nodes whose container has ended
ended() {
  local i names=()
  for i in "$@"; do names+=("$(node "$i")"); done
  docker inspect -f '{{.Name}} {{.State.Status}}' "${names[@]}" 2>/dev/null | grep -E ' (exited|dead)$' || true
}
# "Serving": the normal slapd runs (the entrypoint execed it) and answers. A node whose
# container has ended is not waited for, nor, with need_all set, is any node of the cluster.
serving() { # n [seconds]
  local w=0 l i down watch=("$1")
  if [ -n "${need_all:-}" ]; then for ((i = 1; i <= nodes; i++)); do watch+=("$i"); done; fi
  while [ "$w" -lt "${2:-240}" ]; do
    l="$(logs "$1")"
    if has "$l" "starting slapd (pid 1)" && [ "$(docker exec "$(node "$1")" cat /proc/1/comm 2>/dev/null)" = slapd ] &&
      search "$1" -b "$base" -s base 1.1 >/dev/null 2>&1; then return 0; fi
    down="$(ended "${watch[@]}")"
    if [ -n "$down" ]; then
      bad "node $1 cannot serve, a container has ended: $(printf '%s' "$down" | sort -u | tr '\n' ' ')"
      logs "$1" | grep -a entrypoint | tail -8 >&2
      return 1
    fi
    sleep 2
    w=$((w + 2))
  done
  bad "node $1 is not serving after ${2:-240}s"
  logs "$1" | grep -a entrypoint | tail -8 >&2
  return 1
}
modify() { docker exec -i "$(node "$1")" ldapmodify -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null; }
add_device() { printf 'dn: cn=%s,%s\nchangetype: add\nobjectClass: device\n' "$2" "$base" | modify "$1"; }
del_dn() { printf 'dn: %s\nchangetype: delete\n' "$2" | modify "$1"; }
seen() { # n cn seconds: the entry arrived on node n
  local w=0
  until search "$1" -b "cn=$2,$base" -s base 1.1 >/dev/null 2>&1; do
    [ "$w" -lt "${3:-60}" ] || return 1
    sleep 1
    w=$((w + 1))
  done
}

dump() { # node -> one line per attribute incl. entryCSN, then contextCSN, sorted
  search "$1" -b "$base" '(objectClass=*)' '*' entryCSN 2>/dev/null |
    awk '/^dn:/{dn=$0; print dn; next} NF{print dn "|" $0}' | LC_ALL=C sort || true
  search "$1" -b "$base" -s base contextCSN 2>/dev/null | grep '^contextCSN' | LC_ALL=C sort || true
}
dns() { printf '%s\n' "$1" | grep '^dn:' | grep -v '|' | LC_ALL=C sort || true; }
same_on_all() { # -> first node's dump in $same_dump
  local i
  same_dump="$(dump 1)"
  has "$same_dump" "contextCSN:" || return 1
  for ((i = 2; i <= nodes; i++)); do [ "$(dump "$i")" = "$same_dump" ] || return 1; done
}
# converged <label> <expected DN list>: equal DNs, attributes, entryCSN and contextCSN on
# every node, the DN set exactly the expected one, and still so after RECHECK.
converged() {
  local w=0 t last=0 i want got
  while ! same_on_all; do
    if [ "$w" -ge 180 ]; then
      bad "$1: nodes never converged"
      for ((i = 1; i <= nodes; i++)); do printf 'node %s: %s entries\n' "$i" "$(count "$i")" >&2; done
      return 1
    fi
    sleep 3
    w=$((w + 3))
  done
  for t in $recheck; do
    sleep $((t - last))
    last=$t
    same_on_all || { bad "$1: nodes differ ${t}s after converging"; return 1; }
  done
  want="$(printf '%s\n' "$2" | LC_ALL=C sort)"
  got="$(dns "$same_dump")"
  if [ "$got" != "$want" ]; then
    bad "$1: $(printf '%s\n' "$got" | grep -c .) entries instead of $(printf '%s\n' "$want" | grep -c .)"
    { diff <(printf '%s\n' "$want") <(printf '%s\n' "$got") || true; } | head -6 >&2
    return 1
  fi
  ok "$1: $(printf '%s\n' "$want" | grep -c .) entries, all ${nodes} nodes equal (attributes, entryCSN, contextCSN), rechecked after ${recheck}s"
}

# A 3-node cluster with PER_NODE entries authored on each node, all three equal.
# Its DN list goes to $1; extra arguments are passed to every node.
build_cluster() {
  local out="$1" i w=0
  shift
  for i in 1 2 3; do start "$i" "$@"; done
  for i in 1 2 3; do serving "$i"; done
  # one account with a password, for the client operation cell; added first, so that a node
  # caught in its first copy already holds it
  printf 'dn: uid=alice,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: alice\ncn: alice\nsn: a\nuserPassword: alicePassword534\n' "$base" | modify 2
  for i in 1 2 3; do
    awk -v n="$per_node" -v s="$i" -v b="$base" 'BEGIN {
      for (k = 1; k <= n; k++) printf "dn: cn=s%d-%05d,%s\nchangetype: add\nobjectClass: device\ndescription: authored on node %d\n\n", s, k, b, s
    }' | modify "$i"
  done
  until same_on_all && [ "$(dns "$same_dump" | grep -c 'cn=s')" = $((3 * per_node)) ]; do
    [ "$w" -lt 300 ] || { bad "cluster: seed data never converged"; exit 1; }
    sleep 3
    w=$((w + 3))
  done
  dns "$same_dump" > "$out"
  total=$(grep -c . "$out")
}
# The template is such a cluster, stopped cleanly. Cells copy its volumes, so peer lists and
# serverIDs are re-rendered per cell.
make_template() {
  local i
  prefix="${root_prefix}-tpl"
  build_cluster "$tmp/template.dns"
  docker volume create "$tpl" >/dev/null
  for i in 1 2 3; do
    docker stop -t 60 "$(node "$i")" >/dev/null
    docker run --rm --user 0 --entrypoint sh -v "$(node "$i")-cfg:/a:ro" -v "$(node "$i")-data:/b:ro" -v "${tpl}:/t" "$image" \
      -c "mkdir -p /t/$i && cp -a /a /t/$i/c && cp -a /b /t/$i/d"
  done
  reset
  ok "template: $total entries on 3 nodes"
}
load() { # n...: fresh volumes of node n from the template
  local i
  for i in "$@"; do
    remove_node "$i"
    docker run --rm --user 0 --entrypoint sh -v "$(node "$i")-cfg:/a" -v "$(node "$i")-data:/b" -v "${tpl}:/t:ro" "$image" \
      -c "cp -a /t/$i/c/. /a/ && cp -a /t/$i/d/. /b/ && chown -R 999:999 /a /b"
  done
}
# cluster_without <victim> [docker run args...]: the other two nodes of the template run.
cluster_without() {
  local v="$1" i
  shift
  reset
  for i in 1 2 3; do [ "$i" = "$v" ] || { load "$i"; start "$i" "$@"; }; done
  for i in 1 2 3; do [ "$i" = "$v" ] || serving "$i"; done
}
others() { local i; for i in 1 2 3; do [ "$i" = "$1" ] || printf '%s\n' "$i"; done; }
# send_buffer <n> "<min default max>": the TCP send buffer of node n's network namespace
# (works on a paused container too).
send_buffer() {
  docker run --rm --privileged --user 0 --network "container:$(node "$1")" --entrypoint sh "$image" \
    -c 'echo "$1" > /proc/sys/net/ipv4/tcp_wmem' _ "$2"
}
# midcopy <victim> <docker run args...>: start the empty victim, freeze its peers once it
# holds part of the data. What a frozen peer has already written stays in socket buffers and
# still arrives, so those are kept small, and the node counts as mid-copy only when the
# count has stopped moving below the total. The count runs inside the slowed container, so a
# busy machine can miss the moment: then the node starts over, slower.
midcopy() {
  local v="$1" c w p cpus="$victim_cpus" attempt last same wmem
  shift
  wmem="$(docker exec "$(node "$(others "$v" | head -n 1)")" cat /proc/sys/net/ipv4/tcp_wmem)"
  for attempt in 1 2 3 4; do
    for p in $(others "$v"); do send_buffer "$p" "4096 16384 32768" || bad "cannot set the send buffer of node $p"; done
    start "$v" --cpus "$cpus" --sysctl "net.ipv4.tcp_rmem=4096 16384 65536" "$@"
    c=0
    w=0
    while [ "$c" -lt 1 ]; do
      [ "$w" -lt 600 ] || { bad "node $v never started copying"; logs "$v" | tail -8 >&2; return 1; }
      sleep 0.2
      w=$((w + 1))
      c="$(count "$v")"
    done
    for p in $(others "$v"); do docker pause "$(node "$p")" >/dev/null; done
    last=-1
    same=0
    w=0
    while [ "$same" -lt 5 ] && [ "$w" -lt 300 ]; do
      sleep 1
      w=$((w + 1))
      c="$(count "$v")"
      if [ "$c" = "$last" ]; then same=$((same + 1)); else same=0; fi
      last=$c
    done
    for p in $(others "$v"); do send_buffer "$p" "$wmem" || bad "cannot restore the send buffer of node $p"; done
    if [ "$same" -ge 5 ] && [ "$c" -ge 1 ] && [ "$c" -lt "$total" ] && [ "$(times "$v" 'the copy has arrived')" = 0 ]; then
      printf 'node %s is mid-copy with %s of %s entries (attempt %s)\n' "$v" "$c" "$total" "$attempt"
      return 0
    fi
    thaw "$v"
    remove_node "$v"
    cpus="$(awk -v c="$cpus" 'BEGIN { printf "%.2f", c / 2 }')"
  done
  bad "node $v: no stable mid-copy state in $attempt attempts (last count $c of $total)"
  return 1
}
thaw() { local p; for p in $(others "$1"); do docker unpause "$(node "$p")" >/dev/null; done; }

# Every cell asserts that the condition it is about occurred: a run in which it did not
# fails, and proves nothing.
times() { logs "$1" | grep -c "$2" || true; } # node pattern
occurred() { # n text label
  if has "$(logs "$1")" "$2"; then ok "condition met: $3"; else bad "condition not met: $3"; fi
}
recopied() { # n: the node started a second copy after the interruption
  if [ "$(times "$1" 'first synchronisation: copying from')" -ge 2 ]; then
    ok "condition met: node $1 was interrupted in its copy and copied again"
  else
    bad "condition not met: node $1 did not copy a second time"
  fi
}
started_at() { docker inspect -f '{{.State.StartedAt}}' "$(node "$1")" 2>/dev/null; }
restarted() { # n start-time-before label
  if [ "$(started_at "$1")" != "$2" ]; then ok "condition met: $3"; else bad "condition not met: $3"; fi
}
copy_span() { # n -> start and end of the node's first copy, as docker log timestamps
  docker logs -t "$(node "$1")" 2>&1 |
    awk '/first synchronisation: copying from/ && !a { a = $1 } /the copy has arrived/ && !b { b = $1 } END { print a, b }'
}
overlapped() { # n m: both copies ran at the same time
  local a b c d
  read -r a b <<EOF
$(copy_span "$1")
EOF
  read -r c d <<EOF
$(copy_span "$2")
EOF
  [ -n "$b" ] && [ -n "$d" ] && [[ "$a" < "$d" ]] && [[ "$c" < "$b" ]] && return 0
  printf 'copies (started, arrived): node %s: %s %s; node %s: %s %s\n' "$1" "$a" "$b" "$2" "$c" "$d" >&2
  return 1
}

appears() { # n text seconds: like logged, but quiet and fine-grained
  local end=$((SECONDS + $3))
  until has "$(logs "$1")" "$2"; do
    [ "$SECONDS" -lt "$end" ] && running "$1" || return 1
    sleep 0.2
  done
}
# start_overlapping <docker run args...>: start the empty nodes 1 and 2 so that node 2
# starts its first copy while node 1 is in the middle of its own. Node 2 first asks the
# lower serverID, node 1, about its session log (#524), and does not copy without the
# answer: until then node 1 only crawls, and it is held (25s at the latest, the consumer
# keepalive) from then until node 2 copies. An attempt that does not get there is made
# again with a slower node 1.
start_overlapping() {
  local why="" crawl=0.05 attempt
  for attempt in 1 2 3 4; do
    remove_node 1
    remove_node 2
    start 1 --cpus "$victim_cpus" "$@"
    appears 1 "first synchronisation: copying from" 120 || { why="node 1 never started copying"; break; }
    docker update --cpus "$crawl" "$(node 1)" >/dev/null
    start 2 "$@"
    if ! appears 2 "session log: " 90; then
      why="node 2 did not get past its session log question"
    else
      docker pause "$(node 1)" >/dev/null
      if ! appears 2 "first synchronisation: copying from" 25; then
        why="node 2 did not start copying while node 1 was held"
      elif has "$(logs 1)" "the copy has arrived"; then
        why="node 1 had its copy before node 2 started copying"
      else
        why=""
      fi
      docker unpause "$(node 1)" >/dev/null
    fi
    docker update --cpus "$victim_cpus" "$(node 1)" >/dev/null
    [ -n "$why" ] || return 0
    printf 'attempt %s to overlap the two copies: %s\n' "$attempt" "$why"
    crawl="$(awk -v c="$crawl" 'BEGIN { printf "%.2f", c > 0.02 ? c / 2 : 0.01 }')"
  done
  bad "the two copies could not be made to overlap: $why"
  logs 1 | grep -a entrypoint | tail -8 >&2
  logs 2 | grep -a entrypoint | tail -8 >&2
  return 1
}

interrupted() { # victim kill|stop
  local v="$1"
  cluster_without "$v"
  midcopy "$v"
  check_state "$v" pending
  if [ "$2" = kill ]; then docker kill -s KILL "$(node "$v")" >/dev/null; else docker stop -t 30 "$(node "$v")" >/dev/null; fi
  thaw "$v"
  docker start "$(node "$v")" >/dev/null
  serving "$v"
  recopied "$v"
  converged "serverID $v: $2 during the first copy" "$(cat "$tmp/template.dns")"
}
cell_kill1() { interrupted 1 kill; }
cell_stop1() { interrupted 1 stop; }
cell_kill2() { interrupted 2 kill; }
cell_stop2() { interrupted 2 stop; }

# A node that is still copying shows clients nothing and keeps its entries unchanged.
cell_clientops() {
  local i rc=0 out before after
  cluster_without 1
  midcopy 1
  # the temporary slapd's only consumer: no reconnection (#534), keepalive (D526-1)
  out="$(docker exec "$(node 1)" sh -c 'slapcat -n 0 -F /tmp/ldapium-tmp/first-sync.*/config -o ldif-wrap=no' | grep '^olcSyncrepl: ' || true)"
  if has "$out" 'retry="86400 +"' && has "$out" ' keepalive=10:3:5' &&
    [ "$(grep -o 'keepalive=' <<<"$out" | grep -c .)" = 1 ]; then
    ok "first-copy consumer: retry 86400 +, keepalive=10:3:5 once"
  else
    bad "first-copy consumer: wrong retry or keepalive= ($(printf '%s' "$out" | sed 's/credentials="[^"]*"//'))"
  fi
  before="$(search 1 -b "uid=alice,$base" -s base '*' '+' 2>/dev/null || true)"
  add_device 1 refused-write 2>/dev/null || rc=$?
  if [ "$rc" = 53 ]; then ok "client write while copying: refused (53)"; else bad "client write while copying: rc $rc"; fi
  for i in 1 2 3; do
    docker exec "$(node 1)" ldapwhoami -x -H "$ldapi" -D "uid=alice,$base" -w "notAlice$i" >/dev/null 2>&1 || true
  done
  out="$(docker exec "$(node 1)" ldapsearch -x -LLL -H "$ldapi" -b "$base" 1.1 2>/dev/null || true)"
  if has "$out" "dn:"; then bad "anonymous search sees entries of a copying node"; else ok "anonymous search sees nothing of a copying node"; fi
  after="$(search 1 -b "uid=alice,$base" -s base '*' '+' 2>/dev/null || true)"
  if has "$before" "dn: uid=alice,"; then ok "condition met: the copying node holds the compared entry"; else bad "condition not met: the copying node does not hold uid=alice"; fi
  if [ "$before" = "$after" ]; then ok "entry unchanged on a copying node"; else bad "an entry changed on a copying node"; fi
  check_state 1 pending
  out="$(search 1 -E '!sync=ro' -b "$base" 1.1 2>&1)" && rc=0 || rc=$?
  if [ "$rc" = 12 ] && ! has "$out" "dn:"; then ok "a sync request to a copying node is refused (12)"; else bad "sync request to a copying node: rc $rc"; fi
  if health 1; then ok "a copying node answers the health probe"; else bad "a copying node fails the health probe"; fi
  thaw 1
  serving 1
  converged "client operations during the first copy" "$(cat "$tmp/template.dns")"
}
check_state() { # n value
  local got
  got="$(docker run --rm --entrypoint cat -v "$(node "$1")-data:/d:ro" "$image" /d/.first-sync 2>/dev/null || true)"
  if [ "$got" = "$2" ]; then ok "node $1: state is $2"; else bad "node $1: state is '$got', not $2"; fi
}

# An anonymous client keeps sending requests whose DN and filter are made of the words of
# slapd's own consumer messages. The copy must neither restart nor be held up.
cell_noise() {
  local t0 took noisy attempt cpus="$victim_cpus" heard="" arrived="" text="do_syncrepl: rid=002 rc -1 retrying"
  cluster_without 1
  # the requests must reach the node while it is still copying
  for attempt in 1 2 3; do
  remove_node 1
  rm -f "$tmp/noise.stop"
  t0=$(date +%s)
  start 1 --cpus "$cpus"
  (
    while [ ! -e "$tmp/noise.stop" ]; do
      docker exec "$(node 2)" sh -c '
        for i in 1 2 3 4 5 6 7 8 9 10; do
          ldapsearch -x -o nettimeout=2 -H "ldap://$1" -b "cn=$2,$3" "(cn=$2)" 1.1
          ldapsearch -x -o nettimeout=2 -H "ldap://$1" -b "$3" "(description=$2)" 1.1
          ldapwhoami -x -o nettimeout=2 -H "ldap://$1" -D "cn=$2,$3" -w x
        done' _ "$(node 1)" "$text" "$base" >/dev/null 2>&1 || true
    done
  ) &
  noisy=$!
  serving 1 300 || true
  took=$(($(date +%s) - t0))
  : > "$tmp/noise.stop"
  wait "$noisy" || true
  heard="$(logs 1 | awk -v t="cn=$text" 'index($0, t) && !n { n = NR } END { print n }')"
  arrived="$(logs 1 | awk -v t="the copy has arrived" 'index($0, t) && !n { n = NR } END { print n }')"
  [ -n "$heard" ] && [ -n "$arrived" ] && [ "$heard" -lt "$arrived" ] && break
  printf 'the client text did not arrive during the copy (attempt %s)\n' "$attempt"
  cpus="$(awk -v c="$cpus" 'BEGIN { printf "%.2f", c / 2 }')"
  done
  if [ -n "$heard" ] && [ -n "$arrived" ] && [ "$heard" -lt "$arrived" ]; then
    ok "condition met: the client text reached the log of the node while it copied"
  else
    bad "condition not met: no client request reached the node while it copied"
  fi
  if has "$(logs 1)" "starting again from empty"; then
    bad "client requests made the first copy start again"
  else
    ok "client requests did not restart the first copy (${took}s)"
  fi
  converged "anonymous requests during the first copy" "$(cat "$tmp/template.dns")"
}

# The provider restarts faster than the probe gives up. The consumer must not carry on
# with its half copy: what was deleted meanwhile would stay.
cell_bounce() {
  local src other k attempt want
  cluster_without 1
  want="$(cat "$tmp/template.dns")"
  # The provider is killed while everything is frozen mid-copy, then started again at once.
  # Data already on the way can still finish the copy; such an attempt is repeated.
  for attempt in 1 2 3; do
    remove_node 1
    midcopy 1
    src="$(logs 1 | sed -n 's/.*copying from [a-z]*:\/\/.*-n\([0-9]\)-.*/\1/p' | tail -1)"
    other=$((5 - src))
    docker kill -s KILL "$(node "$src")" >/dev/null
    docker unpause "$(node "$other")" >/dev/null
    k="cn=s2-0000$((attempt + 6)),$base"
    del_dn "$other" "$k" || bad "delete on the other peer"
    want="$(printf '%s\n' "$want" | grep -vxF "dn: $k")"
    total=$((total - 1)) # a complete copy is one entry smaller from now on
    docker start "$(node "$src")" >/dev/null
    serving "$src"
    serving 1 420
    has "$(logs 1)" "starting again from empty" && break
    printf 'the copy finished in spite of the restart (attempt %s)\n' "$attempt"
  done
  occurred 1 "starting again from empty" "the provider restart interrupted the copy"
  converged "provider restarted during the first copy" "$want"
}

# reload <n> <awk program over LDIF paragraphs>: stop the node and reload its database from
# the filtered dump (contextCSN included, so it can stay as it was). The caller starts it.
reload() {
  docker stop -t 30 "$(node "$1")" >/dev/null
  docker run --rm --entrypoint sh -v "$(node "$1")-cfg:/etc/openldap/slapd.d" -v "$(node "$1")-data:/var/lib/openldap/data" \
    -e PROGRAM="$2" "$image" -c '
    set -e
    slapcat -n 1 -o ldif-wrap=no > /tmp/full.ldif
    awk -v RS= -v ORS="\n\n" "$PROGRAM" /tmp/full.ldif > /tmp/new.ldif
    rm /var/lib/openldap/data/mdb/data.mdb
    slapadd -q -n 1 -l /tmp/new.ldif' >/dev/null
}
# shorten <n>: short by two entries, with the same contextCSN.
shorten() { reload "$1" '!/^dn: cn=s3-0000[56],/'; }

# A peer that is short although its contextCSN equals the others' (what an older image can
# leave behind): the new copy must not open on it.
cell_shortpeer() {
  local w=0
  cluster_without 1
  shorten 2
  docker start "$(node 2)" >/dev/null
  serving 2
  printf 'short peer node 2 holds %s entries, node 3 %s\n' "$(count 2)" "$(count 3)"
  [ "$(count 2)" = $((total - 2)) ] || bad "setup: node 2 is not short"
  start 1
  until has "$(logs 1)" "does not match its peers"; do
    if [ "$w" -ge 120 ]; then
      bad "copy from a short peer: node 1 did not notice ($(count 1) of $total)"
      logs 1 | grep -a entrypoint | tail -6 >&2
      return 1
    fi
    sleep 2
    w=$((w + 2))
  done
  ok "copy from a short peer: node 1 stays closed and says why"
  check_state 1 pending
  docker stop -t 30 "$(node 2)" >/dev/null
  remove_node 2
  start 2
  serving 2 420
  docker restart -t 30 "$(node 1)" >/dev/null
  serving 1
  converged "short peer rebuilt, new node restarted" "$(cat "$tmp/template.dns")"
}

# A comparison that cannot be made never counts. The new node replicates as its own
# account; refusing that account paged results on a peer makes the listing fail there (a
# real error) while probes and syncrepl still work.
paged() { # n add|delete
  printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n%s: olcLimits\nolcLimits: dn.exact="uid=repl,%s" size.prtotal=disabled\n' "$2" "$base" |
    docker exec -i "$(node "$1")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
}
# searches node n ended with adminLimitExceeded or unwillingToPerform
refused() { logs "$1" | grep -cE 'SEARCH RESULT tag=101 err=(11|53) ' || true; }
listings() { logs 3 | grep -c 'SRCH attr=entryCSN objectClass$' || true; }
next_listing() { # count-before
  local w=0
  while [ "$(listings)" -le "$1" ]; do
    [ "$w" -lt 600 ] || { bad "node 3 was never listed"; return 1; }
    sleep 0.2
    w=$((w + 1))
  done
}
stays_closed() { # label
  sleep 25
  if has "$(logs 1)" "starting slapd (pid 1)"; then
    bad "$1: node 1 opened"
    logs 1 | grep -a entrypoint | tail -5 >&2
    return 1
  fi
  ok "$1: node 1 stays closed"
}
cell_unlisted() {
  local n
  # the first copy must arrive with a password that ends like the start of a consumer option
  # (the retry rewrite must not take it for the option)
  local rpw="replPassword534 retry="
  local args=(-e "LDAP_REPLICATION_BIND_DN=uid=repl,$base" -e "LDAP_REPLICATION_PASSWORD=$rpw" -e LDAP_REPLICATION_SESSIONLOG=0)
  cluster_without 1
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: r\nuserPassword: %s\n' "$base" "$rpw" | modify 2
  until search 3 -b "uid=repl,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done

  paged 3 add
  start 1 "${args[@]}"
  stays_closed "a peer that cannot be listed in either look" || return 0
  occurred 1 "could not be listed" "the listing failed"
  check_state 1 pending
  paged 3 delete
  serving 1 120 && ok "listed again: node 1 opens without a restart"

  remove_node 1
  shorten 2
  docker start "$(node 2)" >/dev/null
  serving 2
  [ "$(count 2)" = $(($(count 3) - 2)) ] || bad "setup: node 2 is not short"
  n="$(listings)"
  start 1 "${args[@]}"
  next_listing "$n"
  paged 3 add
  stays_closed "a gap, then the peer cannot be listed" || { paged 3 delete; return 0; }
  # the gap came first: next_listing saw node 3 listed before the listing was refused
  occurred 1 "could not be listed" "the listing was refused after a first look"
  paged 3 delete

  remove_node 1
  paged 3 add
  local before_refused
  before_refused="$(refused 3)"
  n="$(listings)"
  start 1 "${args[@]}"
  next_listing "$n"
  paged 3 delete
  stays_closed "the peer cannot be listed, then a gap" || return 0
  if [ "$(refused 3)" -gt "$before_refused" ]; then ok "condition met: a listing was refused first"; else bad "condition not met: no listing was refused"; fi
  occurred 1 "does not match its peers" "then a gap was found"
  check_state 1 pending
}

run_mount() { printf '%s-run:/var/lib/openldap/run' "$(node "$1")"; }
logged() { # n text seconds
  local w=0
  until has "$(logs "$1")" "$2"; do
    [ "$w" -lt "$3" ] || { bad "node $1 never logged: $2"; logs "$1" | grep -a entrypoint | tail -5 >&2; return 1; }
    sleep 1
    w=$((w + 1))
  done
}
# A confirmation counts only for a reason already logged: not one made during the copy, nor
# one made while the log gave another reason.
cell_unseen() {
  cluster_without 1
  shorten 2
  docker start "$(node 2)" >/dev/null
  serving 2
  start 1 -v "$(run_mount 1)"
  logged 1 "first synchronisation: this node" 60
  docker exec "$(node 1)" touch "$override"
  if has "$(logs 1)" "does not match its peers"; then bad "condition not met: the mismatch was logged before the confirmation"; fi
  logged 1 "does not match its peers" 120 || return 0
  occurred 1 "discarding" "the early confirmation was seen and discarded"
  stays_closed "confirmation made before the mismatch was logged" || return 0

  remove_node 1
  docker stop -t 30 "$(node 3)" >/dev/null
  start 1 -v "$(run_mount 1)"
  logged 1 "these peers did not answer" 120
  docker pause "$(node 1)" >/dev/null
  docker start "$(node 3)" >/dev/null
  serving 3
  docker run --rm --entrypoint touch -v "$(run_mount 1 | cut -d: -f1):/r" "$image" /r/confirm-first-sync
  docker unpause "$(node 1)" >/dev/null
  logged 1 "does not match its peers" 120 || return 0
  stays_closed "confirmation made for silent peers, then a mismatch" || return 0
  occurred 1 "discarding" "the confirmation for silent peers was discarded"
  docker exec "$(node 1)" touch "$override"
  serving 1 90 && ok "confirmation made after the mismatch was logged: node 1 opens"
}
# Nodes 2 and 3 hold entries of serverID 1 that neither contextCSN names; node 2 lacks two
# of them. Node 2 is checked before node 3 starts: from then on node 3 can send them (#545).
unnamed_peers() {
  local ctx
  reload 2 '{ gsub(/\ncontextCSN: [^\n]*#001#[^\n]*/, "") } !/^dn: cn=s1-0000[56],/'
  reload 3 '{ gsub(/\ncontextCSN: [^\n]*#001#[^\n]*/, "") } 1'
  docker start "$(node 2)" >/dev/null
  serving 2
  ctx="$(search 2 -b "$base" -s base contextCSN)"
  if has "$ctx" "#001#" || [ "$(count 2)" != $((total - 2)) ]; then
    bad "setup: node 2 names serverID 1 or is not short by two ($(count 2) of $total)"
  fi
  docker start "$(node 3)" >/dev/null
  serving 3
  ctx="$(search 3 -b "$base" -s base contextCSN)"
  if has "$ctx" "#001#" || [ "$(count 3)" != "$total" ]; then
    bad "setup: node 3 names serverID 1 or is short ($(count 3) of $total)"
  fi
}
# Entries of a serverID that no contextCSN names are sent to a peer that lacks them (#545):
# node 2 is repaired and node 1 opens.
cell_unnamed() {
  cluster_without 1
  unnamed_peers
  start 1
  serving 1 || return 0
  converged "entries of a serverID no contextCSN names were missing on a peer" "$(cat "$tmp/template.dns")"
}
# While nodes 2 and 3 cannot reach each other (each resolves the other to an unreachable
# address) node 2 stays short, and the entries are not "still on their way" to node 1.
cell_unnamedcut() {
  reset
  load 2
  start 2 --add-host "$(node 3):192.0.2.1"
  load 3
  start 3 --add-host "$(node 2):192.0.2.1"
  serving 2
  serving 3
  unnamed_peers
  start 1
  logged 1 "does not match its peers" 120 || return 0
  stays_closed "entries of a serverID no contextCSN names are missing" || return 0
  if [ "$(count 2)" = $((total - 2)) ]; then
    ok "condition met: node 2 is still short"
  else
    bad "condition not met: node 2 is not short any more ($(count 2))"
  fi
}
# Same names, one entry older than the peer's although contextCSN claims the newer one.
cell_older() {
  cluster_without 1
  reload 2 '/^dn: cn=s3-00007,/ { sub(/entryCSN: [0-9]+/, "entryCSN: 20200101000000"); sub(/description: authored on node 3/, "description: stale") } 1'
  docker start "$(node 2)" >/dev/null
  serving 2
  [ "$(count 2)" = "$(count 3)" ] || bad "setup: node 2 should hold as many entries as node 3"
  has "$(search 2 -b "cn=s3-00007,$base" -s base description)" "description: stale" || bad "setup: node 2 does not hold the stale entry"
  start 1
  logged 1 "does not match its peers" 120 && stays_closed "an entry older than on a peer"
}
# A peer that shows the directory but no contextCSN, and is not copying, has not answered.
cell_nocsn() {
  cluster_without 3
  start 3 -e LDAP_REPLICATION_ENABLED=false
  serving 3
  remove_node 1
  start 1
  logged 1 "shows no contextCSN" 120 && stays_closed "a peer without contextCSN" || return 0
  docker exec "$(node 1)" touch "$override"
  serving 1 90 && ok "a peer without contextCSN: confirmation opens node 1"
}

# flap <n> <peer whose log shows the comparisons> <listings per comparison>: change the state
# of node n during every comparison (stop it, or start it again), until $tmp/flap.stop.
flap() {
  local seen=0 now
  while [ ! -e "$tmp/flap-$4.stop" ]; do
    now="$(logs "$2" | grep -c 'SRCH attr=entryCSN objectClass$' || true)"
    if [ "$now" -gt "$seen" ]; then
      seen=$((seen + $3))
      if running "$1"; then docker kill -s KILL "$(node "$1")" >/dev/null; else docker start "$(node "$1")" >/dev/null; fi
    fi
    sleep 0.3
  done
}
# A peer that changes during every comparison (a crash-looping pod) must not keep the node
# closed without a stated reason and a working confirmation.
cell_flapping() {
  local args=(-e "LDAP_REPLICATION_BIND_DN=uid=repl,$base" -e LDAP_REPLICATION_PASSWORD=replPassword534 -e LDAP_REPLICATION_SESSIONLOG=0) f
  cluster_without 1
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: r\nuserPassword: replPassword534\n' "$base" | modify 2
  until search 3 -b "uid=repl,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done
  paged 2 add # node 2 cannot be listed: every comparison takes its two looks
  start 1 "${args[@]}"
  flap 3 2 2 flapping &
  f=$!
  if logged 1 "keeps changing state" 150; then
    ok "a peer changing during every comparison: logged as the reason"
    docker exec "$(node 1)" touch "$override"
    serving 1 150 && ok "a peer changing during every comparison: the confirmation works"
  fi
  : > "$tmp/flap-flapping.stop"
  wait "$f" || true
}
# A completed comparison that found a gap counts although a peer changed meanwhile.
cell_flapgap() {
  local f
  cluster_without 1
  shorten 2
  docker start "$(node 2)" >/dev/null
  serving 2
  start 1
  flap 2 3 2 flapgap &
  f=$!
  if logged 1 "does not match its peers" 100; then ok "a gap found while a peer changes: reported"; fi
  if logged 1 "changed state during this comparison" 100; then
    ok "condition met: a peer changed during a comparison that found the gap"
  fi
  : > "$tmp/flap-flapgap.stop"
  wait "$f" || true
  stays_closed "a gap found while a peer changes" || true
}

# What an anonymous client is given by a copying node, with restrictions set by the operator.
anonymous_gets() { # -> every attribute line an anonymous client can read
  local b
  for b in "" "$base" "cn=config" "cn=Subschema" "cn=Monitor"; do
    { docker exec "$(node 1)" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -b "$b" -s base '(objectClass=*)' '*' '+' 2>/dev/null || true; }
    { docker exec "$(node 1)" ldapsearch -x -LLL -o ldif-wrap=no -H "$ldapi" -b "$b" -s one '(objectClass=*)' '*' '+' 2>/dev/null || true; }
  done | grep -v '^$' | LC_ALL=C sort -u || true
}
cell_restricted() {
  local args=(-e LDAP_DISALLOW_ANON_BIND=true -e LDAP_REQUIRE_AUTHC=true) got before rc=0
  cluster_without 1 "${args[@]}"
  midcopy 1 "${args[@]}"
  check_state 1 pending
  got="$(anonymous_gets)"
  if [ "$(printf '%s\n' "$got" | grep -cvE '^(dn:|objectClass: (top|OpenLDAProotDSE)|description: ldapium-(first-sync|sessionlog=[0-9]+))$')" = 0 ] &&
    has "$got" "description: ldapium-first-sync"; then
    ok "closed node: an anonymous client gets the tag and nothing else"
  else
    bad "closed node: anonymous client got: $(printf '%s' "$got" | head -c 600)"
  fi
  if health 1; then ok "closed node with restrictions answers the health probe"; else bad "closed node with restrictions fails the health probe"; fi
  before="$(docker exec "$(node 1)" slapcat -n 0 -F /etc/openldap/slapd.d | grep -E '^olc(Disallows|Requires):' || true)"
  if has "$before" "bind_anon" && has "$before" "authc"; then ok "the stored configuration keeps the restrictions"; else bad "stored configuration: $before"; fi
  local t
  t="$(started_at 1)"
  docker kill -s KILL "$(node 1)" >/dev/null
  thaw 1
  docker start "$(node 1)" >/dev/null
  serving 1
  restarted 1 "$t" "the node was killed while it was closed"
  docker exec "$(node 1)" ldapsearch -x -H "$ldapi" -b "" -s base >/dev/null 2>&1 || rc=$?
  if [ "$rc" != 0 ]; then ok "opened node after a kill while closed: anonymous is refused again (rc $rc)"; else bad "opened node accepts anonymous"; fi
  converged "restrictions set, killed while closed" "$(cat "$tmp/template.dns")"
}
# Two nodes copy at once with the dedicated identity and anonymous access refused.
cell_twodedicated() {
  local args=() a want
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  args+=(-e LDAP_DISALLOW_ANON_BIND=true -e LDAP_REQUIRE_AUTHC=true)
  dedicated_cluster "${args[@]}"
  want="$(cat "$tmp/dedicated.dns"; echo "dn: cn=replicator,$base")"
  remove_node 1
  remove_node 2
  args+=(-e LDAP_REPLICATION_IDENTITY=dedicated -e "LDAP_REPLICATION_PASSWORD=${idpw}")
  start_overlapping "${args[@]}" || return 0
  serving 1 300 || return 0
  serving 2 300 || return 0
  if overlapped 1 2; then ok "condition met: both nodes copied at the same time"; else bad "condition not met: the two copies did not overlap"; fi
  converged "two nodes copy at once, dedicated identity, anonymous refused" "$want"
}

# The node opens only on a positive proof: failures that leave no reason behind must not
# open it. The image's functions run against stubs (fixtures/first-sync-gate.sh).
cell_gate() {
  local mode out secs
  for mode in clean clockback full fullall missing changed silent behindsilent newersilent unread redact fulllost advancing truncated internal caughtup disjoint glue; do
    secs=20
    case "$mode" in newersilent | fulllost) secs=45 ;; behindsilent | advancing | caughtup) secs=200 ;; esac
    out="$(docker run --rm -i --tmpfs /tmp:size=4m,mode=1777 --entrypoint timeout "$image" "$secs" sh -s "$mode" \
      < "$(dirname "$0")/fixtures/first-sync-gate.sh" 2>&1 | head -c 200000 || true)"
    if [ "$mode" != clean ] && ! has "$out" "INJECT $mode"; then
      bad "condition not met: gate, $mode: the failure was never injected"
    fi
    if [ "$mode" = clean ]; then
      if has "$out" "MARK done"; then ok "gate, nothing fails: opens"; else bad "gate, nothing fails: not opened: $(printf '%s' "$out" | tail -4)"; fi
      if has "$out" "FLUSH listener=yes"; then ok "gate: the health probe is answered while the copy is flushed"; else bad "gate: nothing listens while the copy is flushed"; fi
    elif [ "$mode" = clockback ]; then
      if has "$out" "MARK done"; then ok "gate, clock stepped back: opens"; else bad "gate, clock stepped back: not opened: $(printf '%s' "$out" | tail -3 | cut -c1-200)"; fi
    elif has "$out" "MARK done"; then
      bad "gate, $mode: opened: $(printf '%s\n' "$out" | grep -a 'finishing\|MARK\|complete' | head -3 | cut -c1-200)"
    elif [ "$mode" = glue ]; then
      if [ "$(printf '%s\n' "$out" | grep -c '^MISSING with device: dn: cn=a,dc=x')" = 2 ] &&
        [ "$(printf '%s\n' "$out" | grep -c '^MISSING with nothing: dn: cn=a,dc=x')" = 2 ] &&
        [ "$(printf '%s\n' "$out" | grep -c '^MISSING with glue: $')" = 2 ]; then
        ok "gate, glue: a placeholder here is a gap unless the peer has one there too"
      else
        bad "gate, glue: a placeholder passed for the entry: $(printf '%s' "$out" | tail -2)"
      fi
    elif has "$out" "WAITING:"; then
      ok "gate, $mode: stays closed and says why"
    else
      bad "gate, $mode: no WAITING line: $(printf '%s' "$out" | tail -4)"
    fi
    if [ "$mode" = silent ]; then
      if has "$out" "discarding"; then
        ok "gate, silent: a second silent peer is a new reason, the earlier confirmation is discarded"
      else
        bad "gate, silent: the confirmation for one silent peer covered another"
      fi
    fi
    case "$mode" in
      behindsilent | newersilent)
        if has "$out" "discarding" && has "$out" "these peers did not answer: ldap://two"; then
          ok "gate, $mode: the silent peer is named, and the earlier confirmation does not cover it"
        else
          bad "gate, $mode: a confirmation covered a peer that went silent after it"
        fi ;;
      unread)
        if has "$out" "cannot be read"; then ok "gate, unread: waiting on an unreadable contextCSN is logged"; else bad "gate, unread: not said"; fi ;;
      advancing)
        if has "$out" "although it reconnected" && ! has "$out" "discarding the copy"; then
          ok "gate, advancing: a copy that never catches up is kept and its reason can be confirmed"
        else
          bad "gate, advancing: no confirmable reason, or the copy was discarded"
        fi ;;
      caughtup)
        if has "$out" "discarding /var/lib/openldap/run/confirm-first-sync"; then
          ok "gate, caughtup: a reason without a peer to name is still shown before it can be confirmed"
        else
          bad "gate, caughtup: an early confirmation opened the node with no reason shown"
        fi ;;
      truncated)
        if has "$out" "cn=secret"; then
          bad "gate, truncated: a DN that the account was not seen to read was logged"
        else
          ok "gate, truncated: no DN that the account's listing does not hold"
        fi ;;
      internal)
        if has "$out" "internal: the look did not finish"; then
          ok "gate, internal: said beside the note of a peer"
        else
          bad "gate, internal: hidden by the note of a peer"
        fi ;;
      fulllost)
        if has "$out" "reached its size limit" && has "$out" "these peers did not answer: ldap://two"; then
          ok "gate, fulllost: a full database and a lost peer are both named"
        else
          bad "gate, fulllost: not both named"
        fi ;;
      redact)
        if has "$out" "cn=secret"; then
          bad "gate, redact: a DN was logged although what the account reads is unknown"
        elif has "$out" "Could not check what the replication account"; then
          ok "gate, redact: no DN in the log when the check of the account fails"
        else
          bad "gate, redact: the differing entries were not reported"
        fi ;;
    esac
    if [ "$mode" = changed ]; then
      if has "$out" "discarding" && has "$out" "ldap://three changed state"; then
        ok "gate, changed: the peer that changed is in the reason, and the earlier confirmation is discarded"
      else
        bad "gate, changed: the changed peer is not part of the reason"
      fi
    fi
  done
}

# A state file that is there but says nothing known is never guessed about.
cell_badstate() {
  local what sum state
  cluster_without 1
  start 1
  serving 1
  docker stop -t 30 "$(node 1)" >/dev/null
  in_data() { docker run --rm --user 0 --entrypoint sh -v "$(node 1)-data:/d" "$image" -c "$1"; }
  sum="$(db_sum 1)"
  for what in empty garbage trailing-blank unreadable; do
    case "$what" in
      empty) in_data ': > /d/.first-sync' ;;
      garbage) in_data 'printf "donX\n" > /d/.first-sync' ;;
      trailing-blank) in_data 'printf "done \n" > /d/.first-sync' ;;
      unreadable) in_data 'echo done > /d/.first-sync; chmod 000 /d/.first-sync' ;;
    esac
    state="$(in_data 'ls -l /d/.first-sync; cat /d/.first-sync')"
    docker start "$(node 1)" >/dev/null
    local w=0
    while running 1 && [ "$w" -lt 60 ]; do sleep 1; w=$((w + 1)); done
    if ! running 1 && has "$(logs 1 | tail -3)" ".first-sync is empty, unreadable" && [ "$(db_sum 1)" = "$sum" ] &&
      [ "$(in_data 'ls -l /d/.first-sync; cat /d/.first-sync')" = "$state" ]; then
      ok "state file $what: refused, nothing changed"
    else
      bad "state file $what: not refused or something changed"
      logs 1 | grep -a entrypoint | tail -3 >&2
      docker stop -t 30 "$(node 1)" >/dev/null 2>&1 || true
    fi
    in_data 'rm -f /d/.first-sync'
  done
  # the documented way out, with and without a newline
  for what in 'echo done > /d/.first-sync' 'printf done > /d/.first-sync'; do
    in_data "$what"
    docker start "$(node 1)" >/dev/null
    serving 1 90 && ok "accepted: $what"
    docker stop -t 30 "$(node 1)" >/dev/null
  done
}

# A directory large enough that reading it takes a while, loaded offline into node 1 of a
# 2-node cluster.
large_source() { # entries
  nodes=2
  reset
  start 1
  start 2
  serving 1
  serving 2
  docker stop -t 30 "$(node 1)" >/dev/null
  remove_node 2
  awk -v k="$1" -v b="$base" 'BEGIN { for (i = 1; i <= k; i++) printf "dn: cn=b%07d,%s\nobjectClass: inetOrgPerson\ncn: b%07d\nsn: surname%d\nuid: u%07d\nmail: u%07d@example.org\ndescription: filler filler filler filler filler filler filler filler filler filler filler filler\n\n", i, b, i, i, i, i }' |
    docker run --rm -i --entrypoint slapadd -v "$(node 1)-cfg:/etc/openldap/slapd.d" -v "$(node 1)-data:/var/lib/openldap/data" "$image" -q -S 1 -w -n 1 >/dev/null 2>&1
  docker start "$(node 1)" >/dev/null
  serving 1
}
# Watching a copy must not fill the database: a limit that holds the copy, though not a
# copy made under long read transactions. Then a limit that really is too small, and a full
# volume: closed, the limit named, no starting over.
cell_maplimit() {
  local entries=60000 w=0
  large_source "$entries"
  start 2 --cpus 1 -e LDAP_DB_MAX_SIZE=134217728
  serving 2 300 || return 0
  has "$(docker exec "$(node 2)" slapcat -n 0 -F /etc/openldap/slapd.d)" "olcDbMaxSize: 134217728" ||
    bad "condition not met: the node does not run with the 128 MiB limit"
  if [ "$(count 2)" = "$(count 1)" ] && ! has "$(logs 2)" "MDB_MAP_FULL"; then
    ok "copy of $entries entries within a 128 MiB database limit"
  else
    bad "copy within the limit: $(count 2) of $(count 1) entries"
  fi
  remove_node 2
  start 2 -e LDAP_DB_MAX_SIZE=67108864
  logged 2 "reached its size limit" 180 || return 0
  sleep 30
  if running 2 && health 2 && ! has "$(logs 2)" "starting again from empty" && ! has "$(logs 2)" "starting slapd (pid 1)"; then
    ok "database limit too small: stays closed, names LDAP_DB_MAX_SIZE, does not start over"
  else
    bad "database limit too small: not waiting"
  fi
  remove_node 2
  docker volume create --driver local --opt type=tmpfs --opt device=tmpfs --opt o=size=48m,uid=999,gid=999,mode=700 "$(node 2)-data" >/dev/null
  start 2
  logged 2 "the data volume is full" 180 || return 0
  sleep 30
  if running 2 && ! has "$(logs 2)" "starting again from empty" && ! has "$(logs 2)" "starting slapd (pid 1)"; then
    ok "data volume full: stays closed, says so, does not start over"
  else
    bad "data volume full: not waiting"
  fi
}
# A node that waits keeps its copy current: its provider restarts, then a parent entry is
# renamed, then the awaited peer returns.
cell_renamed() {
  local want k
  cluster_without 1
  start 1
  serving 1
  printf 'dn: ou=a,%s\nchangetype: add\nobjectClass: organizationalUnit\nou: a\n' "$base" | modify 1
  for k in 1 2 3; do printf 'dn: cn=k%s,ou=a,%s\nchangetype: add\nobjectClass: device\n' "$k" "$base" | modify 1; done
  for k in 2 3; do until search "$k" -b "cn=k3,ou=a,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done; done
  docker stop -t 30 "$(node 3)" >/dev/null
  docker rm -f "$(node 2)" >/dev/null
  remove_node 2
  start 2
  logged 2 "WAITING: the first copy has arrived" 120 || return 0
  local t
  t="$(started_at 1)"
  docker restart -t 30 "$(node 1)" >/dev/null
  serving 1
  restarted 1 "$t" "the provider restarted while the node waited"
  printf 'dn: ou=a,%s\nchangetype: modrdn\nnewrdn: ou=b\ndeleteoldrdn: 1\n' "$base" | modify 1
  del_dn 1 "cn=s2-00009,$base"
  check_state 2 pending # still waiting when the rename happens
  docker start "$(node 3)" >/dev/null
  serving 3
  serving 2 150 || return 0
  ok "provider restarted and a parent renamed while waiting: the node opens without a restart"
  want="$(grep -vxF "dn: cn=s2-00009,$base" "$tmp/template.dns"
    echo "dn: ou=b,$base"
    for k in 1 2 3; do echo "dn: cn=k$k,ou=b,$base"; done)"
  converged "rename while the node waited" "$want"
}

# The admin password of a node with a separate replication account is in a file only while
# a comparison as the admin runs: not while it waits, and not once it has opened.
admin_pw_files() { # n: files under /tmp and the run directory that hold the admin password
  docker exec -u 0 "$(node "$1")" sh -c 'grep -rlF -- "$1" /tmp /var/lib/openldap/run 2>/dev/null || true' _ "$pw"
}
no_admin_pw() { # n label
  local found
  found="$(admin_pw_files "$1")"
  if [ -z "$found" ]; then ok "$2: no file holds the admin password"; else bad "$2: the admin password is in $found"; fi
}
cell_pwfile() {
  local args=() a n
  local custom=(-e "LDAP_REPLICATION_BIND_DN=uid=repl,$base" -e LDAP_REPLICATION_PASSWORD=replPassword534 -e LDAP_REPLICATION_SESSIONLOG=0)
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  reset
  build_cluster "$tmp/pwfile.dns" "${args[@]}"
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: r\nuserPassword: replPassword534\n' "$base" | modify 1
  printf 'dn: ou=hidden,%s\nchangetype: add\nobjectClass: organizationalUnit\nou: hidden\n' "$base" | modify 1
  for n in 1 3; do
    until search "$n" -b "ou=hidden,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done
    printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nadd: olcAccess\nolcAccess: {0}to dn.subtree="ou=hidden,%s" by dn.exact="uid=repl,%s" none by * break\n' "$base" "$base" |
      docker exec -i "$(node "$n")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
  done
  docker stop -t 30 "$(node 1)" "$(node 3)" >/dev/null
  remove_node 2
  # without the #524 look, which would end a start while no peer answers
  custom+=(-e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false)
  start 2 "${args[@]}" "${custom[@]}"
  logged 2 "no peer has a complete copy" 120 || return 0
  # the scan itself: it sees a password that is there
  docker exec "$(node 2)" sh -c 'printf %s "$1" > /tmp/planted' _ "$pw"
  has "$(admin_pw_files 2)" /tmp/planted || bad "setup: the scan does not see a planted password"
  docker exec "$(node 2)" rm /tmp/planted
  no_admin_pw 2 "waiting with no peer"
  docker start "$(node 1)" "$(node 3)" >/dev/null
  logged 2 "cannot read 1 entries" 240 || return 0
  sleep 10
  no_admin_pw 2 "waiting with a logged reason"
  for n in 1 3; do
    printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\ndelete: olcAccess\nolcAccess: {0}\n' |
      docker exec -i "$(node "$n")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
  done
  serving 2 240 || return 0
  no_admin_pw 2 "after the copy opened"
}

# A parent with children is renamed away and back while the first copy lists them: the copy
# receives children under both names and cannot apply the second rename. It must not stay
# like that, and must not open with a placeholder (glue) entry.
moved_parent() { # n: ou=moved with 6000 children of 2 KiB, so that the listing does not fit in buffers
  awk -v b="$base" 'BEGIN {
    for (i = 0; i < 2048; i++) d = d "x"
    printf "dn: ou=moved,%s\nchangetype: add\nobjectClass: organizationalUnit\nou: moved\n\n", b
    for (i = 1; i <= 6000; i++) printf "dn: cn=m%05d,ou=moved,%s\nchangetype: add\nobjectClass: device\ndescription: %s\n\n", i, b, d
  }' | modify "$1"
}
rename_ou() { # n from to
  printf 'dn: ou=%s,%s\nchangetype: modrdn\nnewrdn: ou=%s\ndeleteoldrdn: 1\n' "$2" "$base" "$3" | modify "$1"
}
glue_on() { # n: placeholder entries stored there
  docker exec "$(node "$1")" slapcat -n 1 -F /etc/openldap/slapd.d -a '(objectClass=glue)' 2>/dev/null | grep -c '^dn:' || true
}
cell_renamecopy() {
  local i w attempt c want hit=""
  cluster_without 1
  moved_parent 2
  total=$((total + 6001))
  w=0
  until [ "$(count 3)" = "$total" ]; do
    [ "$w" -lt 300 ] || { bad "setup: node 3 did not get the subtree"; return 1; }
    sleep 3
    w=$((w + 3))
  done
  want="$(dns "$(dump 2)")"
  for attempt in 1 2 3; do
    remove_node 1
    start 1 --cpus 0.15
    w=0
    c=0
    until [ "$c" -ge $((total - 5500)) ]; do
      [ "$w" -lt 1200 ] || { bad "node 1 never reached the subtree"; return 1; }
      sleep 0.2
      w=$((w + 1))
      c="$(count 1)"
    done
    # part of the children is then listed under the other name
    rename_ou 2 moved away
    sleep 3
    rename_ou 2 away moved
    w=0
    until has "$(logs 1)" "be_modrdn" || has "$(logs 1)" "starting slapd (pid 1)" || [ "$w" -ge 240 ]; do
      sleep 2
      w=$((w + 2))
    done
    if has "$(logs 1)" "be_modrdn ou="; then
      hit=1
      break
    fi
    printf 'the renames did not land in the listing (attempt %s, %s of %s entries when paused)\n' "$attempt" "$c" "$total"
  done
  if [ -n "$hit" ]; then ok "condition met: the renames reached the copy during its listing"; else bad "condition not met: the renames never hit the listing"; fi
  serving 1 900 || { logs 1 | grep -a 'be_modrdn\|rc 68' | tail -3 | cut -c1-200 >&2; return 0; }
  [ -z "$hit" ] || occurred 1 "discarding the copy and copying again" "the damaged copy was thrown away"
  ok "a parent renamed away and back during the listing: the node opens"
  converged "parent renamed during the first copy" "$want"
  for i in 1 2 3; do
    [ "$(glue_on "$i")" = 0 ] || bad "node $i holds a placeholder entry"
  done
  [ "$(glue_on 1)$(glue_on 2)$(glue_on 3)" != 000 ] || ok "no placeholder entry on any node"
}

# Renames that do not stop while the copy is taken and checked: two looks then find
# different entries missing. The node must not open on a copy that holds a placeholder.
cell_endlessrename() {
  local w renamer want opened="" glue=""
  cluster_without 1
  moved_parent 2
  total=$((total + 6001))
  w=0
  until [ "$(count 3)" = "$total" ]; do
    [ "$w" -lt 300 ] || { bad "setup: node 3 did not get the subtree"; return 1; }
    sleep 3
    w=$((w + 3))
  done
  want="$(dns "$(dump 2)")"
  start 1 --cpus 0.15
  w=0
  until [ "$(count 1)" -ge $((total - 5500)) ] 2>/dev/null; do
    [ "$w" -lt 1200 ] || { bad "node 1 never reached the subtree"; return 1; }
    sleep 0.2
    w=$((w + 1))
  done
  (
    while [ ! -e "$tmp/rename.stop" ]; do
      rename_ou 2 moved away 2>/dev/null || true
      sleep 1
      # the way back must succeed, or the next round has nothing to rename
      until rename_ou 2 away moved 2>/dev/null; do sleep 1; done
      sleep 1
    done
  ) &
  renamer=$!
  w=$(($(date +%s) + 90))
  while [ "$(date +%s)" -lt "$w" ]; do
    if has "$(logs 1)" "first synchronisation complete"; then
      opened=1
      glue="$(glue_on 1)"
      break
    fi
    sleep 1
  done
  : > "$tmp/rename.stop"
  wait "$renamer" || true
  occurred 1 "be_modrdn ou=" "the renames reached the copy"
  if [ -z "$opened" ]; then
    ok "renames without end: the node stayed closed"
  elif [ "$glue" = 0 ]; then
    ok "renames without end: opened with no placeholder in place of an entry"
  else
    bad "renames without end: the node opened with $glue placeholder entries"
  fi
  # a fresh copy may only follow after a pause of several minutes
  serving 1 1500 || return 0
  converged "after the renames stopped" "$want"
}

# A steady write load (adds and deletes) must not keep a node closed.
cell_busy() {
  local w writer writes want t0
  cluster_without 1
  (
    k=0
    done_writes=0
    while [ ! -e "$tmp/writes.stop" ]; do
      k=$((k + 1))
      if add_device $((2 + k % 2)) "busy$k" 2>/dev/null; then done_writes=$((done_writes + 1)); fi
      [ "$k" -le 20 ] || del_dn $((2 + k % 2)) "cn=busy$((k - 20)),$base" 2>/dev/null || true
      echo "$done_writes" > "$tmp/writes"
      sleep 0.1
    done
  ) &
  writer=$!
  sleep 3
  t0=$(date +%s)
  start 1
  w=0
  until has "$(logs 1)" "first synchronisation complete" || [ "$w" -ge 300 ]; do
    sleep 1
    w=$((w + 1))
  done
  writes="$(cat "$tmp/writes")"
  : > "$tmp/writes.stop"
  wait "$writer" || true
  if has "$(logs 1)" "first synchronisation complete"; then
    ok "opened while being written to, after $(($(date +%s) - t0))s and $writes entries added"
  else
    bad "not open after 300s of steady writes ($writes entries added)"
    logs 1 | grep -a 'WAITING' | tail -2 | cut -c1-300 >&2
  fi
  [ "$writes" -gt 30 ] || bad "condition not met: hardly anything was written ($writes entries added)"
  serving 1
  want="$(dns "$(dump 2)")"
  converged "a new node under steady writes" "$want"
}

# A placeholder that is permanent on the peers (a parent deleted on one node while a child
# was added on another) is what the copy must end with: the node opens by itself.
cell_peerglue() {
  local n want
  cluster_without 1
  for n in 2 3; do
    # an awk program, not to be expanded by the shell
    # shellcheck disable=SC2016
    reload "$n" '{ print } END {
      s = "entryCSN: 20200101000000.000000Z#000000#002#000000"
      print "dn: ou=gone,'"$base"'\nobjectClass: top\nobjectClass: glue\nstructuralObjectClass: glue\nentryUUID: 11111111-2222-1041-8000-000000000001\n" s
      print "dn: cn=orphan,ou=gone,'"$base"'\nobjectClass: device\nstructuralObjectClass: device\ncn: orphan\nentryUUID: 11111111-2222-1041-8000-000000000002\n" s }'
  done
  docker start "$(node 2)" "$(node 3)" >/dev/null
  serving 2
  serving 3
  for n in 2 3; do [ "$(glue_on "$n")" = 1 ] || bad "setup: node $n holds no placeholder"; done
  want="$(dns "$(dump 2)")"
  start 1
  serving 1 300 || return 0
  if [ "$(glue_on 1)" = 1 ]; then ok "condition met: the copy holds the placeholder of its peers"; else bad "condition not met: the copy holds no placeholder"; fi
  if has "$(logs 1)" "does not match its peers"; then bad "a placeholder of the peers was taken for a gap"; else ok "a placeholder that the peers hold too: opens by itself"; fi
  converged "a placeholder on every peer" "$want"
}

# A replication account that cannot read everything: the copy is checked as the admin where
# its password may go (ldaps), and only warned about where it may not (ldap://).
cell_hidden() {
  local args=() a want plain
  local custom=(-e "LDAP_REPLICATION_BIND_DN=uid=repl,$base" -e LDAP_REPLICATION_PASSWORD=replPassword534 -e LDAP_REPLICATION_SESSIONLOG=0)
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  reset
  build_cluster "$tmp/hidden.dns" "${args[@]}"
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: r\nuserPassword: replPassword534\n' "$base" | modify 1
  printf 'dn: ou=hidden,%s\nchangetype: add\nobjectClass: organizationalUnit\nou: hidden\n' "$base" | modify 1
  printf 'dn: cn=h1,ou=hidden,%s\nchangetype: add\nobjectClass: device\n\ndn: cn=h2,ou=hidden,%s\nchangetype: add\nobjectClass: device\n' "$base" "$base" | modify 1
  for a in 2 3; do until search "$a" -b "cn=h2,ou=hidden,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done; done

  remove_node 1
  start 1 "${args[@]}" "${custom[@]}"
  serving 1 240 && ok "replication account that reads every entry: opens"
  if has "$(logs 1)" "have a userPassword on"; then ok "an account without userPassword: warned"; else bad "no userPassword warning"; fi

  for a in 2 3; do
    printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nadd: olcAccess\nolcAccess: {0}to dn.subtree="ou=hidden,%s" by dn.exact="uid=repl,%s" none by * break\n' "$base" "$base" |
      docker exec -i "$(node "$a")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
  done
  remove_node 1
  start 1 "${args[@]}" "${custom[@]}"
  if logged 1 "cannot read 3 entries" 180; then
    stays_closed "a subtree hidden from the replication account" || true
    if has "$(logs 1)" "replication account uid=repl,$base cannot read"; then ok "the reason names the account"; else bad "the reason does not name the account"; fi
    check_state 1 pending
  fi

  # the same account over ldap://: the admin password is not sent, and that is said
  remove_node 1
  plain="ldap://$(node 1):389,ldap://$(node 2):389,ldap://$(node 3):389"
  start 1 "${custom[@]}" -e LDAP_REPLICATION_PEERS="$plain"
  serving 1 240 || return 0
  if has "$(logs 1)" "checked only for what uid=repl,$base can read"; then
    ok "over ldap://: warned that only what the account reads is checked"
  else
    bad "over ldap://: no warning"
  fi
  if cleartext_admin_bind 2 || cleartext_admin_bind 3; then
    bad "the admin password was sent in cleartext"
  else
    ok "over ldap://: no admin bind in cleartext"
  fi
  # the detector itself: a cleartext admin bind made on purpose is found
  docker exec "$(node 1)" ldapwhoami -x -H "ldap://$(node 2):389" -D "$admin" -w "$pw" >/dev/null ||
    bad "setup: the deliberate cleartext bind failed"
  if cleartext_admin_bind 2; then ok "a deliberate cleartext admin bind is detected"; else bad "the cleartext detector sees nothing"; fi
}
# A simple bind as the admin without any protection (ldapi and TLS have ssf above 0).
cleartext_admin_bind() { # node
  has "$(logs "$1")" "BIND dn=\"$admin\" mech=SIMPLE bind_ssf=0 ssf=0"
}

# Nodes whose clocks differ: stored CSNs of one serverID lie far ahead of the others, as
# after writes on a node whose clock is ahead. A new node must still complete.
cell_skew() {
  local n
  cluster_without 1
  for n in 2 3; do
    # an awk program, not to be expanded by the shell
    # shellcheck disable=SC2016
    reload "$n" '{ gsub(/contextCSN: [0-9]{14}(\.[0-9]+Z#[0-9a-f]+#002#)/, "contextCSN: 20990101000000.000000Z#000000#002#")
      if ($0 ~ /\ncn: s2-00001\n/) sub(/entryCSN: [0-9]{14}/, "entryCSN: 20990101000000") } 1'
  done
  docker start "$(node 2)" "$(node 3)" >/dev/null
  serving 2
  serving 3
  has "$(search 2 -b "$base" -s base contextCSN)" "contextCSN: 2099" || bad "setup: no CSN ahead on node 2"
  start 1
  serving 1 && converged "a serverID whose CSNs are far ahead (clock difference)" "$(cat "$tmp/template.dns")"
}
# Fewer providers, then none, then three again: no node goes back into a first copy, and
# nothing is lost.
cell_shrink() {
  local i two
  cluster_without 1
  start 1
  serving 1
  two="ldap://$(node 1):389,ldap://$(node 2):389"
  docker rm -f "$(node 1)" "$(node 2)" "$(node 3)" >/dev/null
  start 1 -e LDAP_REPLICATION_PEERS="$two"
  start 2 -e LDAP_REPLICATION_PEERS="$two"
  serving 1
  serving 2
  occurred 1 "(1 peer(s), self excluded)" "node 1 runs with two providers"
  occurred 2 "(1 peer(s), self excluded)" "node 2 runs with two providers"
  if has "$(logs 1)$(logs 2)" "first synchronisation: this node"; then bad "scale-down started a first copy"; else ok "3 -> 2 providers: both serve at once"; fi
  docker rm -f "$(node 1)" "$(node 2)" >/dev/null
  start 1 -e LDAP_REPLICATION_ENABLED=false
  serving 1
  add_device 1 while-alone
  docker rm -f "$(node 1)" >/dev/null
  for i in 1 2 3; do start "$i"; done
  for i in 1 2 3; do serving "$i"; done
  converged "3 -> 2 -> standalone -> 3" "$(cat "$tmp/template.dns"; echo "dn: cn=while-alone,$base")"
}

# A peer that rejects the admin password does not turn the admin comparison off for the
# others (two-thirds of the check must not decide the whole).
cell_rejectedadmin() {
  local args=() a n
  local custom=(-e "LDAP_REPLICATION_BIND_DN=uid=repl,$base" -e LDAP_REPLICATION_PASSWORD=replPassword534 -e LDAP_REPLICATION_SESSIONLOG=0)
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  reset
  build_cluster "$tmp/rejected.dns" "${args[@]}"
  printf 'dn: uid=repl,%s\nchangetype: add\nobjectClass: inetOrgPerson\nuid: repl\ncn: repl\nsn: r\nuserPassword: replPassword534\n' "$base" | modify 1
  printf 'dn: ou=hidden,%s\nchangetype: add\nobjectClass: organizationalUnit\nou: hidden\n' "$base" | modify 1
  printf 'dn: cn=h1,ou=hidden,%s\nchangetype: add\nobjectClass: device\n' "$base" | modify 1
  for n in 2 3; do
    until search "$n" -b "cn=h1,ou=hidden,$base" -s base 1.1 >/dev/null 2>&1; do sleep 1; done
    printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nadd: olcAccess\nolcAccess: {0}to dn.subtree="ou=hidden,%s" by dn.exact="uid=repl,%s" none by * break\n' "$base" "$base" |
      docker exec -i "$(node "$n")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
  done
  # node 2, the first provider, gets another password for its admin. The entry cn=admin
  # must lose its own userPassword first: slapd would fall back to it.
  printf 'dn: %s\nchangetype: modify\ndelete: objectClass\nobjectClass: simpleSecurityObject\n-\ndelete: userPassword\n' "$admin" | modify 1
  for n in 2 3; do
    local w=0
    while has "$(search "$n" -b "$admin" -s base userPassword)" "userPassword"; do
      [ "$w" -lt 60 ] || { bad "setup: node $n still has the admin entry's userPassword"; return 1; }
      sleep 1
      w=$((w + 1))
    done
  done
  printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcRootPW\nolcRootPW: anotherAdminPw534\n' |
    docker exec -i "$(node 2)" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
  local rc=0
  docker exec "$(node 2)" ldapwhoami -x -H "$ldapi" -D "$admin" -w "$pw" >/dev/null 2>&1 || rc=$?
  [ "$rc" = 49 ] || { bad "setup: node 2 does not reject the admin password (rc $rc)"; return 1; }
  remove_node 1
  start 1 "${args[@]}" "${custom[@]}"
  if logged 1 "cannot read 2 entries" 180; then
    stays_closed "one peer rejects the admin password, another shows the hidden entries" || true
    if has "$(logs 1)" "rejects the admin password"; then ok "the rejection is warned about"; else bad "no warning about the rejected admin password"; fi
    if has "$(logs 1 | grep -a 'WAITING')" "cn=h1,ou=hidden"; then bad "a hidden DN is in the log"; else ok "no hidden DN in the reason"; fi
  fi
}
# A peer that stays ahead and cannot be followed: the reason must become confirmable.
cell_behindpeer() {
  cluster_without 1
  # node 2 must not take the CSN from node 3 while node 3 still provides
  docker stop -t 30 "$(node 2)" >/dev/null
  # an awk program, not to be expanded by the shell
  # shellcheck disable=SC2016
  reload 3 '{ gsub(/contextCSN: [0-9]{14}(\.[0-9]+Z#[0-9a-f]+#003#)/, "contextCSN: 20990101000000.000000Z#000000#003#") } 1'
  docker start "$(node 3)" >/dev/null
  serving 3
  delete_provider 3
  has "$(search 3 -b "$base" -s base contextCSN)" "contextCSN: 2099" || bad "setup: node 3 is not ahead"
  docker start "$(node 2)" >/dev/null
  serving 2
  if has "$(search 2 -b "$base" -s base contextCSN)" "contextCSN: 2099"; then
    bad "setup: node 2 is ahead too"
    return 1
  fi
  start 1
  # two fresh copies are tried first, about 9 minutes
  if logged 1 "although it reconnected" 900; then
    ok "a peer that stays ahead becomes a reason"
    docker exec "$(node 1)" touch "$override"
    serving 1 90 && ok "a peer that stays ahead: the confirmation works"
  fi
}
# One peer down and one ahead: the reason that can be confirmed names both.
cell_behinddown() {
  local down
  cluster_without 1
  docker stop -t 30 "$(node 2)" >/dev/null
  # an awk program, not to be expanded by the shell
  # shellcheck disable=SC2016
  reload 3 '{ gsub(/contextCSN: [0-9]{14}(\.[0-9]+Z#[0-9a-f]+#003#)/, "contextCSN: 20990101000000.000000Z#000000#003#") } 1'
  docker start "$(node 3)" >/dev/null
  serving 3
  delete_provider 3
  docker start "$(node 2)" >/dev/null
  serving 2
  if has "$(search 2 -b "$base" -s base contextCSN)" "contextCSN: 2099"; then
    bad "setup: node 2 is ahead too"
    return 1
  fi
  start 1
  logged 1 "the copy has arrived" 120 || return 0
  docker stop -t 30 "$(node 2)" >/dev/null
  logged 1 "although it reconnected" 240 || return 0
  down="$(logs 1 | grep -a 'WAITING: the first copy has arrived' | tail -1)"
  if has "$down" "these peers did not answer: ldap://$(node 2):389" && has "$down" "stays behind ldap://$(node 3):389"; then
    ok "one peer down, one ahead: the reason names both"
  else
    bad "one peer down, one ahead: not both named: $down"
  fi
  docker exec "$(node 1)" touch "$override"
  serving 1 90 && ok "one peer down, one ahead: the confirmation for what was shown works"
}
# delete_provider <n>: node n no longer provides replication (its syncprov overlay).
delete_provider() {
  local dn
  dn="$(docker exec "$(node "$1")" slapcat -n 0 -F /etc/openldap/slapd.d -o ldif-wrap=no -a '(objectClass=olcSyncProvConfig)' | sed -n 's/^dn: //p')"
  printf 'dn: %s\nchangetype: delete\n' "$dn" | docker exec -i "$(node "$1")" ldapmodify -x -H "$ldapi" -D cn=admin,cn=config -w "$pw" >/dev/null
}

# Connections used up as the copy ends: the finished copy must not be thrown away because
# it cannot be read through the running slapd.
cell_crowded() {
  local w attempt cpus="$victim_cpus"
  cluster_without 1
  # The connections must be used up before the node has seen that its copy arrived: an
  # attempt in which it was quicker is repeated.
  for attempt in 1 2 3; do
    remove_node 1
    docker restart -t 30 "$(node 2)" >/dev/null # drops the connections of the attempt before
    serving 2
    start 1 --cpus "$cpus" -e LDAP_MAX_OPEN_FILES=64
    w=0
    until [ "$(count 1)" -ge 1 ] 2>/dev/null; do
      [ "$w" -lt 600 ] || { bad "node 1 never started copying"; return 1; }
      sleep 0.2
      w=$((w + 1))
    done
    docker exec -d "$(node 2)" bash -c 'for i in $(seq 1 90); do exec {fd}<>/dev/tcp/"$1"/389; done; sleep 600' _ "$(node 1)"
    sleep 5
    if health 1; then
      printf 'the connections were not used up (attempt %s)\n' "$attempt"
    else
      serving 1 240 || return 0
      has "$(logs 1)" "keeping it" && break
      has "$(logs 1)" "starting again from empty" && break
      printf 'the node saw its copy before the connections were used up (attempt %s)\n' "$attempt"
    fi
    cpus="$(awk -v c="$cpus" 'BEGIN { printf "%.2f", c / 2 }')"
  done
  serving 1 240 || return 0
  if has "$(logs 1)" "starting again from empty"; then
    bad "a finished copy was thrown away"
  elif has "$(logs 1)" "keeping it"; then
    ok "condition met: the running slapd could not be read, and the finished copy was kept"
  else
    bad "condition not met: the connections were never used up before the copy was seen"
  fi
  converged "connections used up as the copy ended" "$(cat "$tmp/template.dns")"
}

# serverID 1 comes back while empty peers already run (or all start at once, in any order).
# Entries are written on EVERY node first, so contextCSN names several serverIDs; every node
# must end with exactly them, also after writes and restarts.
empty_peers() { # number-of-empty-nodes rounds
  local i r k order want got w=0 empties need_all=1
  nodes=$(($1 + 1))
  empties="$(for ((i = 2; i <= nodes; i++)); do printf '%s ' "$i"; done)"
  reset
  for ((i = 1; i <= nodes; i++)); do start "$i"; done
  for ((i = 1; i <= nodes; i++)); do serving "$i" || { diagnose; return 1; }; done
  for ((i = 1; i <= nodes; i++)); do add_device "$i" "s$i"; add_device "$i" "t$i"; done
  # the setup counts only once every node holds every entry
  until same_on_all && [ "$(dns "$same_dump" | grep -c '^dn: cn=[st][0-9]')" = $((2 * nodes)) ]; do
    [ "$w" -lt 120 ] || { bad "setup: the seed never converged on all $nodes nodes"; diagnose; return 1; }
    sleep 2
    w=$((w + 2))
  done
  want="$(dns "$same_dump")"
  for ((r = 1; r <= $2; r++)); do
    for ((i = 1; i <= nodes; i++)); do docker stop -t 30 "$(node "$i")" >/dev/null; done
    for i in $empties; do remove_node "$i"; done
    order="$(for i in $empties; do printf '%s %s\n' "$RANDOM" "$i"; done | sort -n | cut -d' ' -f2 | tr '\n' ' ')"
    case $((r % 3)) in
      1) # the empty nodes already run (without the #524 look, which would wait for the
        # absent serverID 1) when serverID 1 comes back
        for i in $order; do start "$i" -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false; done
        sleep 6
        docker start "$(node 1)" >/dev/null ;;
      2) # all at once
        for i in $order; do start "$i" & done
        docker start "$(node 1)" >/dev/null &
        wait ;;
      0) # serverID 1 after the first of them
        got=""
        for i in $order; do
          start "$i" -e LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false
          [ -n "$got" ] || docker start "$(node 1)" >/dev/null
          got=1
        done ;;
    esac
    for ((i = 1; i <= nodes; i++)); do serving "$i" || { diagnose; return 1; }; done
    for i in $empties; do
      occurred "$i" "first synchronisation: copying from" "round $r: empty node $i made a first copy"
    done
    for ((i = 1; i <= nodes; i++)); do
      got="$(dns "$(dump "$i")")"
      [ "$got" = "$want" ] || bad "round $r: node $i opened with $(printf '%s\n' "$got" | grep -c .) of $(printf '%s\n' "$want" | grep -c .) entries"
    done
    k=$((r % nodes + 1))
    add_device "$k" "after$r"
    want="$(printf '%s\ndn: cn=after%s,%s\n' "$want" "$r" "$base" | LC_ALL=C sort)"
    for ((i = 1; i <= nodes; i++)); do seen "$i" "after$r" || bad "round $r: write did not reach node $i"; done
    for ((i = 1; i <= nodes; i++)); do docker restart -t 30 "$(node "$i")" >/dev/null; serving "$i" || { diagnose; return 1; }; done
    converged "round $r: serverID 1 and $1 empty nodes (order: $order)" "$want" || break
  done
}
cell_empty2() { empty_peers 2 "${EMPTY_ROUNDS:-3}"; }
cell_empty4() { empty_peers 4 "${EMPTY_ROUNDS:-1}"; }

# The provider goes away in the middle: start again from empty with the other one, so
# that nothing deleted meanwhile comes back; finish only when both answer.
provider_gone() { # kill|pause
  local src other gone w=0 want
  cluster_without 1
  midcopy 1
  src="$(logs 1 | sed -n 's/.*copying from [a-z]*:\/\/.*-n\([0-9]\)-.*/\1/p' | tail -1)"
  other=$((5 - src))
  # both peers are frozen: the provider is killed, or left frozen, before anything moves on
  [ "$1" != kill ] || docker kill -s KILL "$(node "$src")" >/dev/null
  docker unpause "$(node "$other")" >/dev/null
  gone="cn=s2-00007,$base"
  del_dn "$other" "$gone" || bad "delete on the other peer"
  until has "$(logs 1)" "starting again from empty"; do
    [ "$w" -lt 120 ] || { bad "provider $1: the copy was not restarted"; break; }
    sleep 2
    w=$((w + 2))
  done
  w=0
  until has "$(logs 1)" "WAITING: the first copy has arrived"; do
    [ "$w" -lt 240 ] || { bad "provider $1: never reached the complete-but-waiting state"; logs 1 | grep -a entrypoint | tail >&2; break; }
    sleep 2
    w=$((w + 2))
  done
  check_state 1 pending
  if [ "$1" = kill ]; then docker start "$(node "$src")" >/dev/null; else docker unpause "$(node "$src")" >/dev/null; fi
  serving "$src"
  serving 1
  want="$(grep -vxF "dn: $gone" "$tmp/template.dns")"
  converged "provider ${1}ed during the first copy" "$want"
}
cell_lost() { provider_gone kill; }
cell_frozen() { provider_gone pause; }

# Entry written on node 1 that only node 3 received; node 1 loses its volumes.
lagging() {
  cluster_without 2
  load 2
  start 2
  serving 2
  docker stop -t 30 "$(node 2)" >/dev/null
  add_device 1 only-on-n3
  seen 3 only-on-n3 || bad "node 3 did not receive the entry"
  docker stop -t 30 "$(node 3)" >/dev/null
  remove_node 1
  docker start "$(node 2)" >/dev/null
  serving 2
  if search 2 -b "cn=only-on-n3,$base" -s base 1.1 >/dev/null 2>&1; then bad "condition not met: node 2 holds the entry too"; fi
  start 1
  local w=0
  until has "$(logs 1)" "WAITING: the first copy has arrived"; do
    [ "$w" -lt 120 ] || { bad "node 1 did not wait for the silent peer"; logs 1 | grep -a entrypoint | tail >&2; return 1; }
    sleep 2
    w=$((w + 2))
  done
  ok "complete copy, one peer silent: node 1 waits"
  local rc=0
  add_device 1 refused 2>/dev/null || rc=$?
  if [ "$rc" = 53 ]; then ok "waiting node refuses writes (53)"; else bad "waiting node: write rc $rc"; fi
}
cell_lag() {
  lagging
  docker start "$(node 3)" >/dev/null
  serving 3
  serving 1
  converged "a lagging peer alone holds changes of the rebuilt node" "$(cat "$tmp/template.dns"; echo "dn: cn=only-on-n3,$base")"
}
cell_override() {
  lagging
  docker exec "$(node 1)" sh -c "echo no > $override"
  sleep 12
  if has "$(logs 1)" "ignoring $override" && ! has "$(logs 1)" "starting slapd (pid 1)"; then
    ok "a non-empty override file is ignored"
  else
    bad "non-empty override file"
  fi
  docker exec "$(node 1)" touch "$override"
  serving 1 90
  check_state 1 'done'
  if has "$(logs 1)" "did not answer"; then ok "override: warned"; else bad "override: no warning"; fi
}

# Two nodes rebuilt at once copy from the third.
cell_two() {
  cluster_without 1
  docker rm -f "$(node 2)" >/dev/null
  remove_node 2
  start_overlapping || return 0
  serving 1 300
  serving 2 300
  if overlapped 1 2; then ok "condition met: both nodes copied at the same time"; else bad "condition not met: the two copies did not overlap"; fi
  converged "two nodes rebuilt at once" "$(cat "$tmp/template.dns")"
}

# Killed around the `done` mark, and a damaged unfinished database.
cell_atdone() {
  cluster_without 1
  start 1
  serving 1
  docker stop -t 30 "$(node 1)" >/dev/null
  # just before the mark: a complete database that is still "pending"
  docker run --rm --entrypoint sh -v "$(node 1)-data:/d" "$image" -c 'echo pending > /d/.first-sync'
  docker start "$(node 1)" >/dev/null
  serving 1
  if [ "$(logs 1 | grep -c 'first synchronisation complete')" = 2 ]; then ok "killed before done: copied again"; else bad "killed before done: not copied again"; fi
  # a database damaged by a crash of the fsync-less copy
  docker stop -t 30 "$(node 1)" >/dev/null
  docker run --rm --entrypoint sh -v "$(node 1)-data:/d" "$image" -c 'echo pending > /d/.first-sync; dd if=/dev/urandom of=/d/mdb/data.mdb bs=4096 count=64 conv=notrunc 2>/dev/null'
  docker start "$(node 1)" >/dev/null
  serving 1
  if [ "$(logs 1 | grep -c 'first synchronisation complete')" = 3 ]; then ok "damaged unfinished database: copied again"; else bad "damaged unfinished database: not copied again"; fi
  # just after the mark
  remove_node 1
  start 1
  local w=0
  until has "$(logs 1)" "first synchronisation complete"; do
    [ "$w" -lt 900 ] || break
    sleep 0.2
    w=$((w + 1))
  done
  local t
  t="$(started_at 1)"
  docker kill -s KILL "$(node 1)" >/dev/null
  check_state 1 'done'
  docker start "$(node 1)" >/dev/null
  serving 1
  restarted 1 "$t" "killed right after done and started again"
  if [ "$(logs 1 | grep -c 'first synchronisation: this node')" = 1 ]; then ok "killed after done: not copied again"; else bad "killed after done: copied again"; fi
  converged "interrupted around the done mark" "$(cat "$tmp/template.dns")"
}

# A node that completed its first copy never goes back to it: after restarts, one at a time
# and all at once, it takes a write as soon as it answers, and never refuses one with 53.
first_write() { # n name: the first write the node answers at all
  local w=0 rc
  while [ "$w" -lt 600 ]; do
    rc=0
    add_device "$1" "$2" 2>/dev/null || rc=$?
    case "$rc" in
      0) return 0 ;;
      255) ;; # not listening yet
      *) bad "node $1: first write after a restart failed (rc $rc)"; return 1 ;;
    esac
    sleep 0.2
    w=$((w + 1))
  done
  bad "node $1 never accepted a write after a restart"
}
cell_restarts() {
  local i want
  cluster_without 1
  start 1
  serving 1
  want="$(cat "$tmp/template.dns")"
  local t
  for i in 1 2 3; do
    t="$(started_at "$i")"
    docker restart -t 30 "$(node "$i")" >/dev/null
    first_write "$i" "one$i"
    restarted "$i" "$t" "node $i was restarted alone"
    want="$want
dn: cn=one$i,$base"
  done
  local t1 t2 t3
  t1="$(started_at 1)"
  t2="$(started_at 2)"
  t3="$(started_at 3)"
  docker stop -t 30 "$(node 1)" "$(node 2)" "$(node 3)" >/dev/null
  docker start "$(node 1)" "$(node 2)" "$(node 3)" >/dev/null
  restarted 1 "$t1" "all three stopped and started: node 1"
  restarted 2 "$t2" "all three stopped and started: node 2"
  restarted 3 "$t3" "all three stopped and started: node 3"
  for i in 1 2 3; do
    first_write "$i" "all$i"
    want="$want
dn: cn=all$i,$base"
  done
  if [ "$(logs 1 | grep -c 'first synchronisation: this node')" = 1 ] &&
    ! has "$(logs 2)$(logs 3)" "first synchronisation: this node"; then
    ok "no restart went back into a first copy"
  else
    bad "a restart started a first copy again"
  fi
  converged "restarts after the first copy" "$want"
}

# A volume half filled by an older image: part of the data, no contextCSN, no state file.
half_filled() {
  cluster_without 1
  midcopy 1
  docker kill -s KILL "$(node 1)" >/dev/null
  thaw 1
  docker run --rm --entrypoint rm -v "$(node 1)-data:/d" "$image" -f /d/.first-sync
  local entries csns
  entries="$(in_copy 'slapcat -n 1 -o ldif-wrap=no 2>/dev/null | grep -c "^dn:"')"
  csns="$(in_copy 'slapcat -n 1 2>/dev/null | grep -c "^contextCSN"')"
  if [ "$entries" -gt 0 ] && [ "$entries" -lt "$total" ] && [ "$csns" = 0 ]; then
    ok "condition met: a half filled volume ($entries of $total entries, no contextCSN)"
  else
    bad "condition not met: the volume holds $entries of $total entries and $csns contextCSN lines"
  fi
}
in_copy() { # command, on node 1's volumes while it is stopped
  docker run --rm --entrypoint sh -v "$(node 1)-cfg:/etc/openldap/slapd.d" -v "$(node 1)-data:/var/lib/openldap/data" "$image" -c "$1" || true
}
db_sum() { docker run --rm --entrypoint sh -v "$(node "$1")-data:/d:ro" "$image" -c 'sha256sum /d/mdb/data.mdb | cut -d" " -f1'; }
cell_legacy() {
  half_filled
  local sum
  sum="$(db_sum 1)"
  docker start "$(node 1)" >/dev/null
  serving 1
  if has "$(logs 1)" "older image" &&
    [ "$(docker exec "$(node 1)" sha256sum /var/lib/openldap/data/mdb.unfinished/data.mdb 2>/dev/null | cut -d' ' -f1)" = "$sum" ]; then
    ok "half filled volume: refilled, the old database kept unchanged as mdb.unfinished"
  else
    bad "half filled volume: no mdb.unfinished"
  fi
  converged "volume half filled by an older image" "$(cat "$tmp/template.dns")"
}
# A kill around the set-aside of the old database: with the directory made but nothing
# moved, and with the database moved but no state recorded yet.
cell_legacykill() {
  half_filled
  docker run --rm --entrypoint mkdir -v "$(node 1)-data:/d" "$image" -m 700 /d/mdb.unfinished
  docker start "$(node 1)" >/dev/null
  serving 1 || return 0
  ok "kill before the old database was moved: refilled"
  docker stop -t 30 "$(node 1)" >/dev/null
  docker run --rm --entrypoint sh -v "$(node 1)-data:/d" "$image" -c 'rm -f /d/mdb.unfinished/* /d/.first-sync; mv /d/mdb/data.mdb /d/mdb.unfinished/'
  local sum
  sum="$(docker run --rm --entrypoint sha256sum -v "$(node 1)-data:/d:ro" "$image" /d/mdb.unfinished/data.mdb | cut -d' ' -f1)"
  docker start "$(node 1)" >/dev/null
  serving 1 || return 0
  if [ "$(docker exec "$(node 1)" sha256sum /var/lib/openldap/data/mdb.unfinished/data.mdb | cut -d' ' -f1)" = "$sum" ]; then
    ok "kill after the old database was moved: copied again, the old one untouched"
  else
    bad "kill after the move: the old database changed"
  fi
  converged "kills around the set-aside" "$(cat "$tmp/template.dns")"
}

cell_legacyrefuse() {
  half_filled
  # one entry that no peer can have
  printf 'dn: cn=only-here,%s\nobjectClass: device\ncn: only-here\n' "$base" |
    docker run --rm -i --entrypoint slapadd -v "$(node 1)-cfg:/etc/openldap/slapd.d" -v "$(node 1)-data:/var/lib/openldap/data" "$image" -n 1 >/dev/null
  local sum w=0
  sum="$(db_sum 1)"
  docker start "$(node 1)" >/dev/null
  while running 1 && [ "$w" -lt 120 ]; do sleep 1; w=$((w + 1)); done
  if ! running 1 && has "$(logs 1)" "refusing to guess" && [ "$(db_sum 1)" = "$sum" ]; then
    ok "half filled volume with an entry no peer has: refused, database unchanged"
  else
    bad "half filled volume, not provable: not refused or database changed"
    logs 1 | grep -a entrypoint | tail -5 >&2
  fi
  if [ "$(count 2)" = "$total" ] && [ "$(count 3)" = "$total" ]; then ok "refused node: peers kept their data"; else bad "refused node: peers lost data"; fi
}
cell_legacywait() {
  half_filled
  docker stop -t 30 "$(node 2)" "$(node 3)" >/dev/null
  local sum
  sum="$(db_sum 1)"
  docker start "$(node 1)" >/dev/null
  ready 1
  sleep 20
  if running 1 && health 1 && has "$(logs 1)" "no peer has a complete copy" && [ "$(db_sum 1)" = "$sum" ]; then
    ok "half filled volume, no peer: waits closed (healthy), database unchanged"
  else
    bad "half filled volume, no peer: not waiting"
    logs 1 | grep -a entrypoint | tail -5 >&2
  fi
  docker start "$(node 2)" "$(node 3)" >/dev/null
  serving 1
  converged "half filled volume after its peers return" "$(cat "$tmp/template.dns")"
}

# Standalone data that was never replicated has no contextCSN and must be kept, also when
# the first replicated start is killed.
cell_standalone() {
  reset
  start 1 -e LDAP_REPLICATION_ENABLED=false
  serving 1
  awk -v b="$base" 'BEGIN { for (k = 1; k <= 300; k++) printf "dn: cn=sa%d,%s\nchangetype: add\nobjectClass: device\n\n", k, b }' | modify 1
  local want
  want="$(dns "$(dump 1)")"
  docker rm -f "$(node 1)" >/dev/null
  [ "$(in_copy 'slapcat -n 1 2>/dev/null | grep -c "^contextCSN"')" = 0 ] ||
    bad "condition not met: the standalone data has a contextCSN"
  start 1
  serving 1
  local t
  t="$(started_at 1)"
  docker kill -s KILL "$(node 1)" >/dev/null
  check_state 1 'done'
  docker start "$(node 1)" >/dev/null
  serving 1
  restarted 1 "$t" "the replicated node was killed and started again"
  start 2
  start 3
  serving 2
  serving 3
  converged "standalone scaled to 3, first replicated start killed" "$want"
}

tls_args() {
  printf '%s\n' -v "${certs}:/etc/openldap/tls:ro" -e LDAP_TLS_ENABLED=true \
    -e LDAP_TLS_CERT_FILE=/etc/openldap/tls/tls.crt -e LDAP_TLS_KEY_FILE=/etc/openldap/tls/tls.key \
    -e LDAP_TLS_CA_FILE=/etc/openldap/tls/ca.crt
}
make_certs() {
  local san="DNS:localhost" i
  for i in 1 2 3; do san="${san},DNS:$(node "$i")"; done
  docker volume create "$certs" >/dev/null
  docker run --rm --user 0 -v "${certs}:/c" --entrypoint sh -e SAN="$san" "$image" -c '
    set -e; cd /c
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=fs534-ca -keyout ca.key -out ca.crt \
      -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
    openssl req -newkey rsa:2048 -nodes -subj /CN=fs534-node -keyout tls.key -out tls.csr
    printf "subjectAltName=%s\nextendedKeyUsage=serverAuth,clientAuth\n" "$SAN" > ext
    openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext -out tls.crt
    chown 999:999 tls.key tls.crt ca.crt; chmod 600 tls.key' >/dev/null 2>&1
}
cell_tls() {
  local args=()
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  args+=(-e LDAP_REQUIRE_TLS=true)
  reset
  build_cluster "$tmp/tls.dns" "${args[@]}"
  remove_node 1
  midcopy 1 "${args[@]}"
  docker kill -s KILL "$(node 1)" >/dev/null
  thaw 1
  docker start "$(node 1)" >/dev/null
  serving 1
  recopied 1
  converged "TLS (ldaps peers, LDAP_REQUIRE_TLS): kill during the first copy" "$(cat "$tmp/tls.dns")"
}

# dedicated_cluster <args...>: a 3-node cluster moved to the dedicated identity
# (admin -> prepare -> identity entry -> dedicated). Its DN list is in $tmp/dedicated.dns,
# without the identity entry.
dedicated_cluster() {
  local i hash
  reset
  build_cluster "$tmp/dedicated.dns" "$@"
  for i in 1 2 3; do docker rm -f "$(node "$i")" >/dev/null; start "$i" "$@" -e LDAP_REPLICATION_IDENTITY=prepare; done
  for i in 1 2 3; do serving "$i"; done
  hash="$(docker exec "$(node 1)" slappasswd -o module-path=/usr/lib/openldap -o module-load=argon2 -h '{ARGON2}' -s "$idpw")"
  printf 'dn: cn=replicator,%s\nchangetype: add\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: replicator\nuserPassword: %s\n' "$base" "$hash" | modify 1
  seen 2 replicator || bad "identity entry not on node 2"
  seen 3 replicator || bad "identity entry not on node 3"
  for i in 1 2 3; do docker rm -f "$(node "$i")" >/dev/null; start "$i" "$@" -e LDAP_REPLICATION_IDENTITY=dedicated -e "LDAP_REPLICATION_PASSWORD=${idpw}"; done
  for i in 1 2 3; do serving "$i"; done
}

# The dedicated replication identity: admin -> prepare -> identity entry -> dedicated.
cell_dedicated() {
  local args=() ded=() want
  make_certs
  while IFS= read -r a; do args+=("$a"); done < <(tls_args)
  scheme=ldaps
  port=636
  ded=("${args[@]}" -e LDAP_REPLICATION_IDENTITY=dedicated -e "LDAP_REPLICATION_PASSWORD=${idpw}")
  dedicated_cluster "${args[@]}"
  want="$(cat "$tmp/dedicated.dns"; echo "dn: cn=replicator,$base")"
  docker rm -f "$(node 1)" >/dev/null
  remove_node 1
  midcopy 1 "${ded[@]}"
  docker kill -s KILL "$(node 1)" >/dev/null
  thaw 1
  docker start "$(node 1)" >/dev/null
  serving 1
  recopied 1
  converged "dedicated identity: kill during the first copy" "$want"
}

# 3 -> 5: two added nodes, one of them killed during its first copy. (A rolling change of
# the peer list first, as a StatefulSet does.)
cell_grow() {
  local i
  nodes=5
  reset
  for i in 1 2 3; do load "$i"; start "$i"; done
  for i in 1 2 3; do ready "$i"; done
  start 5
  midcopy 4 # freezes nodes 1 to 3, the only ones with data
  check_state 4 pending
  docker kill -s KILL "$(node 4)" >/dev/null
  thaw 4
  docker start "$(node 4)" >/dev/null
  for i in 1 2 3 4 5; do serving "$i"; done
  recopied 4
  converged "3 -> 5 with a kill on node 4" "$(cat "$tmp/template.dns")"
}

# D534-16, the rounds themselves (fixtures/first-sync-marker.sh).
cell_marker() {
  local out line
  out="$(docker run --rm -i --entrypoint sh "$image" -s < "$(dirname "$0")/fixtures/first-sync-marker.sh" 2>&1 || true)"
  [ "$(printf '%s\n' "$out" | grep -c '^MARKER ')" = 10 ] || bad "marker: not every sequence ran: $(printf '%s' "$out" | tail -3)"
  while IFS= read -r line; do
    case "$line" in
      "MARKER "*": ok") ok "$line" ;;
      *) bad "$line" ;;
    esac
  done <<<"$out"
}
# The chart's readiness command (templates/statefulset.yaml, replication).
chart_ready() { # n
  docker exec "$(node "$1")" sh -c "test ! -e /var/lib/openldap/run/first-sync-copying && exec ldapwhoami -Y EXTERNAL -H $ldapi" >/dev/null 2>&1
}
code() { local n="$1" rc=0; shift; docker exec "$(node "$n")" "$@" >/dev/null 2>&1 || rc=$?; echo "$rc"; }
ready_becomes() { # n yes|no seconds
  local w=0 have
  while :; do
    if chart_ready "$1"; then have=yes; else have=no; fi
    [ "$have" != "$2" ] || return 0
    [ "$w" -lt "$3" ] || return 1
    sleep 1
    w=$((w + 1))
  done
}
# A node that stays closed while every peer answers (its database limit is too small): not
# Ready, and no client gets a false "no such entry"; with a peer away it becomes Ready.
cell_notready() {
  local got
  cluster_without 2
  start 2 -e LDAP_DB_MAX_SIZE=1048576
  logged 2 "reached its size limit" 180 || return 0
  if health 2 && ! chart_ready 2; then ok "closed, every peer answers: live and not ready"; else bad "closed, every peer answers: reported ready or not live"; fi
  got="search=$(code 2 ldapsearch -x -H "$ldapi" -b "$base" -s base)"
  got="$got compare=$(code 2 ldapcompare -x -H "$ldapi" "uid=alice,$base" uid:alice)"
  got="$got whoami=$(code 2 ldapwhoami -x -H "$ldapi")"
  got="$got userbind=$(code 2 ldapwhoami -x -H "$ldapi" -D "uid=alice,$base" -w alicePassword534)"
  got="$got adminbind=$(code 2 ldapwhoami -x -H "$ldapi" -D "$admin" -w "$pw")"
  if [ "$got" = "search=53 compare=53 whoami=0 userbind=49 adminbind=0" ]; then
    ok "closed node answers: $got"
  else
    bad "closed node answers: $got"
  fi
  docker stop -t 60 "$(node 3)" >/dev/null
  if ready_becomes 2 yes 45; then ok "a peer stays away: ready within 45 s"; else bad "a peer stays away: still not ready after 45 s"; fi
  docker start "$(node 3)" >/dev/null
  serving 3
  if ready_becomes 2 no 30; then ok "every peer answers again: not ready"; else bad "every peer answers again: still ready"; fi
}

# #552: a temporary slapd that is stopped before it has exec'd. The child then is a copy of
# the entrypoint's shell, and a TERM that shell catches is gone after the exec: slapd ran on,
# the entrypoint waited for it for ever and the node stayed closed without a log line. The
# window is a few milliseconds, so it is widened here: the closed slapd without a consumer
# (the one that answers while the copy is flushed) starts as a shell of the same name that
# catches TERM for 8 s before it execs, and `sync` is slow enough for the stop to fall
# inside. Every peer answers throughout: no request is what hangs.
cell_earlystop() {
  local slow="${prefix}-slow-$$"
  cluster_without 2
  docker volume create "$slow" >/dev/null
  docker run --rm -i --user 0 --entrypoint sh -v "$slow:/slow" "$image" -s <<'SLOW'
cat > /slow/slapd <<'W'
#!/bin/sh
case "$*" in
  *"-F /tmp/"*)
    if ! grep -qr '^olcSyncrepl' "$2"; then
      printf 'entrypoint.sh' > /proc/$$/comm
      trap 'echo "earlystop: a TERM was caught before the exec" >&2' TERM
      echo "earlystop: slapd start delayed" >&2
      sleep 8
    fi ;;
esac
exec /usr/local/sbin/slapd "$@"
W
printf '#!/bin/sh\nsleep 1\nexec /usr/bin/sync "$@"\n' > /slow/sync
chmod 755 /slow/slapd /slow/sync
SLOW
  start 2 -v "$slow:/slow:ro" -e PATH=/slow:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
  if serving 2 150; then ok "a temporary slapd stopped before its exec: the node still opens"; fi
  occurred 2 "earlystop: slapd start delayed" "the closed slapd was slow to start"
  occurred 2 "first synchronisation complete" "the first copy finished"
}

docker network create "$net" >/dev/null
# CI runs the suite in two steps of at most 30 minutes each: SHARD=long takes the cells that
# run for minutes, SHARD=short every other one (so a new cell is never left out).
long_cells="gate endlessrename renamecopy behindpeer behinddown maplimit"
case "${SHARD:-}" in
  "") cells="${CELLS:-$all_cells}" ;;
  long) cells="$long_cells" ;;
  short)
    cells=""
    for c in $all_cells; do
      case " $long_cells " in *" $c "*) ;; *) cells="$cells $c" ;; esac
    done ;;
  *) echo "SHARD must be long or short" >&2; exit 2 ;;
esac
case " $cells " in
  *" empty2 "* | *" empty4 "* | *" standalone "* | *" gate "* | *" maplimit "* | *" marker "*)
    # word splitting of the cell list is intended
    # shellcheck disable=SC2086
    [ "$(printf '%s\n' $cells | grep -cvxE 'empty2|empty4|standalone|gate|maplimit|marker')" = 0 ] || make_template ;;
  *) make_template ;;
esac

# kill_tree <pid>: the process and everything it started (no setsid on macOS).
kill_tree() {
  local c
  kill -STOP "$1" 2>/dev/null || return 0
  for c in $(ps -A -o pid=,ppid= | awk -v p="$1" '$2 == p { print $1 }'); do kill_tree "$c"; done
  kill -KILL "$1" 2>/dev/null || true
}
# Containers of the cell (nodes and helpers), then its volumes.
remove_cell() {
  remove_labelled "ldapium.test.cell=${prefix}-$$"
  reset
  docker volume rm -f "${prefix}-certs-$$" "${prefix}-slow-$$" >/dev/null 2>&1
}

# JOBS cells at a time, each in a subshell with its own resources; output printed per cell.
run_cell() { # name
  local pid limit="$cell_deadline" t0=$SECONDS
  set +e # a cell goes on after a failed check; bad() records it
  prefix="${root_prefix}-$1"
  certs="${prefix}-certs-$$" # cells run at once: nothing written is shared between them
  if [ "$suite_deadline" -gt 0 ] && [ $((suite_deadline - t0)) -lt "$limit" ]; then
    limit=$((suite_deadline - t0))
    if [ "$limit" -le 0 ]; then
      printf 'FAIL: cell %s not started, the suite deadline of %s s has passed\n' "$1" "$suite_deadline"
      return
    fi
  fi
  (
    fail=0
    "cell_$1"
    reset
    exit "$fail"
  ) > "$tmp/$1.log" 2>&1 &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ $((SECONDS - t0)) -ge "$limit" ]; then
      kill_tree "$pid"
      wait "$pid" 2>/dev/null
      local why="did not end within ${limit} s"
      [ "$limit" -ge "$cell_deadline" ] || why="was ended after ${limit} s by the suite deadline of ${suite_deadline} s"
      printf 'FAIL: cell %s %s\n== cell %s, log so far\n%s\n' "$1" "$why" "$1" "$(cat "$tmp/$1.log")"
      diagnose
      remove_cell
      return
    fi
    sleep 1
  done
  wait "$pid" && : > "$tmp/$1.ok"
  printf '== cell %s\n%s\n' "$1" "$(cat "$tmp/$1.log")"
  [ -e "$tmp/$1.ok" ] || printf 'FAIL: cell %s\n' "$1"
}
for c in $cells; do
  while [ "$(jobs -rp | wc -l)" -ge "$jobs_max" ]; do wait -n 2>/dev/null || sleep 2; done
  run_cell "$c" &
done
wait
for c in $cells; do
  [ -e "$tmp/$c.ok" ] || fail=1
done
exit "$fail"
