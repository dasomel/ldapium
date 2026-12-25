#!/bin/sh
# Harness for scripts/test/test-first-sync.sh, cell "gate" (#534): runs the image's own
# first-synchronisation functions with slapd and the peers stubbed, to force failures that
# cannot be timed against real servers. Run inside the image; mode is $1:
#   clean    nothing fails (the node must open)
#   full     /tmp fills up while one query of the second round of each look still runs
#   fullall  the same before either query of that round writes
#   missing  one peer state file is gone after the second round of each look
#   changed  one peer differs; after a confirmation another one starts changing
#   silent   one peer's state file is always missing; after a confirmation a second one
#   clockback  the clock steps back during the first round, which has no complete peer
#   behindsilent  one peer stays ahead; after a confirmation another one goes silent
#   newersilent   one peer has newer changes of this server; then as above
#   unread   the contextCSN of the complete copy can be read once, then no more
#   redact   entries differ and what the replication account can read cannot be listed
#   fulllost the database is at its size limit while a peer is gone, during the copy
#   advancing  the copy stays behind a peer although it keeps advancing
#   truncated  the listings that compare two identities are cut short
#   internal   not proven although nothing is found, and a peer rejects the admin password
#   caughtup   the copy catches up between the finding that it stays behind and the reason
#              being built, with a confirmation made long before
#   disjoint   two looks find entries missing, but never the same ones
#   glue     one comparison of a database holding a placeholder in place of an entry
# shellcheck disable=SC2034,SC2154,SC2317,SC2329 # variables and stubs are used by the sourced functions
set -eu
mode=$1
entry=/usr/local/bin/entrypoint.sh
export TMPDIR=/tmp/ldapium-tmp
mkdir -p "$TMPDIR"
sed -n '/^# 2c\. /,/^# 3\. First-launch/p' "$entry" | sed 's/^fs_round() {/real_fs_round() {/' > /tmp/functions.sh
for f in take_confirmation bind_due bind_rejected peer_tag; do
  awk -v f="$f" '$0 == f "() {", /^}/' "$entry" >> /tmp/functions.sh
done

DATA_DIR=/var/lib/openldap/data
MDB_DIR=$DATA_DIR/mdb
RUN_DIR=/var/lib/openldap/run
CONFIG_DIR=/nonexistent
FS_CONFIRM=$RUN_DIR/confirm-first-sync
FS_COPYING=$RUN_DIR/first-sync-copying
LDAP_SERVER_ID=1
ldap_peer_total=3
emitted_count=2
LDAP_REPLICATION_PEERS=ldap://one,ldap://two,ldap://three
if [ "$mode" = silent ]; then
  ldap_peer_total=4
  emitted_count=3
  LDAP_REPLICATION_PEERS=$LDAP_REPLICATION_PEERS,ldap://four
fi
LDAP_REPLICATION_PASSWORD=x
LDAP_ADMIN_PASSWORD=x
LDAP_ROOT_DN=dc=x
LDAP_ADMIN_DN=cn=admin,dc=x
LDAP_REPLICATION_BIND_DN=$LDAP_ADMIN_DN
if [ "$mode" = redact ] || [ "$mode" = truncated ] || [ "$mode" = internal ]; then
  LDAP_REPLICATION_BIND_DN=uid=repl,dc=x
  LDAP_ADMIN_PASSWORD=y
  LDAP_REPLICATION_PEERS=ldaps://one,ldaps://two,ldaps://three
fi
LDAP_ACCESSLOG_ENABLED=false
mkdir -p "$MDB_DIR"

shown=0
verdict=0
after_verdict=0
log() {
  printf '[entrypoint] %s\n' "$*"
  case "$*" in WAITING:*) shown=1 ;; esac
  case "$*" in *"first copy has arrived, but"* | *"copy cannot continue"*) verdict=1 ;; esac
}
die() { log "ERROR: $*"; exit 1; }
flag_on() { return 1; }
# shellcheck disable=SC1091
. /tmp/functions.sh

csn='20260101000000.000000Z#000000#002#000000'
looked=0
after=0
touched=0
sleep() { command sleep 0.1; }
# the flush must happen while something answers the health probe
sync() {
  case "$*" in
    *data.mdb*) log "FLUSH listener=$([ -n "$FS_PID" ] && kill -0 "$FS_PID" 2>/dev/null && echo yes || echo no)" ;;
  esac
}
# "clockback": the clock steps back an hour right after the first round
stepped=0
armed=0
date() {
  if [ "$mode" = clockback ] && [ "$stepped" = 1 ] && [ "$*" = +%s ]; then
    injected
    echo $(($(command date +%s) - 3600))
  else
    command date "$@"
  fi
}
# stderr: several callers capture stdout
injected() { echo "INJECT $mode" >&2; }
slapadd() { :; }
waiting_stop() { :; }
fs_start() { [ "$armed" = 0 ] || stepped=1; : > "$MDB_DIR/data.mdb"; command sleep 1000 & FS_PID=$!; }
fs_stop() { [ -z "$FS_PID" ] || kill "$FS_PID" 2>/dev/null || true; FS_PID=""; FS_RC=0; }
fs_state() { echo pending; }
fs_mark() { log "MARK $1"; }
# "unread": the first read succeeds (the copy counts as complete), no later one does
local_csn() {
  # "advancing": every read holds a newer value of the serverID that is ahead on the peer
  if [ "$mode" = advancing ]; then
    n=$(($(cat /tmp/reads 2>/dev/null || echo 0) + 1))
    echo "$n" > /tmp/reads
    echo "$csn"
    printf '20260101000000.%06dZ#000000#003#000000\n' "$n"
    return 0
  fi
  if [ "$mode" = unread ]; then
    if [ -e /tmp/read-once ]; then injected; return 0; fi
    : > /tmp/read-once
  fi
  echo "$csn"
}
fs_local_csn() { [ "$mode" = fulllost ] || local_csn; }
fs_mine_csn() { [ "$mode" = fulllost ] || local_csn; }
[ "$mode" != fulllost ] || fs_limit() { echo "the database reached its size limit (stub)"; }
fs_look() {
  : > "$3"
  looked=1
  if [ "$mode" = changed ] && [ "$1" = ldap://two ]; then echo "dn: cn=gone,dc=x" > "$3"; fi
  if [ "$mode" = disjoint ] && [ "$1" = ldap://two ]; then
    injected
    n=$(($(cat /tmp/looks 2>/dev/null || echo 0) + 1))
    echo "$n" > /tmp/looks
    echo "dn: cn=gone$n,dc=x" > "$3"
  fi
  case "$mode $1" in "redact ldaps://two" | "truncated ldaps://two") echo "dn: cn=secret,dc=x" > "$3" ;; esac
  # "internal": a peer has a note of its own, and nothing else is found
  if [ "$mode" = internal ]; then fs_rejected=" ldaps://two"; injected; fi
}
peer_search() {
  ps_state=""
  ps_rc=0
  if [ "$after" = 1 ] && { [ "$mode" = fullall ] || { [ "$mode" = full ] && [ "$1" = ldap://two ]; }; }; then
    # in "full" the other query has finished by now
    [ "$mode" = fullall ] || command sleep 0.3
    injected
    dd if=/dev/zero of=/tmp/filler bs=4096 2>/dev/null || true
  fi
  # "redact": the listings that compare what two identities can read fail
  # the DN listings of both identities: complete, unless the mode breaks them
  case "$mode $*" in
    "redact "*" 1.1") injected; ps_rc=1 ;;
    "truncated "*" 1.1") injected; [ -z "$ps_to" ] || echo "dn: dc=x" > "$ps_to" ;;
    *" 1.1") [ -z "$ps_to" ] || printf 'dn: cn=secret,dc=x\ndn: dc=x\n' > "$ps_to" ;;
  esac
  case "$*" in
    *contextCSN*) ps_out="dn: dc=x
contextCSN: $csn" ;;
    *)
      ps_out="dn:"
      # peer three changes state in every look once the confirmation is there
      if [ "$mode" = changed ] && [ "$after" = 1 ] && [ "$touched" = 1 ] && [ "$1" = ldap://three ]; then
        injected
      ps_out="dn:
description: ldapium-first-sync"
      fi ;;
  esac
}
# shellcheck disable=SC2154 # fs_tmp is set by first_sync
fs_round() {
  # enough rounds after a verdict to show everything a cell asserts: stop instead of
  # running into the time limit
  if [ "$verdict" = 1 ]; then
    after_verdict=$((after_verdict + 1))
    [ "$after_verdict" -le 6 ] || exit 0
  fi
  rm -f /tmp/filler
  # "after" marks the round that follows the comparisons of a look
  after=$looked
  looked=0
  if { [ "$mode" = changed ] || [ "$mode" = silent ]; } && [ "$shown" = 1 ] && [ "$touched" = 0 ] && [ "$after" = 0 ]; then
    touch "$FS_CONFIRM"
    touched=1
  fi
  real_fs_round
  if [ "$mode" = clockback ] && [ "$stepped" = 0 ]; then
    # nothing to copy from yet: everything now waits for the next round
    fp_rid=""
    armed=1
  fi
  if [ "$mode" = fulllost ] && [ -n "$FS_PID" ]; then injected; rm -f "$fs_tmp/peer.2"; fi
  if [ "$mode" = advancing ]; then
    injected
    echo "20990101000000.000000Z#000000#003#000000" >> "$fs_tmp/csn.3"
  fi
  if [ "$mode" = caughtup ]; then
    injected
    echo "20990101000000.000000Z#000000#003#000000" >> "$fs_tmp/csn.3"
    if [ "$touched" = 0 ]; then
      touch "$FS_CONFIRM"
      touched=1
    fi
  fi
  case "$mode" in
    behindsilent | newersilent)
      # peer three holds a CSN this copy never gets
      sid=003
      [ "$mode" = behindsilent ] || sid=001
      echo "20990101000000.000000Z#000000#${sid}#000000" >> "$fs_tmp/csn.3"
      [ "$mode" = behindsilent ] || fp_max="20990101000000.000000Z#000000#001#000000"
      if [ "$verdict" = 1 ] && [ "$touched" = 0 ]; then
        touch "$FS_CONFIRM"
        touched=1
      fi
      if [ "$touched" = 1 ]; then injected; rm -f "$fs_tmp/peer.2"; fi ;;
  esac
  if [ "$mode" = missing ] && [ "$after" = 1 ]; then injected; rm -f "$fs_tmp/peer.2"; fi
  if [ "$mode" = silent ]; then
    rm -f "$fs_tmp/peer.2"
    if [ "$touched" = 1 ]; then injected; rm -f "$fs_tmp/peer.3"; fi
  fi
}

[ "$mode" != internal ] || fs_accounted() { echo 0; }

# behind while the loop looks (fs_stuck=0), covered again when the reason is built
[ "$mode" != caughtup ] || fs_covers() { [ "$fs_stuck" = 1 ]; }

if [ "$mode" = glue ]; then
  # the copy holds a placeholder, newer than the peer's entry, where the peer has cn=a
  entry() { printf 'dn: %s\nobjectClass: %s\nentryCSN: %s\n\n' "$1" "$2" "$3"; }
  new=20270101000000.000000Z#000000#002#000000
  slapcat() {
    entry dc=x domain "$csn"
    case "$*" in *'??base'*) ;; *) entry cn=a,dc=x glue "$new" ;; esac
  }
  peer_search() {
    ps_state=""
    ps_rc=0
    ps_out="dn: dc=x
contextCSN: $new"
    [ -z "$ps_to" ] || {
      entry dc=x domain "$csn"
      [ -z "$there" ] || entry cn=a,dc=x "$there" "$csn"
    } > "$ps_to"
  }
  unset -f fs_look
  sed -n '/^fs_look() {/,/^}/p' "$entry" > /tmp/look.sh
  # shellcheck disable=SC1091
  . /tmp/look.sh
  fs_tmp=$(mktemp -d /tmp/ldapium-tmp/glue.XXXXXX)
  fs_as_admin=0
  fs_rejected=""
  injected
  # once with a peer entry the copy claims, once with one still on its way
  # the peer holds a real entry there, nothing, or a placeholder of its own
  for there in device "" glue; do
    for copy_csn in "$new" 20250101000000.000000Z#000000#002#000000; do
      if fs_look ldap://two "$copy_csn" "$fs_tmp/short"; then
        echo "MISSING with ${there:-nothing}: $(tr '\n' ' ' < "$fs_tmp/short")"
      else
        echo "comparison failed"
      fi
    done
  done
  exit 0
fi

first_sync
