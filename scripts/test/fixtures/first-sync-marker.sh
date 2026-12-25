#!/bin/sh
# Run inside the image by test-first-sync.sh (cell marker): the readiness marker of a closed
# node (D534-16) against a scripted sequence of peer rounds. fs_round is the real one; only
# the query of a peer and the clock are replaced. The expected results are the rule: a marker
# only after every peer answered, gone when a peer stays away (at the latest about 30 s after
# the last full round), not gone for one slow or restarting peer.
# shellcheck disable=SC2034,SC2317,SC2329
set -eu
sed -n '/^# 2c\. /,/^# 3\. First-launch/p' /usr/local/bin/entrypoint.sh > /tmp/functions.sh
FS_COPYING=/tmp/marker
LDAP_SERVER_ID=1
LDAP_REPLICATION_PEERS=ldap://one,ldap://two,ldap://three
fs_tmp=/tmp/fs
mkdir -p "$fs_tmp"
# shellcheck disable=SC1091
. /tmp/functions.sh
now=1000
away=0
date() { if [ "$*" = +%s ]; then echo "$now"; else command date "$@"; fi; }
fs_ask() {
  state=none
  [ "$away" = 0 ] || [ "$2" != 3 ] || state=down
  printf '%s %03d %s why\n' "$state" "$2" "$1" > "$fs_tmp/peer.$2"
}
run() { # name, then "<seconds>:<a(ll)|s(ilent)>:<marker expected yes|no>" per round
  name=$1
  shift
  rm -f "$FS_COPYING"
  fs_silent_rounds=0
  fs_answered_at=0
  result=ok
  for step in "$@"; do
    now=$((1000 + ${step%%:*}))
    rest=${step#*:}
    if [ "${rest%:*}" = a ]; then away=0; else away=1; fi
    fs_round
    if [ -e "$FS_COPYING" ]; then have=yes; else have=no; fi
    [ "$have" = "${rest#*:}" ] || { result="round at ${step%%:*}s: marker $have"; break; }
  done
  echo "MARKER $name: $result"
}
run "no marker before a full round" 0:s:no 5:s:no 10:a:yes
run "one silent round" 0:a:yes 5:s:yes 10:a:yes
run "one slow round" 0:a:yes 21:s:yes
run "one round after a long comparison" 0:a:yes 120:s:yes
run "quick rounds in a row" 0:a:yes 1:s:yes 2:s:yes 3:s:yes
run "peer refuses connections" 0:a:yes 5:s:yes 10:s:yes 15:s:no
run "peer hangs" 0:a:yes 13:s:yes 26:s:no
run "slow hanging rounds" 0:a:yes 21:s:yes 42:s:no
run "clock steps back" 0:a:yes -3600:s:yes -3595:s:yes -3590:s:no
run "one full round resets" 0:a:yes 5:s:yes 10:s:yes 15:a:yes 20:s:yes 25:s:yes
