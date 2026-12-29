#!/bin/sh
# Issue #566: one slapd that consumes from PEERS scripted providers, as PID 1.
set -eu
w=/tmp/rc
mkdir -p "$w/db"
{
  cat <<C
include /etc/openldap/schema/core.schema
modulepath /usr/lib/openldap
moduleload back_mdb.la
moduleload syncprov.la
serverID 1
database mdb
maxsize 16777216
suffix dc=x
rootdn cn=a,dc=x
rootpw s
directory $w/db
C
  i=1
  while [ "$i" -le "${PEERS:-4}" ]; do
    # retry 1 s (the image ships a longer one), interval and keepalive as the image renders them
    printf 'syncrepl rid=%03d provider=ldap://127.0.0.1:%d bindmethod=simple binddn="cn=a,dc=x" credentials=s searchbase="dc=x" type=refreshAndPersist retry="1 +" interval=00:00:00:10 keepalive=10:3:5\n' \
      "$i" $((3891 + i))
    i=$((i + 1))
  done
  printf 'multiprovider on\noverlay syncprov\n'
} > "$w/slapd.conf"
printf 'dn: dc=x\nobjectClass: organization\nobjectClass: dcObject\no: x\ndc: x\n' |
  slapadd -q -w -S 1 -f "$w/slapd.conf"
exec env LD_PRELOAD=/usr/local/lib/fasttime.so slapd -f "$w/slapd.conf" -h ldap://127.0.0.1:3891 -d stats,sync
