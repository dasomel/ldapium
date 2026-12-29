#!/bin/sh
# entrypoint.sh — bootstrap (first launch only) then exec slapd as PID 1.
#
# Layout (see image/README.md for the full env var contract):
#   CONFIG_DIR = /etc/openldap/slapd.d   (cn=config, dynamic config backend) — VOLUME
#   DATA_DIR   = /var/lib/openldap/data  (volume mount point)               — VOLUME
#   MDB_DIR    = $DATA_DIR/mdb           (actual mdb files; created & owned
#                                         by us so chmod 700 always applies)
#   RUN_DIR    = /var/lib/openldap/run   (pidfile, argsfile, ldapi socket)
#   BOOTSTRAP  = /usr/local/share/ldapium/bootstrap (baked-in templates, read-only)
#   SEED_DIR   = $LDAP_SEED_DIR, default /opt/ldifs (operator extension point)
#
# First-launch detection: CONFIG_DIR/.bootstrapped marker file.
set -eu

CONFIG_DIR="/etc/openldap/slapd.d"
DATA_DIR="/var/lib/openldap/data"
MDB_DIR="${DATA_DIR}/mdb"
RUN_DIR="/var/lib/openldap/run"
BOOTSTRAP_DIR="/usr/local/share/ldapium/bootstrap"
MARKER="${CONFIG_DIR}/.bootstrapped"

log() { printf '[entrypoint] %s\n' "$*" >&2; }
die() { printf '[entrypoint] ERROR: %s\n' "$*" >&2; exit 1; }

# A command given after the image name is a one-off maintenance task
# (scripts/backup.sh, scripts/restore.sh, a shell) and must not boot the
# directory, so run it before the env contract below is enforced — verify-backup.sh
# for instance needs no LDAP_* variables at all. Without this the arguments are
# discarded in silence and `docker run ldapium /bin/bash /scripts/backup.sh`
# starts a second slapd that never exits. The chart and docker-compose.yml pass
# no arguments, so the server path is unchanged.
if [ "$#" -gt 0 ]; then
  exec "$@"
fi

# Temporary files here hold passwords and cn=config dumps. A SIGKILL skips every trap and
# /tmp outlives a container restart (emptyDir), so they all live under one private directory
# that each start clears.
ENTRY_TMP=/tmp/ldapium-tmp
rm -rf "$ENTRY_TMP"
mkdir -m 700 "$ENTRY_TMP"
export TMPDIR="$ENTRY_TMP"

# D534-1: the state file of the first synchronisation (section 2c). No file means an older
# volume and is judged by its content. A file that is there but does not say a known word is
# never guessed about: refuse before anything changes. This image writes it only by an atomic
# rename, so a crash cannot leave it half written.
FIRST_SYNC="${DATA_DIR}/.first-sync"
if [ -e "$FIRST_SYNC" ] || [ -L "$FIRST_SYNC" ]; then
  fs_value=""
  if [ -f "$FIRST_SYNC" ]; then fs_value=$(cat "$FIRST_SYNC" 2>/dev/null) || fs_value=""; fi
  case "$fs_value" in
    'done' | pending | unknown) ;;
    *) die "${FIRST_SYNC} is empty, unreadable or not one of done, pending, unknown: refusing to start, nothing was changed. If you know this node's database is complete: echo done > ${FIRST_SYNC}. If not, delete both volumes of this node so that it copies from its peers again (docs/troubleshooting.md, \"An unfinished first synchronisation\")" ;;
  esac
  unset fs_value
fi

# ---------------------------------------------------------------------------
# 1. Validate the env contract. Fail fast and loudly — never fall back to a
#    default admin password.
# ---------------------------------------------------------------------------
: "${LDAP_ROOT_DN:?LDAP_ROOT_DN is required, e.g. dc=example,dc=org}"

case "$LDAP_ROOT_DN" in
  dc=*) ;;
  *) die "LDAP_ROOT_DN must start with 'dc=' (got: ${LDAP_ROOT_DN})" ;;
esac

LDAP_ROOT_DC=$(printf '%s' "$LDAP_ROOT_DN" | sed -E 's/^dc=([^,]+),.*/\1/')
LDAP_ORG_NAME="${LDAP_ORG_NAME:-$LDAP_ROOT_DC}"
LDAP_ADMIN_DN="${LDAP_ADMIN_DN:-cn=admin,${LDAP_ROOT_DN}}"

# slapd refuses olcRootPW unless olcRootDN sits under the database suffix, and
# it only says so from inside slapadd, mid-bootstrap: "<olcRootPW> can only be
# set when rootdn is under suffix" — with no hint that LDAP_ADMIN_DN is the
# variable at fault. `helm --set ldap.adminDN=cn=admin,dc=example,dc=org` walks
# straight into it, because helm splits --set on unescaped commas and only
# `cn=admin` survives. Compared case- and space-insensitively, since a DN is
# equal under both.
_admin_dn_cmp=$(printf '%s' "$LDAP_ADMIN_DN" | sed 's/, */,/g' | tr '[:upper:]' '[:lower:]')
_root_dn_cmp=$(printf '%s' "$LDAP_ROOT_DN" | sed 's/, */,/g' | tr '[:upper:]' '[:lower:]')
case "$_admin_dn_cmp" in
  "$_root_dn_cmp"|*",${_root_dn_cmp}") ;;
  *) die "LDAP_ADMIN_DN must sit under LDAP_ROOT_DN (got: ${LDAP_ADMIN_DN}, root: ${LDAP_ROOT_DN}) — if this came from 'helm --set', escape the commas: ldap.adminDN=cn=admin\\,${LDAP_ROOT_DN}" ;;
esac
unset _admin_dn_cmp _root_dn_cmp

case "$LDAP_ADMIN_DN" in
  cn=*) ;;
  *) die "LDAP_ADMIN_DN must use 'cn=' as its RDN attribute (got: ${LDAP_ADMIN_DN})" ;;
esac

LDAP_ADMIN_RDN_VALUE=$(printf '%s' "$LDAP_ADMIN_DN" | sed -E 's/^cn=([^,]+),.*/\1/')

# LDAP_ANONYMOUS_READ_BASE (default empty — no behavior change) narrows
# anonymous read from the whole DIT down to one subtree; see the
# #__ANON_READ_ACCESS__ rendering below and its comment in
# 01-cn-config.ldif for the ACL shape. Same normalization/`die` pattern as
# LDAP_ADMIN_DN above, including the same `helm --set` comma footgun.
LDAP_ANONYMOUS_READ_BASE="${LDAP_ANONYMOUS_READ_BASE:-}"
if [ -n "$LDAP_ANONYMOUS_READ_BASE" ]; then
  _anon_base_cmp=$(printf '%s' "$LDAP_ANONYMOUS_READ_BASE" | sed 's/, */,/g' | tr '[:upper:]' '[:lower:]')
  _root_dn_cmp=$(printf '%s' "$LDAP_ROOT_DN" | sed 's/, */,/g' | tr '[:upper:]' '[:lower:]')
  case "$_anon_base_cmp" in
    "$_root_dn_cmp"|*",${_root_dn_cmp}") ;;
    *) die "LDAP_ANONYMOUS_READ_BASE must sit under LDAP_ROOT_DN (got: ${LDAP_ANONYMOUS_READ_BASE}, root: ${LDAP_ROOT_DN}) — if this came from 'helm --set', escape the commas: ldap.anonymousReadBase=ou=people\\,${LDAP_ROOT_DN}" ;;
  esac
  unset _anon_base_cmp _root_dn_cmp
fi

if [ -n "${LDAP_ADMIN_PASSWORD_FILE:-}" ]; then
  [ -r "$LDAP_ADMIN_PASSWORD_FILE" ] || die "LDAP_ADMIN_PASSWORD_FILE is set but not readable: ${LDAP_ADMIN_PASSWORD_FILE}"
  LDAP_ADMIN_PASSWORD=$(cat "$LDAP_ADMIN_PASSWORD_FILE")
fi

# D50 (docs/changes/replication-identity, #229, T-010/T-011): syncrepl bind
# identity mode. `admin` (default) changes nothing. `prepare` (T-011) installs
# the read-only identity ACL + olcLimits in section 3a2 below and still
# replicates as the admin identity; `dedicated` (T-012) installs the same ACL and
# makes syncrepl bind as the reserved identity over verified TLS, as a consumer
# on EVERY node (sid 1 included). A `dedicated` start that is unsafe is refused,
# never silently run as the admin identity. Every refusal in this block sits
# BEFORE the first state change (admin-password generation below creates files
# on the data volume), so a refused start leaves the volume untouched; the
# refusals that need the stored cn=config run in section 3a2 before its single
# write. Messages are fixed and never contain password material.
LDAP_REPLICATION_IDENTITY="${LDAP_REPLICATION_IDENTITY:-admin}"
case "$LDAP_REPLICATION_IDENTITY" in
  admin) ;;
  prepare|dedicated)
    case "${LDAP_REPLICATION_ENABLED:-false}" in
      true|1) ;;
      *) die "LDAP_REPLICATION_IDENTITY=${LDAP_REPLICATION_IDENTITY} requires LDAP_REPLICATION_ENABLED=true" ;;
    esac
    # REQ-014: the reserved DN must not be a rootDN (rootDN bypasses ACLs).
    # LDAP_ADMIN_DN is compared here; `prepare` also compares every stored
    # olcRootDN in section 3a2 (the config read happens there).
    # DN equivalence is slapd's, not a string compare: `slapdn -N` prints the
    # DN as slapd normalizes it (case, insignificant spaces, \2c vs \, vs "a,b",
    # multivalued RDN order), so two spellings of one DN compare equal. It needs
    # a schema, and the volumes may be empty here, so it runs on a throwaway
    # config that only includes the stock schemas. A DN that cannot be parsed
    # fails (callers refuse with a fixed message).
    ldap_dn_norm() {
      _dnc=$(mktemp) || return 1
      printf 'include /etc/openldap/schema/core.schema\ninclude /etc/openldap/schema/cosine.schema\ninclude /etc/openldap/schema/inetorgperson.schema\n' > "$_dnc"
      _dnr=0
      _dno=$(slapdn -f "$_dnc" -N "$1" 2>/dev/null) || _dnr=$?
      rm -f "$_dnc"
      [ "$_dnr" -eq 0 ] || return 1
      # Never trust an exit status alone: the output must be exactly one
      # non-blank line shaped like a DN (x=y). An empty result would otherwise
      # compare equal/unequal to anything.
      case "$_dno" in
        *'
'*) return 1 ;;
        ?*=?*) ;;
        *) return 1 ;;
      esac
      [ -n "$(printf '%s' "$_dno" | tr -d '[:space:]')" ] || return 1
      printf '%s\n' "$_dno"
    }
    # The root DN is written into an ACL value and an LDIF line below (both
    # modes install the rule): keep it to printable ASCII without quote or
    # backslash so the rule cannot be broken out of (the filter/LDIF layers
    # never need escaping then).
    [ -z "$(printf '%s' "$LDAP_ROOT_DN" | LC_ALL=C tr -d ' -~')" ] ||
      die "LDAP_REPLICATION_IDENTITY=${LDAP_REPLICATION_IDENTITY} requires a printable-ASCII LDAP_ROOT_DN"
    case "$LDAP_ROOT_DN" in
      *\"*|*\\*) die "LDAP_REPLICATION_IDENTITY=${LDAP_REPLICATION_IDENTITY} requires LDAP_ROOT_DN without double quotes or backslashes" ;;
    esac
    # dedicated: a peer value is rendered verbatim into an olcSyncrepl value, where
    # whitespace separates options, so ANY extra text is an injection (`ldaps://h
    # provider=ldap://x:389` makes the second provider win and sends the identity's
    # simple bind in clear text). Accept exactly ldaps://<host>[:<port>]: host = DNS
    # name / IPv4 (letters, digits, dots, hyphens, no empty label) or a bracketed
    # IPv6 literal, port numeric 1..65535; no whitespace, userinfo, path, query,
    # quote, `=` or comma. Returns non-zero on anything else.
    ri_peer_valid() {
      case "$1" in
        ldaps://?*) ;;
        *) return 1 ;;
      esac
      _rp=${1#ldaps://}
      case "$_rp" in
        \[*)
          _rh=${_rp%%]*}
          [ "$_rh" != "$_rp" ] || return 1
          _rr=${_rp#*]}
          _rh=${_rh#\[}
          [ -n "$_rh" ] || return 1
          case "$_rh" in
            *[!0-9A-Fa-f:.]*) return 1 ;;
            *:*) ;;
            *) return 1 ;;
          esac
          ;;
        *)
          _rh=${_rp%%:*}
          if [ "$_rh" = "$_rp" ]; then _rr=""; else _rr=":${_rp#*:}"; fi
          [ -n "$_rh" ] || return 1
          case "$_rh" in
            *[!A-Za-z0-9.-]*|-*|.*|*-|*.|*..*) return 1 ;;
          esac
          ;;
      esac
      case "$_rr" in
        "") ;;
        :*)
          _rn=${_rr#:}
          case "$_rn" in
            ''|*[!0-9]*) return 1 ;;
          esac
          [ "${#_rn}" -le 5 ] || return 1
          [ "$_rn" -ge 1 ] && [ "$_rn" -le 65535 ] || return 1
          ;;
        *) return 1 ;;
      esac
      return 0
    }
    # The whole list is validated: no whitespace anywhere (also not around the
    # commas), no empty entry, every entry strictly valid. Used again right before
    # olcSyncrepl is rendered.
    ri_peers_valid() {
      case "$1" in
        ''|*[[:space:]]*|,*|*,|*,,*) return 1 ;;
      esac
      _ro=$IFS
      IFS=','
      # shellcheck disable=SC2086
      set -- $1
      IFS=$_ro
      for _re in "$@"; do
        ri_peer_valid "$_re" || return 1
      done
      return 0
    }
    # retry="<interval> <count> [<interval> <count> ...]": pairs of positive integers
    # separated by single spaces; only the LAST count may be `+` (forever). slapd rejects
    # anything else ("incomplete syncrepl retry list"), and an offline slapmodify stores
    # it anyway, so the value is checked here, before anything is written.
    ri_retry_valid() {
      case "$1" in
        ''|*[!0-9\ +]*|\ *|*\ |*\ \ *) return 1 ;;
      esac
      _ro=$IFS
      IFS=' '
      # shellcheck disable=SC2086
      set -- $1
      IFS=$_ro
      [ $(($# % 2)) -eq 0 ] || return 1
      _rk=0
      _rc=$#
      for _rt in "$@"; do
        _rk=$((_rk + 1))
        if [ $((_rk % 2)) -eq 1 ]; then
          case "$_rt" in
            ''|0*|*[!0-9]*) return 1 ;;
          esac
          [ "${#_rt}" -le 6 ] || return 1
        elif [ "$_rt" = "+" ]; then
          [ "$_rk" -eq "$_rc" ] || return 1
        else
          case "$_rt" in
            ''|0*|*[!0-9]*) return 1 ;;
          esac
          [ "${#_rt}" -le 4 ] || return 1
        fi
      done
      return 0
    }
    # interval=dd:hh:mm:ss (two digits each, hh < 24, mm and ss < 60, not all zero)
    ri_interval_valid() {
      case "$1" in
        00:00:00:00) return 1 ;;
        [0-9][0-9]:[01][0-9]:[0-5][0-9]:[0-5][0-9]) return 0 ;;
        [0-9][0-9]:2[0-3]:[0-5][0-9]:[0-5][0-9]) return 0 ;;
      esac
      return 1
    }
    ri_id_norm=$(ldap_dn_norm "cn=replicator,${LDAP_ROOT_DN}") ||
      die "cannot normalize the reserved replication identity DN cn=replicator,<LDAP_ROOT_DN>; refusing"
    ri_admin_norm=$(ldap_dn_norm "$LDAP_ADMIN_DN") ||
      die "cannot normalize LDAP_ADMIN_DN; refusing"
    [ "$ri_id_norm" != "$ri_admin_norm" ] ||
      die "LDAP_ADMIN_DN must not equal the reserved replication identity DN cn=replicator,<LDAP_ROOT_DN> (a rootDN bypasses ACLs)"
    if [ -n "${LDAP_REPLICATION_BIND_DN:-}" ]; then
      ri_bind_norm=$(ldap_dn_norm "$LDAP_REPLICATION_BIND_DN") ||
        die "cannot normalize LDAP_REPLICATION_BIND_DN; refusing"
      [ "$ri_id_norm" != "$ri_bind_norm" ] ||
        die "LDAP_REPLICATION_BIND_DN must not equal the reserved replication identity DN cn=replicator,<LDAP_ROOT_DN>"
    fi
    ldap_repl_pw="${LDAP_REPLICATION_PASSWORD:-}"
    if [ -n "${LDAP_REPLICATION_PASSWORD_FILE:-}" ]; then
      [ -r "$LDAP_REPLICATION_PASSWORD_FILE" ] || die "LDAP_REPLICATION_PASSWORD_FILE is set but not readable: ${LDAP_REPLICATION_PASSWORD_FILE}"
      # The ONE read of the secret file: this value is validated below and is the
      # only one used afterwards (a FIFO or a file swapped between two reads must not
      # be able to pass validation with one value and be stored as another).
      ldap_repl_pw=$(cat "$LDAP_REPLICATION_PASSWORD_FILE") || die "LDAP_REPLICATION_PASSWORD_FILE could not be read"
    fi
    # D61: mTLS client authentication (olcAuthzRegexp) can map a certificate
    # subject onto the identity DN, so it cannot coexist with the identity.
    case "${LDAP_TLS_MUTUAL_AUTH:-false}" in
      true|1) die "LDAP_REPLICATION_IDENTITY=${LDAP_REPLICATION_IDENTITY} cannot be combined with LDAP_TLS_MUTUAL_AUTH (a certificate subject could be mapped onto the replication identity)" ;;
    esac
    if [ "$LDAP_REPLICATION_IDENTITY" = "prepare" ]; then
      # REQ-015: prepare still replicates as the admin identity; a separate
      # replication password would silently stall every consumer with rc 49.
      [ -z "${LDAP_REPLICATION_PASSWORD:-}${LDAP_REPLICATION_PASSWORD_FILE:-}" ] ||
        die "LDAP_REPLICATION_IDENTITY=prepare replicates as the admin identity; unset LDAP_REPLICATION_PASSWORD and LDAP_REPLICATION_PASSWORD_FILE"
    else
      [ -n "$ldap_repl_pw" ] ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires an explicit LDAP_REPLICATION_PASSWORD or LDAP_REPLICATION_PASSWORD_FILE"
      # REQ-009: a hygiene check only; it does NOT prove the value is random
      # (that is the operator's responsibility). The value is a machine secret,
      # so it must be printable ASCII (0x21-0x7E, no spaces) and "distinct
      # characters" then means distinct bytes. Counting bytes of multibyte text
      # would overstate the distinct characters.
      [ -z "$(printf '%s' "$ldap_repl_pw" | LC_ALL=C tr -d '!-~')" ] ||
        die "replication password failed the hygiene check: only printable ASCII characters (0x21-0x7E, no spaces) are allowed (a hygiene check, not proof of randomness)"
      case "$ldap_repl_pw" in
        *\"*|*\\*) die "replication password failed the hygiene check: double quotes and backslashes are not allowed (the value is rendered quoted into olcSyncrepl)" ;;
      esac
      [ "${#ldap_repl_pw}" -ge 32 ] ||
        die "replication password failed the hygiene check: length must be at least 32 (a hygiene check, not proof of randomness)"
      [ "$(printf '%s' "$ldap_repl_pw" | fold -w1 | sort -u | wc -l)" -ge 10 ] ||
        die "replication password failed the hygiene check: at least 10 distinct characters required (a hygiene check, not proof of randomness)"
      [ "$ldap_repl_pw" != "${LDAP_ADMIN_PASSWORD:-}" ] ||
        die "replication password failed the hygiene check: must differ from the admin password (a hygiene check, not proof of randomness)"
    fi
    if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
      # REQ-015: the mode decides the DN and the Secret together; a custom bind
      # DN next to the reserved identity is ambiguous, so it is refused.
      [ -z "${LDAP_REPLICATION_BIND_DN:-}" ] ||
        die "LDAP_REPLICATION_IDENTITY=dedicated binds as the reserved replication identity cn=replicator,<LDAP_ROOT_DN>; unset LDAP_REPLICATION_BIND_DN"
      # REQ-007/REQ-008: verified TLS only. syncrepl is rendered with
      # tls_reqcert=demand and tls_cacert, so a CA file and ldaps:// peers are
      # required (starttls is not offered in this image); the node's own TLS
      # listener must be on too, because its peers bind to it as the identity
      # and the identity ACL requires ssf=128.
      case "${LDAP_TLS_ENABLED:-false}" in
        true|1) ;;
        *) die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_TLS_ENABLED=true (replication must run over verified TLS)" ;;
      esac
      [ -n "${LDAP_TLS_CA_FILE:-}" ] ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_TLS_CA_FILE so the providers' certificates are verified"
      [ -r "$LDAP_TLS_CA_FILE" ] ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires a readable LDAP_TLS_CA_FILE"
      # The path is rendered unquoted into an olcSyncrepl value.
      case "$LDAP_TLS_CA_FILE" in
        *[[:space:]\"\\]*) die "LDAP_REPLICATION_IDENTITY=dedicated requires an LDAP_TLS_CA_FILE path without whitespace, quotes or backslashes" ;;
      esac
      ri_peers_valid "${LDAP_REPLICATION_PEERS:-}" ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_REPLICATION_PEERS to be a comma-separated list of exactly ldaps://<host>[:<port>] entries (no whitespace, userinfo, path, options or empty entries; replication must run over verified TLS)"
      # The other operator text rendered into olcSyncrepl values.
      ri_retry_valid "${LDAP_REPLICATION_RETRY:-5 10 30 +}" ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_REPLICATION_RETRY to be <interval> <count> pairs of positive integers separated by single spaces, where only the last count may be + (e.g. \"5 10 30 +\")"
      ri_interval_valid "${LDAP_REPLICATION_INTERVAL:-00:00:00:10}" ||
        die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_REPLICATION_INTERVAL in the form dd:hh:mm:ss (not all zero)"
    fi
    ;;
  *) die "LDAP_REPLICATION_IDENTITY must be one of: admin, prepare, dedicated" ;;
esac

# D40: random credentials are created once on the durable data volume. Existing
# directories must never acquire an unrelated password after a missing Secret.
GENERATED_PASSWORD_DIR="${DATA_DIR}/.credentials"
GENERATED_PASSWORD_FILE="${GENERATED_PASSWORD_DIR}/ldap-admin-password"
if [ -n "${LDAP_ADMIN_PASSWORD_FILE:-}" ]; then
  [ -n "$LDAP_ADMIN_PASSWORD" ] || die "LDAP_ADMIN_PASSWORD_FILE is empty"
elif [ -z "${LDAP_ADMIN_PASSWORD:-}" ]; then
  # D40a: replication binds as rootDN (D3) and the peer checks it against its own
  # rootpw, so every node must share one operator-supplied admin password. A
  # per-node generated value (or an explicit LDAP_REPLICATION_PASSWORD, which
  # still has to match each peer's rootpw) would make syncrepl fail silently.
  case "${LDAP_REPLICATION_ENABLED:-false}" in
    true|1) die "LDAP_REPLICATION_ENABLED requires an explicit shared LDAP_ADMIN_PASSWORD or LDAP_ADMIN_PASSWORD_FILE on every node; a generated per-node admin password would break replication authentication" ;;
  esac
  if [ -L "$GENERATED_PASSWORD_DIR" ] || [ -L "$GENERATED_PASSWORD_FILE" ]; then die "generated credential paths must not be symlinks"; fi
  if [ ! -f "$GENERATED_PASSWORD_FILE" ]; then
    if [ -f "$MARKER" ] || [ -n "$(ls -A "$CONFIG_DIR" 2>/dev/null)" ]; then die "existing LDAP configuration requires its original admin password; supply LDAP_ADMIN_PASSWORD or LDAP_ADMIN_PASSWORD_FILE"; fi
    if [ ! -d "$GENERATED_PASSWORD_DIR" ]; then
      (umask 077; mkdir -m 700 "$GENERATED_PASSWORD_DIR") || die "cannot create private credential directory"
    fi
    [ "$(stat -c '%a:%u' "$GENERATED_PASSWORD_DIR")" = "700:$(id -u)" ] || die "generated credential directory must be private and owned by the LDAP user"
    (umask 077
      temporary=$(mktemp "$GENERATED_PASSWORD_DIR/.admin-XXXXXX")
      trap 'rm -f "$temporary"' EXIT HUP INT TERM
      generated=$(dd if=/dev/urandom bs=32 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')
      [ "${#generated}" = 64 ] || exit 1
      # set -e is off inside this subshell, so check each write explicitly:
      # an empty/short file must never reach the publish step.
      printf '%s' "$generated" > "$temporary" || exit 1
      [ -s "$temporary" ] && [ "$(wc -c < "$temporary" | tr -d ' ')" = 64 ] || exit 1
      # Publishing a complete file by hard link avoids partial reads and races.
      ln "$temporary" "$GENERATED_PASSWORD_FILE" 2>/dev/null || [ -f "$GENERATED_PASSWORD_FILE" ]
    ) || die "cannot generate persistent admin password"
    log "admin password generated; retrieve it with scripts/get-credentials.sh --local"
  fi
  [ "$(stat -c '%a:%u' "$GENERATED_PASSWORD_DIR")" = "700:$(id -u)" ] || die "generated credential directory is not private"
  [ "$(stat -c '%a:%u' "$GENERATED_PASSWORD_FILE")" = "600:$(id -u)" ] || die "generated admin password must be private and owned by the LDAP user"
  LDAP_ADMIN_PASSWORD=$(cat "$GENERATED_PASSWORD_FILE")
fi
[ -n "$LDAP_ADMIN_PASSWORD" ] || die "LDAP_ADMIN_PASSWORD is empty"
# #220: the password reaches slappasswd -T / ldapadd -y through a private file,
# which the LDAP tools read as a single line, so an embedded newline cannot be
# represented. Refuse it rather than let it be silently truncated at bootstrap.
nl='
'
case "$LDAP_ADMIN_PASSWORD" in
  *"$nl"*) die "the admin password must not contain a newline (LDAP tools read passwords from files one line at a time)" ;;
esac

LDAP_LOG_LEVEL="${LDAP_LOG_LEVEL:-stats}"
LDAP_TLS_ENABLED="${LDAP_TLS_ENABLED:-false}"
# Mutual TLS remains opt-in even when TLS is enabled: `try` asks clients for a
# certificate without making one a prerequisite for the TLS handshake, so
# existing password/simple-bind clients keep working unchanged.
LDAP_TLS_MUTUAL_AUTH="${LDAP_TLS_MUTUAL_AUTH:-false}"
LDAP_SEED_DIR="${LDAP_SEED_DIR:-/opt/ldifs}"

# olcSizeLimit / olcTimeLimit on the mdb database (see
# image/ldifs/01-cn-config.ldif). Left unset, slapd's own compiled-in
# defaults apply — sizelimit 500, timelimit 3600s — and a directory that
# grows past 500 entries starts silently truncating search results with no
# error, which is exactly the failure this token exists to head off.
#
# LDAP_SIZE_LIMIT defaults to 10000, not `unlimited`: rootDN (the admin
# bind used by slapcat/backups/bootstrap) is exempt from this limit
# regardless of what it's set to, so raising it only affects ordinary
# application binds — and an actual `unlimited` default would remove the
# last backstop against a single authenticated client dumping the entire
# directory in one query. 10000 clears the 500-entry cliff by two orders of
# magnitude while still bounding the worst case; set LDAP_SIZE_LIMIT=unlimited
# explicitly if a deployment genuinely needs no ceiling.
#
# LDAP_TIME_LIMIT keeps slapd's own default (3600s) rather than introducing
# a new one — this token makes it configurable without changing behavior
# for anyone who doesn't set it.
LDAP_SIZE_LIMIT="${LDAP_SIZE_LIMIT:-10000}"
case "$LDAP_SIZE_LIMIT" in
  unlimited) ;;
  ''|*[!0-9]*) die "LDAP_SIZE_LIMIT must be a number or 'unlimited' (got: ${LDAP_SIZE_LIMIT})" ;;
esac

# LDAP_PAGED_TOTAL_LIMIT (opt-in): OpenLDAP applies olcSizeLimit to the TOTAL
# of an RFC 2696 paged search, so a non-root identity can never page past
# LDAP_SIZE_LIMIT entries however small the pages are (verified live: a
# 12000-entry subtree stops at exactly 10000 with sizeLimitExceeded; rootDN is
# exempt). `size.prtotal` lifts that total for paged searches only; an unpaged
# search keeps olcSizeLimit. A stateless, explicit contract (section 3b2):
#   unset            hands off. No olcLimits rule is read, changed or removed.
#   <1..2147483647>  converge to exactly one rule `users size.prtotal=<value>`,
#   or `unlimited`   appended after any operator rules. The selector `users` is
#                    RESERVED for this feature while it is enabled: a `users`
#                    rule of any other shape is a conflict and stops startup
#                    (the operator decides); a `users size.prtotal=<other>` rule
#                    is the feature's own shape and is converged to the value.
#   off              remove exactly `users size.prtotal=<any value>`; a
#                    differently shaped `users` rule aborts startup too.
# Any failure to apply, verify or restore for a set/off request aborts startup:
# nothing is served on a policy that was not proven. `users` = every
# authenticated DN, so anonymous is unaffected. Raising the total lets any
# authenticated user page through the whole readable directory (ACLs still
# apply), which weakens the "last backstop" argument above, hence opt-in.
# Positive integer without a leading zero up to 2147483647 (a signed 32-bit
# count, what slapd's limit parser holds), or `unlimited`; 0 is refused because
# its meaning varies between slapd limit keywords. Never set size.pr here: a
# per-page cap makes a client asking for a bigger page fail with
# adminLimitExceeded.
paged_total_value_ok() {
  case "$1" in
    unlimited) return 0 ;;
    ''|0*|*[!0-9]*) return 1 ;;
  esac
  [ "${#1}" -le 10 ] || return 1
  [ "$1" -le 2147483647 ]
}
LDAP_PAGED_TOTAL_LIMIT="${LDAP_PAGED_TOTAL_LIMIT:-}"
if [ -n "$LDAP_PAGED_TOTAL_LIMIT" ] && [ "$LDAP_PAGED_TOTAL_LIMIT" != off ] && ! paged_total_value_ok "$LDAP_PAGED_TOTAL_LIMIT"; then
  die "LDAP_PAGED_TOTAL_LIMIT must be a positive number up to 2147483647, 'unlimited', or 'off' (got: ${LDAP_PAGED_TOTAL_LIMIT})"
fi

LDAP_TIME_LIMIT="${LDAP_TIME_LIMIT:-3600}"
case "$LDAP_TIME_LIMIT" in
  unlimited) ;;
  ''|*[!0-9]*) die "LDAP_TIME_LIMIT must be a number or 'unlimited' (got: ${LDAP_TIME_LIMIT})" ;;
esac

# olcPasswordHash on the frontend database (see image/ldifs/01-cn-config.ldif)
# and the scheme slappasswd uses below to mint the admin hash — one token
# drives both, so there is never a hardcoded scheme out of sync with the
# other. Default {ARGON2}: slapd is built with --enable-argon2
# --with-argon2=libargon2 (see image/Dockerfile), but under --enable-modules
# that still produces a LOADABLE module (argon2.la/.so), not code linked
# into slapd — verified with `ldd /usr/lib/slapd` (no argon2 reference).
# Loaded via `olcModuleload: argon2.la` in 01-cn-config.ldif, and passed
# explicitly to the standalone `slappasswd` call below (which never reads
# cn=config, so it wouldn't know the module exists otherwise). Argon2 is
# the current OWASP-recommended password hash, unlike {SSHA} (salted
# SHA-1). Format validation only (not a live `slappasswd -h` probe, which
# would work even pre-bootstrap but adds a subprocess for no real benefit)
# — value must look like a {SCHEME} token; slapd itself is the authority
# on whether the scheme is one it actually supports.
LDAP_PASSWORD_HASH="${LDAP_PASSWORD_HASH:-{ARGON2}}"
case "$LDAP_PASSWORD_HASH" in
  '{'*'}') ;;
  *) die "LDAP_PASSWORD_HASH must look like a {SCHEME} token, e.g. {ARGON2} or {SSHA} (got: ${LDAP_PASSWORD_HASH})" ;;
esac

# Comma-separated attributes the `unique` overlay enforces uniqueness on
# (see image/ldifs/01-cn-config.ldif and image/README.md, "Uniqueness
# enforcement"). `-` (not `:-`) so an explicit empty string is honored as
# "disable the overlay entirely" rather than falling back to the default —
# that's the documented off switch, since a Keycloak-federated deployment
# that already enforces uniqueness upstream shouldn't pay for a second,
# possibly-redundant check. No format validation here: whatever isn't a
# real attribute name just makes the generated olcUniqueURI inert, which
# slaptest/slapadd will reject on its own with a clearer error than
# anything this script could produce.
LDAP_UNIQUE_ATTRIBUTES="${LDAP_UNIQUE_ATTRIBUTES-uid,mail}"
# Off by default: every write gets an LDIF record, which is a real change in
# log volume and is not always wanted. /dev/stdout rather than a path on a
# volume — see where the overlay is rendered for why.
LDAP_AUDIT_ENABLED="${LDAP_AUDIT_ENABLED:-false}"
LDAP_AUDIT_FILE="${LDAP_AUDIT_FILE:-/dev/stdout}"

# accesslog: the read-side counterpart to auditlog above. Its own mdb
# database, so — unlike auditlog's /dev/stdout — it needs its own directory
# on the same volume auditlog's sibling MDB_DIR lives on. See where it is
# created, below, for why a subdirectory rather than the mount point itself.
LDAP_ACCESSLOG_ENABLED="${LDAP_ACCESSLOG_ENABLED:-false}"
LDAP_ACCESSLOG_PURGE_DAYS="${LDAP_ACCESSLOG_PURGE_DAYS:-30}"
LDAP_ACCESSLOG_OPS="${LDAP_ACCESSLOG_OPS:-reads bind}"
ACCESSLOG_DIR="${DATA_DIR}/accesslog"

# D528-6: a bootstrap killed between writing the marker and removing its tokens leaves them
# behind; if the marker were lost later they would let a live database be removed.
if [ -f "$MARKER" ]; then
  for token in "${CONFIG_DIR}/.bootstrapping" "${MDB_DIR}/.bootstrapping" "${ACCESSLOG_DIR}/.bootstrapping"; do
    [ ! -e "$token" ] || rm -f "$token"
  done
fi
# D398-1 (#398, F-7): refuse, never rewrite. With `extended` (or `all`, which
# includes it) in olcAccessLogOps, the first Password Modify exop aborts slapd
# (OpenLDAP 2.6.15 and 2.6.16 accesslog.c:1623 accesslog_response: Assertion '0' failed,
# exit 133), on the human setPassword path as much as the machine one. Cost: an
# operator who wanted extended-op auditing cannot have it; silently dropping the
# token would hide that, so start-up fails instead. Escape hatch: none — the
# only way back is an upstream OpenLDAP fix, then relax this check. Use
# `writes reads bind` instead. Only checked when the overlay is switched on,
# since the value is inert otherwise. Same tokens the chart's check in
# ui-deployment.yaml refuses.
case "$LDAP_ACCESSLOG_ENABLED" in
  true|1)
    case " $(printf '%s' "$LDAP_ACCESSLOG_OPS" | tr ',[:upper:]' ' [:lower:]') " in
      *" extended "*|*" all "*)
        die "LDAP_ACCESSLOG_OPS contains extended or all (got: ${LDAP_ACCESSLOG_OPS}): the accesslog overlay aborts slapd on the first Password Modify (#398). Use 'writes reads bind'" ;;
    esac ;;
esac

# Password policy (see image/ldifs/03-base-structure.ldif and
# image/README.md, "Password policy"). On by default: without a pwdPolicy
# entry for the ppolicy overlay to apply, lockout/expiry/reuse/complexity
# are all inert and — the concrete break this closes — self-service
# password change has no way to require proof of the current password
# (pwdSafeModify only exists on a pwdPolicy entry), so it silently accepts
# a blind overwrite of anyone's userPassword. LDAP_PASSWORD_POLICY_ENABLED
# gates BOTH the policy entries in 03-base-structure.ldif AND
# olcPPolicyDefault in 01-cn-config.ldif's ppolicy overlay — never just
# one, since olcPPolicyDefault pointing at a DN that doesn't exist is a
# dangling reference, not a graceful no-op.
LDAP_PASSWORD_POLICY_ENABLED="${LDAP_PASSWORD_POLICY_ENABLED:-true}"

# Only the three knobs an operator is likely to actually tune per
# deployment are exposed; everything else in the policy (pwdInHistory,
# pwdMaxAge=0, pwdCheckQuality, ...) is a fixed LDIF value an operator can
# still change afterward with a plain ldapmodify against
# cn=default,ou=policies,<root DN> — see README.
LDAP_PASSWORD_MIN_LENGTH="${LDAP_PASSWORD_MIN_LENGTH:-8}"
case "$LDAP_PASSWORD_MIN_LENGTH" in
  ''|*[!0-9]*) die "LDAP_PASSWORD_MIN_LENGTH must be a number (got: ${LDAP_PASSWORD_MIN_LENGTH})" ;;
esac

LDAP_PASSWORD_MAX_FAILURE="${LDAP_PASSWORD_MAX_FAILURE:-5}"
case "$LDAP_PASSWORD_MAX_FAILURE" in
  ''|*[!0-9]*) die "LDAP_PASSWORD_MAX_FAILURE must be a number (got: ${LDAP_PASSWORD_MAX_FAILURE})" ;;
esac

LDAP_PASSWORD_LOCKOUT_DURATION="${LDAP_PASSWORD_LOCKOUT_DURATION:-900}"
case "$LDAP_PASSWORD_LOCKOUT_DURATION" in
  ''|*[!0-9]*) die "LDAP_PASSWORD_LOCKOUT_DURATION must be a number of seconds (got: ${LDAP_PASSWORD_LOCKOUT_DURATION})" ;;
esac

# pwdFailureCountInterval: how long a failed bind is remembered toward
# pwdMaxFailure. Left unset the counter never ages out, so five typos spread
# over a year lock an account; 900 matches the lockout duration above.
LDAP_PASSWORD_FAILURE_INTERVAL="${LDAP_PASSWORD_FAILURE_INTERVAL:-900}"
case "$LDAP_PASSWORD_FAILURE_INTERVAL" in
  ''|*[!0-9]*) die "LDAP_PASSWORD_FAILURE_INTERVAL must be a number of seconds (got: ${LDAP_PASSWORD_FAILURE_INTERVAL})" ;;
esac

# OpenLDAP 2.6 hardening (see docs/changes/openldap-2.6-hardening/CHANGE.md).
# Group A: connection/resource limits and lastbind, on by default with the
# values below; Group B: opt-in transport/authentication requirements, off
# by default so an unset variable changes nothing. All of it is reconciled
# into cn=config on EVERY start (section 3b), unlike bootstrap-only settings,
# so an existing volume picks the values up on upgrade.
require_number() {
  eval "_rn_val=\${$1}"
  # shellcheck disable=SC2154 # assigned by the eval above
  case "$_rn_val" in
    ''|*[!0-9]*) die "$1 must be a number (got: ${_rn_val})" ;;
  esac
}
LDAP_IDLE_TIMEOUT="${LDAP_IDLE_TIMEOUT:-600}"
LDAP_WRITE_TIMEOUT="${LDAP_WRITE_TIMEOUT:-30}"
LDAP_CONN_MAX_PENDING="${LDAP_CONN_MAX_PENDING:-100}"
LDAP_CONN_MAX_PENDING_AUTH="${LDAP_CONN_MAX_PENDING_AUTH:-1000}"
LDAP_SOCKBUF_MAX_INCOMING="${LDAP_SOCKBUF_MAX_INCOMING:-262143}"
LDAP_SOCKBUF_MAX_INCOMING_AUTH="${LDAP_SOCKBUF_MAX_INCOMING_AUTH:-4194303}"
LDAP_MAX_FILTER_DEPTH="${LDAP_MAX_FILTER_DEPTH:-20}"
LDAP_LASTBIND_PRECISION="${LDAP_LASTBIND_PRECISION:-3600}"
for _rn_name in LDAP_IDLE_TIMEOUT LDAP_WRITE_TIMEOUT LDAP_CONN_MAX_PENDING LDAP_CONN_MAX_PENDING_AUTH \
  LDAP_SOCKBUF_MAX_INCOMING LDAP_SOCKBUF_MAX_INCOMING_AUTH LDAP_MAX_FILTER_DEPTH LDAP_LASTBIND_PRECISION; do
  require_number "$_rn_name"
done
unset _rn_name _rn_val
# Unset = olcTLSECName not emitted (OpenSSL's own curve negotiation). Set only
# after checking the value: it lands verbatim in cn=config and a bad curve
# name makes slapd refuse to start on the next boot.
LDAP_TLS_EC_NAME="${LDAP_TLS_EC_NAME:-}"
case "$LDAP_TLS_EC_NAME" in
  '') ;;
  *[!A-Za-z0-9_-]*) die "LDAP_TLS_EC_NAME must match [A-Za-z0-9_-]+ (got: ${LDAP_TLS_EC_NAME})" ;;
  *)
    if command -v openssl >/dev/null 2>&1 \
      && ! openssl ecparam -list_curves 2>/dev/null | grep -qE "^[[:space:]]*${LDAP_TLS_EC_NAME}[[:space:]]*:"; then
      die "LDAP_TLS_EC_NAME is not a curve known to this OpenSSL (see: openssl ecparam -list_curves): ${LDAP_TLS_EC_NAME}"
    fi
    ;;
esac
# Opt-in: whether pwdLastSuccess replicates cleanly under multi-provider has
# not been verified (Change Package D4), so it stays off until the
# replication-chaos E2E has been run with it on.
LDAP_LASTBIND_ENABLED="${LDAP_LASTBIND_ENABLED:-false}"
LDAP_REQUIRE_TLS="${LDAP_REQUIRE_TLS:-false}"
LDAP_DISALLOW_ANON_BIND="${LDAP_DISALLOW_ANON_BIND:-false}"
LDAP_REQUIRE_AUTHC="${LDAP_REQUIRE_AUTHC:-false}"

# Optional modules (Change Package D6..D9). ppm/deref/constraint default on;
# nestgroup/dynlist/sssvlv-on-main/otp are opt-in and add nothing when off.
# Reconciled into cn=config (and the default policy entry for ppm) on every
# start in section 3b, so flipping a flag off removes the overlay again.
flag_on() { [ "$1" = "true" ] || [ "$1" = "1" ]; }
require_bool() {
  eval "_rb_val=\${$1}"
  # shellcheck disable=SC2154 # assigned by the eval above
  case "$_rb_val" in
    true|1|false|0) ;;
    *) die "$1 must be true, false, 1 or 0 (got: ${_rb_val})" ;;
  esac
}
LDAP_PPM_ENABLED="${LDAP_PPM_ENABLED:-true}"
LDAP_DEREF_ENABLED="${LDAP_DEREF_ENABLED:-true}"
LDAP_CONSTRAINT_ENABLED="${LDAP_CONSTRAINT_ENABLED:-true}"
LDAP_NESTGROUP_ENABLED="${LDAP_NESTGROUP_ENABLED:-false}"
LDAP_DYNLIST_ENABLED="${LDAP_DYNLIST_ENABLED:-false}"
LDAP_SSSVLV_MAIN_ENABLED="${LDAP_SSSVLV_MAIN_ENABLED:-false}"
LDAP_OTP_ENABLED="${LDAP_OTP_ENABLED:-false}"
for _rb_name in LDAP_PPM_ENABLED LDAP_DEREF_ENABLED LDAP_CONSTRAINT_ENABLED LDAP_NESTGROUP_ENABLED \
  LDAP_DYNLIST_ENABLED LDAP_SSSVLV_MAIN_ENABLED LDAP_OTP_ENABLED LDAP_LASTBIND_ENABLED \
  LDAP_REQUIRE_TLS LDAP_DISALLOW_ANON_BIND LDAP_REQUIRE_AUTHC; do
  require_bool "$_rb_name"
done
unset _rb_name _rb_val
# Number of ppm character classes (upper, lower, digit, special) a password
# must touch. 1 is effectively permissive: only a password with no ASCII
# letter, digit or punctuation at all (e.g. only spaces) is refused.
# Remember whether the operator set it: only an explicit value is re-applied
# to the policy entry on later starts (see the ppm block in section 3c).
_ppm_min_classes_explicit=${LDAP_PPM_MIN_CLASSES:+1}
LDAP_PPM_MIN_CLASSES="${LDAP_PPM_MIN_CLASSES:-1}"
case "$LDAP_PPM_MIN_CLASSES" in
  0|1|2|3|4) ;;
  *) die "LDAP_PPM_MIN_CLASSES must be 0-4 (got: ${LDAP_PPM_MIN_CLASSES})" ;;
esac
# Applies to mail only, and only to writes made by clients (replication
# updates bypass slapo-constraint). Permissive on purpose: one @, no
# whitespace, non-empty both sides.
LDAP_CONSTRAINT_MAIL_REGEX="${LDAP_CONSTRAINT_MAIL_REGEX:-^[^@[:space:]]+@[^@[:space:]]+\$}"
LDAP_NESTGROUP_BASE="${LDAP_NESTGROUP_BASE:-$LDAP_ROOT_DN}"
LDAP_NESTGROUP_FLAGS="${LDAP_NESTGROUP_FLAGS:-member-filter memberof-filter}"
for _ng_flag in $LDAP_NESTGROUP_FLAGS; do
  case "$_ng_flag" in
    member-filter|memberof-filter|member-values|memberof-values) ;;
    *) die "LDAP_NESTGROUP_FLAGS entries must be member-filter, memberof-filter, member-values or memberof-values (got: ${_ng_flag})" ;;
  esac
done
unset _ng_flag
LDAP_DYNLIST_ATTRSET="${LDAP_DYNLIST_ATTRSET:-groupOfURLs memberURL member}"
LDAP_SSSVLV_MAX="${LDAP_SSSVLV_MAX:-10}"
LDAP_SSSVLV_MAX_KEYS="${LDAP_SSSVLV_MAX_KEYS:-5}"
LDAP_SSSVLV_MAX_PER_CONN="${LDAP_SSSVLV_MAX_PER_CONN:-5}"
for _rn_name in LDAP_SSSVLV_MAX LDAP_SSSVLV_MAX_KEYS LDAP_SSSVLV_MAX_PER_CONN; do
  require_number "$_rn_name"
done
unset _rn_name _rn_val
case "$LDAP_CONSTRAINT_MAIL_REGEX$LDAP_DYNLIST_ATTRSET$LDAP_NESTGROUP_BASE" in
  *"
"*) die "LDAP_CONSTRAINT_MAIL_REGEX / LDAP_DYNLIST_ATTRSET / LDAP_NESTGROUP_BASE must be single-line" ;;
esac

# LDAP_ANONYMOUS_READ_BASE exists to serve anonymous searches; refusing
# anonymous binds / unauthenticated operations makes it dead config at best
# and a silently broken root-base lookup at worst, so reject the combination
# instead of picking a winner.
if [ -n "$LDAP_ANONYMOUS_READ_BASE" ]; then
  if [ "$LDAP_DISALLOW_ANON_BIND" = "true" ] || [ "$LDAP_DISALLOW_ANON_BIND" = "1" ]; then
    die "LDAP_DISALLOW_ANON_BIND=true contradicts LDAP_ANONYMOUS_READ_BASE (anonymous read needs anonymous binds) — unset one of them"
  fi
  if [ "$LDAP_REQUIRE_AUTHC" = "true" ] || [ "$LDAP_REQUIRE_AUTHC" = "1" ]; then
    die "LDAP_REQUIRE_AUTHC=true contradicts LDAP_ANONYMOUS_READ_BASE (anonymous read needs unauthenticated operations) — unset one of them"
  fi
fi

# slapd sizes its connection table from RLIMIT_NOFILE at startup: it allocates
# one Connection struct per possible file descriptor, up front, and touches
# them. Measured on this build: 680 bytes per fd, exactly linear. Container
# runtimes hand out a soft nofile of 1048576 by default, so slapd reserves
#   1048576 x 680 = ~680 MiB of anonymous memory
# before serving a single request, on a directory holding two entries. That is
# what makes an otherwise idle slapd sit at ~700 MiB RSS, and it is why a 512Mi
# container limit OOMKills. It has nothing to do with the database size or the
# mdb memory map — dropping olcDbMaxSize from 10 GiB to 2 GiB changed RSS by
# under 1 MiB.
#
# Lowering a soft limit never requires privileges, so do it here, before exec.
# 4096 concurrent connections is far past what this image is shipped for, and
# costs ~2.7 MiB instead of ~680 MiB.
LDAP_MAX_OPEN_FILES="${LDAP_MAX_OPEN_FILES:-4096}"
case "$LDAP_MAX_OPEN_FILES" in
  ''|*[!0-9]*) die "LDAP_MAX_OPEN_FILES must be a number (got: ${LDAP_MAX_OPEN_FILES})" ;;
esac
# POSIX only standardizes `ulimit -f`, so shellcheck flags -n (SC3045) in an
# sh script. Suppressed deliberately: this image's /bin/sh is Debian's dash,
# which does implement -n, and the runtime shell is fixed by the Dockerfile —
# this script is not portable-shell-in-general, it is this-image's shell.
# -S/-H are avoided (also non-POSIX, and unnecessary: bare -n sets both).
# Only ever lowering means this cannot fail for lack of privilege; a failure
# means someone asked for a value above the hard limit, worth saying out loud.
# shellcheck disable=SC3045
if ulimit -n "$LDAP_MAX_OPEN_FILES" 2>/dev/null; then
  log "open-file limit set to ${LDAP_MAX_OPEN_FILES} (slapd reserves ~680 bytes of connection table per fd)"
else
  # shellcheck disable=SC3045
  ldap_nofile_now=$(ulimit -n)
  log "WARNING: could not set the open-file limit to ${LDAP_MAX_OPEN_FILES} (above the hard limit?); slapd will size its connection table from ${ldap_nofile_now} descriptors"
fi

# olcDbMaxSize — the size of the memory map mdb reserves for the database.
# Sized to the volume rather than to wishful thinking: the map can never
# usefully exceed the filesystem backing it. (It is NOT the reason an idle
# slapd shows ~700 MiB RSS — that is the connection table, see
# LDAP_MAX_OPEN_FILES above. Measured: changing this from 10 GiB to 2 GiB
# moved RSS by under 1 MiB.) Applied at bootstrap only (it lives in cn=config); changing it
# afterwards means editing cn=config by hand.
LDAP_DB_MAX_SIZE="${LDAP_DB_MAX_SIZE:-1073741824}"
case "$LDAP_DB_MAX_SIZE" in
  ''|*[!0-9]*) die "LDAP_DB_MAX_SIZE must be a byte count in digits (got: ${LDAP_DB_MAX_SIZE})" ;;
esac

# Health probes poll LDAPI_SOCK; keep setup operations on a separate socket
# so probes do not answer until the final slapd serves all listeners.
SETUP_LDAPI_SOCK="${RUN_DIR}/ldapi-setup"
SETUP_LDAPI_URL="ldapi://$(printf '%s' "$SETUP_LDAPI_SOCK" | sed 's|/|%2F|g')"

LDAPI_SOCK="${RUN_DIR}/ldapi"
LDAPI_URL="ldapi://$(printf '%s' "$LDAPI_SOCK" | sed 's|/|%2F|g')"
LISTEN_URLS="ldap:/// ${LDAPI_URL}"

if [ "$LDAP_TLS_ENABLED" = "true" ] || [ "$LDAP_TLS_ENABLED" = "1" ]; then
  : "${LDAP_TLS_CERT_FILE:?LDAP_TLS_ENABLED=true requires LDAP_TLS_CERT_FILE}"
  : "${LDAP_TLS_KEY_FILE:?LDAP_TLS_ENABLED=true requires LDAP_TLS_KEY_FILE}"
  [ -r "$LDAP_TLS_CERT_FILE" ] || die "LDAP_TLS_CERT_FILE not readable: ${LDAP_TLS_CERT_FILE}"
  [ -r "$LDAP_TLS_KEY_FILE" ] || die "LDAP_TLS_KEY_FILE not readable: ${LDAP_TLS_KEY_FILE}"
  if [ -n "${LDAP_TLS_CA_FILE:-}" ]; then
    [ -r "$LDAP_TLS_CA_FILE" ] || die "LDAP_TLS_CA_FILE not readable: ${LDAP_TLS_CA_FILE}"
  fi
  LISTEN_URLS="${LISTEN_URLS} ldaps:///"
fi

if [ "$LDAP_TLS_MUTUAL_AUTH" = "true" ] || [ "$LDAP_TLS_MUTUAL_AUTH" = "1" ]; then
  if [ "$LDAP_TLS_ENABLED" != "true" ] && [ "$LDAP_TLS_ENABLED" != "1" ]; then
    die "LDAP_TLS_MUTUAL_AUTH=true requires LDAP_TLS_ENABLED=true"
  fi
  # LDAP_TLS_CA_FILE under mutual auth must be a CA dedicated to this
  # directory's client certificates, never a shared/general-purpose one.
  # Verified live: any certificate this CA signs — even one whose subject
  # LDAP_TLS_AUTHZ_REGEXP was never meant to match — still binds via SASL
  # EXTERNAL (OpenLDAP falls back to the raw certificate-subject identity
  # rather than rejecting an unresolved one), and that bind still satisfies
  # this image's `by users` ACLs, which grant broad DIT read access to any
  # authenticated identity. See docs/client-compatibility.md's SASL section
  # and image/README.md for the full verification — there is no
  # authzRegexp-only way to scope this down.
  [ -n "${LDAP_TLS_CA_FILE:-}" ] || die "LDAP_TLS_MUTUAL_AUTH=true requires LDAP_TLS_CA_FILE so client certificates can be verified"

  # Preserve explicit empty values so the contract can reject them rather
  # than silently replacing an operator's typo with the example defaults.
  # OpenLDAP normalizes a certificate subject used for SASL EXTERNAL to a
  # lower-case DN; this example maps a certificate CN to uid=<CN> below this
  # directory's base DN. Operators should override both values for the
  # subject shape and DIT layout used by their CA.
  LDAP_TLS_AUTHZ_REGEXP="${LDAP_TLS_AUTHZ_REGEXP-^cn=([^,]+)$}"
  LDAP_TLS_AUTHZ_DN="${LDAP_TLS_AUTHZ_DN-uid=\$1,${LDAP_ROOT_DN}}"
  [ -n "$LDAP_TLS_AUTHZ_REGEXP" ] || die "LDAP_TLS_MUTUAL_AUTH=true requires non-empty LDAP_TLS_AUTHZ_REGEXP"
  [ -n "$LDAP_TLS_AUTHZ_DN" ] || die "LDAP_TLS_MUTUAL_AUTH=true requires non-empty LDAP_TLS_AUTHZ_DN"
fi

# Replication (N-way multi-provider). Disabled by default — when disabled,
# nothing below this block is ever consulted, and behavior is byte-for-byte
# identical to the non-replicated image.
LDAP_REPLICATION_ENABLED="${LDAP_REPLICATION_ENABLED:-false}"
if [ "$LDAP_REPLICATION_ENABLED" = "true" ] || [ "$LDAP_REPLICATION_ENABLED" = "1" ]; then
  : "${LDAP_REPLICATION_PEERS:?LDAP_REPLICATION_ENABLED requires LDAP_REPLICATION_PEERS (comma-separated LDAP URLs, including self)}"

  # Multi-provider's conflict resolution (entryCSN timestamp, last-write-
  # wins) is otherwise completely silent — the losing write just stops
  # existing, with nothing in cn=accesslog or the auditlog overlay to show
  # it ever happened. The `Sync` log subsystem is the one place slapd says
  # anything at all: `do_syncrep2: rid=N CSN too old, ignoring <csn>
  # (<dn>)` names the exact entry and the exact CSN it discarded. Turned on
  # unconditionally here rather than gated by another env var — a
  # replicated deployment is precisely the one place this line can ever
  # fire, so there's no "off" case worth a knob for, the way there is for
  # LDAP_AUDIT_ENABLED/LDAP_ACCESSLOG_ENABLED (which cost real disk on
  # every deployment, replicated or not). `-d` only accepts one keyword per
  # occurrence or a comma-joined list — space-separated silently fails
  # ("unrecognized log level") — so this appends onto whatever
  # LDAP_LOG_LEVEL already resolved to, unless "sync" is already in it.
  case ",${LDAP_LOG_LEVEL}," in
    *,sync,*) : ;;
    *) LDAP_LOG_LEVEL="${LDAP_LOG_LEVEL},sync" ;;
  esac

  if [ -n "${LDAP_SERVER_ID:-}" ]; then
    case "$LDAP_SERVER_ID" in
      ''|*[!0-9]*) die "LDAP_SERVER_ID must be numeric (got: ${LDAP_SERVER_ID})" ;;
    esac
  else
    # StatefulSet pods can't be given per-pod env, so the only per-node
    # signal available is the ordinal suffix of the hostname (e.g. ols-0).
    # A non-numeric suffix must be a hard failure: silently falling back to
    # a fixed ID would give every replica the same olcServerID and corrupt
    # replication instead of just refusing to start.
    ldap_hostname=$(uname -n)
    ldap_hostname_ordinal="${ldap_hostname##*-}"
    case "$ldap_hostname_ordinal" in
      ''|*[!0-9]*) die "cannot auto-derive LDAP_SERVER_ID: hostname '${ldap_hostname}' does not end in a numeric ordinal (e.g. 'ols-0'); set LDAP_SERVER_ID explicitly" ;;
    esac
    LDAP_SERVER_ID=$((ldap_hostname_ordinal + 1))
  fi
  if [ "$LDAP_SERVER_ID" -lt 1 ] || [ "$LDAP_SERVER_ID" -gt 4095 ]; then
    die "LDAP_SERVER_ID must be 1..4095 (got: ${LDAP_SERVER_ID})"
  fi

  # LDAP_SERVER_ID doubles as this node's 1-based position in
  # LDAP_REPLICATION_PEERS (used below to exclude self from olcSyncrepl —
  # see D7 in the replication design doc). If it's out of range, this node
  # would either replicate to itself or match no peer at all; refuse to
  # start instead of silently doing either.
  ldap_peer_total=0
  OLDIFS=$IFS
  IFS=','
  for ldap_peer_scan in $LDAP_REPLICATION_PEERS; do
    ldap_peer_scan=$(printf '%s' "$ldap_peer_scan" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$ldap_peer_scan" ] && ldap_peer_total=$((ldap_peer_total + 1))
    # olcSecurity ssf=128 (LDAP_REQUIRE_TLS) refuses plaintext TCP on every
    # node, so a plain ldap:// peer URL means syncrepl and the first-boot peer
    # check are refused by the very peers they target.
    if flag_on "$LDAP_REQUIRE_TLS"; then
      case "$ldap_peer_scan" in
        ''|ldaps://*) ;;
        *) die "LDAP_REQUIRE_TLS=true requires every LDAP_REPLICATION_PEERS entry to use ldaps:// (got: ${ldap_peer_scan}) — peers refuse plaintext connections" ;;
      esac
    fi
  done
  IFS=$OLDIFS
  # dynlist and nestgroup *-values rewrite entries as they are returned; a
  # syncrepl consumer search goes through the same path, so computed values
  # would be replicated as if they were stored. Not verified safe -> refuse.
  if flag_on "$LDAP_DYNLIST_ENABLED"; then
    die "LDAP_DYNLIST_ENABLED=true is not supported with LDAP_REPLICATION_ENABLED (dynamic values would enter the syncrepl stream)"
  fi
  if flag_on "$LDAP_NESTGROUP_ENABLED"; then
    case " $LDAP_NESTGROUP_FLAGS " in
      *" member-values "*|*" memberof-values "*) die "LDAP_NESTGROUP_FLAGS with member-values/memberof-values is not supported with LDAP_REPLICATION_ENABLED (expanded values would enter the syncrepl stream); use member-filter/memberof-filter" ;;
    esac
  fi
  [ "$ldap_peer_total" -gt 0 ] || die "LDAP_REPLICATION_PEERS resolved to zero entries"
  [ "$LDAP_SERVER_ID" -le "$ldap_peer_total" ] || die "LDAP_SERVER_ID (${LDAP_SERVER_ID}) exceeds the number of entries in LDAP_REPLICATION_PEERS (${ldap_peer_total}) — a node's serverID must be its 1-based position in the peer list"
  # REQ-015 (T-011): serverID 1 without a marker would mint a new DIT (E8), so
  # `prepare` never starts it; a new cluster starts in `admin`. Before any state
  # change, like the other refusals.
  if [ "$LDAP_REPLICATION_IDENTITY" = "prepare" ] && [ "$LDAP_SERVER_ID" -eq 1 ] && [ ! -f "$MARKER" ]; then
    die "LDAP_REPLICATION_IDENTITY=prepare refuses to bootstrap serverID 1 (it would create a new directory tree); start new clusters with LDAP_REPLICATION_IDENTITY=admin and switch to prepare afterwards"
  fi

  # D3: bind identity for replication is rootDN, not a dedicated account —
  # the baseline ACL denies userPassword to everyone but self/anonymous-auth,
  # so a non-root bind DN would silently never receive password changes.
  if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
    # T-012: the identity, never the admin DN and never a fallback to it.
    LDAP_REPLICATION_BIND_DN="cn=replicator,${LDAP_ROOT_DN}"
  else
    LDAP_REPLICATION_BIND_DN="${LDAP_REPLICATION_BIND_DN:-$LDAP_ADMIN_DN}"
  fi

  if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
    # The value validated in section 1 (read exactly once). NO fallback of any kind
    # to the admin password: empty or equal to it is a refusal, never a substitution.
    [ -n "$ldap_repl_pw" ] || die "LDAP_REPLICATION_IDENTITY=dedicated has no replication password"
    [ "$ldap_repl_pw" != "$LDAP_ADMIN_PASSWORD" ] || die "LDAP_REPLICATION_IDENTITY=dedicated replication password equals the admin password"
    LDAP_REPLICATION_PASSWORD="$ldap_repl_pw"
    ri_peers_valid "$LDAP_REPLICATION_PEERS" || die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_REPLICATION_PEERS to be a comma-separated list of exactly ldaps://<host>[:<port>] entries"
  else
    if [ -n "${LDAP_REPLICATION_PASSWORD_FILE:-}" ]; then
      [ -r "$LDAP_REPLICATION_PASSWORD_FILE" ] || die "LDAP_REPLICATION_PASSWORD_FILE is set but not readable: ${LDAP_REPLICATION_PASSWORD_FILE}"
      LDAP_REPLICATION_PASSWORD=$(cat "$LDAP_REPLICATION_PASSWORD_FILE")
    fi
    LDAP_REPLICATION_PASSWORD="${LDAP_REPLICATION_PASSWORD:-$LDAP_ADMIN_PASSWORD}"
    # #355 (proposed): a distinct password with the admin bind DN stalls every consumer
    # with rc 49 (peers check the admin DN against their own rootpw). Warn, never refuse:
    # a custom LDAP_REPLICATION_BIND_DN + password remains a supported combination.
    if [ "$LDAP_REPLICATION_BIND_DN" = "$LDAP_ADMIN_DN" ] && [ "$LDAP_REPLICATION_PASSWORD" != "$LDAP_ADMIN_PASSWORD" ]; then
      log "WARNING: LDAP_REPLICATION_PASSWORD differs from the admin password while replication binds as the admin DN; peers will reject the bind (rc 49) and replication will stall. Unset it, or set LDAP_REPLICATION_BIND_DN to a dedicated account."
    fi
  fi
  [ -n "$LDAP_REPLICATION_PASSWORD" ] || die "LDAP_REPLICATION_PASSWORD resolved empty"
  case "$LDAP_REPLICATION_PASSWORD" in
    *"$nl"*) die "the replication password must not contain a newline" ;;
  esac

  # "5 10 30 +" = ten attempts 5s apart, then every 30s forever. A flat
  # "60 +" leaves a node that came up before its peers waiting a full minute
  # before it retries even once, which shows up as a cold-started cluster
  # taking over a minute to converge in one direction. Peers are normally
  # reachable within seconds of each other, so retry fast first, then back off.
  LDAP_REPLICATION_RETRY="${LDAP_REPLICATION_RETRY:-5 10 30 +}"
  LDAP_REPLICATION_INTERVAL="${LDAP_REPLICATION_INTERVAL:-00:00:00:10}"

  # Issue #524 (docs/changes/issue-524): a syncprov session log makes a provider that
  # was down lose changes, so new clusters get none (0). Only used when this node
  # CREATES its syncprov overlay; an existing overlay is never changed here.
  # Explicit = the operator chose a value (needed when a peer cannot be asked safely).
  sessionlog_explicit=${LDAP_REPLICATION_SESSIONLOG:+1}
  LDAP_REPLICATION_SESSIONLOG="${LDAP_REPLICATION_SESSIONLOG:-0}"
  require_number LDAP_REPLICATION_SESSIONLOG
  case "$LDAP_REPLICATION_SESSIONLOG" in
    0?*|????????*) die "LDAP_REPLICATION_SESSIONLOG must be 0 (off) or 1..9999999 without leading zeros (got: ${LDAP_REPLICATION_SESSIONLOG})" ;;
  esac
  LDAP_REPLICATION_SESSIONLOG_PEER_CHECK="${LDAP_REPLICATION_SESSIONLOG_PEER_CHECK:-true}"
  require_bool LDAP_REPLICATION_SESSIONLOG_PEER_CHECK
  LDAP_REPLICATION_SESSIONLOG_WAIT="${LDAP_REPLICATION_SESSIONLOG_WAIT:-60}"
  require_number LDAP_REPLICATION_SESSIONLOG_WAIT

  # D541-1 (#541): while this node's clock is behind its own newest change, or behind the
  # last change of an entry, its writes would be lost on the other nodes. slapd answers them
  # with busy (51) (patches/openldap-2.6.16-clock-guard.patch reads this variable). Cost: after
  # a clock was an hour ahead, the node refuses writes for about an hour. Escape hatch: false
  # accepts them again, and with them the loss.
  LDAP_REPLICATION_CLOCK_GUARD="${LDAP_REPLICATION_CLOCK_GUARD:-true}"
  require_bool LDAP_REPLICATION_CLOCK_GUARD
  if flag_on "$LDAP_REPLICATION_CLOCK_GUARD"; then
    LDAP_REPLICATION_CLOCK_GUARD=true
  else
    LDAP_REPLICATION_CLOCK_GUARD=false
    log "WARNING: LDAP_REPLICATION_CLOCK_GUARD=false: a write made while this node's clock is behind is acknowledged but can be LOST on the other nodes (issue #541). Turn the guard on again as soon as the clocks are right"
  fi
  export LDAP_REPLICATION_CLOCK_GUARD
fi

mkdir -p "$RUN_DIR"
# D528-4: the "this really is a new cluster" override only counts when it is made while
# this process runs, so one left in a kept run directory can never stay on.
CONFIRM_NEW_CLUSTER="${RUN_DIR}/confirm-new-cluster"
rm -rf "$CONFIRM_NEW_CLUSTER"
# D534-4: the same kind of override for a finished first copy. FS_COPYING exists while this
# node is closed and every peer answers (set in fs_round only); the chart's readiness probe
# reads it.
FS_CONFIRM="${RUN_DIR}/confirm-first-sync"
FS_COPYING="${RUN_DIR}/first-sync-copying"
rm -rf "$FS_CONFIRM" "$FS_COPYING"
rm -rf /tmp/ldapium-wait.*
# How long the temporary slapd of a node that waited (#528) keeps answering the health
# probes while that node bootstraps. After it the liveness probe fails again.
LDAP_BOOTSTRAP_HEALTH_SECONDS="${LDAP_BOOTSTRAP_HEALTH_SECONDS:-3600}"
require_number LDAP_BOOTSTRAP_HEALTH_SECONDS

# ---------------------------------------------------------------------------
# 2. Shared helper: a temporary background slapd bound only to the local
#    ldapi:// socket. Used both by first-launch seeding (below) and by
#    replication reconciliation (section 4) so the start/wait/stop dance for
#    a throwaway slapd instance is implemented exactly once.
# ---------------------------------------------------------------------------
TEMP_SLAPD_PID=""

# term_child <pid>: TERM a slapd started with `&`, but not before it has exec'd. Until then
# the child is a copy of this shell that may still hold the parent's traps: a TERM that lands
# there is noted by a handler the exec throws away, slapd runs on and `wait` never returns
# (#552: a node stayed closed without a log line). After the exec one TERM is enough.
read -r SHELL_COMM < "/proc/$$/comm"
term_child() {
  while tc_comm="" && { read -r tc_comm < "/proc/$1/comm"; } 2>/dev/null &&
    [ "$tc_comm" = "$SHELL_COMM" ]; do
    sleep 0.01
  done
  kill -TERM "$1" 2>/dev/null || true
}

start_temp_slapd() {
  slapd -F "$CONFIG_DIR" -h "$SETUP_LDAPI_URL" -d "$LDAP_LOG_LEVEL" &
  TEMP_SLAPD_PID=$!

  i=0
  # SASL EXTERNAL, not an anonymous simple bind: a previous boot's
  # LDAP_DISALLOW_ANON_BIND / LDAP_REQUIRE_AUTHC persists in cn=config and
  # would otherwise make this probe fail forever.
  until ldapwhoami -Y EXTERNAL -H "$SETUP_LDAPI_URL" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
      die "temporary slapd did not become ready within 30s"
    fi
    kill -0 "$TEMP_SLAPD_PID" 2>/dev/null || die "temporary slapd exited during startup"
    sleep 1
  done
}

stop_temp_slapd() {
  if [ -n "$TEMP_SLAPD_PID" ]; then
    term_child "$TEMP_SLAPD_PID"
    wait "$TEMP_SLAPD_PID" 2>/dev/null || true
    TEMP_SLAPD_PID=""
  fi
  rm -f "$SETUP_LDAPI_SOCK"
}

# ---------------------------------------------------------------------------
# 2b. Peer queries. Shared by the new-directory decision (#528) and the session log
#     choice (#524).
# ---------------------------------------------------------------------------
# peer_search <url> <cleartext-ok 0|1> <bind-dn> <password-file> <stderr-file> <seconds>
# [ldapsearch args]: one bounded, TLS-verified search (anonymous with an empty <bind-dn>).
# With ps_to set, the output goes there instead of ps_out. Sets ps_state to "" when the peer
# was asked (ps_rc = exit status = LDAP result code, ps_out = output), insecure when the
# password may not go there in cleartext, or refused when the CA file is unusable.
peer_search() {
  ps_state=""
  ps_rc=255
  ps_out=""
  ps_ca=""
  # ldapsearch -H takes a LIST of URIs: whitespace could add a cleartext fallback.
  case "$1" in
    *[[:space:]]*) ps_state=insecure; return 0 ;;
    ldaps://*)
      # libldap reports a missing or broken CA file only as "can't contact".
      ps_ca="${LDAP_TLS_CA_FILE:-${LDAPTLS_CACERT:-}}"
      # The image's ENV points LDAPTLS_CACERT at a path that exists only with TLS material
      # mounted. Nobody named that file, so fall back to the system trust store.
      if [ -z "${LDAP_TLS_CA_FILE:-}" ] && [ "$ps_ca" = /etc/openldap/tls/ca.crt ] && [ ! -e "$ps_ca" ]; then
        ps_ca=""
      fi
      if [ -n "$ps_ca" ] && ! openssl x509 -in "$ps_ca" -noout >/dev/null 2>&1; then
        ps_state=refused
        return 0
      fi ;;
    *) [ "$2" = 1 ] || { ps_state=insecure; return 0; } ;;
  esac
  ps_url=$1
  ps_dn=$3
  ps_pw=$4
  ps_err=$5
  ps_secs=$6
  shift 6
  [ -z "$ps_dn" ] || set -- -D "$ps_dn" -y "$ps_pw" "$@"
  ps_rc=0
  ps_out=$(
    export LDAPTLS_REQCERT=demand
    if [ -n "${LDAP_TLS_CA_FILE:-}" ]; then
      export LDAPTLS_CACERT="$LDAP_TLS_CA_FILE"
      unset LDAPTLS_CACERTDIR
    elif [ -z "$ps_ca" ]; then
      unset LDAPTLS_CACERT
    fi
    [ -z "${ps_to:-}" ] || exec > "$ps_to"
    exec timeout -k 2 "$ps_secs" ldapsearch -x -LLL -o ldif-wrap=no -o nettimeout=3 -l 5 \
      -H "$ps_url" "$@" 2>"$ps_err"
  ) || ps_rc=$?
}

# cn=admin,cn=config and the data rootDN are both created from LDAP_ADMIN_PASSWORD
# (one hash, see the bootstrap), so in the default mode syncrepl carries it already.
sessionlog_cleartext_rule() {
  sl_cleartext_ok=0
  if [ "$LDAP_REPLICATION_IDENTITY" != "dedicated" ] &&
    [ "$LDAP_REPLICATION_BIND_DN" = "$LDAP_ADMIN_DN" ] &&
    [ "$LDAP_REPLICATION_PASSWORD" = "$LDAP_ADMIN_PASSWORD" ]; then
    sl_cleartext_ok=1
  fi
}

dn_cmp() { printf '%s' "$1" | sed 's/, */,/g' | tr '[:upper:]' '[:lower:]'; }

# ldif_value <entry> <attr>: its (single) value. LDIF sends a non-ASCII DN as `attr:: base64`.
ldif_value() {
  lv_b64=$(printf '%s\n' "$1" | sed -n "s/^$2:: //p")
  if [ -n "$lv_b64" ]; then
    printf '%s' "$lv_b64" | base64 -d
  else
    printf '%s\n' "$1" | sed -n "s/^$2: //p"
  fi
}

# A rejected password counts towards that account's lockout on the peer (ppolicy), so after
# rc 49 the next try waits 1, 2, 4 ... up to 60 minutes. bind_due <hold-file>, then, after
# such a try, bind_rejected <hold-file>.
bind_due() {
  bh_next=0
  bh_delay=30
  [ ! -f "$1" ] || read -r bh_next bh_delay < "$1"
  # no hold is longer than an hour, also after the clock stepped back
  [ "$bh_next" -le $(($(date +%s) + 3600)) ] || return 0
  [ "$(date +%s)" -ge "$bh_next" ]
}
bind_rejected() {
  bh_delay=$((bh_delay * 2))
  [ "$bh_delay" -le 3600 ] || bh_delay=3600
  printf '%s %s\n' "$(($(date +%s) + bh_delay))" "$bh_delay" > "$1"
}

# A temporary slapd of a node without a complete copy says so on its rootDSE (D534-3).
# tag_rootdse <cn-config.ldif> <description>...
tag_rootdse() {
  tr_ldif=$1
  shift
  { printf 'dn:\n'; printf 'description: %s\n' "$@"; } > "${tr_ldif}.rootdse"
  awk -v f="${tr_ldif}.rootdse" '{ print } $0 == "dn: cn=config" { print "olcRootDSE: " f }' \
    "$tr_ldif" > "${tr_ldif}.tagged"
  mv "${tr_ldif}.tagged" "$tr_ldif"
}
# peer_tag <url> <password-file> <stderr-file> [anonymous]: 0 = that peer is such a node,
# 1 = it is not, 2 = it could not be asked (never read as "not"). "anonymous" after a
# rejected password, so that one failed bind is not followed by another.
peer_tag() {
  tg_dn=$LDAP_REPLICATION_BIND_DN
  tg_pw=$2
  if [ "${4:-}" = anonymous ]; then
    tg_dn=""
    tg_pw=""
  fi
  peer_search "$1" 1 "$tg_dn" "$tg_pw" "$3" 5 -b '' -s base '(objectClass=*)' description
  [ -z "$ps_state" ] && [ "$ps_rc" -eq 0 ] || return 2
  printf '%s\n' "$ps_out" | grep -qx 'description: ldapium-first-sync'
}

# take_confirmation <file>: an operator override made with `touch`: an empty regular file of
# this user, nothing else. Whatever is at that path is removed.
take_confirmation() {
  [ -e "$1" ] || [ -L "$1" ] || return 1
  tc_rc=1
  if [ -f "$1" ] && [ ! -L "$1" ] && [ ! -s "$1" ] && [ -O "$1" ]; then
    tc_rc=0
  else
    log "WARNING: ignoring $1: it must be an empty regular file owned by uid $(id -u) (run touch as that user)"
  fi
  rm -rf "$1"
  return "$tc_rc"
}

# peer_classify <url> <list-position>: D528-1. Writes "<data|empty|unknown> <url> <why>"
# to $work/peer-class.<position>. "empty" needs proof: noSuchObject to the admin rootDN
# from a peer whose cn=config shows that position, this suffix and that rootDN. Anything
# less is "unknown", because slapd also answers noSuchObject to an identity without access.
peer_classify() {
  pc_state=unknown
  pc_err="$work/peer-err.$2"
  peer_search "$1" "$sl_cleartext_ok" "$LDAP_ADMIN_DN" "$work/peer-admin-pw" "$pc_err" 8 \
    -b "$LDAP_ROOT_DN" -s base '(objectClass=*)' 1.1
  case "$ps_state" in
    insecure) pc_why="the admin password is not sent there in cleartext; use ldaps://" ;;
    refused) pc_why="unusable CA file" ;;
    *)
      case "$ps_rc" in
        0)
          pc_why="search succeeded without the entry"
          if printf '%s\n' "$ps_out" | grep -q '^dn:'; then pc_state=data; pc_why=""; fi ;;
        32)
          peer_search "$1" "$sl_cleartext_ok" 'cn=admin,cn=config' "$work/peer-admin-pw" "$pc_err" 8 \
            -b cn=config '(|(objectClass=olcGlobal)(objectClass=olcMdbConfig))' olcServerID olcSuffix olcRootDN
          pc_main=$(printf '%s\n' "$ps_out" | sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p')
          if [ "$ps_rc" -ne 0 ]; then
            pc_why="no suffix, but its cn=config could not be read (rc ${ps_rc})"
          elif ! printf '%s\n' "$ps_out" | grep -qE "^olcServerID: $2( .*)?\$"; then
            pc_why="no suffix, but its olcServerID is not ${2} (wrong host in the peer list?)"
          elif [ "$(dn_cmp "$(ldif_value "$pc_main" olcSuffix)")" != "$(dn_cmp "$LDAP_ROOT_DN")" ] ||
            [ "$(dn_cmp "$(ldif_value "$pc_main" olcRootDN)")" != "$(dn_cmp "$LDAP_ADMIN_DN")" ]; then
            pc_why="no suffix, but its suffix or rootDN differs from this node's"
          else
            pc_state=empty
            pc_why=""
          fi ;;
        49) pc_why="it rejects the admin password (rc 49): wrong password, or a node that is itself waiting" ;;
        124|137) pc_why="no answer within the time limit" ;;
        *)
          pc_why="rc ${ps_rc}: $(LC_ALL=C tr '\n' ' ' < "$pc_err" | LC_ALL=C tr -cd '[:print:]' | cut -c1-160)" ;;
      esac ;;
  esac
  # A separate replication identity (whose secret syncrepl already sends there) can
  # still show that a peer HAS data; it can never show that a peer is empty.
  if [ "$pc_state" = unknown ] &&
    { [ "$LDAP_REPLICATION_BIND_DN" != "$LDAP_ADMIN_DN" ] || [ "$LDAP_REPLICATION_PASSWORD" != "$LDAP_ADMIN_PASSWORD" ]; }; then
    pc_hold="$work/repl49.$2"
    if bind_due "$pc_hold"; then
      peer_search "$1" 1 "$LDAP_REPLICATION_BIND_DN" "$work/peer-repl-pw" "$pc_err" 8 \
        -b "$LDAP_ROOT_DN" -s base '(objectClass=*)' 1.1
      if [ -z "$ps_state" ] && [ "$ps_rc" -eq 49 ]; then
        bind_rejected "$pc_hold"
      fi
      if [ -z "$ps_state" ] && [ "$ps_rc" -eq 0 ] && printf '%s\n' "$ps_out" | grep -q '^dn:'; then
        pc_state=data
        pc_why=""
      fi
    fi
  fi
  printf '%s %s %s\n' "$pc_state" "$1" "$pc_why" > "$work/peer-class.$2"
}

# A decision to create rests on live answers only: peer_round_live drops the back-off first,
# so every peer is asked with every identity that applies. The back-off only slows the idle
# waiting loop.
peer_round_live() {
  rm -f "$work"/repl49.*
  peer_round
}

# peer_round: ask every peer at once. Sets pr_data (a peer that has the suffix, or empty)
# and pr_unknown (the other peers not proven empty, with the reason). The own position is
# asked too, because this node has no data: an answer with data there means the position
# holds another node (wrong peer list or LDAP_SERVER_ID). Nothing else it says counts.
peer_round() {
  rm -f "$work"/peer-class.*
  pr_pos=0
  pr_pids=""
  OLDIFS=$IFS
  IFS=','
  for peer in $LDAP_REPLICATION_PEERS; do
    IFS=$OLDIFS
    peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$peer" ] || continue
    pr_pos=$((pr_pos + 1))
    ( peer_classify "$peer" "$pr_pos" ) &
    pr_pids="${pr_pids} $!"
  done
  IFS=$OLDIFS
  # Named PIDs: a bare wait would also wait for the waiting slapd.
  # shellcheck disable=SC2086
  [ -z "$pr_pids" ] || wait $pr_pids
  pr_data=""
  pr_unknown=""
  pr_pos=0
  OLDIFS=$IFS
  IFS=','
  for peer in $LDAP_REPLICATION_PEERS; do
    IFS=$OLDIFS
    peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$peer" ] || continue
    pr_pos=$((pr_pos + 1))
    pr_state=unknown
    pr_url=$peer
    pr_why="the query did not finish"
    # no file, or an incomplete one, stays "unknown", never "empty"
    [ ! -f "$work/peer-class.$pr_pos" ] || read -r pr_state pr_url pr_why < "$work/peer-class.$pr_pos" || pr_state=unknown
    if [ "$pr_pos" -eq "$LDAP_SERVER_ID" ]; then
      if [ "$pr_state" = data ]; then
        log "WARNING: ${pr_url} is this node's own position in LDAP_REPLICATION_PEERS but holds data, and this node has none: check the peer list and LDAP_SERVER_ID"
        pr_data=$pr_url
      fi
      continue
    fi
    case "$pr_state" in
      data) pr_data=$pr_url ;;
      empty) ;;
      *) pr_unknown="${pr_unknown}${pr_unknown:+; }${pr_url} (${pr_why})" ;;
    esac
  done
  IFS=$OLDIFS
}

# Global cn=config hardening, shared by section 3b and the waiting slapd (#528) so the two
# cannot drift apart. Writes modify operations for cn=config; hd_clear reads $hd_dump.
# hd_clear <entry dn> <attr> <value we write>: emit a delete for <attr> only
# when it is present with exactly that single value.
hd_clear() {
  _hd_cur=$(sed -n "/^dn: $1\$/,/^\$/p" "$hd_dump" | grep "^$2: " || true)
  if [ -z "$_hd_cur" ]; then
    return 0
  elif [ "$_hd_cur" = "$2: $3" ]; then
    printf 'delete: %s\n-\n' "$2"
  else
    log "leaving operator-set $2 on $1 untouched (${_hd_cur})"
  fi
}
hardening_global() {
  printf 'replace: olcIdleTimeout\nolcIdleTimeout: %s\n-\n' "$LDAP_IDLE_TIMEOUT"
  printf 'replace: olcWriteTimeout\nolcWriteTimeout: %s\n-\n' "$LDAP_WRITE_TIMEOUT"
  printf 'replace: olcConnMaxPending\nolcConnMaxPending: %s\n-\n' "$LDAP_CONN_MAX_PENDING"
  printf 'replace: olcConnMaxPendingAuth\nolcConnMaxPendingAuth: %s\n-\n' "$LDAP_CONN_MAX_PENDING_AUTH"
  printf 'replace: olcSockbufMaxIncoming\nolcSockbufMaxIncoming: %s\n-\n' "$LDAP_SOCKBUF_MAX_INCOMING"
  printf 'replace: olcSockbufMaxIncomingAuth\nolcSockbufMaxIncomingAuth: %s\n-\n' "$LDAP_SOCKBUF_MAX_INCOMING_AUTH"
  printf 'replace: olcMaxFilterDepth\nolcMaxFilterDepth: %s\n-\n' "$LDAP_MAX_FILTER_DEPTH"
  if { [ "$LDAP_TLS_ENABLED" = "true" ] || [ "$LDAP_TLS_ENABLED" = "1" ]; } && [ -n "$LDAP_TLS_EC_NAME" ]; then
    # ECDHE curve only: no DH parameter file, since the cipher suite baseline
    # is ECDHE-only and a DH file would add nothing but a weak-param foot-gun.
    printf 'replace: olcTLSECName\nolcTLSECName: %s\n-\n' "$LDAP_TLS_EC_NAME"
  else
    # env-owned like Group A: the curve is only ever written from
    # LDAP_TLS_EC_NAME, and a stale one silently narrows key exchange.
    printf 'replace: olcTLSECName\n-\n'
  fi
  if [ "$LDAP_REQUIRE_TLS" = "true" ] || [ "$LDAP_REQUIRE_TLS" = "1" ]; then
    # ssf=128 alone, not "ssf=128 tls=128": `tls=` counts only the TLS layer,
    # which a unix socket never has, so it refuses ldapi:// even with
    # olcLocalSSF raised (verified live: err=13 on the HEALTHCHECK). ssf=
    # still rejects plaintext TCP (ssf 0) and accepts TLS >=128 bits.
    # ldapi:// is rated at olcLocalSSF (default 71), below ssf=128, so the
    # HEALTHCHECK, this script's own ldapi calls and the backup scripts would
    # be refused; raising it to 128 declares that local socket trusted.
    printf 'replace: olcSecurity\nolcSecurity: ssf=128\n-\n'
    printf 'replace: olcLocalSSF\nolcLocalSSF: 128\n-\n'
  else
    hd_clear cn=config olcSecurity 'ssf=128'
    hd_clear cn=config olcLocalSSF 128
  fi
  if [ "$LDAP_DISALLOW_ANON_BIND" = "true" ] || [ "$LDAP_DISALLOW_ANON_BIND" = "1" ]; then
    printf 'replace: olcDisallows\nolcDisallows: bind_anon\n-\n'
  else
    hd_clear cn=config olcDisallows bind_anon
  fi
  if [ "$LDAP_REQUIRE_AUTHC" = "true" ] || [ "$LDAP_REQUIRE_AUTHC" = "1" ]; then
    printf 'replace: olcRequires\nolcRequires: authc\n-\n'
  else
    hd_clear cn=config olcRequires authc
  fi
}

# D528-3: while nothing is proven, a throwaway slapd answers on the normal ports and the
# health socket (with OrderedReady, pod-0 must be Ready or no peer ever starts): the
# rendered configuration with both databases in a temporary directory, no olcSyncrepl and
# NO olcRootPW on the main database, so peers get invalidCredentials (never "empty") and
# nobody can write. The config and data volumes are not touched.
WAIT_PID=""
WAIT_DIR=""
BOUND_PID=""
waiting_start() {
  WAIT_DIR=$(mktemp -d /tmp/ldapium-wait.XXXXXX)
  mkdir -m 700 "$WAIT_DIR/config" "$WAIT_DIR/data" "$WAIT_DIR/accesslog"
  sed -e "s|^olcDbDirectory: ${MDB_DIR}\$|olcDbDirectory: ${WAIT_DIR}/data|" \
    -e "s|^olcDbDirectory: ${ACCESSLOG_DIR}\$|olcDbDirectory: ${WAIT_DIR}/accesslog|" "$cn_config" |
    awk '/^dn: /{main = ($0 == "dn: olcDatabase={1}mdb,cn=config")} main && /^olcRootPW:/{next} {print}' \
      > "$WAIT_DIR/cn-config.ldif"
  slapadd -n 0 -F "$WAIT_DIR/config" -l "$WAIT_DIR/cn-config.ldif"
  slapmodify -n 0 -F "$WAIT_DIR/config" -l "$cn_config_admin"
  # The restrictions of section 3b, plus: no anonymous operations on the directory (an empty
  # database would answer "no such object", which reads as "this entry does not exist";
  # anonymous whoami, which health checks use, still works) and a read-only
  # cn=config (cn=admin,cn=config could otherwise make slapd create files here, over the
  # network, including the confirmation file).
  hd_dump=/dev/null
  {
    printf 'dn: cn=config\nchangetype: modify\n'
    hardening_global
    printf '\ndn: olcDatabase={1}mdb,cn=config\nchangetype: modify\nreplace: olcRequires\nolcRequires: authc\n-\n'
    printf '\ndn: olcDatabase={0}config,cn=config\nchangetype: modify\nreplace: olcReadOnly\nolcReadOnly: TRUE\n'
  } > "$WAIT_DIR/restrict.ldif"
  slapmodify -n 0 -F "$WAIT_DIR/config" -l "$WAIT_DIR/restrict.ldif"
  # Tagged like any node without a copy (D534-3): it holds no directory.
  slapcat -n 0 -F "$WAIT_DIR/config" -o ldif-wrap=no > "$WAIT_DIR/tagged.ldif"
  tag_rootdse "$WAIT_DIR/tagged.ldif" ldapium-first-sync
  rm -rf "${WAIT_DIR:?}/config"
  mkdir -m 700 "$WAIT_DIR/config"
  slapadd -n 0 -F "$WAIT_DIR/config" -l "$WAIT_DIR/tagged.ldif"
  if slapcat -n 0 -F "$WAIT_DIR/config" | sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p' | grep -qE '^olc(RootPW|Syncrepl)'; then
    die "the waiting configuration still holds a root password or a consumer; refusing to start"
  fi
  # No password in the environment of a process that may run for a long time (#229).
  env -u LDAP_ADMIN_PASSWORD -u LDAP_REPLICATION_PASSWORD \
    slapd -F "$WAIT_DIR/config" -h "$LISTEN_URLS" -d "$LDAP_LOG_LEVEL" &
  WAIT_PID=$!
}

# The node that waited was already Ready, so the liveness probe runs while it bootstraps and
# the temporary slapd has to keep answering until the real one takes over. Bounded, so a
# hung bootstrap is still restarted in the end.
waiting_bound() {
  (
    trap 'kill "$wb_sleep" 2>/dev/null; exit 0' TERM
    sleep "$LDAP_BOOTSTRAP_HEALTH_SECONDS" &
    wb_sleep=$!
    wait "$wb_sleep"
    log "still bootstrapping after ${LDAP_BOOTSTRAP_HEALTH_SECONDS}s: stopping the temporary slapd so the liveness probe can restart this container"
    kill -TERM "$WAIT_PID"
  ) &
  BOUND_PID=$!
}

waiting_stop() {
  if [ -n "$BOUND_PID" ]; then
    # A subshell, never exec'd, so term_child would not return. It can lose a TERM the
    # same way (#552): repeat it until the shell has reaped the subshell.
    while kill -TERM "$BOUND_PID" 2>/dev/null; do sleep 0.01; done
    wait "$BOUND_PID" 2>/dev/null || true
    BOUND_PID=""
  fi
  if [ -n "$WAIT_PID" ]; then
    term_child "$WAIT_PID"
    wait "$WAIT_PID" 2>/dev/null || true
    WAIT_PID=""
  fi
  [ -z "$WAIT_DIR" ] || rm -rf "$WAIT_DIR"
  WAIT_DIR=""
}

# decide_new_directory: D528-2, serverID 1 with an empty volume. Sets LOAD_BASE_DIT to 0
# as soon as any peer has data, to 1 only when every peer is proven empty (asked twice,
# the second time right before creating) or the operator confirmed a new cluster; until
# then it waits without a time limit and never creates.
decide_new_directory() {
  sessionlog_cleartext_rule
  (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$work/peer-admin-pw")
  (umask 077; printf '%s' "$LDAP_REPLICATION_PASSWORD" > "$work/peer-repl-pw")
  nd_seen=""
  nd_logged=0
  nd_confirmed=0
  while :; do
    if take_confirmation "$CONFIRM_NEW_CLUSTER"; then nd_confirmed=1; fi
    if [ "$nd_confirmed" = 1 ]; then peer_round_live; else peer_round; fi
    if [ -z "$pr_data" ] && { [ -z "$pr_unknown" ] || [ "$nd_confirmed" = 1 ]; }; then
      peer_round_live
      if [ -z "$pr_data" ] && { [ -z "$pr_unknown" ] || [ "$nd_confirmed" = 1 ]; }; then
        LOAD_BASE_DIT=1
        if [ -n "$pr_unknown" ]; then
          log "WARNING: ${CONFIRM_NEW_CLUSTER} was created: creating a NEW directory although these peers are not proven empty: ${pr_unknown}. If one of them holds data, that data will be deleted when it reconnects."
        else
          log "no other peer holds data and every one is empty — creating the new directory"
        fi
        break
      fi
    fi
    if [ -n "$pr_data" ]; then
      [ "$nd_confirmed" = 0 ] || log "the new-cluster confirmation is ignored: a peer has data"
      log "peer already has the base DIT: ${pr_data} — skipping local slapadd -n 1"
      LOAD_BASE_DIT=0
      break
    fi
    if [ -z "$WAIT_PID" ]; then
      waiting_start
    fi
    kill -0 "$WAIT_PID" 2>/dev/null || die "the waiting slapd exited"
    nd_now=$(date +%s)
    if [ "$pr_unknown" != "$nd_seen" ] || [ $((nd_now - nd_logged)) -ge 60 ]; then
      log "WAITING: not creating a new directory (issue #528). No peer is known to have data, and not every peer is proven empty: ${pr_unknown}. This volume holds no database; binds are rejected. Start those peers or fix the reason shown. ONLY if this is a brand-new cluster and no node anywhere holds data, confirm once with: touch ${CONFIRM_NEW_CLUSTER} (docker exec / kubectl exec, in this container)"
      nd_seen=$pr_unknown
      nd_logged=$nd_now
    fi
    sleep 2 &
    wait $!
  done
  rm -f "$work/peer-admin-pw" "$work/peer-repl-pw"
  [ -z "$WAIT_PID" ] || waiting_bound
}

# ---------------------------------------------------------------------------
# 2c. The first copy of the data (#534, docs/changes/issue-534). A node that did not create
#     the directory must not serve clients or peers before its copy is complete: its peers
#     would take the partial copy for the newer state and delete good entries.
#     $DATA_DIR/.first-sync: pending = no complete copy, what is in the database may be
#     discarded; unknown = an existing database of unproven completeness; done = complete.
# ---------------------------------------------------------------------------
fs_state() {
  [ -e "$FIRST_SYNC" ] || return 0
  case "$(cat "$FIRST_SYNC")" in
    'done') echo 'done' ;;
    pending) echo pending ;;
    unknown) echo unknown ;;
    *) echo invalid ;;
  esac
}
fs_mark() {
  { printf '%s\n' "$1" > "${FIRST_SYNC}.new" && sync "${FIRST_SYNC}.new" &&
    mv "${FIRST_SYNC}.new" "$FIRST_SYNC" && sync "$DATA_DIR"; } ||
    die "cannot record the state '$1' in ${FIRST_SYNC}"
}
# fs_content: the main database is empty, holds entries, or is unreadable (never "empty").
fs_content() {
  [ -e "${MDB_DIR}/data.mdb" ] || { echo empty; return 0; }
  fc_line=$({ slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no 2>/dev/null || echo unreadable; } |
    grep -m1 -e '^dn:' -e '^unreadable$' || true)
  case "$fc_line" in
    '') echo empty ;;
    unreadable) echo unreadable ;;
    *) echo entries ;;
  esac
}
# fs_mine_csn: the contextCSN of the running temporary slapd, by a base search over ldapi:
# a short read transaction. A long one (slapcat) pins the pages a copy frees, which grows
# the database until it is full (#534), so none runs while a copy does.
fs_mine_csn() {
  { timeout 10 ldapsearch -Q -Y EXTERNAL -H "$LDAPI_URL" -LLL -o ldif-wrap=no -l 5 \
    -b "$LDAP_ROOT_DN" -s base '(objectClass=*)' contextCSN 2>/dev/null || true; } |
    sed -n 's/^contextCSN: //p'
}
# fs_copy_csn: fs_mine_csn, or, once the copy is known complete, the stored value: a
# temporary slapd that answers nobody (connections used up) must not hide it.
fs_copy_csn() {
  fk_csn=$(fs_mine_csn)
  [ -n "$fk_csn" ] || [ "${fs_complete:-0}" = 0 ] || fk_csn=$(fs_local_csn)
  printf '%s' "$fk_csn"
}
# fs_limit: why the database cannot grow any more, or nothing.
fs_limit() {
  fl_max=$(slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no 2>/dev/null |
    sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/s/^olcDbMaxSize: //p')
  fl_size=$(stat -c %s "${MDB_DIR}/data.mdb" 2>/dev/null || echo 0)
  fl_free=$(df -Pk "$DATA_DIR" | awk 'NR == 2 { print $4 }')
  if [ -n "$fl_max" ] && [ "$fl_size" -ge $((fl_max * 97 / 100)) ]; then
    echo "the database reached its size limit (olcDbMaxSize ${fl_max} bytes, from LDAP_DB_MAX_SIZE when the node was created). Delete both volumes of this node and create it with a larger LDAP_DB_MAX_SIZE"
  elif [ "$fl_free" -lt 4096 ]; then
    echo "the data volume is full (${fl_free} KiB free). Enlarge it and restart this node"
  fi
}
# The contextCSN values STORED in the suffix entry. A consumer stores them only when a copy
# is complete. Only for a database no temporary slapd is copying into.
fs_local_csn() {
  slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no -H "ldap:///${LDAP_ROOT_DN}??base" 2>/dev/null |
    sed -n 's/^contextCSN: //p'
}
# fs_own: the CSN of this node's serverID among the values on stdin, or "-".
fs_own() {
  fo_csn=$(grep "#$(printf '%03x' "$LDAP_SERVER_ID")#" | LC_ALL=C sort | tail -n 1 || true)
  printf '%s\n' "${fo_csn:--}"
}
csn_ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | LC_ALL=C sort | tail -n 1)" = "$1" ]; }

FS_PID=""
FS_DIR=""
FS_RC=0
fs_stop() {
  FS_RC=0
  if [ -n "$FS_PID" ]; then
    term_child "$FS_PID"
    wait "$FS_PID" 2>/dev/null || FS_RC=$?
    FS_PID=""
  fi
  [ -z "$FS_DIR" ] || rm -rf "$FS_DIR"
  FS_DIR=""
}
# Of the operator's settings the closed configuration leaves out olcDisallows and olcRequires:
# two nodes that copy together could not ask each other for the tag (and would wait for each
# other for ever). A global ACL then leaves an anonymous client the tag on the rootDSE and
# nothing else (no naming context, schema or cn=config). The real configuration is not touched.
# fs_start <rid, or empty: no provider yet>: a temporary slapd on the normal ports with the
# configuration of this node, without syncprov, ppolicy and multi-provider (so it never
# creates a contextCSN, refuses client writes and peers' sync requests), nothing readable by
# clients, a read-only cn=config and exactly one consumer. Without a provider it serves an
# empty directory and leaves the volume alone.
fs_start() {
  FS_DIR=$(mktemp -d /tmp/ldapium-tmp/first-sync.XXXXXX)
  mkdir -m 700 "$FS_DIR/config"
  fss_db=$MDB_DIR
  fss_log=$ACCESSLOG_DIR
  fss_nopw=""
  : > "$FS_DIR/consumer"
  if [ -n "$1" ]; then
    # retry: a partial copy is never resumed (a new connection would carry on without a
    # cookie and keep what the peers deleted meanwhile; a lost one starts again from empty).
    # A complete copy (second argument "resume") has its cookie and reconnects as usual.
    fss_retry='86400 +'
    [ "${2:-}" != resume ] || fss_retry='5 +'
    printf '%s\n' "$fs_consumers" | grep "^olcSyncrepl: rid=$1 " |
      sed -e "s/ retry=\"[^\"]*\" interval=[^ ]*/ retry=\"${fss_retry}\" interval=00:00:00:10/" > "$FS_DIR/consumer"
    [ -s "$FS_DIR/consumer" ] || die "first synchronisation: no consumer for rid $1"
  else
    mkdir -m 700 "$FS_DIR/data" "$FS_DIR/accesslog"
    fss_db="$FS_DIR/data"
    fss_log="$FS_DIR/accesslog"
    # A kept partial copy: no rootDN password, so no peer can take this node for "empty".
    [ "$(fs_content)" = empty ] || fss_nopw=1
  fi
  # the suffix as a quoted ACL value
  fss_root=$(printf '%s' "$LDAP_ROOT_DN" | sed 's/[\\"]/\\&/g')
  slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no |
    fss_root=$fss_root awk -v cf="$FS_DIR/consumer" -v nopw="$fss_nopw" -v db="olcDbDirectory: $MDB_DIR" -v newdb="olcDbDirectory: $fss_db" \
      -v al="olcDbDirectory: $ACCESSLOG_DIR" -v newal="olcDbDirectory: $fss_log" \
      -v me="gidNumber=$(id -g)+uidNumber=$(id -u),cn=peercred,cn=external,cn=auth" '
      function flush() { if (rec != "" && !drop) printf "%s\n", rec; rec = ""; drop = 0; main = 0; conf = 0; front = 0; glob = 0 }
      BEGIN { consumer = ""; if ((getline line < cf) > 0) consumer = line }
      /^$/ { flush(); next }
      /^dn: / {
        main = ($0 == "dn: olcDatabase={1}mdb,cn=config")
        conf = ($0 == "dn: olcDatabase={0}config,cn=config")
        front = ($0 == "dn: olcDatabase={-1}frontend,cn=config")
        glob = ($0 == "dn: cn=config")
        if ($0 ~ /^dn: olcOverlay=(\{[0-9]+\})?(syncprov|ppolicy),olcDatabase=\{1\}mdb,/) drop = 1
      }
      main && /^(olcMultiProvider|olcMirrorMode|olcReadOnly|olcAccess|olcSyncrepl|olcDbEnvFlags|olcLastBind|olcLastBindPrecision):/ { next }
      # accesslog would record what refused clients send, on the volume or in /tmp.
      /^dn: olcOverlay=(\{[0-9]+\})?accesslog,olcDatabase=\{-1\}frontend,/ { drop = 1 }
      conf && /^olcReadOnly:/ { next }
      glob && /^(olcDisallows|olcRequires):/ { next }
      (main || front || conf) && /^olcRequires:/ { next }
      front && /^olcAccess:/ { next }
      main && nopw != "" && /^olcRootPW:/ { next }
      $0 == db { $0 = newdb }
      $0 == al { $0 = newal }
      { rec = rec $0 "\n" }
      main && /^dn: / {
        rec = rec "olcAccess: to dn.base=\"" ENVIRON["fss_root"] "\" attrs=entry,objectClass,contextCSN by dn.exact=\"" me "\" read by * none\n"
        rec = rec "olcAccess: to * by * none\n"
        # anonymous search and compare: 53, not "no such object"
        rec = rec "olcRequires: authc\n"
        if (consumer == "") rec = rec "olcReadOnly: TRUE\n"
        else rec = rec "olcDbEnvFlags: nosync\n" consumer "\n"
      }
      conf && /^dn: / { rec = rec "olcReadOnly: TRUE\n" }
      front && /^dn: / {
        rec = rec "olcAccess: to dn.base=\"\" attrs=entry,objectClass,description by * read\nolcAccess: to * by * none\n"
      }
      END { flush() }' > "$FS_DIR/config.ldif"
  if [ -n "$fs_sessionlog" ]; then
    tag_rootdse "$FS_DIR/config.ldif" ldapium-first-sync "ldapium-sessionlog=${fs_sessionlog}"
  else
    tag_rootdse "$FS_DIR/config.ldif" ldapium-first-sync
  fi
  slapadd -n 0 -F "$FS_DIR/config" -l "$FS_DIR/config.ldif" ||
    die "first synchronisation: cannot build the consumer configuration"
  # Nothing is read from this log: clients can put any text into it.
  env -u LDAP_ADMIN_PASSWORD -u LDAP_REPLICATION_PASSWORD \
    slapd -F "$FS_DIR/config" -h "$LISTEN_URLS" -d "$LDAP_LOG_LEVEL" &
  FS_PID=$!
}

# fs_ask <url> <list-position>: writes "<full|busy|none|down> <rid> <url> <why>" to
# peer.<position>. full = a complete copy (a stored contextCSN); busy = a complete copy
# that is itself not finished; none = nothing to copy; down = no usable answer.
fs_ask() {
  fa_state=down
  fa_why=""
  fa_err="$fs_tmp/err.$2"
  fa_hold="$fs_tmp/rc49.$2"
  if bind_due "$fa_hold"; then
    peer_search "$1" 1 "$LDAP_REPLICATION_BIND_DN" "$fs_tmp/pw" "$fa_err" 8 \
      -b "$LDAP_ROOT_DN" -s base '(objectClass=*)' contextCSN
    if [ -n "$ps_state" ]; then
      fa_why=$ps_state
    else
      case "$ps_rc" in
        0)
          if printf '%s\n' "$ps_out" | grep -q '^contextCSN: '; then
            fa_tag=0
            # before peer_tag, which replaces ps_out; without the stored values the peer
            # would pass as having nothing newer
            fa_csn="$fs_tmp/csn.$2"
            { printf '%s\n' "$ps_out" | sed -n 's/^contextCSN: //p' > "$fa_csn" && [ -s "$fa_csn" ]; } || fa_tag=3
            [ "$fa_tag" != 0 ] || peer_tag "$1" "$fs_tmp/pw" "$fa_err" || fa_tag=$?
            case "$fa_tag" in
              0) fa_state=busy ;;
              1) fa_state=full ;;
              *) fa_why="it did not say whether its copy is finished" ;;
            esac
          elif printf '%s\n' "$ps_out" | grep -q '^dn:'; then
            if peer_tag "$1" "$fs_tmp/pw" "$fa_err"; then
              fa_state=none
            else
              fa_why="it serves the directory but shows no contextCSN"
            fi
          else
            fa_why="search succeeded without the entry"
          fi ;;
        32)
          # To the rootDN "no such object" means empty; to another identity it can also
          # mean "no access", so that peer must say itself that it has no copy.
          if [ "$LDAP_REPLICATION_BIND_DN" = "$LDAP_ADMIN_DN" ] || peer_tag "$1" "$fs_tmp/pw" "$fa_err"; then
            fa_state=none
          else
            fa_why="no suffix (rc 32)"
          fi ;;
        49)
          if peer_tag "$1" "$fs_tmp/pw" "$fa_err" anonymous; then
            fa_state=none
          else
            fa_why="it rejects the password of the replication account ${LDAP_REPLICATION_BIND_DN} (rc 49)"
            [ "$LDAP_REPLICATION_BIND_DN" = "$LDAP_ADMIN_DN" ] || bind_rejected "$fa_hold"
          fi ;;
        124 | 137) fa_why="no answer within the time limit" ;;
        *) fa_why="rc ${ps_rc}" ;;
      esac
    fi
  else
    fa_why="it rejected the replication password; not asked again yet"
  fi
  printf '%s %s %s %s\n' "$fa_state" "$(printf '%03d' "$2")" "$1" "$fa_why" > "$fs_tmp/peer.$2"
}
fs_silent_rounds=0 # D534-16: rounds in a row with a peer unanswered, while the marker is there
fs_answered_at=0   # when every peer last answered
# fs_round: ask every other peer at once. Sets fp_rid/fp_url/fp_own/fp_pos (the complete
# peer with the highest CSN of this serverID, or empty), fp_max (that CSN over every peer
# that holds a copy) and fp_down (peers without a usable answer, with the reason).
fs_round() {
  rm -f "$fs_tmp"/peer.* "$fs_tmp"/csn.*
  fr_pos=0
  fr_pids=""
  OLDIFS=$IFS
  IFS=','
  for peer in $LDAP_REPLICATION_PEERS; do
    IFS=$OLDIFS
    peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$peer" ] || continue
    fr_pos=$((fr_pos + 1))
    [ "$fr_pos" -ne "$LDAP_SERVER_ID" ] || continue
    ( fs_ask "$peer" "$fr_pos" ) &
    fr_pids="${fr_pids} $!"
  done
  IFS=$OLDIFS
  # A query that failed leaves no usable state file and is not counted: go on, stay closed.
  # shellcheck disable=SC2086
  [ -z "$fr_pids" ] || wait $fr_pids || true
  fp_rid=""
  fp_url=""
  fp_pos=""
  fp_own="-"
  fp_max="-"
  fp_down=""
  fr_last=$fr_pos
  fr_pos=0
  while [ "$fr_pos" -lt "$fr_last" ]; do
    fr_pos=$((fr_pos + 1))
    [ "$fr_pos" -ne "$LDAP_SERVER_ID" ] || continue
    fr_state=down
    fr_url="peer ${fr_pos}"
    fr_why="the query did not finish"
    fr_rid=""
    [ ! -f "$fs_tmp/peer.$fr_pos" ] || read -r fr_state fr_rid fr_url fr_why < "$fs_tmp/peer.$fr_pos" || fr_state=down
    case "$fr_state" in
      full | busy)
        fr_own=$(fs_own < "$fs_tmp/csn.$fr_pos")
        csn_ge "$fp_max" "$fr_own" || fp_max=$fr_own
        if [ "$fr_state" = full ] && { [ -z "$fp_rid" ] || ! csn_ge "$fp_own" "$fr_own"; }; then
          fp_rid=$fr_rid
          fp_url=$fr_url
          fp_pos=$fr_pos
          fp_own=$fr_own
        fi ;;
      none) ;;
      *) fp_down="${fp_down}${fp_down:+; }${fr_url} (${fr_why})" ;;
    esac
  done
  # D534-16: a closed node is not Ready while every peer answers. Every closed slapd starts
  # after a round, so no probe sees one without this. With a peer away it becomes Ready: an
  # ordered rollout may need that to create the missing pod. One slow or restarting peer must
  # not do that (a single probe success keeps a pod Ready for 30 s), so the peer has to be
  # silent in 3 rounds over 10 s, or in 2 over 25 s when rounds are slow.
  if [ -z "$fp_down" ]; then
    : > "$FS_COPYING"
    fs_silent_rounds=0
    fs_answered_at=$(date +%s)
  elif [ -e "$FS_COPYING" ]; then
    fs_silent_rounds=$((fs_silent_rounds + 1))
    fr_now=$(date +%s)
    # a clock that stepped back must not keep the marker for the length of the step
    [ "$fs_answered_at" -le "$fr_now" ] || fs_answered_at=$fr_now
    fr_away=$((fr_now - fs_answered_at))
    if { [ "$fs_silent_rounds" -ge 3 ] && [ "$fr_away" -ge 10 ]; } ||
      { [ "$fs_silent_rounds" -ge 2 ] && [ "$fr_away" -ge 25 ]; }; then
      rm -f "$FS_COPYING"
    fi
  fi
}

# D534-8: a stored contextCSN alone does not prove a complete copy: a provider can itself be
# short with the same contextCSN (one filled by an older image). The node opens only when,
# for every peer that holds a copy, a completed comparison found nothing missing. Anything
# that cannot be read, listed or compared is "not proven", never "nothing missing".
#
# fs_entries: LDIF on stdin to "<dn line><TAB><entryCSN><TAB><r|g>" lines, g for a glue
# entry: it only holds the place of one that is not there (hidden from ordinary searches;
# slapcat and the ManageDSAit control show it). Fails unless every other entry has an
# entryCSN and the suffix entry ($fl_base) is among them.
fs_entries() {
  awk -F '\n' '
    {
      dn = ""; csn = ""; kind = "r"
      for (i = 1; i <= NF; i++) {
        if ($i ~ /^dn:/) dn = $i
        else if ($i ~ /^entryCSN: /) csn = substr($i, 11)
        else if ($i == "objectClass: glue") kind = "g"
      }
      if (dn == "") next
      if (kind == "r") {
        dns++
        if (dn == ENVIRON["fl_base"]) base = 1
        if (csn != "") csns++
        else next
      }
      print dn "\t" (csn == "" ? "-" : csn) "\t" kind
    }
    END { if (!base || dns != csns) exit 1 }' RS=
}
# Sorted on disk with a small buffer: the size of the directory must not decide the memory.
fs_sort() { LC_ALL=C sort -t "$(printf '\t')" -k1,1 -S 8M -T "$fs_tmp" -o "$1"; }
# D534-11: a comparison proves only what its account can read. The admin rootDN reads
# everything, so it makes the listing wherever its password may be sent under the #528
# rule: where syncrepl already sends that very secret, or over verified ldaps://.
# fs_compare_as <url>: sets fc_dn and fc_pw.
fs_compare_as() {
  fc_dn=$LDAP_REPLICATION_BIND_DN
  fc_pw="$fs_tmp/pw"
  [ "$fs_as_admin" = 1 ] || return 0
  case " ${fs_rejected} " in *" $1 "*) return 0 ;; esac
  case "$1" in
    ldaps://*)
      fc_dn=$LDAP_ADMIN_DN
      fc_pw="$fs_tmp/admin-pw" ;;
  esac
}
# fs_with_admin_pw <command...>: the admin password is in a file only while a comparison
# as the admin runs: not while the node copies, waits or pauses. Without the file the
# command does not run, which counts as not compared. A SIGKILL leaves it in ENTRY_TMP,
# which the next start empties first.
fs_with_admin_pw() {
  # only if a peer concerned is in fact asked as the admin (fs_compare_as): the command's
  # peer, or for fs_warn_passwords any peer
  case "$1" in
    fs_look | fs_unreadable) wp_urls=$2 ;;
    *) wp_urls=$(for wp_pos in $(fs_positions); do fs_peer_url "$wp_pos"; done) ;;
  esac
  wp_need=0
  for wp_url in $wp_urls; do
    fs_compare_as "$wp_url"
    [ "$fc_pw" != "$fs_tmp/admin-pw" ] || wp_need=1
  done
  if [ "$wp_need" = 1 ]; then
    (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$fs_tmp/admin-pw") || {
      rm -f "$fs_tmp/admin-pw"
      return 1
    }
  fi
  wp_rc=0
  "$@" || wp_rc=$?
  rm -f "$fs_tmp/admin-pw"
  return "$wp_rc"
}
# fs_dns <url> <bind-dn> <password-file> <filter> <out>: the sorted "dn" lines of one listing.
fs_dns() {
  ps_to="$5.raw"
  peer_search "$1" 1 "$2" "$3" "$fs_tmp/err.dns" 600 -M -l 600 -E pr=1000/noprompt \
    -b "$LDAP_ROOT_DN" "$4" 1.1
  ps_to=""
  [ -z "$ps_state" ] && [ "$ps_rc" -eq 0 ] || return 1
  fd_rc=0
  grep '^dn:' "$5.raw" > "$5.dn" || fd_rc=$?
  [ "$fd_rc" -le 1 ] && LC_ALL=C sort -S 8M -T "$fs_tmp" -o "$5" "$5.dn"
}
# fs_unreadable <url>: how many entries the admin sees there and the replication account
# not. Prints nothing when that cannot be found out: never read as none.
fs_unreadable() {
  fs_dns "$1" "$LDAP_ADMIN_DN" "$fs_tmp/admin-pw" '(objectClass=*)' "$fs_tmp/dn.admin" &&
    fs_dns "$1" "$LDAP_REPLICATION_BIND_DN" "$fs_tmp/pw" '(objectClass=*)' "$fs_tmp/dn.repl" || return 0
  LC_ALL=C comm -23 "$fs_tmp/dn.admin" "$fs_tmp/dn.repl" > "$fs_tmp/dn.only" || return 0
  grep -c . "$fs_tmp/dn.only" || true
}
# fs_warn_passwords: an account that may not read userPassword copies entries without it.
# That does not keep the node closed, but it is said.
fs_warn_passwords() {
  [ "$fs_as_admin" = 1 ] || return 0
  for fw_pos in $(fs_positions); do
    [ "$(fs_state_of "$fw_pos")" = full ] || continue
    fw_url=$(fs_peer_url "$fw_pos")
    fs_compare_as "$fw_url"
    [ "$fc_dn" = "$LDAP_ADMIN_DN" ] || continue
    fs_dns "$fw_url" "$fc_dn" "$fc_pw" '(userPassword=*)' "$fs_tmp/dn.peerpw" || continue
    slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no 2>/dev/null |
      awk '/^dn:/ { dn = $0 } /^userPassword:/ { print dn }' | LC_ALL=C sort -u -S 8M -T "$fs_tmp" > "$fs_tmp/dn.herepw"
    fw_n=$(LC_ALL=C comm -23 "$fs_tmp/dn.peerpw" "$fs_tmp/dn.herepw" | grep -c . || true)
    [ "$fw_n" -eq 0 ] ||
      log "WARNING: ${fw_n} entries have a userPassword on ${fw_url} and none here: ${LDAP_REPLICATION_BIND_DN} cannot read it, so those accounts cannot authenticate on this node. Give that account read access to userPassword on every peer and rebuild this node."
    return 0
  done
}
# fs_look <url> <local contextCSN lines> <out>: one completed comparison. <out> gets the DN
# lines of entries the peer holds that are missing or older here although this node already
# claims them: its contextCSN covers the peer's entryCSN, or NEITHER node's contextCSN
# names that serverID. Newer ones are still on their way. Fails unless both sides were
# listed in full.
fs_look() {
  : > "$3" || return 1
  [ -n "$2" ] || return 1
  rm -f "$fs_tmp/failed" "$fs_tmp/stream" "$fs_tmp/list.local" "$fs_tmp/list.peer"
  fl_base=$(slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no -H "ldap:///${LDAP_ROOT_DN}??base" 2>/dev/null |
    grep '^dn:' || true)
  [ -n "$fl_base" ] || return 1
  export fl_base
  { slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no 2>/dev/null || : > "$fs_tmp/failed"; } |
    { fs_entries || : > "$fs_tmp/failed"; } | fs_sort "$fs_tmp/list.local" || return 1
  [ ! -e "$fs_tmp/failed" ] || return 1
  fs_compare_as "$1"
  # The peer's listing streams through a fifo, so no variable holds it.
  mkfifo "$fs_tmp/stream" || return 1
  { fs_entries < "$fs_tmp/stream" || : > "$fs_tmp/failed"; } | fs_sort "$fs_tmp/list.peer" &
  fl_reader=$!
  ps_to="$fs_tmp/stream"
  # -M (ManageDSAit): the listing shows glue and referral entries as they are stored
  peer_search "$1" 1 "$fc_dn" "$fc_pw" "$fs_tmp/err.list" 600 \
    -M -l 600 -E pr=1000/noprompt -b "$LDAP_ROOT_DN" '(objectClass=*)' entryCSN objectClass
  ps_to=""
  [ -z "$ps_state" ] || : > "$fs_tmp/stream" # not asked: release the reader
  fl_rc=0
  wait "$fl_reader" || fl_rc=$?
  if [ -z "$ps_state" ] && [ "$ps_rc" -eq 49 ] && [ "$fc_pw" = "$fs_tmp/admin-pw" ]; then
    # The admin password differs there: at THAT peer nothing wider than the replication
    # account can see. The other peers are still asked as the admin.
    log "WARNING: first synchronisation: ${1} rejects the admin password of this node, so the copy is checked against it only for what ${LDAP_REPLICATION_BIND_DN} can read there"
    fs_rejected="${fs_rejected} $1"
    fs_look "$1" "$2" "$3"
    return
  fi
  [ -z "$ps_state" ] && [ "$ps_rc" -eq 0 ] && [ "$fl_rc" -eq 0 ] && [ ! -e "$fs_tmp/failed" ] || return 1
  # Read after the listing, so it names every serverID the peer keeps track of.
  peer_search "$1" 1 "$fc_dn" "$fc_pw" "$fs_tmp/err.list" 8 \
    -b "$LDAP_ROOT_DN" -s base '(objectClass=*)' contextCSN
  [ -z "$ps_state" ] && [ "$ps_rc" -eq 0 ] || return 1
  fl_peer=$(printf '%s\n' "$ps_out" | sed -n 's/^contextCSN: //p')
  [ -n "$fl_peer" ] || return 1
  # per DN: the peer's entryCSN and kind, then the copy's ("-" where one has no entry)
  { LC_ALL=C join -t "$(printf '\t')" -a 1 -a 2 -e - -o 0,1.2,1.3,2.2,2.3 "$fs_tmp/list.peer" "$fs_tmp/list.local" ||
    echo failed; } |
    fl_mine=$2 fl_peer=$fl_peer awk -F '\t' '
      BEGIN {
        n = split(ENVIRON["fl_mine"], c, "\n")
        for (i = 1; i <= n; i++) { split(c[i], f, "#"); m[f[3]] = c[i]; if (c[i] > top) top = c[i] }
        if (!("000" in m)) m["000"] = top
        n = split(ENVIRON["fl_peer"], c, "\n")
        for (i = 1; i <= n; i++) { split(c[i], f, "#"); p[f[3]] = 1 }
      }
      NF != 5 { bad = 1; next }
      # a placeholder here equals only a placeholder there
      $5 == "g" { if ($3 != "g") print $1; next }
      $3 != "r" { next }
      $4 == "-" || $4 < $2 {
        split($2, f, "#")
        if ((f[3] in m) ? $2 <= m[f[3]] : !(f[3] in p)) print $1
      }
      END { if (bad) exit 1 }' > "$3" || return 1
  LC_ALL=C sort -S 8M -T "$fs_tmp" -o "$3" "$3"
}
# fs_positions: the list positions of the other peers. Everything about a round is read by
# position, so a peer whose state file is missing is still named.
fs_positions() {
  fo_pos=0
  while [ "$fo_pos" -lt "$ldap_peer_total" ]; do
    fo_pos=$((fo_pos + 1))
    [ "$fo_pos" -eq "$LDAP_SERVER_ID" ] || echo "$fo_pos"
  done
}
fs_peer_url() {
  printf '%s\n' "$LDAP_REPLICATION_PEERS" | tr ',' '\n' |
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' | sed -n "${1}p"
}
# fs_state_of <position>: what the last fs_round found that peer to be, or "unread".
fs_state_of() {
  fv_state=""
  [ ! -f "$fs_tmp/peer.$1" ] || read -r fv_state _ < "$fs_tmp/peer.$1" || fv_state=""
  echo "${fv_state:-unread}"
}
# fs_peerset: what the last fs_round found each peer to be.
fs_peerset() {
  for fq_pos in $(fs_positions); do
    printf '%s %s\n' "$fq_pos" "$(fs_state_of "$fq_pos")"
  done
}
# fs_verdict <text> <key>: the ONE place that builds what is logged while the copy is not
# proven, and what a confirmation is for (#534). Sets fs_reason and fs_key. Whatever the
# caller found, every abnormal peer is added, by list position: changed during the look
# (fs_moved), silent, holding newer changes of this server than fs_mine, staying ahead
# (only while fs_stuck=1, after fs_current gave up: writes in flight are not a finding),
# or rejecting the admin password. So a confirmation cannot cover what was never shown.
fs_verdict() {
  fv_silent=""
  fv_changed=""
  fv_newer=""
  fv_behind=""
  fv_rejected=""
  fv_key=""
  fv_have=$(fs_copy_csn)
  for fv_pos in $(fs_positions); do
    fv_url=$(fs_peer_url "$fv_pos")
    case " ${fs_rejected} " in *" ${fv_url} "*)
      fv_rejected="${fv_rejected} ${fv_url}"
      fv_key="${fv_key} rejected:${fv_pos}" ;;
    esac
    case " ${fs_moved} " in *" ${fv_url} "*)
      fv_key="${fv_key} changed:${fv_pos}"
      if [ "$fs_flaps" -ge 3 ]; then
        fv_changed="${fv_changed}. ${fv_url} keeps changing state while the copies are compared, so this copy cannot be proven against it"
      else
        fv_changed="${fv_changed}. ${fv_url} changed state during this comparison"
      fi
      continue ;;
    esac
    case "$(fs_state_of "$fv_pos")" in
      full | busy) ;;
      none) continue ;;
      *)
        fv_silent="${fv_silent} ${fv_url}"
        fv_key="${fv_key} silent:${fv_pos}"
        continue ;;
    esac
    # (not known while the own contextCSN cannot be read)
    if [ -n "$fs_csn" ] && ! csn_ge "$fs_mine" "$(fs_own < "$fs_tmp/csn.$fv_pos")"; then
      fv_newer="${fv_newer} ${fv_url}"
      fv_key="${fv_key} newer:${fv_pos}"
    fi
    if [ "$fs_stuck" = 1 ] && ! fs_covers "$fv_pos" "$fv_have"; then
      fv_behind="${fv_behind} ${fv_url}"
      fv_key="${fv_key} behind:${fv_pos}"
    fi
  done
  fs_reason=$1
  [ -z "$fv_silent" ] ||
    fs_reason="${fs_reason}${fs_reason:+. Also }these peers did not answer:${fv_silent}${fp_down:+ (${fp_down})}. One of them may hold changes made on this server that no other peer has"
  [ -z "$fv_newer" ] || fs_reason="${fs_reason}. Peers holding newer changes of this server:${fv_newer}"
  [ -z "$fv_behind" ] || fs_reason="${fs_reason}. Peers this copy stays behind:${fv_behind}"
  [ -z "$fv_rejected" ] || fs_reason="${fs_reason}. These peers reject the admin password, so the copy is checked against them only for what ${LDAP_REPLICATION_BIND_DN} reads:${fv_rejected}"
  fs_reason="${fs_reason}${fv_changed}"
  fs_reason=${fs_reason#. }
  fs_key="${fv_key}${2:+ $2}"
}
# fs_missing_from <position>: the copy's own values of the serverIDs in which that peer is
# ahead of it. Unchanged between two reconnections: no progress.
fs_missing_from() {
  fm_have=$(fs_copy_csn)
  fm_have=$fm_have awk '
    BEGIN { n = split(ENVIRON["fm_have"], c, "\n"); for (i = 1; i <= n; i++) { split(c[i], f, "#"); m[f[3]] = c[i] } }
    { split($0, f, "#"); if (!(f[3] in m) || $0 > m[f[3]]) printf "%s=%s;", f[3], m[f[3]] }
    END { print "" }' "$fs_tmp/csn.$1"
}
# fs_discard <why>: D534-14. The complete copy is damaged or cannot follow: the caller's
# next round takes a new one from empty. Nothing is lost, the node was never open.
fs_discard() {
  fs_fresh=$((fs_fresh + 1))
  log "first synchronisation: $1; discarding the copy and copying again from empty (fresh copy ${fs_fresh})"
  # Two at once, then after 5 minutes, doubled each time up to an hour: what damaged the
  # copy (renames that go on) may have ended by then, and meanwhile the reason is logged.
  fs_pause=0
  if [ "$fs_fresh" -ge 2 ]; then
    fs_pause=$((300 << (fs_fresh < 6 ? fs_fresh - 2 : 4)))
    [ "$fs_pause" -le 3600 ] || fs_pause=3600
  fi
  fs_stop
  fs_mode=""
  fs_lag=0
  fs_recon=0
  fs_still=0
  fs_differs=0
  fs_seen=""
  fs_window=2
  sleep 5 &
  wait $!
  fs_next=0
}
# fs_covers <position> <local contextCSN lines>: nothing the last round saw there is ahead.
fs_covers() {
  fy_have=$2 awk '
    BEGIN { n = split(ENVIRON["fy_have"], c, "\n"); for (i = 1; i <= n; i++) { split(c[i], f, "#"); m[f[3]] = c[i] } }
    { split($0, f, "#"); if (!(f[3] in m) || $0 > m[f[3]]) behind = 1 }
    END { exit behind }' "$fs_tmp/csn.$1"
}
# fs_gap_add <key> <text>: one more reason this copy is not proven complete.
fs_gap_add() {
  fs_gap="${fs_gap}${fs_gap:+. Also }$2"
  fs_gap_key="${fs_gap_key}${fs_gap_key:+ }$1"
}
# fs_current: true once every contextCSN value the last round saw on a peer that holds a
# copy is covered here. Waits up to 10 s, since writes go on. Sets fs_ahead/fs_ahead_pos to
# a peer that stays ahead.
fs_current() {
  fy_try=0
  while :; do
    fy_have=$(fs_copy_csn)
    fs_ahead=""
    fs_ahead_pos=""
    for fy_pos in $(fs_positions); do
      case "$(fs_state_of "$fy_pos")" in full | busy) ;; *) continue ;; esac
      fs_covers "$fy_pos" "$fy_have" || {
        fs_ahead=$(fs_peer_url "$fy_pos")
        fs_ahead_pos=$fy_pos
        break
      }
    done
    [ -n "$fs_ahead" ] || return 0
    fy_try=$((fy_try + 1))
    [ "$fy_try" -lt 10 ] || return 1
    sleep 1 &
    wait $!
  done
}
# fs_accounted: how many of the other peers the last fs_round classified.
fs_accounted() {
  fa_count=0
  for fa_pos in $(fs_positions); do
    case "$(fs_state_of "$fa_pos")" in full | busy | none) fa_count=$((fa_count + 1)) ;; esac
  done
  echo "$fa_count"
}
# fs_short_check <local contextCSN lines>: compares with every peer that holds a copy
# (fs_copies of them; fs_compared completed with nothing missing) and collects the reasons. A second look 5 s later decides about a
# first one that found something (an entry deleted while it was taken) or did not complete.
# fs_gap_key names the kinds and peers concerned, without anything that changes by itself.
# fs_changed=1: a peer changed meanwhile (their URLs in fs_moved).
fs_short_check() {
  fs_gap=""
  fs_gap_key=""
  fs_changed=0
  fs_moved=""
  fs_copies=0
  fs_compared=0
  # Room for both listings and the sort runs (about 100 bytes per entry and copy).
  fc_need=$(($(du -k "${MDB_DIR}/data.mdb" | cut -f1) / 4 + 1024))
  fc_free=$(df -Pk "$fs_tmp" | awk 'NR == 2 { print $4 }')
  if ! [ "$fc_free" -ge "$fc_need" ]; then
    fs_gap_add space "the entries cannot be compared: /tmp has ${fc_free} KiB free and ${fc_need} KiB are needed; give the container more temporary space"
    return 0
  fi
  fc_set=$(fs_peerset)
  fc_count=0
  for fc_file in "$fs_tmp"/peer.*; do
    read -r fc_state _ fc_url _ < "$fc_file" || fc_state=unread
    case "$fc_state" in full | busy) ;; *) continue ;; esac
    fc_count=$((fc_count + 1))
    fs_copies=$fc_count
    fc_first=0
    if fs_with_admin_pw fs_look "$fc_url" "$1" "$fs_tmp/short.1"; then
      if [ ! -s "$fs_tmp/short.1" ]; then
        fs_compared=$((fs_compared + 1))
        continue
      fi
      fc_first=1
    fi
    sleep 5 &
    wait $!
    if ! fs_with_admin_pw fs_look "$fc_url" "$(fs_local_csn)" "$fs_tmp/short.2"; then
      fs_gap_add "unlisted:${fc_url}" "the entries of ${fc_url} could not be listed and compared"
      continue
    fi
    # D534-15: only ONE completed look that found nothing proves this peer. Two looks
    # together only decide that something is wrong, never that all is well.
    if [ ! -s "$fs_tmp/short.2" ]; then
      fs_compared=$((fs_compared + 1))
      continue
    fi
    if [ "$fc_first" = 1 ]; then
      LC_ALL=C comm -12 "$fs_tmp/short.1" "$fs_tmp/short.2" > "$fs_tmp/short" || {
        fs_gap_add "unlisted:${fc_url}" "the entries of ${fc_url} could not be compared"
        continue
      }
      if [ ! -s "$fs_tmp/short" ]; then
        fs_gap_add "moving:${fc_url}" "the peers change faster than the copy can be compared: two looks at ${fc_url} found different entries missing (confirming can open a copy that lacks entries)"
        continue
      fi
    else
      cp "$fs_tmp/short.2" "$fs_tmp/short" || {
        fs_gap_add "unlisted:${fc_url}" "the entries of ${fc_url} could not be compared"
        continue
      }
    fi
    if [ -s "$fs_tmp/short" ]; then
      fc_hidden=""
      fc_first=", first: $(head -n 1 "$fs_tmp/short")"
      fs_compare_as "$fc_url"
      if [ "$fc_dn" != "$LDAP_REPLICATION_BIND_DN" ]; then
        fc_n=$(fs_with_admin_pw fs_unreadable "$fc_url") || fc_n=""
        # No DN unless it is known that the account reads all of them: the log may be read
        # by who may not know those entries exist.
        case "$fc_n" in
          0)
            # and only a DN that the account's own complete listing holds
            grep -qxF -- "$(head -n 1 "$fs_tmp/short")" "$fs_tmp/dn.repl" || fc_first="" ;;
          '' | *[!0-9]*)
            fc_first=""
            fc_hidden=". Could not check what the replication account ${LDAP_REPLICATION_BIND_DN} can read there" ;;
          *)
            fc_first=""
            fc_hidden=". The replication account ${LDAP_REPLICATION_BIND_DN} cannot read ${fc_n} entries there that ${LDAP_ADMIN_DN} can: give it read access to every entry and attribute on every peer" ;;
        esac
      fi
      fs_gap_add "differs:${fc_url}" "the copy does not match its peers: ${fc_url} has $(grep -c . "$fs_tmp/short") entries that are missing, older or only a placeholder here${fc_first}${fc_hidden}"
    else
      # no branch above leaves this empty; if one ever does, it is not a proof
      fs_gap_add "unlisted:${fc_url}" "the entries of ${fc_url} could not be compared"
    fi
  done
  [ "$fc_count" -gt 0 ] || fs_gap_add nopeer "no peer holds a copy to compare this one with"
  fs_round
  [ "$(fs_peerset)" != "$fc_set" ] || return 0
  fs_changed=1
  for fc_pos in $(fs_positions); do
    printf '%s\n' "$fc_set" | grep -qxF -- "$fc_pos $(fs_state_of "$fc_pos")" ||
      fs_moved="${fs_moved} $(fs_peer_url "$fc_pos")"
  done
}
# fs_unstable: peers changed during three comparisons in a row. What the comparisons said
# about them alternates from one look to the next, so it leaves the confirmation key;
# fs_verdict names them as changing, which can be confirmed.
fs_unstable() {
  fu_key=""
  for fu_item in $fs_gap_key; do
    case " ${fs_moved} " in *" ${fu_item#*:} "*) ;; *) fu_key="${fu_key}${fu_key:+ }${fu_item}" ;; esac
  done
  fs_gap_key=$fu_key
}
# fs_silent: the peers without a usable answer, by URL.
fs_silent() {
  for fq_pos in $(fs_positions); do
    case "$(fs_state_of "$fq_pos")" in full | busy | none) ;; *) printf ' %s' "$(fs_peer_url "$fq_pos")" ;; esac
  done
}

# D534-6: a volume of an older image with entries and no contextCSN. It is replaced only if
# the provider covers every local entryCSN (slapadd's serverID 000: up to its newest CSN),
# and the old database is kept aside.
fs_adopt() {
  fs_newer=$({ slapcat -n 1 -F "$CONFIG_DIR" -o ldif-wrap=no 2>/dev/null || echo unreadable; } |
    sed -n -e 's/^entryCSN: //p' -e '/^unreadable$/p' |
    awk -v ctx="$fs_tmp/csn.$fp_pos" '
      BEGIN {
        while ((getline c < ctx) > 0) { split(c, f, "#"); m[f[3]] = c; if (c > top) top = c }
        if (!("000" in m)) m["000"] = top
      }
      $0 == "unreadable" { bad = 1; next }
      { n++; split($0, f, "#"); if (!(f[3] in m) || $0 > m[f[3]]) k++ }
      END { if (bad || top == "" || !n) print "unreadable"; else print k + 0 }')
  [ "$fs_newer" != unreadable ] ||
    die "first synchronisation: cannot compare the database on this volume with ${fp_url} (#534); nothing was changed"
  [ "$fs_newer" = 0 ] ||
    die "this node holds entries but no contextCSN (an unfinished first synchronisation of an older image, #534), and ${fs_newer} of them are newer than anything ${fp_url} has: refusing to guess which copy is right; nothing was changed. See docs/troubleshooting.md, \"An unfinished first synchronisation\""
  # Only a database there counts: a kill between creating the directory and the move leaves
  # it empty.
  [ ! -e "${DATA_DIR}/mdb.unfinished/data.mdb" ] ||
    die "first synchronisation: ${DATA_DIR}/mdb.unfinished already holds a database; move it away first. Nothing was changed"
  fs_need=$(du -k "${MDB_DIR}/data.mdb" | cut -f1)
  fs_free=$(df -Pk "$DATA_DIR" | awk 'NR == 2 { print $4 }')
  [ "$fs_free" -gt "$fs_need" ] ||
    die "first synchronisation: the data volume has ${fs_free} KiB free and keeping the old database needs ${fs_need} KiB for the new copy; enlarge the volume. Nothing was changed"
  log "unfinished first synchronisation of an older image; ${fp_url} covers every entry here. The old database is kept in ${DATA_DIR}/mdb.unfinished"
  { mkdir -p "${DATA_DIR}/mdb.unfinished" && chmod 700 "${DATA_DIR}/mdb.unfinished" && mv "${MDB_DIR}/data.mdb" "${DATA_DIR}/mdb.unfinished/" &&
    sync "${DATA_DIR}/mdb.unfinished" "$MDB_DIR"; } || die "first synchronisation: cannot set the old database aside"
  fs_mark pending
}

# first_sync: returns only with a complete copy recorded as done; until then the node stays
# closed. Uses $fs_consumers (the olcSyncrepl lines of section 4) and $fs_sessionlog.
first_sync() {
  fs_tmp=$(mktemp -d /tmp/ldapium-tmp/first-sync.XXXXXX)
  (umask 077; printf '%s' "$LDAP_REPLICATION_PASSWORD" > "$fs_tmp/pw")
  # D534-11: is the replication account something else than the admin rootDN?
  fs_as_admin=0
  fs_rejected="" # peers that rejected the admin password
  if [ "$LDAP_REPLICATION_BIND_DN" != "$LDAP_ADMIN_DN" ] || [ "$LDAP_REPLICATION_PASSWORD" != "$LDAP_ADMIN_PASSWORD" ]; then
    fs_as_admin=1
    case ",$(printf '%s' "$LDAP_REPLICATION_PEERS" | tr -d ' ')" in
      *,ldap://*)
        log "WARNING: first synchronisation: the admin password is not sent to ldap:// peers here, so this copy is checked only for what ${LDAP_REPLICATION_BIND_DN} can read: entries it cannot read are missing here and can later be removed from the peers. That account must read every entry and attribute under ${LDAP_ROOT_DN} on every peer; use ldaps:// to have the copy checked in full." ;;
    esac
  fi
  # An empty database from the start, so offline tools work on a waiting node as they did.
  [ -e "${MDB_DIR}/data.mdb" ] || slapadd -n 1 -F "$CONFIG_DIR" -l /dev/null ||
    die "first synchronisation: cannot create the empty database"
  if flag_on "$LDAP_ACCESSLOG_ENABLED" && [ ! -e "${ACCESSLOG_DIR}/data.mdb" ]; then
    slapadd -b cn=accesslog -F "$CONFIG_DIR" -l /dev/null || die "first synchronisation: cannot create the accesslog database"
  fi
  trap 'fs_stop; waiting_stop; rm -f "$FS_COPYING" "$fs_tmp/admin-pw"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  log "first synchronisation: this node stays closed to clients and peers until it holds a complete copy (#534)"
  fs_mode=""
  fs_t0=$(date +%s)
  fs_next=0
  fs_logged=0
  fs_wlog=0
  fs_miss=0
  fs_src=""
  # A copy that neither grows nor completes for this long is lost (a consumer does not
  # reconnect, see fs_start). Doubled after each such restart, so a slow source cannot
  # keep it from ever finishing.
  fs_stall=60
  fs_size=""
  fs_grown=0
  fs_shown="" # D534-4: the reason last logged as WAITING, which a confirmation is for
  fs_flaps=0  # comparisons in a row that a changing peer made inconclusive
  fs_complete=0 # the whole copy has arrived; from then on it follows its provider
  fs_poll=0
  fs_lag=0
  fs_rid=""
  fs_recon=0  # reconnections of a copy that stays behind a peer
  fs_still=0  # of those, in a row without any progress towards that peer
  fs_window=2 # looks before the next reconnection; doubled each time
  fs_seen=""  # what the copy held, of what it lacks there, at the last reconnection
  fs_fresh=0  # copies thrown away because they did not advance or stayed short
  fs_differs=0 # looks in a row that found entries missing although the copy is current
  fs_after=0   # no fresh copy before this time
  fs_pause=0   # seconds it is pushed back, counted from the completion of the last one
  fs_moved=""
  fs_stuck=0
  fs_recopy=0 # recopies because a peer knows newer changes of this server
  fs_noread=0 # polls in a row that could not read the contextCSN of the complete copy
  # RULE OF THIS LOOP (#534): while the copy is complete and not proven, every path ends at
  # the one tail below, which logs a reason and takes a confirmation for it. A "continue"
  # that skips the tail must be bounded: it may repeat only a few times before the same
  # situation is a reason of its own. Before the copy is complete there is nothing to
  # confirm: those paths log why they wait or start again.
  while :; do
    fs_now=$(date +%s)
    # A clock that stepped back must not postpone anything by the length of the step.
    [ "$fs_next" -le $((fs_now + 5)) ] || fs_next=0
    [ "$fs_poll" -le $((fs_now + 3)) ] || fs_poll=0
    [ "$fs_grown" -le "$fs_now" ] || fs_grown=$fs_now
    [ "$fs_wlog" -le "$fs_now" ] || fs_wlog=0
    [ "$fs_after" -le $((fs_now + 3600)) ] || fs_after=0
    [ "$fs_logged" -le "$fs_now" ] || fs_logged=0
    if [ "$fs_now" -ge "$fs_next" ]; then
      fs_round
      fs_next=$(($(date +%s) + 5))
      if [ "$fs_mode" = sync ]; then
        if [ -f "$fs_tmp/peer.$fs_src_pos" ] && grep -q '^full ' "$fs_tmp/peer.$fs_src_pos"; then
          fs_miss=0
        else
          fs_miss=$((fs_miss + 1))
        fi
      elif [ -n "$fp_rid" ]; then
        [ "$(fs_state)" != unknown ] || fs_adopt
        waiting_stop
        fs_stop
        rm -rf "${MDB_DIR:?}"/*
        log "first synchronisation: copying from ${fp_url}; no usable answer from: ${fp_down:-none}"
        fs_start "$fp_rid"
        fs_mode=sync
        fs_rid=$fp_rid
        fs_complete=0
        fs_lag=0
        fs_poll=0
        fs_src=$fp_url
        fs_src_pos=$fp_pos
        fs_miss=0
        fs_size=""
        fs_grown=$(date +%s)
        fs_shown=""
      fi
    fi
    if [ -z "$fs_mode" ]; then
      waiting_stop
      fs_start ""
      fs_mode='wait'
    fi
    kill -0 "$FS_PID" 2>/dev/null || die "first synchronisation: slapd exited; the next start tries again"
    fs_csn=""
    fs_now=$(date +%s)
    if [ "$fs_mode" = sync ] && [ "$fs_now" -ge "$fs_poll" ]; then
      fs_poll=$((fs_now + 3))
      fs_csn=$(fs_copy_csn)
      if [ -n "$fs_csn" ]; then
        fs_noread=0
      elif [ "$fs_complete" = 1 ]; then
        fs_noread=$((fs_noread + 1))
      fi
      if [ -n "$fs_csn" ] && [ "$fs_complete" = 0 ]; then
        # Only a finished refresh stores a contextCSN. From here the consumer may resume.
        fs_complete=1
        fs_after=$(($(date +%s) + fs_pause))
        log "first synchronisation: the copy has arrived; following ${fs_src} until it is verified"
        fs_stop
        fs_start "$fs_rid" resume
        fs_poll=0
        sleep 1 &
        wait $!
        continue
      fi
    fi
    fs_lost=""
    if [ "$fs_mode" = sync ] && [ "$fs_complete" = 0 ]; then
      # Local state that only the consumer changes: no client operation writes here. The
      # size alone stands still while freed pages are reused; the time of the last write
      # does not.
      fs_now=$(date +%s)
      fs_new=$(stat -c '%Y %s' "${MDB_DIR}/data.mdb" 2>/dev/null || echo 0)
      if [ "$fs_new" != "$fs_size" ]; then
        fs_size=$fs_new
        fs_grown=$fs_now
      fi
      fs_full=""
      [ $((fs_now - fs_grown)) -lt 10 ] || fs_full=$(fs_limit)
      if [ -n "$fs_full" ]; then
        # Starting again would only fill it again: stay closed until the operator acts.
        if [ $((fs_now - fs_wlog)) -ge 60 ]; then
          fs_wlog=$fs_now
          # also names a provider or peer that is gone at the same time
          fs_verdict "the copy cannot continue: ${fs_full}" full
          log "WAITING: ${fs_reason}. This node stays closed."
        fi
        sleep 5 &
        wait $!
        continue
      fi
      if [ "$fs_miss" -ge 3 ]; then
        fs_lost="${fs_src} stopped answering"
      elif [ $((fs_now - fs_grown)) -ge "$fs_stall" ]; then
        fs_lost="nothing was written from ${fs_src} for ${fs_stall}s"
        fs_stall=$((fs_stall * 2))
      fi
    fi
    if [ -n "$fs_lost" ]; then
      fs_stop
      # Before anything is discarded, ask the stopped database: completion may only have
      # been unreadable through the running slapd.
      if [ -n "$(fs_local_csn)" ]; then
        log "first synchronisation: ${fs_lost}, but the copy is complete: keeping it"
        fs_complete=1
        fs_after=$(($(date +%s) + fs_pause))
        fs_start "$fs_rid" resume
        fs_poll=0
        sleep 1 &
        wait $!
        continue
      fi
      log "first synchronisation: ${fs_lost} before the copy was complete; starting again from empty"
      fs_mode=""
      sleep 2 &
      wait $!
      fs_next=0
      continue
    fi
    if [ -n "$fs_csn" ] || [ "$fs_noread" -ge 3 ]; then
      # D534-4: a peer that has not answered may alone hold changes made on THIS node;
      # once this node serves, they are not sent to it any more and get deleted.
      fs_round
      fs_mine=$(printf '%s\n' "$fs_csn" | fs_own)
      fs_wait=2
      fs_proven=0 # every look starts unproven (D534-10)
      fs_reason=""
      fs_key=""
      fs_moved=""
      fs_stuck=0
      if [ -z "$fs_csn" ]; then
        fs_verdict "the contextCSN of this complete copy cannot be read, so it cannot be compared" nocsn
      elif ! csn_ge "$fs_mine" "$fp_max"; then
        if [ -n "$fp_rid" ] && ! csn_ge "$fs_mine" "$fp_own" && [ "$fs_recopy" -lt 3 ]; then
          fs_recopy=$((fs_recopy + 1))
          log "first synchronisation: ${fp_url} knows newer changes made on this server than the copy; starting again from it"
          fs_stop
          fs_mode=""
          fs_next=0
          continue
        fi
        fs_verdict "a peer holds newer changes made on this server than this copy (an unfinished peer, or copying again did not bring them). Waiting for it; confirming loses those changes" newer
      elif ! fs_current; then
        # A copy is compared only while it is current: a lost connection or a renamed
        # parent otherwise shows up as a difference that no look can resolve.
        fs_lag=$((fs_lag + 1))
        [ -n "$fs_seen" ] || fs_seen=$(fs_missing_from "$fs_ahead_pos")
        if [ "$fs_lag" -ge "$fs_window" ]; then
          # Progress is what the copy holds of the serverIDs it lacks there: a consumer
          # that fails on one change stands still, a busy peer does not (D534-14).
          fs_have=$(fs_missing_from "$fs_ahead_pos")
          if [ "$fs_have" = "$fs_seen" ]; then fs_still=$((fs_still + 1)); else fs_still=0; fi
          fs_seen=$fs_have
          # Only while every peer answers: with one away, a discarded copy may have no
          # provider, and the reason below can be confirmed instead.
          if [ "$fs_still" -ge 3 ] && [ "$(date +%s)" -ge "$fs_after" ] && [ -z "$fp_down" ] && [ -n "$fp_rid" ]; then
            fs_discard "the copy does not advance towards ${fs_ahead}"
            continue
          fi
          if [ "$(fs_state_of "$fs_ahead_pos")" = full ]; then
            fs_rid=$(printf '%03d' "$fs_ahead_pos")
            fs_src=$fs_ahead
            fs_src_pos=$fs_ahead_pos
          fi
          log "first synchronisation: the copy stays behind ${fs_ahead}; reconnecting to ${fs_src}"
          fs_stop
          fs_start "$fs_rid" resume
          fs_lag=0
          fs_recon=$((fs_recon + 1))
          # longer each time: a long catch-up stores no contextCSN before it ends
          [ "$fs_window" -ge 8 ] || fs_window=$((fs_window * 2))
        fi
        # A copy that advances is never discarded, but under steady writes it may also
        # never catch up: after eight reconnections that can be confirmed as well.
        if [ "$fs_still" -lt 3 ] && [ "$fs_recon" -lt 8 ]; then
          fs_now=$(date +%s)
          if [ $((fs_now - fs_wlog)) -ge 60 ]; then
            fs_wlog=$fs_now
            log "WAITING: the copy is being brought up to date, it is behind ${fs_ahead}. This node stays closed."
          fi
          sleep 2 &
          wait $!
          continue
        fi
        fs_stuck=1
        fs_verdict "the copy stays behind ${fs_ahead} although it reconnected and was copied again ${fs_fresh} times (more will follow, with growing pauses), so it cannot be compared. Restart this node to copy again from empty, or check replication of that peer; confirming opens a copy that may lack its newest changes" behind
      else
        fs_lag=0
        fs_recon=0
        fs_still=0
        fs_seen=""
        fs_window=2
        fs_csn=$(fs_copy_csn) # the value after catching up, not the one from before
        fs_who=$(fs_silent) # by list position, as the confirmation key below
        fs_short_check "$fs_csn"
        # D534-10: the ONE place that proves the copy. In this look: it covers every peer's
        # newest change of this server (the condition above), every configured peer answered
        # before and after the comparisons, none changed, at least one holds a copy, each of
        # those was compared, and nothing was found.
        if [ -z "$fs_who" ] && [ "$fs_changed" = 0 ] && [ -z "$fs_gap" ] &&
          [ "$fs_compared" -gt 0 ] && [ "$fs_compared" -eq "$fs_copies" ] &&
          [ "$(fs_accounted)" -eq "$emitted_count" ]; then
          fs_proven=1
        fi
        # A completed comparison that found a gap counts even if a peer changed meanwhile;
        # that peer is then part of the reason, so an earlier confirmation does not cover it.
        case " ${fs_gap_key}" in
          *" differs:"*)
            fs_changed=0 ;;
        esac
        if [ "$fs_changed" = 1 ]; then
          fs_flaps=$((fs_flaps + 1))
          if [ "$fs_flaps" -lt 3 ]; then
            sleep 2 &
            wait $!
            continue
          fi
          fs_unstable
        else
          fs_flaps=0
        fi
        # Entries that stay missing although the copy claims them do not arrive any more.
        case " ${fs_gap_key}" in
          *" differs:"*) fs_differs=$((fs_differs + 1)) ;;
          *) fs_differs=0 ;;
        esac
        if [ "$fs_differs" -ge 3 ] && [ "$(date +%s)" -ge "$fs_after" ] && [ -z "$fp_down" ] && [ -n "$fp_rid" ]; then
          fs_discard "entries stay missing or older here than on a peer"
          continue
        fi
        if [ "$fs_proven" = 0 ]; then
          fs_tail=""
          if [ -n "$fs_gap" ]; then
            fs_tail=". Either side may be the wrong one. Restart this node first: it copies again from empty. If the difference stays, a peer is short or stale although contextCSN looks equal: compare the nodes and repair that one. The named peer may also still hold entries that were deleted elsewhere (issue #536): compare the DN lists and delete the returned entry on the node that holds it; this node then opens by itself (docs/troubleshooting.md, \"An unfinished first synchronisation\")"
            fs_wait=30
          fi
          if [ -z "$fs_gap" ] && [ -z "$fs_who" ] && [ "$fs_changed" = 0 ]; then
            # nothing found and yet not proven: said even if a peer also has a note
            fs_verdict "internal: the look did not finish" "internal $(fs_peerset | tr '\n' ' ')"
            fs_wait=30
          else
            fs_verdict "${fs_gap}${fs_tail}" "$fs_gap_key"
          fi
        fi
      fi
      # The one tail: proven, or a logged reason that can be confirmed.
      if [ "$fs_proven" = 1 ]; then
        fs_with_admin_pw fs_warn_passwords || true
        break
      fi
      if [ "$fs_key" != "$fs_shown" ]; then
        # A confirmation made before this reason was shown cannot be meant for it.
        if [ -e "$FS_CONFIRM" ] || [ -L "$FS_CONFIRM" ]; then
          if [ -n "$fs_shown" ]; then
            log "discarding ${FS_CONFIRM}: the reason changed since it was logged, so the confirmation does not cover the reason below. The peers are changing"
          else
            log "discarding ${FS_CONFIRM}: it was made before the reason below was logged"
          fi
        fi
        rm -rf "$FS_CONFIRM"
        fs_shown=$fs_key
        fs_wlog=0
      elif [ -n "$fs_shown" ] && [ -n "$fs_key" ] && take_confirmation "$FS_CONFIRM"; then
        # an empty key names no reason: nothing can be confirmed against it
        log "WARNING: ${FS_CONFIRM} was created: finishing although ${fs_reason}. What only other nodes hold may be lost."
        fs_with_admin_pw fs_warn_passwords || true
        break
      fi
      fs_reason="${fs_reason}. To open anyway, ONLY if that is safe, confirm once with: touch ${FS_CONFIRM}"
      fs_now=$(date +%s)
      if [ $((fs_now - fs_wlog)) -ge 60 ]; then
        fs_wlog=$fs_now
        log "WAITING: the first copy has arrived, but ${fs_reason}. This node stays closed."
      fi
      sleep "$fs_wait" &
      wait $!
      continue
    fi
    fs_now=$(date +%s)
    if [ $((fs_now - fs_logged)) -ge 60 ]; then
      fs_logged=$fs_now
      if [ "$fs_mode" = sync ] && [ "$fs_complete" = 0 ]; then
        log "first synchronisation: copying, $((fs_now - fs_t0))s so far"
      elif [ "$fs_mode" = sync ]; then
        : # the verdict above logs what it waits for
      else
        log "WAITING: no peer has a complete copy to take; this node stays closed (#534). No usable answer from: ${fp_down:-none}"
      fi
    fi
    sleep 1 &
    wait $!
  done
  fs_stop
  [ "$FS_RC" -eq 0 ] || die "first synchronisation: slapd did not stop cleanly (rc ${FS_RC}); the next start begins again"
  [ -n "$(fs_local_csn)" ] || die "first synchronisation: contextCSN not stored; the next start begins again"
  # The flush can take long on a slow disk: keep answering the health probes meanwhile,
  # from an empty directory, so that a liveness probe does not restart the container.
  fs_start ""
  # The copy ran without fsync: flush it, and fail on an I/O error, BEFORE it counts.
  sync "${MDB_DIR}/data.mdb" "$MDB_DIR" "$DATA_DIR" ||
    die "first synchronisation: cannot write the copy to disk; the next start begins again"
  fs_mark 'done'
  fs_stop
  rm -f "$FS_COPYING"
  rm -rf "$fs_tmp"
  trap - EXIT HUP INT TERM
  log "first synchronisation complete after $(($(date +%s) - fs_t0))s"
}

# ---------------------------------------------------------------------------
# 3. First-launch bootstrap + seed application. TLS settings are only baked
#    in at bootstrap time (they live in cn=config); changing TLS on an
#    already-bootstrapped volume requires editing cn=config manually
#    (documented in README).
#
#    Seed LDIFs are applied here too (first launch only), via a temporary
#    background slapd that is stopped again before the final `exec slapd`
#    below — so slapd still ends up PID 1 for the life of the container.
# ---------------------------------------------------------------------------
if [ ! -f "$MARKER" ]; then
  log "no bootstrap marker at ${MARKER} — bootstrapping a new directory"

  # What a bootstrap creates carries its token: .bootstrapping in cn=config and in each
  # database directory it made itself. Only those are ever removed, so a database that was
  # on the volume before (or was put there since) is never deleted.
  BOOTSTRAPPING="${CONFIG_DIR}/.bootstrapping"
  discard_bootstrap() { # <token>
    for db_dir in "$MDB_DIR" "$ACCESSLOG_DIR"; do
      if [ -n "$1" ] && [ "$(cat "${db_dir}/.bootstrapping" 2>/dev/null)" = "$1" ]; then
        rm -rf "$db_dir"
      fi
    done
    find "$CONFIG_DIR" -mindepth 1 -maxdepth 1 ! -name .bootstrapping -exec rm -rf {} + 2>/dev/null || true
    rm -f "$BOOTSTRAPPING"
  }
  # A killed process (SIGKILL: no rollback ran) leaves the token behind: clean up and retry.
  if [ -f "$BOOTSTRAPPING" ]; then
    log "an earlier bootstrap was interrupted — removing only what it created and starting again"
    discard_bootstrap "$(cat "$BOOTSTRAPPING")"
  fi

  if [ -n "$(ls -A "$CONFIG_DIR" 2>/dev/null)" ]; then
    die "${CONFIG_DIR} is non-empty but unmarked — refusing to bootstrap over unknown state"
  fi

  # A database without its configuration (the config volume was lost). A node that would
  # create a directory must not guess: loading over it fails, and it may be the last copy.
  # serverID 2 and up, and every dedicated node, never load entries and take it over.
  if [ -e "${MDB_DIR}/data.mdb" ]; then
    if ! flag_on "$LDAP_REPLICATION_ENABLED" ||
      { [ "$LDAP_REPLICATION_IDENTITY" != "dedicated" ] && [ "$LDAP_SERVER_ID" -eq 1 ]; }; then
      die "${MDB_DIR} already holds a database but ${CONFIG_DIR} is empty (configuration volume lost or replaced); refusing to start, nothing was changed. KEEP the data volume: it may be the only copy. Restore cn=config into the configuration volume, or, ONLY after confirming that another node holds the directory, delete both volumes of this node (docs/troubleshooting.md, \"A database without its configuration\")"
    fi
  fi

  # A directory with files but no database is neither used nor removed (our own token aside).
  refuse_foreign_files() { # <dir>
    [ ! -e "$1/data.mdb" ] && [ -d "$1" ] || return 0
    ff_names=$(ls -A "$1") || die "cannot read $1 — refusing to use it, nothing was changed"
    ff_names=$(printf '%s\n' "$ff_names" | grep -vx '\.bootstrapping' | tr '\n' ' ')
    [ -z "${ff_names% }" ] ||
      die "$1 holds files but no database (data.mdb): ${ff_names% }— refusing to use it, nothing was changed. Move them out of the volume (keep them if they are a copy of a database)"
  }
  refuse_foreign_files "$MDB_DIR"
  if flag_on "$LDAP_ACCESSLOG_ENABLED"; then refuse_foreign_files "$ACCESSLOG_DIR"; fi

  # A bootstrap that dies halfway leaves CONFIG_DIR non-empty and unmarked, so
  # the guard above then refuses on every restart: the volume is wedged, and the
  # error that actually caused it scrolls out of the container log long before
  # anyone looks — all that is left is the refusal. Roll the partial state back
  # instead, so the next boot retries a real bootstrap and reports the real
  # failure. It removes only what this process created (see discard_bootstrap).
  bootstrap_token=""
  rollback_bootstrap() {
    # Seeding (below) runs a temporary slapd against CONFIG_DIR/MDB_DIR
    # while this trap is armed, so it must be stopped before those files
    # are touched — otherwise rollback races a still-running slapd holding
    # them open. Unconditional and harmless when no temp slapd was started
    # (stop_temp_slapd no-ops on an empty TEMP_SLAPD_PID).
    stop_temp_slapd
    if [ -f "$MARKER" ]; then
      return 0
    fi
    log "bootstrap did not complete — discarding what this start created so the next boot can retry"
    discard_bootstrap "$bootstrap_token"
  }
  # dash does not run an EXIT trap when the shell is killed by a signal, so the
  # password temp dirs below (work, seed_work) would survive a TERM/INT/HUP.
  # Turning the signal into an `exit` makes the EXIT trap run on that path too.
  # These stay armed (the EXIT handler is only swapped, never these) until the
  # bootstrap ends with `trap - EXIT HUP INT TERM`.
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # `slappasswd` is a standalone binary, not slapd — it never reads
  # cn=config, so it has no idea {ARGON2} exists unless told. Always pass
  # module-load, even when LDAP_PASSWORD_HASH is something else like
  # {SSHA}: the module simply goes unused in that case, so branching on
  # the scheme here would only add a code path for no behavioral gain.
  # Verified working: `slappasswd -o module-path=/usr/lib/openldap -o
  # module-load=argon2 -h "{ARGON2}" -s ...` produces
  # {ARGON2}$argon2id$v=19$m=7168,t=5,p=1$...
  #
  # #220: -T reads the password from a file, never argv, so it is not visible in
  # /proc/*/cmdline. The file lives in the 0700 work dir (removed by the trap
  # on every exit path) and is written with printf (a builtin in dash, so the
  # password is on no process's command line while writing it either).
  work=$(mktemp -d)
  # Nothing on the volumes is touched until the peers have been asked (#528), so the
  # rollback that deletes partial state is armed only after that: a stop while waiting
  # must not delete anything.
  trap 'waiting_stop; rm -rf "$work"' EXIT
  admin_pw_file="${work}/admin-pw"
  (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$admin_pw_file") || die "cannot write the temporary admin password file"
  ADMIN_PW_HASH=$(slappasswd -o module-path=/usr/lib/openldap -o module-load=argon2 -h "$LDAP_PASSWORD_HASH" -T "$admin_pw_file")
  rm -f "$admin_pw_file"

  cn_config="${work}/01-cn-config.ldif"
  cp "${BOOTSTRAP_DIR}/01-cn-config.ldif" "$cn_config"

  # NOTE ON THE `^...$` ANCHORS BELOW — they are load-bearing, not tidiness.
  # Both marker strings also appear inside 01-cn-config.ldif's own header
  # comment block (the "Tokens replaced by entrypoint.sh" list). An unanchored
  # /#__MARKER__/ therefore matches that documentation line too, and `r`
  # injects the replacement into the header — immediately before `dn:
  # cn=config`, with no blank line between them. LDIF separates entries by
  # blank lines, not by comments, so the injected entry merges into the first
  # real one and slapadd dies with:
  #   str2entry: entry -1 has multiple DNs "olcOverlay=unique,..." and
  #   "cn=config"
  # Observed for real on the unique overlay. The TLS marker had the same latent
  # bug the whole time and only escaped notice because the TLS path has never
  # been exercised end-to-end. Anchoring to a full line fixes both.
  if [ "$LDAP_TLS_ENABLED" = "true" ] || [ "$LDAP_TLS_ENABLED" = "1" ]; then
    tls_attrs="${work}/tls-attrs.txt"
    {
      printf 'olcTLSCertificateFile: %s\n' "$LDAP_TLS_CERT_FILE"
      printf 'olcTLSCertificateKeyFile: %s\n' "$LDAP_TLS_KEY_FILE"
      [ -n "${LDAP_TLS_CA_FILE:-}" ] && printf 'olcTLSCACertificateFile: %s\n' "$LDAP_TLS_CA_FILE"
      if [ "$LDAP_TLS_MUTUAL_AUTH" = "true" ] || [ "$LDAP_TLS_MUTUAL_AUTH" = "1" ]; then
        # `try`, never `demand`: request and verify an offered client cert,
        # while allowing certificate-less TLS clients to continue to SIMPLE
        # bind exactly as they did before mTLS was enabled.
        printf 'olcTLSVerifyClient: try\n'
        printf 'olcAuthzRegexp: {0}%s %s\n' "$LDAP_TLS_AUTHZ_REGEXP" "$LDAP_TLS_AUTHZ_DN"
      fi
      # 3.3 is OpenLDAP's own major.minor encoding for TLS 1.2 (3.1/3.2/3.4
      # are 1.0/1.1/1.3) — not a version of this image or of OpenLDAP
      # itself. Fixed, not an env var: this is a floor nobody deploying in
      # 2026 wants lower, and the library default it replaces is whatever
      # the linked OpenSSL build happens to ship rather than a policy this
      # project actually chose and can point to in cn=config.
      printf 'olcTLSProtocolMin: 3.3\n'
      # Cipher suite baseline for TLS <=1.2 connections, split out from the
      # protocol floor above (see docs/client-compatibility.md) because it
      # needed its own OpenSSL cipher-list-syntax + client-compatibility
      # review. This is the Mozilla "Intermediate" profile's TLS 1.2 list
      # (ssl-config.mozilla.org, verified current as of this project's own
      # 2026 policy review) — AEAD ciphers with ECDHE forward secrecy only,
      # no CBC/SHA-1, no static RSA key exchange, no 3DES/RC4/export/NULL.
      # Fixed, not an env var, same rationale as the protocol floor: this is
      # this project's chosen policy, not whatever OpenSSL's own default
      # cipher list happens to allow.
      #
      # This directive maps to OpenSSL's SSL_CTX_set_cipher_list(), which
      # only governs TLS 1.2 and below — it has no effect on TLS 1.3, whose
      # fixed AEAD ciphersuite list (TLS_AES_128_GCM_SHA256 and friends) is
      # negotiated separately and is not something OpenLDAP exposes a
      # directive for. A TLS 1.3 client is unaffected either way.
      printf 'olcTLSCipherSuite: ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305\n'
    } > "$tls_attrs"
    sed -i "/^#__TLS_ATTRS__$/{r ${tls_attrs}
d}" "$cn_config"
  else
    sed -i '/^#__TLS_ATTRS__$/d' "$cn_config"
  fi

  # anonymous-read ACL: whole-block conditional, same r/d technique as
  # #__TLS_ATTRS__ above but replacing the marker with one or more whole
  # olcAccess values rather than attribute lines within an existing entry.
  # Default (empty LDAP_ANONYMOUS_READ_BASE) renders the same two rules this
  # image has always shipped — anonymous read of entry/uid/objectClass
  # DIT-wide — so an unset env var is a strict no-op.
  #
  # When LDAP_ANONYMOUS_READ_BASE is set, anonymous read of entry/uid/
  # objectClass is scoped to that subtree only (rule {1}), but anonymous
  # still needs `search` (not `read`) on `entry` everywhere else (rule {2})
  # so slapd can still walk through the root and intermediate OUs to reach
  # the base — `search` lets slapd use an entry as a stepping stone without
  # ever disclosing or returning it. `uid`/`objectClass` get no anonymous
  # access at all outside the base (rule {3}, `by users` only), so a filter
  # like `(objectClass=*)` evaluates undefined against those entries for an
  # anonymous bind and never matches them. Order matters — rule {1} must
  # come before rule {2} or anonymous would match {2} first on `entry` with
  # only `search`, never reaching the `read` grant under the base.
  #
  # Both branches put a pwdPolicySubentry rule right before the catch-all
  # `to *` (#399, F-9): without it `by self write` let any user point its own
  # entry at any pwdPolicy subentry, i.e. pick a policy with no lockout, no
  # quality check or no history. Self keeps read (it can see which policy
  # applies); `by * break` hands every other identity to the catch-all, so
  # their access is exactly what it was. The rootdn bypasses ACLs and the
  # ppolicy overlay never writes this attribute, so neither depends on it.
  #
  # D400-1 (#400): the same rule also covers the ppolicy state attributes
  # pwdReset, pwdStartTime, pwdEndTime and pwdAccountLockedTime, which `by self
  # write` let a user replace/delete (clear its own forced reset, extend its own
  # validity window) or add (lock itself). Extending this attrs= list, instead
  # of a new rule, keeps the rule count and every {n} position. The overlay's
  # own lock/unlock/reset writes are internal and not ACL-checked, and the
  # rootdn bypasses ACLs, so lockout, reset and replication are unaffected.
  # Cost: a user can no longer manage these on itself. Escape hatch: none; an
  # operator who wants self-managed validity windows must use an admin
  # identity. pwdChangedTime/pwdFailureTime/pwdGraceUseTime/pwdLastSuccess/
  # pwdHistory are NO-USER-MODIFICATION (19) already and stay out of the list.
  # D-SEC3: the POSIX identity uidNumber, gidNumber, homeDirectory and
  # loginShell join the same list: SSSD/NSS clients take them as the user's OS
  # identity, so `by self write` let a user become another uid, join a
  # privileged primary gid or restore a disabled shell. memberOf needs no entry
  # (NO-USER-MODIFICATION). Cost: no self-service chsh. Escape hatch: an admin
  # sets them, or an operator edits the rule.
  # The shadowAccount ageing and expiry attributes are the same class as
  # pwdEndTime (#400): shadow-aware clients enforce them, so self must not
  # extend its own account or password lifetime. shadowLastChange stays in the
  # userPassword rule: nothing on the server maintains it, so a client that
  # enforces ageing has to write it as the user after a password change. Cost:
  # a user can still postpone its own ageing by rewriting that one value.
  # authzTo/authzFrom (alias saslAuthzTo/saslAuthzFrom) are proxy authorization
  # rules, the admin's to set. Any stored value also makes a `dedicated` node
  # refuse to start (D61/D64 below), so self must not be able to write one.
  # Bootstrap only, like the rest of this block: an existing volume keeps its
  # stored olcAccess (image/README.md, "Access control").
  self_read_attrs=pwdPolicySubentry,pwdReset,pwdStartTime,pwdEndTime,pwdAccountLockedTime,uidNumber,gidNumber,homeDirectory,loginShell,shadowMin,shadowMax,shadowWarning,shadowInactive,shadowExpire,shadowFlag,authzTo,authzFrom
  anon_read_access="${work}/anon-read-access.ldif"
  if [ -n "$LDAP_ANONYMOUS_READ_BASE" ]; then
    {
      printf 'olcAccess: {1}to dn.subtree="%s" attrs=entry,uid,objectClass\n' "$LDAP_ANONYMOUS_READ_BASE"
      printf '  by anonymous read\n'
      printf '  by users read\n'
      printf 'olcAccess: {2}to attrs=entry\n'
      printf '  by anonymous search\n'
      printf '  by users read\n'
      printf 'olcAccess: {3}to attrs=uid,objectClass\n'
      printf '  by users read\n'
      printf 'olcAccess: {4}to attrs=%s\n' "$self_read_attrs"
      printf '  by self read\n'
      printf '  by * break\n'
      printf 'olcAccess: {5}to *\n'
      printf '  by self write\n'
      printf '  by users read\n'
      printf '  by anonymous none\n'
    } > "$anon_read_access"
    log "narrowing anonymous read to ${LDAP_ANONYMOUS_READ_BASE}"
  else
    {
      printf 'olcAccess: {1}to attrs=entry,uid,objectClass\n'
      printf '  by anonymous read\n'
      printf '  by users read\n'
      printf 'olcAccess: {2}to attrs=%s\n' "$self_read_attrs"
      printf '  by self read\n'
      printf '  by * break\n'
      printf 'olcAccess: {3}to *\n'
      printf '  by self write\n'
      printf '  by users read\n'
      printf '  by anonymous none\n'
    } > "$anon_read_access"
  fi
  sed -i "/^#__ANON_READ_ACCESS__$/{r ${anon_read_access}
d}" "$cn_config"

  # unique overlay: whole-entry conditional, same r/d technique as
  # #__TLS_ATTRS__ above but replacing the marker with an entire olcOverlay
  # entry (or nothing) rather than a handful of attribute lines within an
  # existing entry — see the comment on #__UNIQUE_OVERLAY__ in
  # 01-cn-config.ldif for why an empty attribute list must delete the
  # entry outright instead of emitting one with zero olcUniqueURI values.
  unique_overlay="${work}/unique-overlay.ldif"
  unique_uri_count=0
  {
    printf 'dn: olcOverlay=unique,olcDatabase={1}mdb,cn=config\n'
    printf 'objectClass: olcOverlayConfig\n'
    printf 'objectClass: olcUniqueConfig\n'
    printf 'olcOverlay: unique\n'
    OLDIFS=$IFS
    IFS=','
    for uniq_attr in $LDAP_UNIQUE_ATTRIBUTES; do
      uniq_attr=$(printf '%s' "$uniq_attr" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
      [ -n "$uniq_attr" ] || continue
      unique_uri_count=$((unique_uri_count + 1))
      # One URI per attribute, not one URI listing several: olcUniqueURI is
      # multi-valued and each value is its OWN uniqueness domain, so combining
      # attributes in a single URI would mean "the combination is unique"
      # instead of "each one is unique on its own" — a materially different
      # (and weaker) guarantee. Filter scoped to inetOrgPerson: the admin
      # entry is organizationalRole and has no uid, and an unscoped filter
      # would pull the admin/base entries into the check for no benefit.
      printf 'olcUniqueURI: ldap:///?%s?sub?(objectClass=inetOrgPerson)\n' "$uniq_attr"
    done
    IFS=$OLDIFS
  } > "$unique_overlay"

  if [ "$unique_uri_count" -gt 0 ]; then
    log "enabling unique overlay for: ${LDAP_UNIQUE_ATTRIBUTES}"
    sed -i "/^#__UNIQUE_OVERLAY__$/{r ${unique_overlay}
d}" "$cn_config"
  else
    log "LDAP_UNIQUE_ATTRIBUTES is empty — unique overlay not created"
    sed -i '/^#__UNIQUE_OVERLAY__$/d' "$cn_config"
  fi

  # auditlog overlay: writes an LDIF record for every write, naming the bound
  # identity, the source address and the connection. Same r/d technique again.
  #
  # olcAuditlogFile is /dev/stdout deliberately. The overlay can only write to
  # a file, and every on-disk destination here is wrong: the data PVC is
  # ReadWriteOnce so nothing else can read the file while slapd holds it, an
  # emptyDir dies with the pod, and either way the log grows until it fills the
  # volume and takes the directory down with it. Sending it to stdout hands
  # retention, rotation and shipping to whatever already collects container
  # logs — which is where those problems are actually solved.
  if [ "$LDAP_AUDIT_ENABLED" = "true" ] || [ "$LDAP_AUDIT_ENABLED" = "1" ]; then
    auditlog_overlay="${work}/auditlog-overlay.ldif"
    {
      printf 'dn: olcOverlay=auditlog,olcDatabase={1}mdb,cn=config\n'
      printf 'objectClass: olcOverlayConfig\n'
      printf 'objectClass: olcAuditlogConfig\n'
      printf 'olcOverlay: auditlog\n'
      printf 'olcAuditlogFile: %s\n' "$LDAP_AUDIT_FILE"
    } > "$auditlog_overlay"
    log "enabling auditlog overlay (destination: ${LDAP_AUDIT_FILE})"
    sed -i "/^#__AUDITLOG_OVERLAY__$/{r ${auditlog_overlay}
d}" "$cn_config"
  else
    sed -i '/^#__AUDITLOG_OVERLAY__$/d' "$cn_config"
  fi

  # accesslog overlay: a second mdb database, its own suffix and files, plus
  # the overlay entry on the main database that writes into it. auditlog
  # above is write-only by design; olcAccessLogOps: reads is what makes this
  # the counterpart that covers what auditlog cannot see, rather than a
  # second copy of what it already does. Same r/d technique, two markers
  # rendered (or both deleted) together since one is meaningless without the
  # other.
  #
  # olcRootDN/olcRootPW here follow the same pattern the monitor database
  # above already uses: its own bind identity, reusing the directory admin's
  # password hash rather than minting a second secret to manage. slapd
  # requires olcRootDN to sit under the database's own olcSuffix before it
  # will accept an olcRootPW at all — cn=admin,cn=accesslog under
  # cn=accesslog satisfies that the same way cn=monitoring,cn=Monitor does
  # for cn=Monitor.
  if [ "$LDAP_ACCESSLOG_ENABLED" = "true" ] || [ "$LDAP_ACCESSLOG_ENABLED" = "1" ]; then
    accesslog_db="${work}/accesslog-db.ldif"
    {
      printf 'dn: olcDatabase={2}mdb,cn=config\n'
      printf 'objectClass: olcDatabaseConfig\n'
      printf 'objectClass: olcMdbConfig\n'
      printf 'olcDatabase: mdb\n'
      printf 'olcSuffix: cn=accesslog\n'
      printf 'olcRootDN: cn=admin,cn=accesslog\n'
      printf 'olcRootPW: %s\n' "$ADMIN_PW_HASH"
      printf 'olcDbDirectory: %s\n' "$ACCESSLOG_DIR"
      # Indices slapo-accesslog(5) itself recommends: reqStart/reqEnd bound
      # the purge task's own age-based sweep, the rest are what a consumer
      # actually filters an export on.
      printf 'olcDbIndex: default eq\n'
      printf 'olcDbIndex: entryCSN,objectClass,reqEnd,reqResult,reqStart eq\n'
      # A database with no olcAccess of its own falls through to slapd's
      # global default, "to * by * read" — anonymous included. The monitor
      # database above already knows this and locks itself down the same
      # way; this one needs the identical treatment; every search's actor,
      # target and filter is exactly what an audit trail should not hand to
      # anyone who can reach the LDAP port.
      printf 'olcAccess: {0}to * by dn.exact="cn=admin,cn=accesslog" read by * none\n'
      # Attach sssvlv overlay to cn=accesslog so server-side sorting (RFC 2891)
      # and bounded pagination are supported without loading the whole log.
      printf '\ndn: olcOverlay=sssvlv,olcDatabase={2}mdb,cn=config\n'
      printf 'objectClass: olcOverlayConfig\n'
      printf 'objectClass: olcSssVlvConfig\n'
      printf 'olcOverlay: sssvlv\n'
    } > "$accesslog_db"
    sed -i "/^#__ACCESSLOG_DB__$/{r ${accesslog_db}
d}" "$cn_config"

    accesslog_overlay="${work}/accesslog-overlay.ldif"
    {
      # Attached to olcDatabase={-1}frontend,cn=config as a global overlay so
      # that internal searches initiated by other database overlays (like
      # slapo-unique on {1}mdb) do not trigger accesslog and collide on reqStart
      # RDN (MDB_KEYEXIST) during writes.
      printf 'dn: olcOverlay=accesslog,olcDatabase={-1}frontend,cn=config\n'
      printf 'objectClass: olcOverlayConfig\n'
      printf 'objectClass: olcAccessLogConfig\n'
      printf 'olcOverlay: accesslog\n'
      printf 'olcAccessLogDB: cn=accesslog\n'
      # olcAccessLogOps defaults to "reads bind" (preserving the baseline
      # accesslog contract without duplicating auditlog writes). When
      # configured with "writes reads bind" (e.g. for the UI console operator
      # action history), writes (add, modify, delete, modrdn) are also captured.
      printf 'olcAccessLogOps: %s\n' "$LDAP_ACCESSLOG_OPS"
      # FALSE (log every request, not only successful ones): with TRUE, a
      # rejected search or a failed bind — the two events most worth
      # auditing — would never reach cn=accesslog at all. reqResult is
      # already indexed above for exactly this: distinguishing success
      # from failure downstream, not filtering failures out upstream.
      printf 'olcAccessLogSuccess: FALSE\n'
      # <age>+<hh>:<mm>:<ss> <cycle>+<hh>:<mm>:<ss> — confirmed against
      # slapo-accesslog's own log_age_parse(), not guessed: a bare "N" before
      # the '+' is N days. Cycle is fixed at one hour; only the age is
      # operator-configurable, because how often the sweep runs is an
      # implementation detail and how long records survive is the actual
      # retention decision.
      printf 'olcAccessLogPurge: %s+00:00:00 0+01:00:00\n' "$LDAP_ACCESSLOG_PURGE_DAYS"
    } > "$accesslog_overlay"
    log "enabling accesslog overlay (${LDAP_ACCESSLOG_OPS}, purge after ${LDAP_ACCESSLOG_PURGE_DAYS}d)"
    sed -i "/^#__ACCESSLOG_OVERLAY__$/{r ${accesslog_overlay}
d}" "$cn_config"
  else
    sed -i -e '/^#__ACCESSLOG_DB__$/d' -e '/^#__ACCESSLOG_OVERLAY__$/d' "$cn_config"
  fi

  # olcPPolicyDefault: single-line conditional, same anchored r/d technique
  # as the blocks above. Must track LDAP_PASSWORD_POLICY_ENABLED exactly —
  # the DN it points to (rendered from the raw LDAP_ROOT_DN shell var, same
  # as the unique overlay's filters above, ahead of the generic token sed
  # below) only exists if 03-base-structure.ldif's own password-policy
  # block is ALSO enabled; see the matching #__PASSWORD_POLICY__ handling
  # further down for the entry itself.
  if [ "$LDAP_PASSWORD_POLICY_ENABLED" = "true" ] || [ "$LDAP_PASSWORD_POLICY_ENABLED" = "1" ]; then
    ppolicy_default="${work}/ppolicy-default.ldif"
    printf 'olcPPolicyDefault: cn=default,ou=policies,%s\n' "$LDAP_ROOT_DN" > "$ppolicy_default"
    log "enabling password policy (cn=default,ou=policies,${LDAP_ROOT_DN})"
    sed -i "/^#__PPOLICY_DEFAULT__$/{r ${ppolicy_default}
d}" "$cn_config"
  else
    log "LDAP_PASSWORD_POLICY_ENABLED is false — no olcPPolicyDefault, ppolicy overlay only hashes"
    sed -i '/^#__PPOLICY_DEFAULT__$/d' "$cn_config"
  fi

  sed -i \
    -e "s|__LDAP_ROOT_DN__|${LDAP_ROOT_DN}|g" \
    -e "s|__LDAP_ADMIN_DN__|${LDAP_ADMIN_DN}|g" \
    -e "s|__LDAP_ADMIN_PW_HASH__|${ADMIN_PW_HASH}|g" \
    -e "s|__LDAP_DATA_DIR__|${MDB_DIR}|g" \
    -e "s|__LDAP_DB_MAX_SIZE__|${LDAP_DB_MAX_SIZE}|g" \
    -e "s|__LDAP_RUN_DIR__|${RUN_DIR}|g" \
    -e "s|__LDAP_PASSWORD_HASH__|${LDAP_PASSWORD_HASH}|g" \
    -e "s|__LDAP_SIZE_LIMIT__|${LDAP_SIZE_LIMIT}|g" \
    -e "s|__LDAP_TIME_LIMIT__|${LDAP_TIME_LIMIT}|g" \
    "$cn_config"

  cn_config_admin="${work}/02-cn-config-admin.ldif"
  sed -e "s|__LDAP_ADMIN_PW_HASH__|${ADMIN_PW_HASH}|g" \
    "${BOOTSTRAP_DIR}/02-cn-config-admin.ldif" > "$cn_config_admin"

  base_structure="${work}/03-base-structure.ldif"
  cp "${BOOTSTRAP_DIR}/03-base-structure.ldif" "$base_structure"

  # Password policy entries: whole-entry-pair conditional, same anchored
  # r/d technique as #__UNIQUE_OVERLAY__ above. pwdPolicy is AUXILIARY
  # (per slapo-ppolicy(5) / the ppolicy internal schema), so it rides on a
  # structural class — `device` (from core.schema, already loaded) is used
  # rather than invented, since it needs nothing but the `cn` this entry
  # already has. objectClass/attribute names below are not guessed: see
  #   docker run --rm --entrypoint sh <image> -c \
  #     "grep -aoE 'pwdPolicy|pwdSafeModify|pwdCheckQuality|pwdAttribute|
  #      pwdMinLength|pwdInHistory|pwdLockout|pwdMaxFailure|
  #      pwdLockoutDuration|pwdMaxAge' /usr/lib/openldap/ppolicy.so | sort -u"
  # which confirms every one of them exists verbatim in this build.
  if [ "$LDAP_PASSWORD_POLICY_ENABLED" = "true" ] || [ "$LDAP_PASSWORD_POLICY_ENABLED" = "1" ]; then
    policy_entries="${work}/password-policy.ldif"
    {
      printf 'dn: ou=policies,%s\n' "$LDAP_ROOT_DN"
      printf 'objectClass: organizationalUnit\n'
      printf 'ou: policies\n'
      printf '\n'
      printf 'dn: cn=default,ou=policies,%s\n' "$LDAP_ROOT_DN"
      printf 'objectClass: top\n'
      printf 'objectClass: device\n'
      printf 'objectClass: pwdPolicy\n'
      printf 'cn: default\n'
      printf 'pwdAttribute: userPassword\n'
      # pwdCheckQuality must be >=1 for pwdMinLength to be enforced at all —
      # 1 (not 2) so a missing/unreachable password-quality module never
      # blocks writes outright; length is still checked either way.
      printf 'pwdCheckQuality: 1\n'
      printf 'pwdMinLength: %s\n' "$LDAP_PASSWORD_MIN_LENGTH"
      printf 'pwdInHistory: 5\n'
      printf 'pwdLockout: TRUE\n'
      printf 'pwdMaxFailure: %s\n' "$LDAP_PASSWORD_MAX_FAILURE"
      printf 'pwdLockoutDuration: %s\n' "$LDAP_PASSWORD_LOCKOUT_DURATION"
      printf 'pwdFailureCountInterval: %s\n' "$LDAP_PASSWORD_FAILURE_INTERVAL"
      # 0 = no forced expiry. Forced periodic rotation is the thing NIST
      # 800-63B specifically recommends AGAINST — it measurably pushes
      # users toward weaker, more predictable passwords (password1,
      # password2, ...) instead of stronger ones. pwdMaxFailure/lockout
      # above is the actual defense against credential stuffing/guessing;
      # rotation-on-a-timer is not.
      printf 'pwdMaxAge: 0\n'
      # Requires the CURRENT password to be supplied for a self-service
      # change. Without this, ldappasswd/any modify to userPassword
      # succeeds with no proof of the old value — see README, "Password
      # policy", for the exact 53/"unwilling to verify old password" vs.
      # silent-success behavior this fixes.
      printf 'pwdSafeModify: TRUE\n'
    } > "$policy_entries"
    log "creating password policy (cn=default,ou=policies,${LDAP_ROOT_DN})"
    sed -i "/^#__PASSWORD_POLICY__$/{r ${policy_entries}
d}" "$base_structure"
  else
    log "LDAP_PASSWORD_POLICY_ENABLED is false — no policy entries created"
    sed -i '/^#__PASSWORD_POLICY__$/d' "$base_structure"
  fi

  sed -i \
    -e "s|__LDAP_ROOT_DN__|${LDAP_ROOT_DN}|g" \
    -e "s|__LDAP_ROOT_DC__|${LDAP_ROOT_DC}|g" \
    -e "s|__LDAP_ORG_NAME__|${LDAP_ORG_NAME}|g" \
    -e "s|__LDAP_ADMIN_DN__|${LDAP_ADMIN_DN}|g" \
    -e "s|__LDAP_ADMIN_RDN_VALUE__|${LDAP_ADMIN_RDN_VALUE}|g" \
    -e "s|__LDAP_ADMIN_PW_HASH__|${ADMIN_PW_HASH}|g" \
    "$base_structure"

  # D5: exactly one node may mint the base DIT, or each would create its own
  # entryUUID for the same DN and replication would conflict forever.
  #
  #   a) Only serverID 1 is ever allowed to create it. A peer probe alone is
  #      NOT sufficient: when a whole cluster is created at once, every node
  #      probes while every other node is still bootstrapping, every probe
  #      comes back empty, and every node creates its own base entry. This
  #      was observed — a 3-node cold start left node 1 on one entryUUID and
  #      nodes 2/3 on another.
  #   b) Even serverID 1 creates it only when every peer is proven empty (#528).
  #      Losing node 1's volume while the others are unreachable looks like a
  #      new cluster; a new tree there has newer CSNs and replication then
  #      deletes the good entries everywhere.
  #
  # Nodes other than serverID 1 simply start with an empty database and let
  # syncrepl's initial refresh populate it — the normal consumer path.
  LOAD_BASE_DIT=1
  if [ "$LDAP_REPLICATION_ENABLED" = "true" ] || [ "$LDAP_REPLICATION_ENABLED" = "1" ]; then
    if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
      # D54: every node of a dedicated cluster is consumer-only, serverID 1
      # included. No base DIT, no peer probe, no waiting: a node whose peers are
      # down or whose credentials are wrong stays empty (rc 49 / retry) instead of
      # minting a second tree (E8).
      log "replication identity dedicated — not creating the base DIT on any node (serverID ${LDAP_SERVER_ID}); syncrepl will populate it (D54)"
      LOAD_BASE_DIT=0
    elif [ "$LDAP_SERVER_ID" -ne 1 ]; then
      log "replication enabled and serverID is ${LDAP_SERVER_ID} (not 1) — not creating the base DIT; syncrepl will populate it (D5a)"
      LOAD_BASE_DIT=0
    else
      log "replication enabled and serverID is 1 — asking every peer before creating a directory (D528)"
      decide_new_directory
    fi
  fi

  trap 'rm -rf "$work"; rollback_bootstrap' EXIT
  # The mdb files live in a subdirectory that THIS process creates, never
  # directly on the volume's mount point. That is what makes `chmod 700`
  # reliable: a mount point belongs to root (with the pod's fsGroup as its
  # group), so a non-root uid cannot chmod it — and it may well arrive
  # world-writable, which no amount of fsGroup will fix. Observed on k3s with
  # the local-path provisioner: the mount point is mode 2777, because
  # local-path creates its host directory 0777 and the kubelet's fsGroup
  # handling only ADDS group bits and setgid, it never clears "other".
  # Chmod-ing the mount point therefore either fails (EPERM, crash-loop) or
  # is not ours to fix. A subdirectory we create ourselves is owned by us,
  # so 700 always applies, on every provisioner, without root anywhere.
  bootstrap_token="$$-$(date +%s)-$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  # new_db_dir <dir>: create it, and claim it only if it is empty (looked at again, after
  # the wait for the peers).
  new_db_dir() {
    mkdir -p "$1"
    chmod 700 "$1"
    refuse_foreign_files "$1"
    [ -e "$1/data.mdb" ] || printf '%s' "$bootstrap_token" > "$1/.bootstrapping"
  }
  new_db_dir "$MDB_DIR"
  # Accesslog: own subdirectory, same reasoning as MDB_DIR above.
  if flag_on "$LDAP_ACCESSLOG_ENABLED"; then new_db_dir "$ACCESSLOG_DIR"; fi
  printf '%s' "$bootstrap_token" > "$BOOTSTRAPPING"

  log "loading cn=config (slapadd -n 0)"
  slapadd -n 0 -F "$CONFIG_DIR" -l "$cn_config"

  # olcDatabase={0}config,cn=config is created implicitly by slapd itself —
  # slapadd (add-only) can't touch it, so grant its dedicated admin identity
  # (cn=admin,cn=config) via an offline MODIFY instead.
  log "granting cn=config admin identity (slapmodify -n 0)"
  slapmodify -n 0 -F "$CONFIG_DIR" -l "$cn_config_admin"

  if [ "$LOAD_BASE_DIT" -eq 1 ]; then
    log "loading base DN + admin entry (slapadd -n 1)"
    slapadd -n 1 -F "$CONFIG_DIR" -l "$base_structure"
  fi

  rm -rf "$work"
  trap 'rollback_bootstrap' EXIT

  # Seeding runs here, before the marker is written, while rollback_bootstrap
  # is still armed: a failing seed (set -eu kills ldapadd on a non-zero exit)
  # now discards the whole partial bootstrap instead of leaving a
  # marked-complete volume with a half-applied seed, so the next boot retries
  # the real bootstrap and reports the real error again instead of silently
  # coming up "healthy" with a partial seed (issue #203).
  #
  # Only the node that actually created the base DIT (LOAD_BASE_DIT=1) has a
  # local base entry to seed under. On any other replica the base DN doesn't
  # exist locally yet — it arrives later via syncrepl — so ldapadd there
  # fails with noSuchObject; skip seeding entirely and let replication supply
  # the data instead.
  if [ "$LOAD_BASE_DIT" -eq 1 ] && [ -d "$LDAP_SEED_DIR" ] && [ -n "$(ls -A "$LDAP_SEED_DIR"/*.ldif 2>/dev/null)" ]; then
    log "seeding: starting temporary slapd to apply ${LDAP_SEED_DIR}/*.ldif"
    start_temp_slapd

    # #220: -y (file), not -w (argv). Private 0700 dir, removed on every exit path.
    seed_work=$(mktemp -d)
    trap 'rm -rf "$seed_work"; rollback_bootstrap' EXIT
    seed_pw_file="${seed_work}/admin-pw"
    (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$seed_pw_file") || die "cannot write the temporary admin password file"

    for f in "$LDAP_SEED_DIR"/*.ldif; do
      [ -e "$f" ] || continue
      log "applying seed file: ${f}"
      ldapadd -x -H "$SETUP_LDAPI_URL" -D "$LDAP_ADMIN_DN" -y "$seed_pw_file" -f "$f"
    done
    rm -rf "$seed_work"
    trap 'rollback_bootstrap' EXIT

    log "seeding complete — stopping temporary slapd"
    stop_temp_slapd
  elif [ -d "$LDAP_SEED_DIR" ] && [ -n "$(ls -A "$LDAP_SEED_DIR"/*.ldif 2>/dev/null)" ]; then
    log "seed files present in ${LDAP_SEED_DIR} but this replica receives the base DIT via replication — skipping seeding"
  else
    log "seed dir ${LDAP_SEED_DIR} is empty or absent — nothing to seed"
  fi

  # D534-1: recorded before the marker, so a finished bootstrap of a node that did not
  # create the directory is never taken for complete. A database that was already there
  # without a state is not "pending": it is checked, never just discarded.
  if [ "$LOAD_BASE_DIT" -eq 1 ]; then
    fs_mark 'done'
  elif [ "$(fs_content)" = empty ]; then
    fs_mark pending
  elif [ -z "$(fs_state)" ]; then
    fs_mark unknown
  fi

  date -u +%FT%TZ > "$MARKER"
  rm -f "$BOOTSTRAPPING" "${MDB_DIR}/.bootstrapping" "${ACCESSLOG_DIR}/.bootstrapping"
  trap - EXIT HUP INT TERM
  log "bootstrap complete"
else
  log "bootstrap marker present — skipping bootstrap, using existing directory"
  # The config volume survived but the data volume did not (#387): the stored
  # olcDbDirectory no longer exists, so every later slapcat/slapd fails with a
  # generic "bad configuration directory" (dedicated mode used to blame a stored
  # olcSyncrepl). Name the real cause before any of those run. Read-only: nothing
  # is created, and it only fires when the main database config names a directory
  # that is absent while cn=config itself is present.
  dbdir_cf="${CONFIG_DIR}/cn=config/olcDatabase={1}mdb.ldif"
  if [ -f "$dbdir_cf" ]; then
    dbdir_path=$(sed -n 's/^olcDbDirectory: //p' "$dbdir_cf" | head -n 1)
    if [ -n "$dbdir_path" ] && [ ! -d "$dbdir_path" ]; then
      die "the configuration volume (${CONFIG_DIR}) is kept but the database directory ${dbdir_path} is missing, so the data volume was lost or replaced; refusing to start and nothing was created. Recovery: delete BOTH the data and the config volume (Kubernetes: both PVCs/claims) and start the node empty; in a replicated cluster it refills from its peers (a standalone node must be restored from backup)"
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 3a1. dedicated: a stored olcSyncrepl that slapd can no longer load (an older build
#      stored a retry list such as `+`: "incomplete syncrepl retry list", and every
#      offline tool then fails with "bad configuration directory"). The values are
#      re-rendered from the validated environment in section 4 on every start, so such
#      a stored value is cut out of the main database's config file. Ordering and
#      safety rules:
#        - every refusal comes FIRST: section 3a2 runs all of its stored-config checks
#          (authz, rootDN, TLS verify, existing entry, ...) against a throwaway COPY of
#          the config with the stored values already cut out, and nothing in the real
#          volume is touched until none of them applies;
#        - the repair itself is the last step before the ACL install and is crash-safe:
#          the repaired file is the one already loaded (and so verified) in the throwaway
#          copy; it is copied next to the original (mode 600), compared byte for byte, a
#          structure-only backup is written, everything is flushed, and only then does an
#          atomic rename replace the original. The original is replaced only by a file
#          that is already verified, so no rollback copy of it is ever made.
#        - secrets: the stored olcSyncrepl being cut out usually holds the previous (admin)
#          password in clear text, in LDIF it may be folded across lines or base64-encoded
#          (`olcSyncrepl:: ...`). The backup that is kept (the newest only,
#          olcDatabase={1}mdb.ldif.bak-<UTC time>) is therefore NOT a copy of the file: it
#          lists the attributes and keeps values only for a whitelist of non-secret ones,
#          every other value (olcSyncrepl, olcRootPW, anything unknown) is `<withheld>`.
#          Until the rename the only clear-text copy is the original file itself; the
#          throwaway copy never contains it (the file is not copied, only its cut version
#          is written). Mode 600 is not a protection here: slapd runs as the same uid.
#          Old blocks of the replaced file may stay on the underlying disk (see
#          image/README.md and CHANGE.md, residual risks).
# ---------------------------------------------------------------------------
ri_rdir="$CONFIG_DIR"
ri_pending=""
ri_cf="${CONFIG_DIR}/cn=config/olcDatabase={1}mdb.ldif"
# ri_cut_syncrepl <source> <destination>: <source> without its olcSyncrepl/olcMultiProvider
# values (and their continuation lines), then verified: not empty, main database entry and
# directory present, no olcSyncrepl left, strictly shorter than the source.
ri_cut_syncrepl() {
  awk 'BEGIN { skip = 0 }
    /^olcSyncrepl:/ || /^olcMultiProvider:/ { skip = 1; next }
    skip && /^ / { next }
    { skip = 0; print }' "$1" > "$2" || return 1
  [ -s "$2" ] || return 1
  grep -q '^dn: olcDatabase={1}mdb' "$2" || return 1
  grep -q '^olcDbDirectory:' "$2" || return 1
  if grep -q '^olcSyncrepl:' "$2"; then return 1; fi
  [ "$(wc -l < "$2")" -lt "$(wc -l < "$1")" ] || return 1
  return 0
}
# ri_structure <source> <destination>: a structure-only backup. LDIF is unfolded first (a value
# may continue on lines that start with one space); every attribute value is replaced by
# <withheld> unless the attribute is on the whitelist of non-secret ones, so base64 values
# (`attr:: ...`), olcSyncrepl credentials, olcRootPW and any unknown attribute never reach it.
ri_structure() {
  awk 'function flush(  k, a) {
      if (!have) return
      if (buf == "" || substr(buf, 1, 1) == "#") { print buf; return }
      k = index(buf, ":")
      a = tolower(substr(buf, 1, k - 1))
      if (a in keep) print buf; else print substr(buf, 1, k - 1) ": <withheld>"
    }
    BEGIN {
      have = 0
      print "# ldapium repair backup: structure only, credentials withheld"
      n = split("dn objectclass structuralobjectclass olcdatabase olcdbdirectory olcsuffix olcrootdn olcmultiprovider olcaccess olclimits olcsizelimit olctimelimit olclastmod olcmonitoring olcdbmaxsize olcdbindex olcdbcheckpoint olcreadonly entryuuid entrycsn creatorsname createtimestamp modifiersname modifytimestamp", ks, " ")
      for (i = 1; i <= n; i++) keep[ks[i]] = 1
    }
    /^ / { buf = buf substr($0, 2); next }
    { flush(); buf = $0; have = 1 }
    END { flush() }' "$1" > "$2" || return 1
  [ -s "$2" ] || return 1
  head -n 1 "$2" | grep -q '^# ldapium repair backup: structure only' || return 1
  if grep -q -i -E '^(olcSyncrepl|olcRootPW)::? [^<]' "$2"; then return 1; fi
  return 0
}
if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ] && [ -f "$MARKER" ]; then
  # Leftovers of a crashed earlier repair (they can hold the previous password): the
  # throwaway config copies in /tmp are always removed, the rest only below, once the
  # live config is known to load.
  rm -rf /tmp/ldapium-repair.*
  if slapcat -n 0 -F "$CONFIG_DIR" >/dev/null 2>&1; then
    rm -f "${ri_cf}.repair-tmp" "${ri_cf}.repair-orig"  # .repair-orig: left by an older build
    for ri_oldbak in "${ri_cf}".bak-*; do
      [ -e "$ri_oldbak" ] || continue
      if ! head -n 1 "$ri_oldbak" | grep -q '^# ldapium repair backup: structure only'; then rm -f "$ri_oldbak"; fi
    done
  fi
  if ! slapcat -n 0 -F "$CONFIG_DIR" >/dev/null 2>&1; then
    [ -f "$ri_cf" ] || die "replication identity dedicated: cn=config is unreadable and the main database config is missing; refusing to start"
    grep -q '^olcSyncrepl:' "$ri_cf" ||
      die "replication identity dedicated: cn=config is unreadable and the cause is not a stored olcSyncrepl; refusing to start"
    log "replication identity dedicated: stored olcSyncrepl makes cn=config unreadable; the checks run on a repaired copy first, the volume is only changed once none of them refuses"
    ri_cfail="replication identity dedicated: cannot evaluate the repaired configuration; nothing was modified; refusing to start"
    ri_tmpd=$(mktemp -d /tmp/ldapium-repair.XXXXXX) || die "$ri_cfail"
    trap 'rm -rf "$ri_tmpd"' EXIT
    # The copy can hold other databases' olcRootPW, and dash skips an EXIT trap on a fatal
    # signal, so signals exit explicitly (same as the bootstrap and section 4 traps).
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # The main database file is NOT copied (it holds the old credentials): only its cut version is written.
    mkdir "$ri_tmpd/cn=config" || die "$ri_cfail"
    cp -a "$CONFIG_DIR/cn=config.ldif" "$ri_tmpd/" || die "$ri_cfail"
    for ri_e in "$CONFIG_DIR/cn=config"/*; do
      case "${ri_e##*/}" in
        'olcDatabase={1}mdb.ldif'|*.repair-*|*.bak-*) continue ;;
      esac
      cp -a "$ri_e" "$ri_tmpd/cn=config/" || die "$ri_cfail"
    done
    ri_cut_syncrepl "$ri_cf" "${ri_tmpd}/cn=config/olcDatabase={1}mdb.ldif" || die "$ri_cfail"
    slapcat -n 0 -F "$ri_tmpd" >/dev/null 2>&1 || die "$ri_cfail"
    ri_rdir="$ri_tmpd"
    ri_pending=1
  fi
fi
# ri_apply_repair: only called after every refusal of section 3a2 has passed. The file that is
# renamed over the original is a byte-for-byte copy of the cut file that was already loaded
# by slapcat in the throwaway copy.
ri_apply_repair() {
  ri_nofix() { die "replication identity dedicated: $1; the stored configuration was not modified; refusing to start"; }
  ri_ver="${ri_tmpd}/cn=config/olcDatabase={1}mdb.ldif"
  ri_new="${ri_cf}.repair-tmp"
  ri_bak="${ri_cf}.bak-$(date -u +%Y%m%dT%H%M%SZ)"
  rm -f "$ri_new" "${ri_cf}.repair-orig"
  (umask 077; cp "$ri_ver" "$ri_new") || { rm -f "$ri_new"; ri_nofix "cannot prepare the repaired main database config"; }
  cmp -s "$ri_new" "$ri_ver" || { rm -f "$ri_new"; ri_nofix "cannot prepare the repaired main database config"; }
  (umask 077; ri_structure "$ri_cf" "$ri_bak") || { rm -f "$ri_new" "$ri_bak"; ri_nofix "cannot back up the main database config"; }
  sync || { rm -f "$ri_new" "$ri_bak"; ri_nofix "cannot flush the repaired config to disk"; }
  mv "$ri_new" "$ri_cf" || { rm -f "$ri_new" "$ri_bak"; ri_nofix "cannot replace the main database config"; }
  sync || die "replication identity dedicated: cannot flush the repaired config to disk; the repaired config (verified before the rename) is already in place; refusing to start, a restart continues"
  slapcat -n 0 -F "$CONFIG_DIR" >/dev/null 2>&1 ||
    die "replication identity dedicated: the repaired config does not load after the rename (unexpected: the same bytes loaded in the throwaway copy); refusing to start"
  for ri_oldbak in "${ri_cf}".bak-*; do
    if [ "$ri_oldbak" != "$ri_bak" ]; then rm -f "$ri_oldbak"; fi
  done
  log "replication identity dedicated: removed the unloadable stored olcSyncrepl/olcMultiProvider values (structure-only backup kept as ${ri_bak}, no credentials in it); they are re-rendered from the environment below"
}

# ---------------------------------------------------------------------------
# 3a2. LDAP_REPLICATION_IDENTITY=prepare|dedicated (D51/D52, #229 T-011/T-012). Installs the
#      read-only replication identity's FIRST ACL rule and its olcLimits with
#      one OFFLINE slapmodify on cn=config (like every cn=config edit here,
#      #206). Fresh and existing volumes take this one path: a fresh volume has
#      just been bootstrapped above and holds no identity entry, so the same
#      conditions apply. It never creates the identity entry (the operator's
#      `ensure` does) and replication keeps binding as the admin identity.
#      Install only when the node holds no entry at the reserved DN, or the rule
#      is already stored (idempotent reboot). An entry WITHOUT the rule is
#      refused: it could be a pre-existing foreign entry that the new rule would
#      suddenly entitle to read every hash (E14). Read-only until the single
#      modify, and verified by reading cn=config back afterwards. Never runs in
#      `admin`: admin cn=config stays byte-identical. `dedicated` takes the same
#      path (REQ-003: the ACL is installed in both modes, and every refusal below
#      applies to both), except that its own stored syncrepl bind DN is the
#      reserved DN by design, so that one comparison is `prepare`-only.
#      The new rule is {0} so it decides before every other rule whatever
#      LDAP_ANONYMOUS_READ_BASE rendered ({1}..{4}); slapd renumbers the rest.
# ---------------------------------------------------------------------------
if [ "$LDAP_REPLICATION_IDENTITY" != "admin" ]; then
  ri_dn="cn=replicator,${LDAP_ROOT_DN}"
  ri_sel="dn.exact=\"${ri_dn}\""
  ri_acl="{0}to * by ${ri_sel} ssf=128 read by ${ri_sel} none by * break"
  ri_lim="{0}${ri_sel} size=unlimited time=unlimited"
  ri_fail="replication identity ${LDAP_REPLICATION_IDENTITY}: cannot read or modify cn=config offline; no change was verified"

  ri_lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }
  # ri_scan: read cn=config (held in a variable only: it contains credentials)
  # and set ri_cfg, ri_mdb, ri_have_acl, ri_have_lim.
  ri_scan() {
    ri_cfg=$(slapcat -n 0 -F "$ri_rdir" -o ldif-wrap=no) || die "$ri_fail"
    ri_mdb=$(printf '%s\n' "$ri_cfg" | sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p')
    # An empty read must never mean "nothing stored": the main database entry
    # always exists, so its absence is a failed read.
    [ -n "$ri_mdb" ] || die "$ri_fail"
    ri_have_acl=0
    ri_have_lim=0
    ri_stored0=$(printf '%s\n' "$ri_mdb" | sed -n 's/^olcAccess: {0}/{0}/p')
    [ "$(ri_lc "$ri_stored0")" != "$(ri_lc "$ri_acl")" ] || ri_have_acl=1
    # olcLimits: the first rule whose selector matches wins, so the identity's
    # rule must be the FIRST stored value; the stored values are read in order.
    ri_limits=$(printf '%s\n' "$ri_mdb" | sed -n 's/^olcLimits: //p')
    ri_first_lim=$(printf '%s\n' "$ri_limits" | sed -n '1p')
    [ "$(ri_lc "$ri_first_lim")" != "$(ri_lc "$ri_lim")" ] || ri_have_lim=1
  }
  ri_scan

  # REQ-014 (stored part): the identity DN must not be any rootDN (all databases:
  # main, config, accesslog, monitor) nor the stored syncrepl bind DN. Compared
  # as slapd-normalized DNs; an unparseable stored DN refuses.
  ri_want_dn=$(ldap_dn_norm "$ri_dn") || die "cannot normalize the reserved replication identity DN ${ri_dn}; refusing"
  ri_roots=$(printf '%s\n' "$ri_cfg" | sed -n 's/^olcRootDN: //p')
  # Every database has a rootDN (main, config, ...): an empty list is a failed
  # read, never "no collision".
  [ -n "$ri_roots" ] || die "$ri_fail"
  ri_binds=""
  if [ "$LDAP_REPLICATION_IDENTITY" = "prepare" ]; then
    ri_binds=$(printf '%s\n' "$ri_cfg" | sed -n 's/^olcSyncrepl: .*binddn="\([^"]*\)".*$/\1/p')
  fi
  while IFS= read -r ri_root; do
    ri_root_norm=$(ldap_dn_norm "$ri_root") || die "cannot normalize a stored rootDN/bind DN; refusing replication identity ${LDAP_REPLICATION_IDENTITY}"
    [ "$ri_root_norm" != "$ri_want_dn" ] ||
      die "the reserved replication identity DN ${ri_dn} is a stored olcRootDN or replication bind DN (a rootDN bypasses ACLs); refusing replication identity ${LDAP_REPLICATION_IDENTITY}"
  done <<EOF
$ri_roots
EOF
  if [ -n "$ri_binds" ]; then
    while IFS= read -r ri_root; do
      ri_root_norm=$(ldap_dn_norm "$ri_root") || die "cannot normalize a stored rootDN/bind DN; refusing replication identity ${LDAP_REPLICATION_IDENTITY}"
      [ "$ri_root_norm" != "$ri_want_dn" ] ||
        die "the reserved replication identity DN ${ri_dn} is a stored olcRootDN or replication bind DN (a rootDN bypasses ACLs); refusing replication identity ${LDAP_REPLICATION_IDENTITY}"
    done <<EOF
$ri_binds
EOF
  fi
  # D61/D64: no stored path by which another principal could be mapped onto or
  # authorized as the identity. Fixed messages, no credential material.
  ri_verify=$(printf '%s\n' "$ri_cfg" | sed -n 's/^olcTLSVerifyClient: //p')
  case "$(ri_lc "$ri_verify")" in
    ''|never) ;;
    *) die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: olcTLSVerifyClient is not 'never' (client certificates could be mapped onto the replication identity)" ;;
  esac
  [ -z "$(printf '%s\n' "$ri_cfg" | grep -m1 '^olcAuthzRegexp:' || true)" ] ||
    die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: olcAuthzRegexp is stored (a SASL identity could be mapped onto the replication identity)"
  [ -z "$(printf '%s\n' "$ri_cfg" | grep -m1 '^olcAuthIDRewrite:' || true)" ] ||
    die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: olcAuthIDRewrite is stored (a SASL identity could be rewritten onto the replication identity)"
  ri_policy=$(printf '%s\n' "$ri_cfg" | sed -n 's/^olcAuthzPolicy: //p')
  case "$(ri_lc "$ri_policy")" in
    ''|none) ;;
    *) die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: olcAuthzPolicy is not 'none' (proxy authorization could assume the replication identity)" ;;
  esac
  # authzTo/authzFrom on any entry (offline read; the DB file only exists once
  # slapd or slapadd has created it).
  if [ -e "${MDB_DIR}/data.mdb" ]; then
    ri_authz=$(slapcat -n 1 -F "$ri_rdir" -o ldif-wrap=no -a '(|(authzTo=*)(authzFrom=*))') || die "$ri_fail"
    [ -z "$ri_authz" ] ||
      die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: an entry carries authzTo/authzFrom (proxy authorization could assume the replication identity)"
  fi

  if [ "$ri_have_acl" -eq 0 ]; then
    # The rule must not already exist at another position (a second rule would
    # make the stored order ambiguous).
    [ -z "$(printf '%s\n' "$ri_mdb" | grep '^olcAccess: ' | grep -iF "$ri_sel" || true)" ] ||
      die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: a rule for ${ri_dn} is stored but is not the first olcAccess rule; remove it by hand and restart"
    ri_esc=$(printf '%s' "$ri_dn" | sed -e 's/\\/\\5c/g' -e 's/\*/\\2a/g' -e 's/(/\\28/g' -e 's/)/\\29/g')
    ri_entry=""
    if [ -e "${MDB_DIR}/data.mdb" ]; then
      ri_entry=$(slapcat -n 1 -F "$ri_rdir" -o ldif-wrap=no -a "(entryDN=${ri_esc})") || die "$ri_fail"
    fi
    [ -z "$ri_entry" ] ||
      die "replication identity ${LDAP_REPLICATION_IDENTITY} refused: ${ri_dn} already exists on this node but the identity ACL is not installed; delete the entry first (operator retire) and restart"
  fi

  # Every refusal above has passed: only now may the volume change (3a1).
  if [ -n "$ri_pending" ]; then
    ri_apply_repair
    rm -rf "$ri_tmpd"
    trap - EXIT HUP INT TERM
    ri_rdir="$CONFIG_DIR"
    ri_pending=""
    ri_scan
  fi

  if [ "$ri_have_acl" -eq 1 ] && [ "$ri_have_lim" -eq 1 ]; then
    log "replication identity ${LDAP_REPLICATION_IDENTITY}: ACL and olcLimits for ${ri_dn} already installed — nothing to do"
  else
    ri_ldif=$(mktemp)
    {
      printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n'
      if [ "$ri_have_acl" -eq 0 ]; then
        printf 'add: olcAccess\nolcAccess: %s\n-\n' "$ri_acl"
      fi
      if [ "$ri_have_lim" -eq 0 ]; then
        # Drop every other stored rule for the identity (wrong values, wrong
        # position), then put ours at the front: first match wins.
        ri_old=$(printf '%s\n' "$ri_limits" | grep -iF "$ri_sel" || true)
        if [ -n "$ri_old" ]; then
          printf 'delete: olcLimits\n'
          printf '%s\n' "$ri_old" | while IFS= read -r ri_old_line; do printf 'olcLimits: %s\n' "$ri_old_line"; done
          printf -- '-\n'
        fi
        printf 'add: olcLimits\nolcLimits: %s\n-\n' "$ri_lim"
      fi
    } > "$ri_ldif"
    log "replication identity ${LDAP_REPLICATION_IDENTITY}: installing the read-only ACL and olcLimits for ${ri_dn} (slapmodify -n 0)"
    slapmodify -n 0 -F "$CONFIG_DIR" -l "$ri_ldif" || { rm -f "$ri_ldif"; die "replication identity ${LDAP_REPLICATION_IDENTITY}: installing the ACL failed; cn=config was not verified"; }
    rm -f "$ri_ldif"
    ri_scan
    { [ "$ri_have_acl" -eq 1 ] && [ "$ri_have_lim" -eq 1 ]; } ||
      die "replication identity ${LDAP_REPLICATION_IDENTITY}: read-back verification failed (the ACL or olcLimits is not stored as expected)"
    log "replication identity ${LDAP_REPLICATION_IDENTITY}: ACL and olcLimits for ${ri_dn} installed and verified"
  fi
fi

# ---------------------------------------------------------------------------
# 3b. Hardening reconciliation. Runs on every boot (bootstrap or not) as an
#     OFFLINE slapmodify on cn=config — no temporary slapd needed — so a
#     changed env var or an upgraded image takes effect on an existing volume.
#     Ownership rule: Group A limits (and every opt-in that is switched ON)
#     are env-owned and overwritten each start. When an opt-in is switched
#     OFF, its attribute is removed only if its current value is exactly what
#     this script writes (hd_clear); any other value was set by an operator
#     via ldapmodify and is left alone, with a log line.
# ---------------------------------------------------------------------------
hardening_ldif=$(mktemp)
hd_dump=$(mktemp)
hd_db=$(mktemp)
slapcat -n 0 -F "$CONFIG_DIR" -l "$hd_dump"

{
  printf 'dn: cn=config\nchangetype: modify\n'
  hardening_global
  # lastbind: pwdLastSuccess is written on the entry a bind succeeded on, and
  # under multi-provider replication that write replicates like any other
  # modify (see the Change Package for the entryCSN caveat). The precision
  # bounds it to at most one write per user per interval.
  # Off: remove the pair only when olcLastBind is the TRUE this script writes.
  if [ "$LDAP_LASTBIND_ENABLED" = "true" ] || [ "$LDAP_LASTBIND_ENABLED" = "1" ]; then
    printf 'replace: olcLastBind\nolcLastBind: TRUE\n-\n' > "$hd_db"
    printf 'replace: olcLastBindPrecision\nolcLastBindPrecision: %s\n-\n' "$LDAP_LASTBIND_PRECISION" >> "$hd_db"
  elif sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p' "$hd_dump" | grep -qx 'olcLastBind: TRUE'; then
    printf 'delete: olcLastBind\n-\n' > "$hd_db"
    sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p' "$hd_dump" | grep -q '^olcLastBindPrecision: ' && printf 'delete: olcLastBindPrecision\n-\n' >> "$hd_db"
  elif sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p' "$hd_dump" | grep -q '^olcLastBind'; then
    log "leaving operator-set olcLastBind on the main database untouched"
  fi
  if [ -s "$hd_db" ]; then
    printf '\ndn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n'
    cat "$hd_db"
  fi
} > "$hardening_ldif"
log "reconciling hardening settings (slapmodify -n 0)"
slapmodify -n 0 -F "$CONFIG_DIR" -l "$hardening_ldif"
rm -f "$hardening_ldif" "$hd_dump" "$hd_db"

# ---------------------------------------------------------------------------
# 3b2. Paged-total rule (LDAP_PAGED_TOTAL_LIMIT). Stateless: the desired state
#      is derived from the variable and the olcLimits values actually present,
#      so there is nothing (no marker, no record) that can drift or survive a
#      crash, and every start converges. slapd applies only the FIRST olcLimits
#      rule that matches a DN and allows one rule per selector, so the rule is
#      appended behind the operator's DN/group rules and `users` is reserved
#      for it while the feature is enabled. Unset = hands off (nothing is read).
#      FAIL CLOSED in both directions: a set/off request that cannot be applied,
#      verified or rolled back aborts startup instead of serving an unproven
#      policy; the previous config file is restored atomically first.
# ---------------------------------------------------------------------------
# DEFAULT-DENY classification of olcLimits values (one awk program, O(n)).
# For each stored rule exactly one of three outcomes:
#   other     the first token, after quote removal and case folding, is clearly
#             NOT the selector `users`: the rule is none of our business and is
#             left alone;
#   reserved  selector `users` with ONLY a size.prtotal limit whose value is
#             parsed with certainty: the rule this setting manages;
#   abort     anything else whose first token is `users`, or that the parser is
#             not certain about: startup aborts in set/off mode before any
#             change. There is no "another shape, ignore" fall-through.
# What the parser handles, exactly (probed on slapd 2.6.15; parser unchanged in 2.6.16):
#   tokens    split on any isspace() character: space, tab, VT, FF, CR, NL;
#   quotes    a double quote toggles a quoted segment anywhere inside a token
#             (`"users"`, `size.prtotal="unlimited"`, `us"ers"`); quotes are
#             removed and white space inside them belongs to the token, so a
#             quoted DN with spaces and commas (or a 64 KiB dn.regex) is one token;
#   empty     an empty argument (`""`) after the selector is ignored, like
#             limits.c does; an empty token BEFORE the selector is `abort`;
#   case      selector, keys and keywords compare case-insensitively;
#   value     surrounding white space is trimmed; unlimited, none, -1 (and -01,
#             any zero padding) = unlimited; disabled; hard; a decimal integer
#             with optional sign and zero padding, -0 = 0, anything below -1 is
#             `abort`; more than 10 digits is `abort`;
#   abort     also: an unterminated quote, a backslash before a double quote,
#             a backslash in a `users` rule or in a first token that becomes
#             `users` without it, a rule without tokens, a `users` rule with
#             any other limit or argument, a value that cannot be base64
#             decoded, a value without a {N} index, an unreadable or empty dump.
# Single quotes are ordinary characters (slapd rejects them around a selector
# or value and they appear inside DNs).
# shellcheck disable=SC2016 # the awk program is deliberately single-quoted
PT_AWK='
function isws(c) { return (c == " " || c == "\t" || c == "\013" || c == "\014" || c == "\015" || c == "\n") }
function flush(   t) {
  t = cur substr(buf, segstart, i - segstart)
  ntok++; tokv[ntok] = t; tbs[ntok] = cbs
  cur = ""; have = 0; cbs = 0
}
{ buf = (NR == 1) ? $0 : buf "\n" $0 }
END {
  n = length(buf); q = 0; have = 0; cur = ""; ntok = 0; cbs = 0; segstart = 1
  for (i = 1; i <= n; i++) {
    c = substr(buf, i, 1)
    if (c == "\"") {
      cur = cur substr(buf, segstart, i - segstart); segstart = i + 1
      q = !q; have = 1
    } else if (c == "\\") {
      if (substr(buf, i + 1, 1) == "\"") { print "abort"; exit }
      cbs = 1; have = 1
    } else if (!q && isws(c)) {
      if (have) { flush(); }
      segstart = i + 1
    } else {
      have = 1
    }
  }
  if (q) { print "abort"; exit }
  i = n + 1
  if (have) flush()
  first = 0
  for (k = 1; k <= ntok; k++) if (tokv[k] != "") { first = k; break }
  if (first != 1) { print "abort"; exit }
  sel = tolower(tokv[1])
  if (tbs[1]) { t = sel; gsub(/\\/, "", t); if (t == "users") { print "abort"; exit } }
  if (sel != "users") { print "other"; exit }
  m = 0
  for (k = 1; k <= ntok; k++) if (tokv[k] != "") { m++; idx[m] = k; if (tbs[k]) { print "abort"; exit } }
  if (m != 2) { print "abort"; exit }
  tok = tokv[idx[2]]
  eq = index(tok, "=")
  if (eq == 0) { print "abort"; exit }
  if (tolower(substr(tok, 1, eq - 1)) != "size.prtotal") { print "abort"; exit }
  v = substr(tok, eq + 1)
  while (length(v) > 0 && isws(substr(v, 1, 1))) v = substr(v, 2)
  while (length(v) > 0 && isws(substr(v, length(v), 1))) v = substr(v, 1, length(v) - 1)
  lv = tolower(v)
  if (lv == "unlimited" || lv == "none") { print "reserved unlimited"; exit }
  if (lv == "disabled") { print "reserved disabled"; exit }
  if (lv == "hard") { print "reserved hard"; exit }
  sign = ""
  d = lv
  if (substr(d, 1, 1) == "-") { sign = "-"; d = substr(d, 2) } else if (substr(d, 1, 1) == "+") { d = substr(d, 2) }
  if (d !~ /^[0-9]+$/) { print "abort"; exit }
  while (length(d) > 1 && substr(d, 1, 1) == "0") d = substr(d, 2)
  if (length(d) > 10) { print "abort"; exit }
  num = d + 0
  if (sign == "-") {
    if (num == 1) { print "reserved unlimited"; exit }
    if (num == 0) { print "reserved 0"; exit }
    print "abort"; exit
  }
  print "reserved " num
}
'

# paged_total_rules <dump> <out>: writes "<index> <class> <value> <b64>" for
# EVERY olcLimits value of the main database to <out>, in the order slapd holds
# them (first match wins, so order is the policy). class is other|reserved|abort
# (see above); b64 is the base64 of the stored "{N}spec" (the exact delete value;
# `-` for other rules), so no raw rule text, which may hold newlines, ever sits in
# the list. Every step is a separate command whose status is checked (POSIX sh
# has no pipefail); an unreadable dump, a missing database entry, an empty block
# or a decode error is a FAILURE (return 1), never an empty or partial list.
# slapcat writes a value as `olcLimits:: <base64>` when it is not plain ASCII
# text (a Korean DN, a tab, a leading space).
paged_total_rules() {
  pt_blk=$(mktemp) || return 1
  pt_unf=$(mktemp) || return 1
  if ! sed -n '/^dn: olcDatabase={1}mdb,cn=config$/,/^$/p' "$1" > "$pt_blk" || [ ! -s "$pt_blk" ]; then
    rm -f "$pt_blk" "$pt_unf"
    return 1
  fi
  if ! sed -e ':a' -e '$!N' -e 's/\n //' -e 'ta' -e 'P' -e 'D' "$pt_blk" > "$pt_unf"; then
    rm -f "$pt_blk" "$pt_unf"
    return 1
  fi
  : > "$2" || return 1
  pt_rc=0
  while IFS= read -r pt_line; do
    case "$pt_line" in
      "olcLimits: "*) pt_val=${pt_line#olcLimits: } ;;
      "olcLimits:: "*)
        if ! pt_val=$(printf '%s' "${pt_line#olcLimits:: }" | base64 -d 2>/dev/null) || [ -z "$pt_val" ]; then
          pt_rc=1 # undecodable: could be the very rule looked for
          break
        fi
        # dash drops NUL bytes in $(...) while slapd reads the value as a C
        # string cut at the first NUL: a value holding one is judged on other
        # bytes than slapd applies, so it is unparseable.
        pt_n_all=$(printf '%s' "${pt_line#olcLimits:: }" | base64 -d 2>/dev/null | wc -c)
        pt_n_nonul=$(printf '%s' "${pt_line#olcLimits:: }" | base64 -d 2>/dev/null | tr -d '\000' | wc -c)
        if [ "$pt_n_all" -ne "$pt_n_nonul" ]; then
          pt_rc=1
          break
        fi
        ;;
      *) continue ;;
    esac
    case "$pt_val" in
      "{"[0-9]*"}"*)
        pt_i=${pt_val#"{"}
        pt_i=${pt_i%%"}"*}
        pt_spec=${pt_val#*"}"}
        if ! pt_cls=$(printf '%s' "$pt_spec" | awk "$PT_AWK") || [ -z "$pt_cls" ]; then pt_rc=1; break; fi
        pt_b64='-'
        case "$pt_cls" in
          reserved*)
            if ! pt_b64=$(printf '%s' "$pt_val" | base64 | tr -d '\n'); then pt_rc=1; break; fi
            ;;
        esac
        pt_class=${pt_cls%% *}
        pt_pv='-'
        case "$pt_cls" in
          *" "*) pt_pv=${pt_cls#* } ;;
        esac
        if ! printf '%s %s %s %s\n' "$pt_i" "$pt_class" "$pt_pv" "$pt_b64" >> "$2"; then pt_rc=1; break; fi
        ;;
      *)
        pt_rc=1 # an olcLimits value without a {N} index cannot be ordered
        break
        ;;
    esac
  done < "$pt_unf"
  rm -f "$pt_blk" "$pt_unf"
  return "$pt_rc"
}
paged_total_fail() { die "paged-total reconcile failed; refusing to start"; }
paged_total_unsure() { die "an olcLimits rule for the selector 'users' is not the shape this setting manages, or could not be classified with certainty; refusing to start (LDAP_PAGED_TOTAL_LIMIT=${LDAP_PAGED_TOTAL_LIMIT})"; }
if [ -n "$LDAP_PAGED_TOTAL_LIMIT" ]; then
  pt_t0=$(date +%s)
  pt_db_file="${CONFIG_DIR}/cn=config/olcDatabase={1}mdb.ldif"
  pt_dump=$(mktemp)
  pt_list=$(mktemp)
  pt_ops=$(mktemp)
  # Fail closed BEFORE changing anything: an unreadable or empty dump aborts.
  slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no -l "$pt_dump" || paged_total_fail
  paged_total_rules "$pt_dump" "$pt_list" || paged_total_fail
  pt_res_idx=''
  pt_res_val=''
  pt_res_b64=''
  pt_n_res=0
  pt_last_idx=''
  while IFS=' ' read -r pt_idx pt_class pt_pv pt_b64; do
    pt_last_idx="{${pt_idx}}"
    case "$pt_class" in
      other) ;;
      reserved)
        pt_n_res=$((pt_n_res + 1))
        pt_res_idx="{${pt_idx}}"
        pt_res_val=$pt_pv
        pt_res_b64=$pt_b64
        ;;
      *) paged_total_unsure ;;
    esac
  done < "$pt_list"
  if [ "$pt_n_res" -gt 1 ]; then
    die "more than one olcLimits rule for the selector 'users' is present; refusing to start (LDAP_PAGED_TOTAL_LIMIT=${LDAP_PAGED_TOTAL_LIMIT})"
  fi
  if [ "$LDAP_PAGED_TOTAL_LIMIT" = off ]; then
    if [ "$pt_n_res" -eq 1 ]; then
      printf 'delete: olcLimits\nolcLimits:: %s\n-\n' "$pt_res_b64" > "$pt_ops"
      log "LDAP_PAGED_TOTAL_LIMIT=off: removing the rule 'users size.prtotal=${pt_res_val}'"
    fi
  else
    pt_want="users size.prtotal=${LDAP_PAGED_TOTAL_LIMIT}"
    if [ "$pt_n_res" -eq 0 ]; then
      printf 'add: olcLimits\nolcLimits: %s\n-\n' "$pt_want" > "$pt_ops"
    elif [ "$pt_res_val" = "$LDAP_PAGED_TOTAL_LIMIT" ] && [ "$pt_res_idx" = "$pt_last_idx" ]; then
      : # converged by VALUE (not text): the one owned rule, and it is the LAST value (first match wins)
    else
      # another value, or the right value in the wrong place (an operator rule
      # behind it would never be reached): delete and re-append
      printf 'delete: olcLimits\nolcLimits:: %s\n-\nadd: olcLimits\nolcLimits: %s\n-\n' "$pt_res_b64" "$pt_want" > "$pt_ops"
    fi
  fi
  if [ -s "$pt_ops" ]; then
    pt_backup=$(mktemp)
    pt_ldif=$(mktemp)
    { printf 'dn: olcDatabase={1}mdb,cn=config\nchangetype: modify\n'; cat "$pt_ops"; } > "$pt_ldif"
    # A verified backup (non-empty, identical) or nothing is touched at all.
    if ! cp -p "$pt_db_file" "$pt_backup" 2>/dev/null || [ ! -s "$pt_backup" ] || ! cmp -s "$pt_db_file" "$pt_backup"; then
      paged_total_fail
    fi
    pt_ok=''
    if slapmodify -n 0 -F "$CONFIG_DIR" -l "$pt_ldif" \
      && slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no -l "$pt_dump" \
      && paged_total_rules "$pt_dump" "$pt_list"; then
      # verify what is stored now (semantically), not what was asked for
      pt_n=0
      pt_now_idx=''
      pt_now_val=''
      pt_bad=''
      pt_last_now=''
      while IFS=' ' read -r pt_idx pt_class pt_pv pt_b64; do
        pt_last_now="{${pt_idx}}"
        case "$pt_class" in
          other) ;;
          reserved) pt_n=$((pt_n + 1)); pt_now_idx="{${pt_idx}}"; pt_now_val=$pt_pv ;;
          *) pt_bad=1 ;;
        esac
      done < "$pt_list"
      if [ -n "$pt_bad" ]; then
        : # a stored value that cannot be classified with certainty is never "verified"
      elif [ "$LDAP_PAGED_TOTAL_LIMIT" = off ]; then
        # no reserved-shape rule may remain, whatever its spelling
        if [ "$pt_n" -eq 0 ]; then pt_ok=1; fi
      elif [ "$pt_n" -eq 1 ] && [ "$pt_now_val" = "$LDAP_PAGED_TOTAL_LIMIT" ] && [ "$pt_now_idx" = "$pt_last_now" ]; then
        pt_ok=1
      fi
    fi
    if [ -z "$pt_ok" ]; then
      # put the previous file back (only if it changed), via a copy in the same
      # directory and an atomic rename, and verify it
      if ! cmp -s "$pt_db_file" "$pt_backup"; then
        pt_tmp="${pt_db_file}.restore.$$"
        if cp -p "$pt_backup" "$pt_tmp" 2>/dev/null && cmp -s "$pt_tmp" "$pt_backup" \
          && mv -f "$pt_tmp" "$pt_db_file" 2>/dev/null && cmp -s "$pt_db_file" "$pt_backup"; then
          :
        else
          rm -f "$pt_tmp" 2>/dev/null || :
          die "paged-total reconcile failed and the previous configuration could not be restored; refusing to start"
        fi
      fi
      paged_total_fail
    fi
    rm -f "$pt_backup" "$pt_ldif"
  fi
  rm -f "$pt_dump" "$pt_list" "$pt_ops"
  log "paged-total reconcile took $(($(date +%s) - pt_t0))s"
fi

# ---------------------------------------------------------------------------
# 3c. Optional modules (D6..D9). Same offline mechanism as 3b, but overlays
#     are entries, not attributes, so each one is add / modify / delete
#     depending on what cn=config currently holds. Existing overlays are
#     modified in place (never deleted and re-added) to keep their {N} order
#     stable across boots.
# ---------------------------------------------------------------------------
cfg_dump=$(mktemp)
slapcat -n 0 -F "$CONFIG_DIR" -l "$cfg_dump"
MAIN_DB_DN="olcDatabase={1}mdb,cn=config"

# Prints the current DN of an overlay on the main database, or nothing.
overlay_dn() {
  sed -n "s/^dn: \\(olcOverlay={[0-9]*}$1,olcDatabase={1}mdb,cn=config\\)\$/\\1/p" "$cfg_dump" | head -n 1
}

# reconcile_overlay <name> <on|off> <extra objectClass or ''> <attr-lines-file>
# attr-lines-file holds `attr: value` lines that make up the overlay's config.
reconcile_overlay() {
  _ro_name=$1; _ro_on=$2; _ro_oc=$3; _ro_attrs=$4
  _ro_dn=$(overlay_dn "$_ro_name")
  if [ "$_ro_on" = "on" ]; then
    if [ -z "$_ro_dn" ]; then
      log "enabling ${_ro_name} overlay"
      printf 'dn: olcOverlay=%s,%s\nchangetype: add\nobjectClass: olcOverlayConfig\n' "$_ro_name" "$MAIN_DB_DN"
      [ -z "$_ro_oc" ] || printf 'objectClass: %s\n' "$_ro_oc"
      printf 'olcOverlay: %s\n' "$_ro_name"
      cat "$_ro_attrs"
      printf '\n'
    elif [ -s "$_ro_attrs" ]; then
      printf 'dn: %s\nchangetype: modify\n' "$_ro_dn"
      # attribute names never contain whitespace, so word-splitting is safe
      # shellcheck disable=SC2013
      for _ro_attr in $(sed 's/:.*//' "$_ro_attrs" | sort -u); do
        printf 'replace: %s\n' "$_ro_attr"
        grep "^${_ro_attr}: " "$_ro_attrs"
        printf -- '-\n'
      done
      printf '\n'
    fi
  elif [ -n "$_ro_dn" ]; then
    log "removing ${_ro_name} overlay (disabled)"
    printf 'dn: %s\nchangetype: delete\n\n' "$_ro_dn"
  fi
}

attrs_tmp=$(mktemp)
modules_ldif=$(mktemp)
overlays_ldif=$(mktemp)

# Module loads first, in their own slapmodify run, so the overlay entries in
# the second run find their objectClasses. Only nestgroup is new to the
# module list; the others are already in the bootstrap template but a volume
# from an older image may predate them.
{
  for _mod in constraint deref dynlist sssvlv otp nestgroup; do
    case "$_mod" in
      constraint) _mod_on=$LDAP_CONSTRAINT_ENABLED ;;
      deref) _mod_on=$LDAP_DEREF_ENABLED ;;
      dynlist) _mod_on=$LDAP_DYNLIST_ENABLED ;;
      sssvlv) _mod_on=$LDAP_SSSVLV_MAIN_ENABLED ;;
      otp) _mod_on=$LDAP_OTP_ENABLED ;;
      nestgroup) _mod_on=$LDAP_NESTGROUP_ENABLED ;;
    esac
    if flag_on "$_mod_on" && ! grep -q "^olcModuleLoad: {[0-9]*}${_mod}\\.la\$" "$cfg_dump"; then
      printf 'dn: cn=module{0},cn=config\nchangetype: modify\nadd: olcModuleLoad\nolcModuleLoad: %s.la\n\n' "$_mod"
    fi
  done
} > "$modules_ldif"
if [ -s "$modules_ldif" ]; then
  log "loading missing overlay modules (slapmodify -n 0)"
  slapmodify -n 0 -F "$CONFIG_DIR" -l "$modules_ldif"
fi

# dynlist needs groupOfURLs/memberURL, which live in dyngroup.schema — not in
# the core/cosine/inetorgperson/nis set the bootstrap loads. Loaded only when
# enabled and left in place if the flag is later turned off: removing a schema
# out from under entries that may use it is not something a reconcile should do.
if flag_on "$LDAP_DYNLIST_ENABLED" && ! grep -qi '^dn: cn={[0-9]*}dyngroup,cn=schema,cn=config$' "$cfg_dump"; then
  log "loading dyngroup schema (groupOfURLs, memberURL) for dynlist"
  slapadd -n 0 -F "$CONFIG_DIR" -l /etc/openldap/schema/dyngroup.ldif
fi

# Re-dump so the overlay pass sees the module/schema changes above.
slapcat -n 0 -F "$CONFIG_DIR" -l "$cfg_dump"

{
  # deref: no configuration; presence of the overlay is the feature.
  : > "$attrs_tmp"
  if flag_on "$LDAP_DEREF_ENABLED"; then reconcile_overlay deref on '' "$attrs_tmp"; else reconcile_overlay deref off '' "$attrs_tmp"; fi

  # constraint: mail only. One attribute, one regex; see LDAP_CONSTRAINT_MAIL_REGEX.
  printf 'olcConstraintAttribute: mail regex %s\n' "$LDAP_CONSTRAINT_MAIL_REGEX" > "$attrs_tmp"
  if flag_on "$LDAP_CONSTRAINT_ENABLED"; then reconcile_overlay constraint on olcConstraintConfig "$attrs_tmp"; else reconcile_overlay constraint off '' "$attrs_tmp"; fi

  printf 'olcNestGroupBase: %s\n' "$LDAP_NESTGROUP_BASE" > "$attrs_tmp"
  for _ng_flag in $LDAP_NESTGROUP_FLAGS; do printf 'olcNestGroupFlags: %s\n' "$_ng_flag" >> "$attrs_tmp"; done
  if flag_on "$LDAP_NESTGROUP_ENABLED"; then reconcile_overlay nestgroup on olcNestGroupConfig "$attrs_tmp"; else reconcile_overlay nestgroup off '' "$attrs_tmp"; fi

  printf 'olcDynListAttrSet: %s\n' "$LDAP_DYNLIST_ATTRSET" > "$attrs_tmp"
  if flag_on "$LDAP_DYNLIST_ENABLED"; then reconcile_overlay dynlist on olcDynListConfig "$attrs_tmp"; else reconcile_overlay dynlist off '' "$attrs_tmp"; fi

  printf 'olcSssVlvMax: %s\nolcSssVlvMaxKeys: %s\nolcSssVlvMaxPerConn: %s\n' \
    "$LDAP_SSSVLV_MAX" "$LDAP_SSSVLV_MAX_KEYS" "$LDAP_SSSVLV_MAX_PER_CONN" > "$attrs_tmp"
  if flag_on "$LDAP_SSSVLV_MAIN_ENABLED"; then reconcile_overlay sssvlv on olcSssVlvConfig "$attrs_tmp"; else reconcile_overlay sssvlv off '' "$attrs_tmp"; fi

  # otp: no olc* attributes; the oath* schema is compiled into the module.
  : > "$attrs_tmp"
  if flag_on "$LDAP_OTP_ENABLED"; then reconcile_overlay otp on '' "$attrs_tmp"; else reconcile_overlay otp off '' "$attrs_tmp"; fi

  # ppm hooks into the existing ppolicy overlay via its check-module path.
  _pp_dn=$(overlay_dn ppolicy)
  if [ -n "$_pp_dn" ]; then
    _pp_cur=$(sed -n "/^dn: ${_pp_dn}\$/,/^\$/p" "$cfg_dump" | grep '^olcPPolicyCheckModule: ' || true)
    if flag_on "$LDAP_PPM_ENABLED"; then
      printf 'dn: %s\nchangetype: modify\nreplace: olcPPolicyCheckModule\nolcPPolicyCheckModule: /usr/lib/openldap/ppm.so\n\n' "$_pp_dn"
    elif [ "$_pp_cur" = 'olcPPolicyCheckModule: /usr/lib/openldap/ppm.so' ]; then
      printf 'dn: %s\nchangetype: modify\ndelete: olcPPolicyCheckModule\n\n' "$_pp_dn"
    elif [ -n "$_pp_cur" ]; then
      log "leaving operator-set olcPPolicyCheckModule untouched (${_pp_cur})"
    fi
  fi
} > "$overlays_ldif"
if [ -s "$overlays_ldif" ]; then
  log "reconciling optional overlays (slapmodify -n 0)"
  slapmodify -n 0 -F "$CONFIG_DIR" -l "$overlays_ldif"
fi
rm -f "$cfg_dump" "$attrs_tmp" "$modules_ldif" "$overlays_ldif"

# ppm's arguments and the switch that makes ppolicy consult it live on the
# default policy entry (directory data, not cn=config). Written when the
# wiring is missing (fresh bootstrap or a volume from an older image); after
# that the operator's ldapmodify tuning wins, and the arguments are re-applied
# only when LDAP_PPM_MIN_CLASSES is explicitly set in the environment. Removal
# when LDAP_PPM_ENABLED=false always applies. These are offline writes without
# -S/-w: slapmodify stamps them with sid 000 and does not update contextCSN,
# so they are NOT replicated and each node applies its own. A replica that has
# not yet received the entry skips this; run it again after the entry arrives.
# Never into a copy that is not proven complete (#534): an offline write gets a new
# entryCSN, and the database is replaced anyway.
ppm_writable() {
  flag_on "${LDAP_REPLICATION_ENABLED:-false}" || return 0
  [ "$(fs_state)" = 'done' ] || [ -n "$(fs_local_csn)" ]
}
if flag_on "$LDAP_PASSWORD_POLICY_ENABLED" && ppm_writable; then
  policy_dn="cn=default,ou=policies,${LDAP_ROOT_DN}"
  policy_dump=$(mktemp)
  slapcat -n 1 -F "$CONFIG_DIR" -s "$policy_dn" -a '(objectClass=pwdPolicy)' -l "$policy_dump" 2>/dev/null || true
  if [ -s "$policy_dump" ]; then
    policy_ldif=$(mktemp)
    policy_want_arg="minQuality ${LDAP_PPM_MIN_CLASSES}"
    if flag_on "$LDAP_PPM_ENABLED"; then
      if ! grep -qi '^objectClass: pwdPolicyChecker$' "$policy_dump" \
        || ! grep -q '^pwdUseCheckModule: TRUE$' "$policy_dump" \
        || ! grep -q '^pwdCheckModuleArg:' "$policy_dump" \
        || { [ -n "$_ppm_min_classes_explicit" ] && ! grep -qxF "pwdCheckModuleArg: ${policy_want_arg}" "$policy_dump"; }; then
        {
          printf 'dn: %s\nchangetype: modify\n' "$policy_dn"
          grep -qi '^objectClass: pwdPolicyChecker$' "$policy_dump" || printf 'add: objectClass\nobjectClass: pwdPolicyChecker\n-\n'
          printf 'replace: pwdUseCheckModule\npwdUseCheckModule: TRUE\n-\n'
          printf 'replace: pwdCheckModuleArg\npwdCheckModuleArg: %s\n-\n' "$policy_want_arg"
        } > "$policy_ldif"
      fi
    elif grep -q '^pwdUseCheckModule: TRUE$' "$policy_dump"; then
      printf 'dn: %s\nchangetype: modify\nreplace: pwdUseCheckModule\n-\nreplace: pwdCheckModuleArg\n-\n' "$policy_dn" > "$policy_ldif"
    fi
    if [ -s "$policy_ldif" ]; then
      log "reconciling ppm settings on ${policy_dn} (slapmodify -n 1)"
      slapmodify -n 1 -F "$CONFIG_DIR" -l "$policy_ldif"
    fi
    rm -f "$policy_ldif"
  fi
  rm -f "$policy_dump"
fi

# sessionlog_probe <peer-url> <password-file> <stderr-file> <seconds>: sets sl_state to on (sl_size set),
# off (syncprov overlay without a session log), none (no syncprov overlay yet),
# refused (the peer rejects cn=admin,cn=config, fails TLS verification, the CA file is
# unusable, or its value is not 1-7 digits), insecure (asking would send the config
# admin password in cleartext) or down. timeout(1) bounds a peer that accepts the
# connection and then never answers.
sessionlog_probe() {
  sl_size=""
  peer_search "$1" "$sl_cleartext_ok" 'cn=admin,cn=config' "$2" "$3" "$4" \
    -b 'olcDatabase={1}mdb,cn=config' '(objectClass=olcSyncProvConfig)' olcSpSessionlog
  [ -z "$ps_state" ] || { sl_state=$ps_state; return 0; }
  sl_rc=$ps_rc
  sl_out=$ps_out
  case "$sl_rc" in
    0) ;;
    49|50) sl_state=refused; return 0 ;;
    *)
      # A peer that answers but cannot be verified is not the same as an absent one.
      if grep -qiE 'certificate|TLS' "$3"; then sl_state=refused; else sl_state=down; fi
      return 0 ;;
  esac
  if printf '%s\n' "$sl_out" | grep -i '^olcSpSessionlog:' | grep -qvE '^olcSpSessionlog: [0-9]{1,7}$'; then
    sl_state=refused
    return 0
  fi
  sl_size=$(printf '%s\n' "$sl_out" | sed -n 's/^olcSpSessionlog: //p' | head -n 1)
  if ! printf '%s\n' "$sl_out" | grep -q '^dn:'; then
    # A node in its first synchronisation runs without the overlay and publishes its
    # stored value instead (D534-2).
    peer_search "$1" "$sl_cleartext_ok" 'cn=admin,cn=config' "$2" "$3" "$4" \
      -b '' -s base '(objectClass=*)' description
    if [ -n "$ps_state" ] || [ "$ps_rc" -ne 0 ]; then
      sl_state=down
      return 0
    fi
    sl_size=$(printf '%s\n' "$ps_out" | sed -n 's/^description: ldapium-sessionlog=\([0-9]\{1,7\}\)$/\1/p')
    case "$sl_size" in
      '') sl_state=none ;;
      0) sl_state=off ;;
      *) sl_state=on ;;
    esac
  elif [ -n "$sl_size" ] && [ "$sl_size" -ne 0 ]; then
    sl_state=on
  else
    sl_state=off
  fi
}

# sessionlog_warn_mixed <work-dir> <stored-value>: an existing overlay is never changed,
# but say so when a peer differs. One parallel, bounded look; never fatal. Only where
# syncrepl already sends this same secret to the peers: a warning alone does not justify
# handing the admin password to them at every start.
sessionlog_warn_mixed() {
  flag_on "$LDAP_REPLICATION_SESSIONLOG_PEER_CHECK" || return 0
  sessionlog_cleartext_rule
  [ "$sl_cleartext_ok" = 1 ] || return 0
  sl_pw_file="$1/config-pw"
  (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$sl_pw_file")
  sl_pos=0
  OLDIFS=$IFS
  IFS=','
  for peer in $LDAP_REPLICATION_PEERS; do
    IFS=$OLDIFS
    peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
    [ -n "$peer" ] || continue
    sl_pos=$((sl_pos + 1))
    [ "$sl_pos" -ne "$LDAP_SERVER_ID" ] || continue
    (
      sessionlog_probe "$peer" "$sl_pw_file" "$1/peer-err.$sl_pos" 5
      printf '%s %s\n' "$sl_state" "$peer" > "$1/peer-state.$sl_pos"
    ) &
  done
  IFS=$OLDIFS
  wait
  rm -f "$sl_pw_file"
  if [ -n "$2" ] && [ "$2" != "0" ]; then sl_mine=on; else sl_mine=off; fi
  sl_differ=""
  for sl_file in "$1"/peer-state.*; do
    [ -f "$sl_file" ] || continue
    read -r sl_state peer < "$sl_file"
    case "$sl_state" in
      on|off) [ "$sl_state" = "$sl_mine" ] || sl_differ="${sl_differ} ${peer} (${sl_state})" ;;
    esac
  done
  [ -z "$sl_differ" ] || log "WARNING: MIXED syncprov session log: this node (serverID ${LDAP_SERVER_ID}) has it ${sl_mine}, but:${sl_differ}. A lower serverID that keeps a log while a higher one has none can delete good data on every node (issue #524). Do not restart or upgrade other nodes; follow docs/upgrading.md, \"Replication session log\"."
}

# sessionlog_decide <work-dir>: D524-3. Sets sessionlog_new to the session log size for
# an overlay this node is about to create (0 = none). The dangerous cluster state is a
# lower serverID keeping a log while a higher one has none, so "no log" is concluded on
# serverID >= 2 only after every lower-numbered peer has answered; serverID 1 has no
# lower peer and does not wait for absent ones (a brand-new cluster has nobody to
# answer). The config admin password goes over ldap:// only where syncrepl already
# sends that same secret to the same peers.
sessionlog_decide() {
  sessionlog_new="$LDAP_REPLICATION_SESSIONLOG"
  if ! flag_on "$LDAP_REPLICATION_SESSIONLOG_PEER_CHECK"; then
    log "WARNING: LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false — creating the syncprov overlay with LDAP_REPLICATION_SESSIONLOG=${LDAP_REPLICATION_SESSIONLOG} without asking any peer; a cluster where only some nodes keep a session log can delete good data (docs/upgrading.md)"
    return 0
  fi
  sessionlog_cleartext_rule
  sl_pw_file="$1/config-pw"
  (umask 077; printf '%s' "$LDAP_ADMIN_PASSWORD" > "$sl_pw_file")
  sl_deadline=$(($(date +%s) + LDAP_REPLICATION_SESSIONLOG_WAIT))
  while :; do
    sl_pos=0
    sl_answered=0
    sl_lower_unknown=""
    sl_on_size=0
    sl_on=""
    sl_off=""
    sl_insecure=""
    sl_unasked=""
    OLDIFS=$IFS
    IFS=','
    for peer in $LDAP_REPLICATION_PEERS; do
      IFS=$OLDIFS
      peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
      [ -n "$peer" ] || continue
      sl_pos=$((sl_pos + 1))
      [ "$sl_pos" -ne "$LDAP_SERVER_ID" ] || continue
      sessionlog_probe "$peer" "$sl_pw_file" "$sl_pw_file.err" 8
      case "$sl_state" in
        on)
          sl_answered=$((sl_answered + 1))
          sl_on="${sl_on} ${peer}"
          [ "$sl_size" -le "$sl_on_size" ] || sl_on_size="$sl_size" ;;
        off)
          sl_answered=$((sl_answered + 1))
          sl_off="${sl_off} ${peer}" ;;
        none) sl_answered=$((sl_answered + 1)) ;;
        insecure) sl_insecure="${sl_insecure} ${peer}" ;;
        *)
          sl_unasked="${sl_unasked} ${peer} (${sl_state})"
          # A peer that answers and refuses is not an absent one, whatever its number.
          if [ "$sl_pos" -lt "$LDAP_SERVER_ID" ] || [ "$sl_state" = refused ]; then
            sl_lower_unknown="${sl_lower_unknown} ${peer} (${sl_state})"
          fi ;;
      esac
    done
    IFS=$OLDIFS
    if [ -n "$sl_on" ] && [ -n "$sl_off" ]; then
      rm -f "$sl_pw_file"
      die "session log: MIXED cluster, not joining: a log is kept by${sl_on} but not by${sl_off}. This mix can delete good data (issue #524). Do NOT run a plain helm upgrade, docker compose up or a rolling restart: a node that restarts while the settings differ can lose data. Follow docs/upgrading.md, \"A node that refuses to start\": bring only this node up with LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false and LDAP_REPLICATION_SESSIONLOG=100 if any LOWER-numbered node still keeps a log, else 0, then run scripts/replication-sessionlog.sh disable at once."
    fi
    if [ "$sl_on_size" -ne 0 ]; then
      sessionlog_new="$sl_on_size"
      log "WARNING: a peer still keeps a syncprov session log; following it (olcSpSessionlog: ${sl_on_size}) instead of LDAP_REPLICATION_SESSIONLOG=${LDAP_REPLICATION_SESSIONLOG}. The cluster can lose changes (issue #524): migrate it, see docs/upgrading.md"
      break
    fi
    if [ -z "$sl_lower_unknown" ]; then
      if [ -n "$sl_insecure" ]; then
        if [ -z "$sessionlog_explicit" ]; then
          rm -f "$sl_pw_file"
          die "session log: not asking${sl_insecure} — it would send the cn=config admin password in cleartext, and syncrepl does not send that secret here. Use ldaps:// in LDAP_REPLICATION_PEERS, or check every node's olcSpSessionlog yourself and set LDAP_REPLICATION_SESSIONLOG explicitly (chart replication.sessionlog) to that value. A node whose setting differs from its peers can delete good data (issue #524). Do NOT run a plain helm upgrade, docker compose up or a rolling restart: a node that restarts while the settings differ can lose data. Follow docs/upgrading.md, \"A node that refuses to start\"."
        fi
        log "WARNING: session log: not asked over cleartext:${sl_insecure}; trusting the explicit LDAP_REPLICATION_SESSIONLOG=${LDAP_REPLICATION_SESSIONLOG}. If any node differs, good data can be deleted (issue #524)"
      fi
      [ -z "$sl_unasked" ] || log "WARNING: session log: no answer from${sl_unasked}; if one of them keeps a session log this node will differ from it (docs/upgrading.md)"
      if [ -n "$sl_off" ]; then
        sessionlog_new=0
        log "session log: matching the peers (none)"
      else
        log "session log: no peer has a syncprov overlay to match (${sl_answered} answered); using LDAP_REPLICATION_SESSIONLOG=${LDAP_REPLICATION_SESSIONLOG}"
      fi
      break
    fi
    if [ "$(date +%s)" -ge "$sl_deadline" ]; then
      rm -f "$sl_pw_file"
      die "session log: cannot tell what these peers use after ${LDAP_REPLICATION_SESSIONLOG_WAIT}s:${sl_lower_unknown}. Creating a different setting can delete good data (issue #524), so this node does not start. Bring those peers up (refused = the admin password does not open cn=admin,cn=config there, TLS verification failed, the CA file is unusable, or the peer's value is not 1-7 digits), or, after checking every node's olcSpSessionlog yourself, set LDAP_REPLICATION_SESSIONLOG to the same value with LDAP_REPLICATION_SESSIONLOG_PEER_CHECK=false. Do NOT run a plain helm upgrade, docker compose up or a rolling restart: a node that restarts while the settings differ can lose data. Follow docs/upgrading.md, \"A node that refuses to start\"."
    fi
    sleep 2
  done
  rm -f "$sl_pw_file"
}

# ---------------------------------------------------------------------------
# 4. Replication reconciliation. Runs on every boot, bootstrap or not, so a
#    peer list change (e.g. scaling replicas) converges on next restart —
#    disabled by default, in which case this section is a no-op.
# ---------------------------------------------------------------------------
if [ "$LDAP_REPLICATION_ENABLED" = "true" ] || [ "$LDAP_REPLICATION_ENABLED" = "1" ]; then
  log "reconciling replication config (olcServerID=${LDAP_SERVER_ID})"

  rc_old_umask=$(umask)
  umask 077
  rc_work=$(mktemp -d)
  # Same reason as the bootstrap traps: the dir can hold replication credentials
  # and dash skips an EXIT trap on a fatal signal, so signals exit explicitly.
  trap 'rm -rf "$rc_work"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # Issue #206: cn=config is edited OFFLINE (slapmodify/slapadd/slapcat), never
  # through a temporary slapd. Once olcSyncrepl exists, a running slapd starts
  # its consumer immediately, and stopping it a moment later can interrupt the
  # very first refresh of a wiped node after the base entry landed but before
  # any contextCSN was stored. The real slapd's syncprov then sees a non-empty
  # DB without a contextCSN and mints a fresh one for its OWN serverID
  # ("syncprov_db_open: generated a new ctxcsn"), newer than every entry the
  # peer holds for that sid. Those entries are then "not new enough" locally
  # and absent from this node's present list, so the peer deletes them (and
  # the wiped node never receives them). A wiped multi-provider node must reach
  # the real slapd with a completely empty database.

  server_id_ldif="${rc_work}/server-id.ldif"
  {
    printf 'dn: cn=config\n'
    printf 'changetype: modify\n'
    printf 'replace: olcServerID\n'
    printf 'olcServerID: %s\n' "$LDAP_SERVER_ID"
  } > "$server_id_ldif"
  log "applying olcServerID"
  slapmodify -n 0 -F "$CONFIG_DIR" -l "$server_id_ldif"

  # Detect an existing syncprov overlay by SEARCHING FOR ITS objectClass, not
  # by reading a fixed DN. slapd stores overlays with an ordering prefix in
  # the RDN — the entry created below lands at
  # olcOverlay={3}syncprov,olcDatabase={1}mdb,cn=config (after the three
  # overlays from the bootstrap LDIF), not at the unprefixed DN it was added
  # under. A base-DN probe therefore reports "not present" on every restart,
  # the add is retried, slapd rejects it with
  #   err=80 text=overlay_config(): overlay "syncprov" already in list
  # and `set -e` kills the entrypoint — every replicated node dies on its
  # SECOND start. Observed as "Exited (80)". The one-level objectClass search
  # is prefix-agnostic.
  syncprov_dn="olcOverlay=syncprov,olcDatabase={1}mdb,cn=config"
  syncprov_found=$(slapcat -n 0 -F "$CONFIG_DIR" -a '(objectClass=olcSyncProvConfig)' 2>/dev/null \
    | grep -c '^dn:' || true)
  # D534-1: is this node's database known to be complete? Decided before the overlay is
  # added, so that standalone data is recorded as complete while it still has none.
  if [ "$ldap_peer_total" -gt 1 ]; then
    fs_is=$(fs_state)
    fs_has=$(fs_content)
    if [ "$fs_has" = empty ]; then
      [ "$fs_is" = pending ] || fs_mark pending # nothing to lose
    elif [ -z "$fs_is" ] || [ "$fs_is" = unknown ]; then
      [ "$fs_has" != unreadable ] || die "cannot read the database in ${MDB_DIR}; nothing was changed"
      fs_overlay=$(slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no -a '(objectClass=olcSyncProvConfig)') ||
        die "cannot read cn=config; nothing was changed"
      if { [ -z "$fs_is" ] && [ -z "$fs_overlay" ]; } || [ -n "$(fs_local_csn)" ]; then
        fs_mark 'done'
      elif [ -z "$fs_is" ]; then
        fs_mark unknown # D534-6
      fi
    fi
  fi

  if [ "${syncprov_found:-0}" -gt 0 ]; then
    log "syncprov overlay already present — leaving as-is"
    # #524: never change a stored session log at start-up (changing one node only is
    # the dangerous state); say so when it differs from what is configured.
    sessionlog_stored=$(slapcat -n 0 -F "$CONFIG_DIR" -a '(objectClass=olcSyncProvConfig)' 2>/dev/null \
      | sed -n 's/^olcSpSessionlog: //p' | head -n 1)
    if [ "${sessionlog_stored:-0}" != "$LDAP_REPLICATION_SESSIONLOG" ]; then
      log "WARNING: this node's stored syncprov session log (olcSpSessionlog: ${sessionlog_stored:-off}) differs from LDAP_REPLICATION_SESSIONLOG=${LDAP_REPLICATION_SESSIONLOG}; it is left unchanged. With a session log a provider that was down can lose changes (issue #524). Do not edit one node alone: use scripts/replication-sessionlog.sh, see docs/upgrading.md"
    fi
    sessionlog_warn_mixed "$rc_work" "$sessionlog_stored"
  else
    sessionlog_decide "$rc_work"
    syncprov_ldif="${rc_work}/syncprov.ldif"
    {
      printf 'dn: %s\n' "$syncprov_dn"
      printf 'objectClass: olcOverlayConfig\n'
      # The overlay's ATTRIBUTES are named olcSp* (olcSpCheckpoint,
      # olcSpSessionlog, ...) but its objectClass is olcSyncProvConfig.
      # Guessing "olcSpConfig" from the attribute prefix makes slapd reject
      # the add with "Invalid syntax (21) — objectClass: value #1 invalid per
      # syntax", which then leaves the node with no syncprov overlay and no
      # replication. Verified against this build:
      #   grep -a 'olcSyncProvConfig' /usr/lib/openldap/syncprov.so
      printf 'objectClass: olcSyncProvConfig\n'
      printf 'olcOverlay: syncprov\n'
      printf 'olcSpCheckpoint: 100 10\n'
      [ "$sessionlog_new" -eq 0 ] || printf 'olcSpSessionlog: %s\n' "$sessionlog_new"
    } > "$syncprov_ldif"
    log "adding syncprov overlay"
    slapadd -n 0 -F "$CONFIG_DIR" -l "$syncprov_ldif"
  fi

  # D526-1: keepalive=10:3:5 (idle:probes:interval) on every consumer, fixed, no setting.
  # A consumer only reads: when a provider goes away and the end of the connection never
  # arrives (its network went first), the socket stays open for the kernel default of about
  # two hours and nothing replicates. With this a dead peer is noticed after about 25 s.
  # Not detected: a frozen provider whose kernel still answers.
  # Cost: a probe every 10 s on an idle connection, and a link that loses every probe for
  # about 15 s is dropped and reconnected (a refresh that reads the whole directory, and can
  # meet #545). Escape hatch: none but another image, since olcSyncrepl is rewritten at
  # every start.
  # olcSyncrepl is replaced wholesale (not incrementally) so the set also
  # converges when the peer list shrinks, not just when it grows.
  #
  # rid is tied to each peer's 1-based position in LDAP_REPLICATION_PEERS,
  # stable across every node's config. That position is also how a node
  # recognizes itself (LDAP_SERVER_ID is 1-based over the same list, by
  # construction when auto-derived from the StatefulSet ordinal) — self is
  # deliberately omitted from the rendered set rather than kept and relied
  # on slapd to ignore it, since that ignore-self behavior isn't verified
  # against this build.
  # ORDER MATTERS: olcSyncrepl must be applied BEFORE olcMultiProvider.
  # slapd only accepts olcMultiProvider on a database that is already a
  # "shadow" (i.e. already has at least one olcSyncrepl value); setting it
  # first fails the whole modify with:
  #   err=80 text=<olcMultiProvider> database is not a shadow
  # They are therefore two separate LDIF records rather than one modify with
  # a '-' separator, so the ordering is explicit and can't be reshuffled by
  # accident.
  if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
    # Validated again here, on the path that renders olcSyncrepl: the stored value
    # is replaced wholesale on every start and never trusted.
    ri_peers_valid "$LDAP_REPLICATION_PEERS" ||
      die "LDAP_REPLICATION_IDENTITY=dedicated requires LDAP_REPLICATION_PEERS to be a comma-separated list of exactly ldaps://<host>[:<port>] entries"
  fi
  peer_pos=0
  emitted_count=0
  repl_ldif="${rc_work}/syncrepl.ldif"
  {
    printf 'dn: olcDatabase={1}mdb,cn=config\n'
    printf 'changetype: modify\n'
    printf 'replace: olcSyncrepl\n'
    OLDIFS=$IFS
    IFS=','
    for peer in $LDAP_REPLICATION_PEERS; do
      peer=$(printf '%s' "$peer" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
      [ -n "$peer" ] || continue
      peer_pos=$((peer_pos + 1))
      if [ "$peer_pos" -eq "$LDAP_SERVER_ID" ]; then
        continue
      fi
      rid=$(printf '%03d' "$peer_pos")
      emitted_count=$((emitted_count + 1))
      if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
        # REQ-008: verified TLS only (ldaps:// peers were enforced above).
        printf 'olcSyncrepl: rid=%s provider=%s bindmethod=simple binddn="%s" credentials="%s" searchbase="%s" type=refreshAndPersist retry="%s" interval=%s tls_reqcert=demand tls_cacert=%s keepalive=10:3:5\n' \
          "$rid" "$peer" "$LDAP_REPLICATION_BIND_DN" "$LDAP_REPLICATION_PASSWORD" "$LDAP_ROOT_DN" "$LDAP_REPLICATION_RETRY" "$LDAP_REPLICATION_INTERVAL" "$LDAP_TLS_CA_FILE"
      else
        printf 'olcSyncrepl: rid=%s provider=%s bindmethod=simple binddn="%s" credentials="%s" searchbase="%s" type=refreshAndPersist retry="%s" interval=%s keepalive=10:3:5\n' \
          "$rid" "$peer" "$LDAP_REPLICATION_BIND_DN" "$LDAP_REPLICATION_PASSWORD" "$LDAP_ROOT_DN" "$LDAP_REPLICATION_RETRY" "$LDAP_REPLICATION_INTERVAL"
      fi
    done
    IFS=$OLDIFS

    # A lone node (every peer filtered out as self) has no syncrepl values, so
    # it is not a shadow and olcMultiProvider would be rejected. Leaving it
    # unset is correct there: with nothing to replicate from, a plain
    # standalone database is exactly what it is.
    if [ "$emitted_count" -gt 0 ]; then
      printf '\n'
      printf 'dn: olcDatabase={1}mdb,cn=config\n'
      printf 'changetype: modify\n'
      printf 'replace: olcMultiProvider\n'
      printf 'olcMultiProvider: TRUE\n'
    fi
  } > "$repl_ldif"
  log "applying olcMultiProvider + olcSyncrepl (${emitted_count} peer(s), self excluded)"
  slapmodify -n 0 -F "$CONFIG_DIR" -l "$repl_ldif"

  if [ "$LDAP_REPLICATION_IDENTITY" = "dedicated" ]; then
    # Read-back: every stored value has exactly one provider, and it is ldaps://.
    # Only a count reaches the log, never the values (they hold the credentials).
    ri_stored=$(slapcat -n 0 -F "$CONFIG_DIR" -o ldif-wrap=no) || die "replication identity dedicated: cannot read cn=config back; refusing to start"
    ri_stored=$(printf '%s\n' "$ri_stored" | grep '^olcSyncrepl: ' || true)
    ri_nstored=$(printf '%s\n' "$ri_stored" | grep -c . || true)
    [ "$ri_nstored" -eq "$emitted_count" ] ||
      die "replication identity dedicated: stored olcSyncrepl value count does not match; refusing to start"
    # Quote-aware, like slapd: a quoted value (credentials, binddn, ...) is one token
    # whatever it contains, so `provider=` inside a password is not an option.
    ri_badprov=$(printf '%s\n' "$ri_stored" | awk '
      function handle(t) {
        if (t ~ /^provider=/) { nprov++; if (t !~ /^provider=ldaps:\/\/[^ ]+$/) bad++ }
      }
      {
        line = $0; sub(/^olcSyncrepl: /, "", line); sub(/^\{[0-9]+\}/, "", line)
        n = length(line); inq = 0; tok = ""; nprov = 0
        for (i = 1; i <= n; i++) {
          c = substr(line, i, 1)
          if (inq) {
            if (c == "\\") { tok = tok c substr(line, i + 1, 1); i++; continue }
            if (c == "\"") inq = 0
            tok = tok c
            continue
          }
          if (c == "\"") { inq = 1; tok = tok c; continue }
          if (c == " ") { if (tok != "") handle(tok); tok = ""; continue }
          tok = tok c
        }
        if (inq) bad++
        if (tok != "") handle(tok)
        if (nprov != 1) bad++
      }
      END { print bad + 0 }')
    [ "$ri_badprov" = "0" ] ||
      die "replication identity dedicated: a stored olcSyncrepl value does not have exactly one ldaps:// provider; refusing to start"
  fi

  fs_consumers=$(grep '^olcSyncrepl: ' "$repl_ldif" || true)
  fs_sessionlog=$(slapcat -n 0 -F "$CONFIG_DIR" -a '(objectClass=olcSyncProvConfig)' 2>/dev/null \
    | sed -n 's/^olcSpSessionlog: //p' | head -n 1)
  fs_sessionlog=${fs_sessionlog:-0}

  rm -rf "$rc_work"
  trap - EXIT HUP INT TERM
  umask "$rc_old_umask"
  log "replication reconciliation complete"
fi

# ---------------------------------------------------------------------------
# 4b. A node without a proven complete copy gets one before it serves (section 2c).
# ---------------------------------------------------------------------------
fs_is=$(fs_state)
if flag_on "${LDAP_REPLICATION_ENABLED:-false}" && [ "${emitted_count:-0}" -gt 0 ]; then
  # Only "done" serves. An empty state cannot happen here (section 4 records one).
  case "$fs_is" in
    'done') ;;
    pending | unknown) first_sync ;;
    *) die "no first synchronisation state in ${FIRST_SYNC}; nothing was changed" ;;
  esac
elif [ "$fs_is" = pending ]; then
  [ "$(fs_content)" = empty ] ||
    die "the first synchronisation of this node never finished and no replication peer is configured: refusing to serve a partial directory (#534). Configure replication again, or see docs/troubleshooting.md, \"An unfinished first synchronisation\""
  rm -f "$FIRST_SYNC"
fi

# ---------------------------------------------------------------------------
# 5. Hand off to slapd as PID 1. `-d` (any level) keeps slapd in the
#    foreground instead of daemonizing, which is what makes this exec safe.
# ---------------------------------------------------------------------------
# A node that waited (#528) still answers on these ports with its temporary slapd.
waiting_stop
log "starting slapd (pid 1) on: ${LISTEN_URLS}"
# #229: the container runtime exports these, so exec would hand them to slapd and
# keep them readable in /proc/1/environ for the container's lifetime. Both are
# last used above (temp seed bind, peer probe, olcSyncrepl credentials); every
# probe/healthcheck uses ldapi EXTERNAL or its own env. The *_FILE variables
# hold only a path and stay. Must run immediately before the exec.
unset LDAP_ADMIN_PASSWORD LDAP_REPLICATION_PASSWORD TMPDIR
exec slapd -F "$CONFIG_DIR" -h "$LISTEN_URLS" -d "$LDAP_LOG_LEVEL"
