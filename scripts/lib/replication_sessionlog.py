"""#524 (docs/changes/issue-524, D524-4): remove the syncprov session log from a running cluster.

status   the session log setting of every node
check    compare every entry of every node (entryCSN and user attributes; no size cap).
         Attribute names are printed, values and digests never.
disable  refuse unless every member is up and identical; remove olcSpSessionlog online on
         all nodes, lowest serverID first; make one write (the old in-memory log is only
         retired by the next write) and remove it again; compare again. Safe to re-run.

Data is never repaired automatically.
"""
import argparse
import json
import os
import secrets
import subprocess
import sys
import time

from replication_identity_check import evaluate_entry_divergence, get_entry_csn, parse_ldif

MAIN_DB = 'olcDatabase={1}mdb,cn=config'
CONFIG_DN = 'cn=admin,cn=config'
LDAPI = 'ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi'
# Runs inside the node. The password never appears in an argument list: it comes from the
# container's own environment, or (override) as the first line of stdin.
REMOTE = r'''set -eu
src=$1; tool=$2; dn=$3; shift 3
umask 077
f=$(mktemp)
trap 'rm -f "$f"' EXIT
if [ "$src" = stdin ]; then
  IFS= read -r pw || [ -n "$pw" ]
elif [ -n "${LDAP_ADMIN_PASSWORD_FILE:-}" ]; then
  pw=$(cat "$LDAP_ADMIN_PASSWORD_FILE")
else
  pw=${LDAP_ADMIN_PASSWORD:?no admin password in this container; use --admin-password-file}
fi
printf '%s' "$pw" > "$f"
unset pw
rc=0
"$tool" -x -H "''' + LDAPI + r'''" -D "$dn" -y "$f" "$@" || rc=$?
exit "$rc"
'''


class Refused(Exception):
  pass


class Node:
  def __init__(self, args, name, prefix=None, uri=None):
    self.args, self.name, self.prefix, self.uri = args, name, prefix, uri
    self.sid = self.peers = None
    self.overlay_dn = self.sessionlog = self.base = self.admin_dn = None

  def run(self, tool, extra, config=False, data=None, ok=(0,)):
    password_file = self.args.config_password_file if config else self.args.admin_password_file
    dn = CONFIG_DN if config else self.admin_dn
    stdin = data.encode() if data else b''
    if self.uri:
      command = [tool, '-x', '-H', self.uri, '-D', dn, '-y', password_file, *extra]
    else:
      if password_file:
        with open(password_file, 'rb') as handle:
          stdin = handle.read().rstrip(b'\n') + b'\n' + stdin
      command = [*self.prefix, 'sh', '-c', REMOTE, 'sh', 'stdin' if password_file else 'env',
                 tool, dn, *extra]
    result = subprocess.run(command, input=stdin, capture_output=True, timeout=self.args.timeout)
    if result.returncode not in ok:
      # Server diagnostics may quote data: report the operation and status only.
      raise Refused('%s: %s failed (exit %d)' % (self.name, tool, result.returncode))
    return result

  def search(self, base, scope, filt, attrs, config=False):
    result = self.run('ldapsearch', ['-LLL', '-o', 'ldif-wrap=no', '-o', 'nettimeout=10',
                                     '-b', base, '-s', scope, filt, *attrs], config=config)
    return parse_ldif(result.stdout)

  def read_config(self):
    def first(row, name):
      return row.get(name, (b'',))[0].decode()

    glob = self.search('cn=config', 'base', '(objectClass=*)', ['olcServerID'], True)
    ids = [v for row in glob.values() for v in row.get('olcserverid', ())]
    if len(ids) != 1 or not ids[0].isdigit():
      raise Refused('%s: expected exactly one numeric olcServerID' % self.name)
    self.sid = int(ids[0])
    # olcSyncrepl carries credentials: it is counted, never printed.
    database = list(self.search(MAIN_DB, 'base', '(objectClass=*)',
                                ['olcSuffix', 'olcRootDN', 'olcSyncrepl'], True).values())[0]
    self.base, self.admin_dn = first(database, 'olcsuffix'), first(database, 'olcrootdn')
    self.peers = len(database.get('olcsyncrepl', ()))
    overlays = self.search(MAIN_DB, 'sub', '(objectClass=olcSyncProvConfig)', ['olcSpSessionlog'], True)
    if len(overlays) != 1:
      raise Refused('%s: expected one syncprov overlay on the main database, found %d'
                    % (self.name, len(overlays)))
    dn, row = list(overlays.items())[0]
    self.overlay_dn = dn.decode()
    self.sessionlog = first(row, 'olcspsessionlog') or None

  def entries(self):
    # rootDN bind: no size or time limit; any non-zero exit (including a limit) fails.
    rows = self.search(self.base, 'sub', '(objectClass=*)', ['*', 'entryCSN'])
    if not rows:
      raise Refused('%s: no entries under %s' % (self.name, self.base))
    return rows

  def has(self, dn):
    result = self.run('ldapsearch', ['-LLL', '-b', dn, '-s', 'base', '1.1'], ok=(0, 32))
    return result.returncode == 0

  def context_csn(self):
    rows = self.search(self.base, 'base', '(objectClass=*)', ['contextCSN'])
    return tuple(sorted(v for row in rows.values() for v in row.get('contextcsn', ())))


def build_nodes(args):
  if args.uri:
    if not args.admin_password_file:
      raise Refused('--uri needs --admin-password-file')
    args.config_password_file = args.config_password_file or args.admin_password_file
    for uri in args.uri:
      # One URI per value: ldapsearch treats a list as fallbacks.
      if any(c.isspace() or c in ',@' for c in uri):
        raise Refused('--uri takes exactly one LDAP URI per value')
      if not uri.startswith(('ldaps://', 'ldapi://')) and not args.allow_cleartext:
        raise Refused('%s would send passwords in cleartext; use ldaps://, or --allow-cleartext' % uri)
    os.environ['LDAPTLS_REQCERT'] = 'demand'
    return [Node(args, uri, uri=uri) for uri in args.uri]
  if args.container:
    return [Node(args, name, ['docker', 'exec', '-i', name]) for name in args.container]
  kubectl = ['kubectl'] + (['-n', args.namespace] if args.namespace else [])
  query = [args.statefulset] if args.statefulset else ['-l', 'app.kubernetes.io/instance=' + args.release]
  result = subprocess.run([*kubectl, 'get', 'statefulset', *query, '-o', 'json'],
                          capture_output=True, timeout=args.timeout)
  if result.returncode:
    raise Refused('kubectl get statefulset failed: ' + result.stderr.decode(errors='replace').strip())
  found = json.loads(result.stdout)
  items = found.get('items', [found])
  if len(items) != 1:
    raise Refused('expected one StatefulSet, found %d; use --statefulset' % len(items))
  name, replicas = items[0]['metadata']['name'], items[0]['spec']['replicas']
  return [Node(args, pod, [*kubectl, 'exec', '-i', pod, '-c', 'openldap', '--'])
          for pod in ('%s-%d' % (name, i) for i in range(replicas))]


def members(args):
  """Every node readable and the list complete; returned lowest serverID first."""
  nodes, problems = build_nodes(args), []
  for node in nodes:
    try:
      node.read_config()
    except (Refused, subprocess.TimeoutExpired, ValueError, IndexError) as error:
      problems.append(str(error) if isinstance(error, Refused) else '%s: cannot read cn=config' % node.name)
  if problems:
    raise Refused('not every node is up and readable:\n  ' + '\n  '.join(problems))
  nodes.sort(key=lambda n: n.sid)
  count = len(nodes)
  if [n.sid for n in nodes] != list(range(1, count + 1)):
    raise Refused('the listed nodes have serverIDs %s, not 1..%d: list every node exactly once'
                  % ([n.sid for n in nodes], count))
  short = ['%s follows %d peers' % (n.name, n.peers) for n in nodes if n.peers != count - 1]
  if short:
    raise Refused('%d nodes listed but %s: list every node of the cluster' % (count, ', '.join(short)))
  if len({(n.base, n.admin_dn) for n in nodes}) != 1:
    raise Refused('the nodes disagree on the suffix or rootDN')
  return nodes


def show(nodes):
  for node in nodes:
    print('%s serverID=%d sessionlog=%s' % (node.name, node.sid, node.sessionlog or 'off'))


def differences(nodes):
  views = {node.name: node.entries() for node in nodes}
  found = []
  for dn in sorted(set().union(*views.values())):
    entries = {name: view.get(dn) for name, view in views.items()}
    diverged, detail = evaluate_entry_divergence(entries)
    if not diverged:
      continue
    reasons = []
    if detail['missing_targets']:
      reasons.append('missing on ' + ', '.join(detail['missing_targets']))
    if detail['lacks_csn_targets']:
      reasons.append('no entryCSN on ' + ', '.join(detail['lacks_csn_targets']))
    if detail['differing_attrs']:
      reasons.append('different attributes: ' + ', '.join(detail['differing_attrs']))
    if len(set(detail['csns'].values())) > 1:
      reasons.append('entryCSN ' + ', '.join(
          '%s=%s' % (name, get_entry_csn(entries[name])[0].decode()) for name in sorted(entries)))
    found.append((dn.decode('utf-8', errors='replace'), '; '.join(reasons)))
  return found, len(set().union(*views.values()))


def check(args, nodes):
  for attempt in range(args.attempts):
    found, total = differences(nodes)
    if not found:
      break
    if attempt + 1 < args.attempts:
      time.sleep(args.grace)
  if len({node.context_csn() for node in nodes}) != 1:
    print('WARN: contextCSN differs between nodes (writes in flight, or replication is stuck)')
  if found:
    for dn, reason in found:
      print('DIFFERS dn="%s": %s' % (dn, reason))
    raise Refused('%d of %d entries differ between nodes. Nothing was repaired. For each DN, decide '
                  'which node holds the good copy and rewrite the entry (or add/delete it) ON THAT '
                  'NODE; a write to the stale node copies the old value over the good one. Then run '
                  '"check" again.' % (len(found), total))
  print('OK: %d entries identical on %d nodes (contextCSN is not proof of this)' % (total, len(nodes)))


def canary(args, nodes):
  anchor = nodes[0]
  name = 'sessionlog-canary-' + secrets.token_hex(6)
  dn = 'cn=%s,%s' % (name, anchor.base)

  def wait(present):
    deadline = time.monotonic() + args.timeout
    while True:
      lagging = [n.name for n in nodes if n.has(dn) != present]
      if not lagging:
        return
      if time.monotonic() >= deadline:
        raise Refused('the test write %s did not %s %s' %
                      (dn, 'reach' if present else 'leave', ', '.join(lagging)))
      time.sleep(1)

  anchor.run('ldapadd', [], data='dn: %s\nobjectClass: applicationProcess\ncn: %s\n' % (dn, name))
  wait(True)
  anchor.run('ldapdelete', [dn])
  wait(False)
  print('OK: one write and its removal reached all %d nodes' % len(nodes))


HALFWAY = '''
STOPPED HALFWAY. Until "disable" finishes successfully:
  1. Do NOT restart, scale, upgrade, rebuild or reschedule any node (a mixed cluster can
     delete good data on every node).
  2. Do not set olcSpSessionlog back and do not edit single nodes by hand.
  3. Bring every node up ("status" shows the setting of each).
  4. Run "check"; repair differing entries on the node holding the good copy.
  5. Run "disable" again (it skips the nodes already done).'''


def disable(args, nodes):
  print('Before:')
  show(nodes)
  check(args, nodes)
  changed = False
  try:
    for node in nodes:
      if node.sessionlog is None:
        continue
      changed = True
      node.run('ldapmodify', [], config=True,
               data='dn: %s\nchangetype: modify\ndelete: olcSpSessionlog\n' % node.overlay_dn)
      node.read_config()
      if node.sessionlog is not None:
        raise Refused('%s still has olcSpSessionlog after the change' % node.name)
      print('removed olcSpSessionlog on %s (serverID %d)' % (node.name, node.sid))
    canary(args, nodes)
    check(args, nodes)
  except BaseException:
    print(HALFWAY if changed or any(n.sessionlog is None for n in nodes) else '', file=sys.stderr)
    raise
  print('DONE: no node keeps a session log. Keep LDAP_REPLICATION_SESSIONLOG (chart '
        'replication.sessionlog) at 0; restarts are allowed again.')


def main(argv=None):
  parser = argparse.ArgumentParser(
      prog='replication-sessionlog.sh', description=__doc__,
      formatter_class=argparse.RawDescriptionHelpFormatter)
  parser.add_argument('command', choices=('status', 'check', 'disable'))
  parser.add_argument('-n', '--namespace', help='Kubernetes namespace (default: current context)')
  target = parser.add_mutually_exclusive_group(required=True)
  target.add_argument('-r', '--release', help='Helm release: kubectl mode, every StatefulSet replica')
  target.add_argument('--statefulset', help='StatefulSet name: kubectl mode')
  target.add_argument('--container', action='append', help='Docker container, repeat for EVERY node')
  target.add_argument('--uri', action='append', help='LDAP URI, repeat for EVERY node')
  parser.add_argument('--admin-password-file', help='rootDN password (required with --uri; '
                      'otherwise read inside each node)')
  parser.add_argument('--allow-cleartext', action='store_true',
                      help='permit ldap:// with --uri (passwords cross the network unencrypted)')
  parser.add_argument('--config-password-file', help='cn=admin,cn=config password, if different')
  parser.add_argument('--timeout', type=int, default=60, help='seconds per operation (default 60)')
  parser.add_argument('--grace', type=int, default=5, help='seconds between re-reads of a difference')
  parser.add_argument('--attempts', type=int, default=3, help='reads before a difference counts')
  args = parser.parse_args(argv)
  if args.attempts < 1:
    parser.error('--attempts must be at least 1')
  try:
    nodes = members(args)
    if args.command == 'status':
      show(nodes)
      if len({n.sessionlog is None for n in nodes}) > 1:
        print('WARNING: MIXED setting. This can delete good data: restart nothing and run "disable".')
    elif args.command == 'check':
      check(args, nodes)
    else:
      disable(args, nodes)
  except Refused as error:
    print('replication-sessionlog: ' + str(error), file=sys.stderr)
    return 1
  except (subprocess.TimeoutExpired, OSError, ValueError) as error:
    print('replication-sessionlog: ' + type(error).__name__ + ' while talking to a node', file=sys.stderr)
    return 1
  return 0


if __name__ == '__main__':
  sys.exit(main())
