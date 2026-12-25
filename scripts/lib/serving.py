"""A replicated node runs closed until its first copy is complete (#534): until then it can
answer binds and base searches. It serves once the entrypoint has execed the final slapd
(PID 1). Same predicate as scripts/test/wait-serving.sh."""
import subprocess

_CHECK = ('[ "$(cat /proc/1/comm)" = slapd ] && '
          'ldapwhoami -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi')


def serves(container):
  return subprocess.run(['docker', 'exec', container, 'sh', '-c', _CHECK], capture_output=True, text=True,
                        timeout=30).returncode == 0
