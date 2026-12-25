#!/usr/bin/env bash
# wait-serving.sh <seconds> <exec command...>
#
# Waits until the node behind the exec command serves. A replicated node runs closed until
# its first copy is complete (#534): until then it can answer binds and base searches, and a
# pod can even be Ready. It serves once the entrypoint has execed the final slapd (PID 1).
#
#   wait-serving.sh 240 docker exec <container>
#   wait-serving.sh 240 kubectl -n <ns> exec <pod> -c openldap --
set -euo pipefail

limit=$1
shift
# The same predicate is in scripts/lib/serving.py and in the Go live fixture.
# shellcheck disable=SC2016 # expanded in the container
check='[ "$(cat /proc/1/comm)" = slapd ] && ldapwhoami -Y EXTERNAL -H ldapi://%2Fvar%2Flib%2Fopenldap%2Frun%2Fldapi'
end=$((SECONDS + limit))
until "$@" sh -c "$check" >/dev/null 2>&1; do
  if [ "$SECONDS" -ge "$end" ]; then
    echo "node does not serve after ${limit}s: $*" >&2
    exit 1
  fi
  sleep 1
done
