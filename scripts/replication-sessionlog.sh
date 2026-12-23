#!/usr/bin/env bash
# Operator command that removes the syncprov session log from an existing multi-provider
# cluster (#524, docs/changes/issue-524, docs/upgrading.md): status, check, disable.
# Requires Python 3 and kubectl, docker, or the OpenLDAP client tools; see --help.
set -euo pipefail
exec python3 "$(dirname "$0")/lib/replication_sessionlog.py" "$@"
