#!/usr/bin/env bash
# Fixture-based test for the audit export normalizer (issue #24).
#
# No kubectl/cluster involved: this exercises the exact awk extraction files
# and the exact scripts/lib/audit-normalize.py that export-audit-log.sh
# itself calls, against fixture LDIF/container-log input in
# scripts/test/fixtures/. That is the same split export-audit-log.sh uses —
# "fetch from kubectl" (untestable without a cluster, and already covered
# live by .github/workflows/security-e2e.yml's "Verify the audit export
# script" step) vs "turn already-fetched text into NDJSON" (pure, and what
# this test actually proves).
#
# Run: ./scripts/test/test-export-audit-log.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
lib_dir="${here}/../lib"
fixtures="${here}/fixtures"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

# One pod's worth of the three sources. Order here is deliberately NOT
# significant — audit-normalize.py sorts before assigning `seq` (see its own
# module docstring and check 8 below) — this is just the order
# export-audit-log.sh's run_export happens to fetch things in.
extract() {
  awk -v pod=test-pod-0 -f "${lib_dir}/parse-auditlog.awk" "${fixtures}/auditlog-container.log"
  grep -E 'do_syncrep2: rid=[0-9]+ CSN too old, ignoring [^ ]+ \(.*\)$' "${fixtures}/replication-container.log" \
    | awk -v pod=test-pod-0 -f "${lib_dir}/parse-replication-conflict.awk"
  awk -v pod=test-pod-0 -f "${lib_dir}/parse-accesslog.awk" "${fixtures}/accesslog.ldif"
}

normalize() {
  extract | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org"
}

normalize > "${work}/run1.ndjson" 2>"${work}/run1.stderr"
normalize > "${work}/run2.ndjson" 2>"${work}/run2.stderr"

# 1. Deterministic replay: two runs against the same unchanged fixture input
# must be byte-identical, seq included.
if diff -u "${work}/run1.ndjson" "${work}/run2.ndjson" >"${work}/replay.diff"; then
  ok "two normalizer runs produced byte-identical output"
else
  bad "normalizer output is not deterministic across identical runs"
  cat "${work}/replay.diff" >&2
fi

# 2. Output matches the checked-in golden fixture — a normalizer change that
# alters the envelope shape, a derivation, or field ordering shows up here as
# a diff to review, not a silent behavior change.
if diff -u "${fixtures}/expected-normalized.ndjson" "${work}/run1.ndjson" >"${work}/golden.diff"; then
  ok "normalizer output matches scripts/test/fixtures/expected-normalized.ndjson"
else
  bad "normalizer output does not match the golden fixture"
  cat "${work}/golden.diff" >&2
fi

# 3. Every line parses as JSON and carries the envelope fields a SIEM
# integration would key on.
python3 - "${work}/run1.ndjson" <<'PYEOF'
import json
import sys

path = sys.argv[1]
seqs = []
with open(path) as f:
    for lineno, line in enumerate(f, start=1):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            sys.exit(f"line {lineno}: not valid JSON: {exc}")
        for field in ("schemaVersion", "source", "seq", "correlationId", "actor", "op", "result", "privileged", "raw"):
            if field not in rec:
                sys.exit(f"line {lineno}: missing required envelope field {field!r}")
        if rec["schemaVersion"] != "1":
            sys.exit(f"line {lineno}: unexpected schemaVersion {rec['schemaVersion']!r}")
        seqs.append(rec["seq"])

if seqs != list(range(1, len(seqs) + 1)):
    sys.exit(f"seq is not contiguous starting at 1: {seqs}")

print(f"PASS: {len(seqs)} records, all parse as JSON with a full envelope, seq contiguous 1..{len(seqs)}")
PYEOF

# 4. Redaction: the fixture's two userPassword values ("e1NTSEF9..." base64
# blobs) must never appear anywhere in the normalized output, while the
# attribute NAME "userPassword" must still show up in changedAttrs — proving
# the value was stripped and the name was not (AC #4).
if grep -q 'e1NTSEF9' "${work}/run1.ndjson"; then
  bad "a userPassword value leaked into the normalized export"
else
  ok "no userPassword value appears in the normalized export"
fi
if grep -q '"userPassword"' "${work}/run1.ndjson"; then
  ok "userPassword attribute NAME is preserved in changedAttrs"
else
  bad "userPassword attribute name was unexpectedly dropped from changedAttrs"
fi

# 5. Privileged classification: the rootdn's auditlog/accesslog records are
# privileged:true, a non-rootdn actor's (uid=bob) is privileged:false.
if grep -q '"actor":"cn=admin,dc=example,dc=org".*"privileged":true' "${work}/run1.ndjson"; then
  ok "rootdn actor is classified privileged:true"
else
  bad "rootdn actor was not classified privileged:true"
fi
if grep -q '"actor":"uid=bob,ou=people,dc=example,dc=org".*"privileged":false' "${work}/run1.ndjson"; then
  ok "non-rootdn actor is classified privileged:false"
else
  bad "non-rootdn actor was not classified privileged:false"
fi

# 6. objectId: populated from the auditlog delete record's entryUUID line,
# null everywhere the source data has no entryUUID (documented limitation
# for accesslog and replication-conflict-raw).
if grep -q '"objectId":"4f8a3b2e-1111-4c9a-9999-abcdef012345"' "${work}/run1.ndjson"; then
  ok "objectId populated from an auditlog record's entryUUID"
else
  bad "objectId was not populated from the fixture's entryUUID"
fi

# 7. correlationId includes the pod (MED-2): two different pods must not
# collide even with the same rid/CSN or the same second/actor/target.
if grep -q '"correlationId":"auditlog:test-pod-0:' "${work}/run1.ndjson"; then
  ok "correlationId includes the pod"
else
  bad "correlationId does not include the pod"
fi

# 8. Deterministic regardless of retrieval order (MED-3): reversing the raw
# extraction stream's line order must not change the normalized output —
# the normalizer sorts by time/pod/correlationId/raw-hash itself. `sed
# '1!G;h;$!d'` reverses line order portably (no `tac` on macOS).
extract | sed '1!G;h;$!d' | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" > "${work}/shuffled.ndjson" 2>/dev/null
if diff -u "${work}/run1.ndjson" "${work}/shuffled.ndjson" >"${work}/shuffle.diff"; then
  ok "normalizer output is unchanged when the raw extraction stream is reversed"
else
  bad "normalizer output changed when input order was reversed — sorting is not fully deterministic"
  cat "${work}/shuffle.diff" >&2
fi

# 9. --legacy matches a golden byte-for-byte captured from the pre-#24
# script's own extraction logic run against the same fixtures (MED-4) — see
# docs/audit-event-schema.md's "Legacy mode" section. No additive keys, no
# envelope.
extract | python3 "${lib_dir}/audit-normalize.py" --legacy > "${work}/legacy.ndjson" 2>"${work}/legacy.stderr"
if diff -u "${fixtures}/expected-legacy.ndjson" "${work}/legacy.ndjson" >"${work}/legacy.diff"; then
  ok "--legacy output matches the pre-#24 golden fixture byte-for-byte"
else
  bad "--legacy output does not match the pre-#24 golden fixture"
  cat "${work}/legacy.diff" >&2
fi
if grep -q '"schemaVersion"' "${work}/legacy.ndjson"; then
  bad "--legacy output unexpectedly contains envelope fields"
else
  ok "--legacy output carries no envelope fields"
fi

# 10. Filter redaction (HIGH-1): a search filter containing a userPassword
# or token-like assertion has the VALUE redacted, attribute name kept, in
# both default and --legacy output. Exercised against a dedicated fixture
# with two sensitive filters and one benign one, so the benign filter's
# unredacted survival is checked too.
sens_extract() {
  awk -v pod=test-pod-0 -f "${lib_dir}/parse-accesslog.awk" "${fixtures}/accesslog-sensitive-filter.ldif"
}
sens_extract | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" > "${work}/sens-normalized.ndjson" 2>/dev/null
sens_extract | python3 "${lib_dir}/audit-normalize.py" --legacy > "${work}/sens-legacy.ndjson" 2>/dev/null
if diff -u "${fixtures}/expected-sensitive-filter-normalized.ndjson" "${work}/sens-normalized.ndjson" >"${work}/sens-normalized.diff"; then
  ok "sensitive filter values are redacted in default mode (matches golden)"
else
  bad "sensitive filter redaction (default mode) does not match golden"
  cat "${work}/sens-normalized.diff" >&2
fi
if diff -u "${fixtures}/expected-sensitive-filter-legacy.ndjson" "${work}/sens-legacy.ndjson" >"${work}/sens-legacy.diff"; then
  ok "sensitive filter values are redacted in --legacy mode (matches golden)"
else
  bad "sensitive filter redaction (--legacy mode) does not match golden"
  cat "${work}/sens-legacy.diff" >&2
fi
if grep -q 'hunter2\|abc123XYZ' "${work}/sens-normalized.ndjson" "${work}/sens-legacy.ndjson"; then
  bad "a sensitive filter assertion value leaked into output"
else
  ok "no sensitive filter assertion value leaks into either output mode"
fi
if grep -q '"filter":"(uid=alice)"' "${work}/sens-normalized.ndjson"; then
  ok "a benign filter is left unredacted"
else
  bad "a benign filter was unexpectedly altered"
fi

# 11. changedAttrs enforcement (MED-1): a malformed modify line
# ("replace: userPassword <value>" on one line, and a garbage attribute
# name) has its value stripped / the entry dropped, not merely flagged.
awk -v pod=test-pod-0 -f "${lib_dir}/parse-auditlog.awk" "${fixtures}/auditlog-malformed.log" \
  2>"${work}/malformed.stderr" | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" \
  > "${work}/malformed-normalized.ndjson" 2>>"${work}/malformed.stderr"
if diff -u "${fixtures}/expected-malformed-normalized.ndjson" "${work}/malformed-normalized.ndjson" >"${work}/malformed.diff"; then
  ok "malformed changedAttrs input is sanitized to match golden"
else
  bad "malformed changedAttrs handling does not match golden"
  cat "${work}/malformed.diff" >&2
fi
if grep -q 'hunter2\|leaked-on-one-line\|123bad' "${work}/malformed-normalized.ndjson"; then
  bad "a value or a malformed attribute name leaked through changedAttrs"
else
  ok "no leaked value or malformed attribute name in changedAttrs output"
fi
if grep -q 'dropping malformed changedAttrs entry' "${work}/malformed.stderr"; then
  ok "malformed changedAttrs entries are flagged to stderr"
else
  bad "no stderr warning was printed for the malformed changedAttrs entry"
fi

# 12. Malformed JSON input (HIGH-2): a corrupted line is counted, not
# silently dropped. Default mode appends an "exporter"/"summary" record
# naming the drop/emit counts and still exits 0; --legacy has no in-stream
# way to say this without adding a key, so it exits non-zero instead — one
# behavior per mode, both exercised here.
if python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" \
     < "${fixtures}/raw-with-corrupted-line.ndjson" > "${work}/corrupted-normalized.ndjson" 2>"${work}/corrupted.stderr"; then
  ok "default mode exits 0 even with a dropped input line"
else
  bad "default mode exited non-zero on a dropped input line (should exit 0; see summary record)"
fi
if grep -q '"source":"exporter","seq":3,.*"op":"summary".*"dropped":1,"emitted":2' "${work}/corrupted-normalized.ndjson"; then
  ok "a corrupted input line produces an exporter summary record with correct counts"
else
  bad "no correct exporter summary record was produced for the corrupted input line"
  cat "${work}/corrupted-normalized.ndjson" >&2
fi
if python3 "${lib_dir}/audit-normalize.py" --legacy \
     < "${fixtures}/raw-with-corrupted-line.ndjson" > "${work}/corrupted-legacy.ndjson" 2>"${work}/corrupted-legacy.stderr"; then
  bad "--legacy exited 0 despite a dropped input line (should exit non-zero)"
else
  ok "--legacy exits non-zero when an input line is dropped"
fi

# 13. Invalid GeneralizedTime (LOW-1): a calendar-impossible timestamp
# (month 13) is rejected — time becomes null with a warning — rather than
# silently reformatted into an equally-impossible RFC3339 string.
awk -v pod=test-pod-0 -f "${lib_dir}/parse-accesslog.awk" "${fixtures}/accesslog-invalid-time.ldif" \
  | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" \
  > "${work}/invalid-time.ndjson" 2>"${work}/invalid-time.stderr"
if grep -q '"time":null' "${work}/invalid-time.ndjson"; then
  ok "an impossible calendar date normalizes to time:null instead of a bogus RFC3339 string"
else
  bad "an impossible calendar date was not rejected"
  cat "${work}/invalid-time.ndjson" >&2
fi
if grep -q 'could not parse time value' "${work}/invalid-time.stderr"; then
  ok "an impossible calendar date is flagged to stderr, as documented"
else
  bad "no stderr warning was printed for the impossible calendar date"
fi

# 14. Replication-conflict objectId resolution (issue #126):
# Resolves entry DN to entryUUID with one ldapsearch per distinct DN (cached);
# tested offline with a stubbed lookup map via LDAP_STUB_OBJECTID_MAP.
cat <<'EOF' > "${work}/conflict-map.json"
{
  "uid=baseline,ou=chaos,dc=example,dc=org": "99999999-0000-0000-0000-111122223333"
}
EOF
grep -E 'do_syncrep2: rid=[0-9]+ CSN too old, ignoring [^ ]+ \(.*\)$' "${fixtures}/replication-container.log" \
  | awk -v pod=test-pod-0 -f "${lib_dir}/parse-replication-conflict.awk" \
  | LDAP_STUB_OBJECTID_MAP="${work}/conflict-map.json" python3 "${lib_dir}/resolve-conflict-objectid.py" \
  | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" \
  > "${work}/conflict-resolved.ndjson" 2>"${work}/conflict-resolved.stderr"

if grep -q '"target":"uid=baseline,ou=chaos,dc=example,dc=org".*"objectId":"99999999-0000-0000-0000-111122223333"' "${work}/conflict-resolved.ndjson"; then
  ok "replication-conflict entry DN resolved to entryUUID as objectId via stub map"
else
  bad "replication-conflict entry DN was not resolved to objectId"
  cat "${work}/conflict-resolved.ndjson" >&2
fi
if grep -q '"target":"uid=other,ou=chaos,dc=example,dc=org".*"objectId":null' "${work}/conflict-resolved.ndjson"; then
  ok "unmapped replication-conflict entry DN leaves objectId as null"
else
  bad "unmapped replication-conflict entry DN did not leave objectId as null"
fi

# 15. Tamper-evident hash chaining (--chain and verify-audit-chain.py, issue #126):
# A valid chain passes; mutating a middle record or deleting a record both fail.
extract | python3 "${lib_dir}/audit-normalize.py" --admin-dn "cn=admin,dc=example,dc=org" --chain \
  > "${work}/chained.ndjson" 2>"${work}/chained.stderr"

if python3 "${here}/../verify-audit-chain.py" "${work}/chained.ndjson" >"${work}/verify-valid.stdout" 2>&1; then
  ok "valid audit chain passes verify-audit-chain.py"
else
  bad "valid audit chain failed verify-audit-chain.py"
  cat "${work}/verify-valid.stdout" >&2
fi

# Mutate a middle record's payload (seq 3)
sed '3s/"result":"unknown"/"result":"success"/' "${work}/chained.ndjson" > "${work}/chained-mutated.ndjson"
if python3 "${here}/../verify-audit-chain.py" "${work}/chained-mutated.ndjson" >/dev/null 2>&1; then
  bad "verify-audit-chain.py unexpectedly passed on mutated middle record"
else
  ok "verify-audit-chain.py correctly rejects mutated middle record"
fi

# Delete a middle record (seq 3)
sed '3d' "${work}/chained.ndjson" > "${work}/chained-deleted.ndjson"
if python3 "${here}/../verify-audit-chain.py" "${work}/chained-deleted.ndjson" >/dev/null 2>&1; then
  bad "verify-audit-chain.py unexpectedly passed on deleted record"
else
  ok "verify-audit-chain.py correctly rejects deleted record"
fi

# 16. Mutual exclusion of --legacy and --chain (D9):
# The combination must be rejected with exit code 2 and a clear error message
# in both export-audit-log.sh wrapper and audit-normalize.py.
if python3 "${lib_dir}/audit-normalize.py" --legacy --chain < /dev/null >"${work}/norm-legacy-chain.out" 2>"${work}/norm-legacy-chain.err"; then
  bad "audit-normalize.py accepted --legacy --chain (should reject with exit 2)"
else
  if grep -q -- '--chain cannot be used with --legacy' "${work}/norm-legacy-chain.err"; then
    ok "audit-normalize.py rejects --legacy --chain combination with documented error"
  else
    bad "audit-normalize.py rejected --legacy --chain but with unexpected error message"
    cat "${work}/norm-legacy-chain.err" >&2
  fi
fi

if "${here}/../export-audit-log.sh" --legacy --chain >"${work}/export-legacy-chain.out" 2>"${work}/export-legacy-chain.err"; then
  bad "export-audit-log.sh accepted --legacy --chain (should reject with exit 2)"
else
  if grep -q -- '--chain cannot be used with --legacy' "${work}/export-legacy-chain.err"; then
    ok "export-audit-log.sh wrapper rejects --legacy --chain combination with documented error"
  else
    bad "export-audit-log.sh rejected --legacy --chain but with unexpected error message"
    cat "${work}/export-legacy-chain.err" >&2
  fi
fi

# 17. Tail truncation detection requires --expected-head (D10):
# Without --expected-head, tail truncation is undetectable because the remaining
# prefix forms a valid chain from genesis. With --expected-head, tail truncation fails.
expected_head=$(tail -n 1 "${work}/chained.ndjson" | python3 -c 'import json, sys; print(json.loads(sys.stdin.read())["hash"])')
if [ -z "$expected_head" ]; then
  bad "could not extract expected head hash from chained.ndjson"
else
  # Assert valid chain passes with --expected-head
  if python3 "${here}/../verify-audit-chain.py" --expected-head "$expected_head" "${work}/chained.ndjson" >/dev/null 2>&1; then
    ok "verify-audit-chain.py passes valid chain when --expected-head matches"
  else
    bad "verify-audit-chain.py failed valid chain with matching --expected-head"
  fi

  # Delete the tail (last) record
  sed '$d' "${work}/chained.ndjson" > "${work}/chained-tail-truncated.ndjson"

  # Without --expected-head, tail deletion passes (undetectable from stream alone)
  if python3 "${here}/../verify-audit-chain.py" "${work}/chained-tail-truncated.ndjson" >/dev/null 2>&1; then
    ok "tail truncation passes verify-audit-chain.py without --expected-head (as documented)"
  else
    bad "tail truncation unexpectedly failed verify-audit-chain.py without --expected-head"
  fi

  # With --expected-head, tail deletion fails
  if python3 "${here}/../verify-audit-chain.py" --expected-head "$expected_head" "${work}/chained-tail-truncated.ndjson" >"${work}/verify-tail-truncated.err" 2>&1; then
    bad "verify-audit-chain.py unexpectedly passed on tail-truncated chain with --expected-head"
  else
    if grep -q "chain head hash mismatch" "${work}/verify-tail-truncated.err"; then
      ok "verify-audit-chain.py rejects tail truncation when --expected-head is asserted"
    else
      bad "verify-audit-chain.py rejected tail-truncated chain but without expected error message"
      cat "${work}/verify-tail-truncated.err" >&2
    fi
  fi
fi

# 17b. A "attr:: <base64>" value comes from log/LDIF text, so it must never be
# able to run anything: a quote in it used to end the shell string the awk
# parsers built around `base64 -d`. The command only creates a marker file in
# this test's own temp directory.
marker="${work}/b64-injected"
printf '# add 1 dc=example,dc=org cn=x IP=1 conn=1\ndn:: %s\n' "';touch ${marker};'" > "${work}/inject-audit.log"
printf 'dn: reqStart=1,cn=accesslog\nreqStart: 1\nreqDN:: %s\n' "';touch ${marker}.access;'" > "${work}/inject-access.ldif"
awk -v pod=test-pod-0 -f "${lib_dir}/parse-auditlog.awk" "${work}/inject-audit.log" >"${work}/inject-audit.ndjson" 2>/dev/null
awk -v pod=test-pod-0 -f "${lib_dir}/parse-accesslog.awk" "${work}/inject-access.ldif" >"${work}/inject-access.ndjson" 2>/dev/null
if [ -e "$marker" ]; then bad "parse-auditlog.awk ran a command taken from a dn:: line"
else ok "parse-auditlog.awk runs nothing from a dn:: line"; fi
if [ -e "${marker}.access" ]; then bad "parse-accesslog.awk ran a command taken from a reqDN:: line"
else ok "parse-accesslog.awk runs nothing from a reqDN:: line"; fi

# Valid base64 still decodes: UTF-8, and only the first line of a multi-line
# value (the parsers' long-standing behaviour).
utf8_b64=$(printf 'uid=\355\231\215\352\270\270\353\217\231,dc=example,dc=org' | base64 | tr -d '\n')
multi_b64=$(printf 'uid=a+b/c,dc=x\nsecond line' | base64 | tr -d '\n')
printf '# add 1 dc=example,dc=org cn=x IP=1 conn=1\ndn:: %s\n# add 2 dc=example,dc=org cn=x IP=1 conn=2\ndn:: %s\n' \
  "$utf8_b64" "$multi_b64" > "${work}/valid-b64.log"
awk -v pod=test-pod-0 -f "${lib_dir}/parse-auditlog.awk" "${work}/valid-b64.log" >"${work}/valid-b64.ndjson"
printf '"entryDn":"uid=\355\231\215\352\270\270\353\217\231,dc=example,dc=org"\n"entryDn":"uid=a+b/c,dc=x"\n' >"${work}/valid-b64.expected"
if grep -o '"entryDn":"[^"]*"' "${work}/valid-b64.ndjson" | diff -u "${work}/valid-b64.expected" - >&2; then
  ok "valid base64 DNs (UTF-8, multi-line) decode as before"
else
  bad "valid base64 DNs no longer decode as before"
fi

# 18. End-to-end privileged-action correlation (issue #161's in-bounds audit
# slice; the break-glass workflow half of #161 is out of scope per
# docs/product-boundary.md's D1 — see AGENTS.md/PR description). This is not
# a new capability: it asserts, on the existing fixture data, that a
# privileged rootdn write is correlatable end-to-end through the export
# pipeline back to that actor — one NDJSON record carries actor, target,
# op, privileged:true, and a correlationId that itself embeds both the
# actor and target DNs (see docs/audit-event-schema.md's "correlationId"
# section), so a SIEM does not have to trust the `privileged` flag alone.
if python3 - "${work}/run1.ndjson" <<'PYEOF'
import json
import sys

path = sys.argv[1]
admin_dn = "cn=admin,dc=example,dc=org"
target_dn = "uid=alice,ou=people,dc=example,dc=org"
found = None
with open(path) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        if (
            rec.get("source") == "auditlog"
            and rec.get("op") == "modify"
            and rec.get("actor") == admin_dn
            and rec.get("target") == target_dn
            and rec.get("privileged") is True
        ):
            found = rec
            break

if found is None:
    sys.exit("no privileged rootdn modify record found correlating actor+target+op")

corr = found["correlationId"]
if admin_dn not in corr or target_dn not in corr:
    sys.exit(f"correlationId does not embed both actor and target DN: {corr!r}")

print(f"correlatable: privileged rootdn modify on {target_dn!r} (correlationId={corr!r})")
PYEOF
then
  ok "a privileged rootdn action is correlatable to that actor through the export pipeline (#161 audit slice)"
else
  bad "privileged rootdn action was not correlatable end-to-end through the export pipeline"
fi

# 19. Bytes that are not UTF-8 reach the log and the accesslog (a client chose
# them). They must cost no record, whatever locale the operator runs in: BSD awk
# used to abort, BSD grep to skip the line and Python to die on them. Stub
# kubectl and get-credentials.sh, the real export script and libraries.
utf8_locale=C.UTF-8
if locale -a 2>/dev/null | grep -x 'en_US.UTF-8' >/dev/null; then utf8_locale=en_US.UTF-8; fi
bytes="${work}/bytes"
mkdir "$bytes" "${bytes}/bin" "${bytes}/scripts"
cp "${here}/../export-audit-log.sh" "${bytes}/scripts/"
cp -R "$lib_dir" "${bytes}/scripts/lib"
printf '#!/bin/sh\nprintf stub-password\n' >"${bytes}/scripts/get-credentials.sh"
{
  printf '# add 1 dc=example,dc=org cn=x IP=1 conn=1\ndn: cn=a,dc=x\n'
  printf '# add 2 dc=example,dc=org cn=x IP=1 conn=2\ndn: cn=\377,dc=x\n'
  printf '# add 3 dc=example,dc=org cn=x IP=1 conn=3\ndn: cn=c,dc=x\n'
  printf 'x do_syncrep2: rid=001 CSN too old, ignoring 20260101000000.000000Z#000000#001#000000 (uid=\377,dc=x)\n'
} >"${bytes}/log"
printf 'dn: reqStart=1,cn=accesslog\nreqStart: 20260101000000.000000Z\nreqDN: uid=\377,dc=x\n\ndn: reqStart=2,cn=accesslog\nreqStart: 20260101000001.000000Z\nreqDN: uid=b,dc=x\n' >"${bytes}/accesslog"
cat >"${bytes}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in
  *' logs '*) cat "$STUB_DIR/log" ;;
  *cn=accesslog*) cat >/dev/null; cat "$STUB_DIR/accesslog" ;;
  *' exec '*) cat >/dev/null ;;
  *spec.replicas*) echo 1 ;;
  *LDAP_ADMIN_DN*) printf 'cn=admin,dc=example,dc=org' ;;
esac
STUB
chmod +x "${bytes}/bin/kubectl" "${bytes}/scripts/"*.sh
rc=0
STUB_DIR="$bytes" PATH="${bytes}/bin:${PATH}" LC_ALL="$utf8_locale" \
  "${bytes}/scripts/export-audit-log.sh" -n stub -r stub >"${bytes}/out" 2>"${bytes}/err" || rc=$?
count=$(wc -l <"${bytes}/out" | tr -d ' ')
if [ "$rc" = 0 ] && [ "$count" = 6 ]; then
  ok "invalid UTF-8 loses no audit record (${utf8_locale})"
else
  bad "invalid UTF-8 under ${utf8_locale}: rc ${rc}, ${count} of 6 records"
  tail -3 "${bytes}/err" >&2
fi

if [ "$fail" != 0 ]; then
  echo "one or more audit export normalizer checks FAILED" >&2
  exit 1
fi
echo "all audit export normalizer checks passed"
