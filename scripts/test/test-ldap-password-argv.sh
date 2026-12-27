#!/usr/bin/env bash
# The directory admin password must never be on a command line: process lists
# show it to other users on the operator host and inside the pod.
#
# No cluster involved: export-audit-log.sh runs from a temp copy against a stub
# kubectl (and a stub get-credentials.sh) that record what they are given.
#
# Run: ./scripts/test/test-ldap-password-argv.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail=0
ok() { printf 'PASS: %s\n' "$1"; }
bad() { printf 'FAIL: %s\n' "$1" >&2; fail=1; }

secret=argv-probe-secret
mkdir "${work}/bin" "${work}/scripts"
cp "${here}/../export-audit-log.sh" "${work}/scripts/"
cp -R "${here}/../lib" "${work}/scripts/lib"
printf '#!/bin/sh\nprintf %%s %s\n' "$secret" > "${work}/scripts/get-credentials.sh"
cat > "${work}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_DIR/argv"
case "$*" in
  *' logs '*) cat "$STUB_LOG" ;;
  *' exec '*)
    case "$*" in *'/dev/stdin'*)
      cat > "$STUB_DIR/stdin"
      printf '%s\n' "$(cat "$STUB_DIR/stdin")" >> "$STUB_DIR/passwords"
      wc -c < "$STUB_DIR/stdin" | tr -d ' ' >> "$STUB_DIR/sizes" ;;
    esac
    printf 'dn: x\nentryUUID: 99999999-0000-0000-0000-111122223333\n' ;;
  *spec.replicas*) echo 1 ;;
  *LDAP_ADMIN_DN*) printf 'cn=admin,dc=example,dc=org' ;;
esac
STUB
chmod +x "${work}/bin/kubectl" "${work}/scripts/"*.sh

STUB_DIR="$work" STUB_LOG="${here}/fixtures/replication-container.log" PATH="${work}/bin:${PATH}" \
  "${work}/scripts/export-audit-log.sh" -n stub -r stub >"${work}/out" 2>"${work}/err" \
  || { bad "export-audit-log.sh failed against the stub"; cat "${work}/err" >&2; }

if grep -q 'cn=accesslog' "${work}/argv" && grep -q 'entryUUID' "${work}/argv"; then
  ok "both LDAP lookups (accesslog export and conflict objectId) ran"
else
  bad "an LDAP lookup did not run; the check below would prove nothing"
fi
if grep -q "$secret" "${work}/argv"; then
  bad "the admin password is on a command line: $(grep -m1 "$secret" "${work}/argv" | sed "s/${secret}/<password>/g")"
else
  ok "the admin password is on no kubectl or ldapsearch command line"
fi
# ldapsearch -y takes the whole input, so a trailing newline would break the bind.
if [ -f "${work}/passwords" ] && ! grep -qvx "$secret" "${work}/passwords" \
   && ! grep -qvx "${#secret}" "${work}/sizes"; then
  ok "the password arrives on standard input with no trailing newline"
else
  bad "the password did not arrive exactly on standard input"
fi

# detect-config-drift.sh execs into every pod. This stub runs the requested
# in-pod command for real (against a stub ldapsearch), so a password spliced
# into a shell string is visible here: in argv, and as a marker file if it
# escapes its quoting.
marker="${work}/marker"
hostile="pw ' ; : > ${marker} ; ' 비밀 end"
drift="${work}/drift"
mkdir "$drift" "${drift}/bin" "${drift}/pod" "${drift}/scripts"
cp "${here}/../detect-config-drift.sh" "${drift}/scripts/"
cp -R "${here}/../lib" "${drift}/scripts/lib"
printf '%s' "$hostile" > "${drift}/password"
printf '#!/bin/sh\ncat "%s"\n' "${drift}/password" > "${drift}/scripts/get-credentials.sh"
cat > "${drift}/bin/kubectl" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_DIR/argv"
case "$*" in
  *' exec '*)
    while [ "$1" != -- ]; do
      [ "$1" != -i ] || stdin=1
      shift
    done
    shift
    # Like kubectl, forward stdin only with -i.
    [ -n "${stdin:-}" ] || exec </dev/null
    PATH="$STUB_DIR/pod:$PATH" exec "$@" ;;
  *spec.replicas*) echo 2 ;;
  *'get statefulset -l'*) echo stub ;;
esac
STUB
cat > "${drift}/pod/ldapsearch" <<'STUB'
#!/usr/bin/env bash
printf 'ldapsearch %s\n' "$*" >> "$STUB_DIR/argv"
case " $* " in
  *' -y /dev/stdin '*) cat > "$STUB_DIR/stdin" ;;
esac
printf 'dn: cn=config\ncn: config\nentryUUID: %s\n' "$RANDOM"
cat "$STUB_DIR/syncrepl" 2>/dev/null || printf 'olcSyncrepl: credentials="repl-value"\n'
STUB
chmod +x "${drift}/bin/kubectl" "${drift}/pod/ldapsearch" "${drift}/scripts/"*.sh
drift_run() {
  STUB_DIR="$drift" PATH="${drift}/bin:${PATH}" "${drift}/scripts/detect-config-drift.sh" -n stub "$@"
}
if drift_run --baseline >"${drift}/baseline" 2>"${drift}/err" \
   && [ "$(grep -c '^dn: cn=config' "${drift}/baseline")" = 2 ] \
   && ! grep -q 'repl-value' "${drift}/baseline" \
   && drift_run --check "${drift}/baseline" >"${drift}/check" 2>&1; then
  ok "detect-config-drift.sh takes a baseline and checks it with a quoted, spaced, UTF-8 password"
else
  bad "detect-config-drift.sh failed with a quoted, spaced, UTF-8 password"
fi
# The stored line can hold the password in a baseline of an earlier version, and
# --check prints its lines. $1 = line in the baseline, $2 = line on the server.
syncrepl_check() {
  printf '%s\n' "$2" > "${drift}/syncrepl"
  awk -v new="$1" '/^olcSyncrepl/ { print new; next } { print }' "${drift}/baseline" > "${drift}/old"
  drift_run --check "${drift}/old" >"${drift}/check" 2>&1
}
b64() { printf 'olcSyncrepl:: %s' "$(printf '%s' "$1" | base64 | tr -d '\n')"; }
plain='credentials="OLDMARK" searchbase="dc=x"'
quote='credentials="OLD"OLDMARK" searchbase="dc=x"'
utf8='credentials="OLDMARK비" searchbase="dc=x"'
leak="OLDMARK|비|$(printf '%s' "$utf8" | base64 | cut -c1-20)"
same() { # name, baseline line, server line
  if syncrepl_check "$2" "$3" && ! grep -qE "$leak" "${drift}/check"; then ok "old baseline, $1: no drift, nothing printed"
  else bad "old baseline, $1: drift reported or password printed"; fi
}
same "plain password" 'olcSyncrepl: credentials="<redacted>" searchbase="dc=x"' "olcSyncrepl: $plain"
same "password with a quote" 'olcSyncrepl: credentials="<redacted>"OLDMARK" searchbase="dc=x"' "olcSyncrepl: $quote"
same "password that is not ASCII" "$(b64 "$utf8")" "$(b64 "$utf8")"
changed() { # name, baseline line, server line
  if ! syncrepl_check "$2" "$3" && grep -q 'drift detected' "${drift}/check" \
     && ! grep -qE "$leak" "${drift}/check"; then ok "$1 is reported without the password"
  else bad "$1 is missed, or the password is printed"; fi
}
changed "a setting inserted behind the password" "olcSyncrepl: $plain" \
  'olcSyncrepl: credentials="OLDMARK" tls_reqcert="never" searchbase="dc=x"'
changed "a changed setting on a base64 line" "$(b64 "$utf8")" "$(b64 "${utf8/dc=x/dc=y}")"
rm "${drift}/syncrepl"
sed 's/^cn: config$/cn: changed/' "${drift}/baseline" > "${drift}/old"
if drift_run --check "${drift}/old" >"${drift}/check" 2>&1; then
  bad "detect-config-drift.sh misses a real change"
else
  ok "detect-config-drift.sh still reports a real change"
fi
if [ -e "$marker" ]; then
  bad "the password escaped into the pod's shell (marker created)"
else
  ok "the password is not evaluated by a shell"
fi
if grep -qF '비밀' "${drift}/argv"; then
  bad "detect-config-drift.sh puts the password on a command line"
else
  ok "detect-config-drift.sh puts the password on no command line"
fi
if cmp -s "${drift}/stdin" "${drift}/password"; then
  ok "detect-config-drift.sh sends the password on stdin, byte for byte"
else
  bad "detect-config-drift.sh did not send the password on stdin"
fi

# The incident bundle calls the drift check; it must still report through it.
cp "${here}/../export-incident-evidence.sh" "${drift}/scripts/"
: > "${drift}/empty"
if STUB_DIR="$drift" PATH="${drift}/bin:${PATH}" "${drift}/scripts/export-incident-evidence.sh" \
     -b dc=example,dc=org --skip-health --monitor-ldif "${drift}/empty" \
     --replication-ldif "${drift}/empty" --audit-log-file "${drift}/empty" \
     --k8s-namespace stub --config-drift-baseline "${drift}/baseline" \
     -o "${drift}/bundle" >"${drift}/bundle.log" 2>&1 \
   && grep -q '^no drift detected across 2 pod' "${drift}/bundle/config-drift.txt"; then
  ok "export-incident-evidence.sh still gets the drift result"
else
  bad "export-incident-evidence.sh did not get the drift result"
  cat "${drift}/bundle.log" "${drift}/bundle/config-drift.txt" >&2 || true
fi

# Siblings: nothing under scripts/, charts/ or image/, nor the Makefile or a
# compose file, puts a password on a command line or splices a value into a
# `sh -c` string. The guard first proves itself on known forms.
# Limits: it reads text, not shell or YAML. A `sh -c` string is followed across
# lines only when it is single-quoted; a double-quoted one spanning several lines
# and an exec list (`["sh", "-c", ...]`) are not. Markdown is not read.
if python3 - "${here}/../.." <<'PY'
import fnmatch, pathlib, re, sys

FLAG = r"(?<![\w-])"
TOOL = re.compile(r"\bldap(search|add|modify|delete|passwd|whoami|compare|modrdn|exop|vc|url)\b|\$\{?tool\b")
RULES = [
    ("-w with a value from a variable", None, FLAG + r"""-w\s*=?\s*(\\?["'])?\\?\$"""),
    ("-w with a literal on an LDAP tool", TOOL, FLAG + r"""-w(\s*["']|\s+)?(?<![$])(?=[^\s"'$\\|;&)-])"""),
    ("ldappasswd -s/-a", re.compile(r"\bldappasswd\b"), FLAG + r"-[sa](\s*[^\s]|[\"'],)"),
    ("secret as name=value argument", None,
     r"""(?<![\w-])(--set[a-z-]*|--from-literal|--env|--data[a-z-]*|-e|-s|-d)(\s+|=)\\?["']?"""
     r"""(?![^\s"'=]*existing)[^\s"'=]*(?i:password|passwd|secret|credential)[^\s"'=]*=(?!\s|$|["'](\s|$))"""),
    ("--password value", None, FLAG + r"""--password(\s+|=)(\\?["'])?[^\s-]"""),
    ("value spliced into a sh -c string", None,
     r"""\b(sh|bash)\s+-[a-z]*c\s+("([^"\\]|\\.)*?(?<!\\)\$|\$|'[^']*'"?\$)"""),
    ("-w in an argument list", None, r"""["']-w["']\s*,"""),
]


# Across lines: a single-quoted `sh -c` body that is closed and then followed by
# a value. The one-line form is left to RULES.
SPLICED = re.compile(r"""\b(sh|bash)[ \t]+-[a-z]*c[ \t]+'[^']*'"?\$""")


def hits(text):
    code = re.sub(r"(?m)^[ \t]*#.*$", "", text)
    for match in SPLICED.finditer(code):
        if "\n" in match.group():
            yield (code.count("\n", 0, match.start()) + 1, "value spliced into a multi-line sh -c string",
                   " ".join(match.group().split()))
    number, pending, first = 0, "", 0
    for number, line in enumerate(text.splitlines(), 1):
        first = first or number
        if line.endswith("\\") and not line.lstrip().startswith("#"):
            pending += line[:-1] + " "
            continue
        logical, pending, start, first = pending + line, "", first, 0
        if logical.lstrip().startswith("#"):
            continue
        for name, needs, pattern in RULES:
            if (needs is None or needs.search(logical)) and re.search(pattern, logical):
                yield start, name, logical.strip()
                break


MUST_FLAG = [
    """ldapsearch -w "$x" -b dc""", """ldapsearch -w '$x'""", """ldapsearch -w "${x}" """,
    """ldapsearch -w$x""", """ldapsearch -w "$(cat f)" """, """-D "\\$DN" -w "\\$PW" """,
    """args=(-w "$pw")""", """"ldapsearch -D 'cn=admin' -w '${password}' -b cn=config" """,
    """ldapwhoami -x -w hunter2""", """"$tool" -w secret""", """ldappasswd -s "$new" uid=a""",
    """ldappasswd -a old -T f""", """helm install --set auth.adminPassword="$password" """,
    """--set-string "ui.session.secret=$S" """, """kcadm.sh update -s "config.bindCredential=[\\"$PW\\"]" """,
    """docker run -e LDAP_ADMIN_PASSWORD="$pw" img""", """client --password "$pw" """,
    """kubectl exec p -- sh -c "echo '$value'" """, """sh -c "$cmd" """,
    "kubectl exec p -- sh -c \\\n  \"ldapsearch -b '${base}'\"",
    "kubectl exec p -- sh -c '\n  ldapsearch -b '\"$base\"'\n'", "sh -ec '\n  echo\n'$x",
    """['ldapsearch', '-w', password]""",
]
MUST_PASS = [
    """ldapsearch -y /dev/stdin -b "$base" -s sub""", """grep -w root file""", """wc -w < "$f" """,
    """curl -w '%{http_code}' url""", """ldappasswd -x -y f -T /dev/stdin uid=a""",
    """--set tls.existingSecret=server-tls""", """--password-file "$f" """,
    """sh -c 'printf %s "$LDAP_ROOT_DN"' """, """sh -c "cat \\$HOME/x" """, """# ldapsearch -w "$x" """,
    "sh -c '\n  ldapsearch -b \"$base\"\n' sh \"$x\"",
]
failed = [f"guard misses: {c!r}" for c in MUST_FLAG if not list(hits(c))]
failed += [f"guard false positive: {c!r}" for c in MUST_PASS if list(hits(c))]

# (file glob, text on the hit, why it may stay). An entry that matches nothing fails.
EXCEPTIONS = [
    ("scripts/bench-*.sh", "-w bench-not-a-real-secret",
     "published dummy for a container the benchmark creates and removes"),
    ("scripts/bench-*.sh", "LDAP_ADMIN_PASSWORD=bench-not-a-real-secret", "the same published dummy"),
    ("scripts/dev/keycloak-local.sh", '--password "$KC_ADMIN_PW"',
     "the same published login; kcadm.sh otherwise prompts for it"),
    ("scripts/dev/keycloak-local.sh", "-d password=<pw>", "help text with a placeholder"),
    ("scripts/dev/keycloak-local.sh", 'KC_BOOTSTRAP_ADMIN_PASSWORD="$KC_ADMIN_PW"',
     "published local-only Keycloak login, loopback only"),
    ("scripts/verify-chart-schema.sh", '"auth.adminPassword=$ADMIN_PASSWORD"', "dummy constant, helm template only"),
    ("scripts/verify-chart-schema.sh", '"ui.session.secret=$SESSION_SECRET"', "dummy constant, helm template only"),
    ("scripts/check-versions.sh", "=render-only-", "dummy literal, helm template only"),
    ("scripts/render-alert-rules.sh", "auth.adminPassword=render-only", "dummy literal, helm template only"),
    ("scripts/get-credentials.sh", 'rather than -w "$(...)"', "help text warning against the form"),
]
root = pathlib.Path(sys.argv[1]).resolve()
paths = [root / "Makefile", *root.glob("*compose*.y*ml")]
for top in ("scripts", "charts", "image"):
    paths += root.joinpath(top).rglob("*")
suffixes = (".sh", ".py", ".awk", ".yaml", ".yml", ".tpl", ".txt")
used = set()
for path in sorted(paths):
    rel = path.relative_to(root).as_posix()
    # scripts/test/ is not scanned: its harnesses hand fixed passwords from this
    # repository to containers and clusters they create themselves.
    if not path.is_file() or rel.startswith("scripts/test/") \
            or (path.name != "Makefile" and path.suffix not in suffixes):
        continue
    for number, name, line in hits(path.read_text(encoding="utf-8")):
        for index, (glob, text, _) in enumerate(EXCEPTIONS):
            if fnmatch.fnmatch(rel, glob) and text in line:
                used.add(index)
                break
        else:
            failed.append(f"{rel}:{number}: {name}: {line[:160]}")
failed += [f"unused exception: {e[0]}: {e[1]}" for i, e in enumerate(EXCEPTIONS) if i not in used]
print("\n".join(failed), file=sys.stderr)
sys.exit(1 if failed else 0)
PY
then
  ok "no script, chart or image file puts a password on a command line"
else
  bad "password-on-argv guard failed (see above)"
fi

exit "$fail"
