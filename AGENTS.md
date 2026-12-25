# ldapium

Canonical agent contract; carries only what the READMEs, `CONTRIBUTING.md` and `RELEASING.md` do not make safe to derive.

Change workflow, risk classes and evidence follow the OpenForge docs: https://github.com/dasomel/openforge/blob/main/docs/change-management.md and https://github.com/dasomel/openforge/blob/main/docs/agent-engineering.md. For research-evidence capture see `research/README.md` (opportunistic, never a blocking gate).

For OpenLDAP configuration, directory operations, replication, LDAP auth, backup/restore, upgrade, or LDAP-backed API/UI behavior, load `.agents/skills/ldapium-directory-change/SKILL.md`.

## Rules

- Exported API changes, LDAP schema/operation semantics, privilege/credential handling, destructive directory actions and bulk operations are design changes, not routine edits.
- Keep DNs and low-level LDAP details behind the domain/service abstraction.
- Use integration/E2E evidence for LDAP, auth, backup/restore, upgrade and browser behavior when unit tests cannot prove the real path; unrelated trivial changes don't need it.
- Shared/production/destructive/release/credential/external mutations need explicit authorization.

## Local Docker/LDAP verification

- macOS/Colima: bind-mounting a file so a non-root container user (e.g. `ldap`, uid 999) can read it silently fails with "not readable" even at `644` — UID mapping across the VM boundary differs from native Linux. Build a throwaway derived image instead (`FROM ldapium:e2e`, `COPY`, `chown ldap:ldap`, `USER ldap`).
- `docker exec <container> <cmd> <<'EOF' ... EOF` does nothing — exit 0, no output, no error — without `docker exec -i`; the heredoc never reaches stdin. Always pass `-i` when piping LDIF into `ldapadd`/`ldapmodify`.
- `ldapium:e2e` is the image tag most workflows build against; `replication-chaos-e2e` uses `ldapium:chaos`, `security-e2e` and `sssd-e2e` use `ldapium:security` (the workflow's own `docker build -t` line is authoritative). Rebuild after any `image/entrypoint.sh` change: `docker build -t ldapium:e2e -f image/Dockerfile ./image`.

## Non-obvious OpenLDAP / entrypoint.sh behavior

- `olcAccessLogSuccess: TRUE` means "log only successful requests": failed binds and denied searches vanish from `cn=accesslog`. `FALSE` logs failures too (what the entrypoint sets).
- `olcAccessLogOps: reads` is `compare, search` only; `bind` is in the separate `session` group. List `bind` explicitly to audit authentication attempts.
- Multi-provider replication (`olcMultiProvider: TRUE`, the chosen topology) resolves same-entry conflicts by `entryCSN` timestamp, last-write-wins, not by node count. An isolated node's later-timestamped write can silently beat a two-node majority's, and nothing logs the conflict.
- In stock OpenLDAP 2.6.15/2.6.16, last-write-wins is not guaranteed for two writes to the same entry landing on two providers within milliseconds (`syncrepl.c` `retry_diff`, upstream [ITS#10664](https://bugs.openldap.org/show_bug.cgi?id=10664), #432). The image carries a fix (`image/patches/openldap-2.6.16-its-retry-diff.patch`, removal tracked in #471); what follows applies to any image built without it: the earlier-CSN node logs `syncrepl_entry … be_modify (122)` then `(0)` and keeps a wrong entry (plain attribute deleted, or its own `userPassword` with no `entryCSN`/`modifiersName`/`modifyTimestamp`). Both nodes' `contextCSN` already cover both writes, so nothing re-converges until the next write to that entry and `LDAPiumContextCSNDivergence` stays silent. Measured ~0.9 % of simultaneous plain replaces. Treat any two-provider same-entry race as able to lose data, not just to pick a winner.
- The syncprov session log (`olcSpSessionlog`) loses changes for a returning provider while `contextCSN` looks equal (#524), so new overlays get none. Never change it on one node or at start-up: a mixed cluster can delete good data everywhere (`docs/changes/issue-524`, `scripts/replication-sessionlog.sh`).
- ACL `search` vs `read` on the `entry` pseudo-attribute differ: `search` lets slapd use an entry as a search base or traverse it without ever returning it; `read` makes it returnable. `LDAP_ANONYMOUS_READ_BASE` scopes anonymous `read` to a subtree and leaves `by anonymous search` on `entry` elsewhere, so root-base `(uid=x)` lookups work while everything outside the base stays hidden. A filter on an attribute the identity has no `search` access to evaluates undefined (even `(objectClass=*)`), so those entries never match. Live-verified; see the `#__ANON_READ_ACCESS__` comment in `image/entrypoint.sh`.

- serverID 1 on an empty volume creates the directory only when every listed peer is proven empty (#528); otherwise it joins or waits. A waiting node is healthy but has no directory and rejects binds: tests must wait for a base-DN search, and a node whose peers never start needs `touch /var/lib/openldap/run/confirm-new-cluster`.
- A replicated node that did not create the directory is closed until `$DATA_DIR/.first-sync` says `done` (#534, `docs/changes/issue-534`): tests wait for `starting slapd (pid 1)` and a base search, not for health or for the base DN alone (the rootDN sees a partial copy). Anything that writes a database offline must write `done`. Never let a control decision read slapd's log (clients write text into it), and never let a first copy reconnect its consumer.

## Attribute exposure

`userPassword` must never reach an HTTP response, even hashed. It is a hard denylist (`entryRedactedAttrs` in `ui/backend/internal/ldapclient/tree.go`), not something directory ACLs are trusted to gate: a root/admin bind bypasses ACLs, so any handler requesting `"*"` and returning attributes verbatim needs its own check.

## Testing philosophy

LDAP-wire code (`Bind`, `Ping`, search/dial paths) has no unit tests and isn't meant to: there is no injectable interface for `*ldap.Conn`. Unit-test pure helpers (escaping, DTO mapping, filter building) with `ldap.NewEntry(...)` fixtures, and verify anything that talks to a server live against a running container (see "Local Docker/LDAP verification"). Don't introduce a mocking framework.

## Issue tracker convention

Large RFP-derived umbrella issues are deliberately scoped down across multiple PRs. PR bodies say "Related to #N (not closing yet)" until a PR covers everything the issue asks for; never close one on a partial PR. When remaining scope needs reorganizing, split it into focused successor issues.
