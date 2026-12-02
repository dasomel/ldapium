# OpenLDAP ITS#10664 upstream watch

LDAPium tracks the carried `retry_diff` patch in [#471](https://github.com/dasomel/ldapium/issues/471). The weekly deep watcher supplements the existing SHA/ITS watcher; it does not replace it.

## Automated observation

`.github/workflows/upstream-its-10664-deep-watch.yml` runs weekly and on manual dispatch. It:

- reads ITS#10664 status, resolution, target milestone, assignee, comment count and update timestamp;
- compares the upstream `master` revision of `servers/slapd/syncrepl.c` with the last bot-authored state marker on #471;
- extracts the C function containing the `retry_diff:` label and publishes a bounded unified diff;
- calls out changes to `retry_diff`, `dni.mods`, `SLAP_ATTR_IXADD` and `syncrepl_diff_entry`;
- detects new stable 2.6.x tags.

The analyzer emits `NO_RELEVANT_CHANGE`, `RELEVANT_CHANGE_REVIEW_REQUIRED`, or `POTENTIAL_FIX_REVIEW_REQUIRED`. These are triage hints only. A candidate is never a confirmed fix.

The workflow uses the #471 issue comment marker as its durable last-seen state. It trusts only comments authored by `github-actions[bot]`. If an upstream source is unavailable, the run fails visibly and does not advance its marker.

## Stock-release validation

The Dockerfile supports `APPLY_RETRY_DIFF_PATCH=false` for a deliberately unpatched stock build. The default remains `true`; normal builds are unchanged.

After a human has reviewed a candidate and a stable 2.6.x release containing it has been available for at least seven days, run **OpenLDAP ITS#10664 stock-image regression**:

1. Supply the stable version and the SHA-256 of its official source tarball.
2. Supply the full upstream candidate commit SHA contained in the selected release.
3. Explicitly confirm `human_reviewed=true`.
4. The workflow verifies candidate ancestry and the seven-day cooling period.
5. It builds with `APPLY_RETRY_DIFF_PATCH=false`, then runs the live write-race harness in both `plain` and `pw` modes. Both must exit successfully with zero persistent divergence.

The stock workflow does not remove the patch, update the pinned version, or close #471.

## Replication-chaos validation

After the stock race workflow succeeds, manually dispatch **Replication Chaos E2E** with `apply_retry_diff_patch=false` to build and run the existing kind-based replication-chaos and identity-chaos suites against the stock image. The default for pull requests, pushes and manual runs remains `true`, so routine CI continues testing the patched image.

Record both workflow run URLs and their evidence in #471 before considering patch removal. Keep the patch until human approval, stock race tests, stock replication-chaos tests, and the project's seven-day cooling requirement are all satisfied.

## Safety boundary

- No automatic upstream contribution.
- No automatic patch removal or Dockerfile version bump.
- No automatic issue closure.
- No heuristic classification is accepted as proof of correctness.
