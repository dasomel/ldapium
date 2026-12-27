# Releasing

One git tag publishes everything. `v0.1.0` produces:

| Artifact | Where |
|---|---|
| Server image | `ghcr.io/dasomel/ldapium:0.1.0`, `:0.1`, `:latest`, `:sha-<sha>` |
| UI image | `ghcr.io/dasomel/ldapium-ui:` (same tags) |
| Helm chart | `oci://ghcr.io/dasomel/charts/ldapium` version `0.1.0` |
| GitHub Release | Notes from `CHANGELOG.md`, with the chart tarball and four SBOMs attached |
| Attestations | Build provenance and SBOM, signed and pushed to the registry alongside each image |

## Cutting a release

1. **Decide the version.** 0.x, so a minor bump is allowed to break things —
   say so in the changelog when it does.

2. **Update the version in the four places that carry it**, then let the
   script confirm you found them all:

   ```sh
   # charts/ldapium/Chart.yaml   version:
   # docker-compose.yml           OPENLDAP_IMAGE / UI_IMAGE default tags
   # ui/frontend/package.json     version
   # README.md                    install examples
   ./scripts/check-versions.sh
   ```

   `appVersion` is **not** one of them — that is the OpenLDAP release the
   image compiles, and it only changes when `image/Dockerfile`'s
   `OPENLDAP_VERSION` and its sha256 change.

3. **Write the changelog entry.** `## [X.Y.Z] — YYYY-MM-DD`, with a matching
   link at the bottom. The release workflow extracts this section verbatim and
   **fails if it is missing**, so the release cannot ship without it.

4. **Run the full check** — the same things CI runs:

   ```sh
   make check
   ```

5. **Merge to `main` and wait for CI to be green.** Tag from a commit that has
   already passed, not from one you hope will.

   `release.yml`'s `preflight` job gates the tag on the **tagged SHA** and fails
   the whole release unless all of these hold:

   - the SHA is an ancestor of `main`;
   - **every** check run on that SHA concluded `success`, `skipped` or
     `neutral` — any other conclusion, including one still `pending`, fails it,
     not only the release-critical ones below;
   - every status check `main`'s branch protection requires succeeded on it;
   - each of these release-critical jobs succeeded on it:

     | Job | Workflow |
     |---|---|
     | `Go vulnerabilities (reachable)` | `security-scan.yml` |
     | `rolling upgrade + rollback (standalone)` / `(replicated)` | `upgrade-e2e.yml` |
     | `backup → verify → corrupt-check → restore` | `backup-restore.yml` |
     | `3-node backup → bad delete → restore → resync` | `backup-restore.yml` |
     | `machine bearer auth (real Keycloak)` | `machine-keycloak-e2e.yml` |
     | `machine write (real Keycloak)` | `machine-write-e2e.yml` |
     | `generated credentials + API edge codes (live)` | `api-credentials-e2e.yml` (the v2c ACL live proof) |

   A main commit that predates a workflow has no such run, so tagging it **fails
   the gate**. Either re-run the workflow on that SHA (for example
   `gh workflow run machine-keycloak-e2e.yml --ref <branch-or-tag-at-that-SHA>`
   and wait for success; it must be a run for that exact commit) or tag a newer
   commit. A skipped or cancelled run, or a success on another SHA, never satisfies
   the gate. The `machine write (real Keycloak)` job also runs the v2b and v2c
   (setPassword) drills and live proofs, so one name gates all of them.

   A flaky failure on the SHA can be cleared by re-running that job: the
   check-runs API reports the latest attempt, so a green re-run replaces the red
   one. Wait for main's own checks to finish first — the gate does not poll, and
   the upgrade and backup e2e take 10-20 minutes.

6. **Tag and push:**

   ```sh
   git tag -a v0.1.0 -m "ldapium 0.1.0"
   git push origin v0.1.0
   ```

   Never put `[skip ci]` in a tag annotation — the tag push is what triggers
   the release.

   The tag push starts only the `Release` workflow. Up to v0.3.2 it also started
   `Research evidence` (`research-check`), and preflight failed on
   `pending research-check` until the run was rerun; that workflow now runs on
   branch pushes only. If preflight ever fails on a check that was merely still
   running, wait for it and `gh run rerun <release-run-id>` — do not re-tag.

7. **Verify what was published**, rather than assuming the green check means
   it worked:

   ```sh
   helm pull oci://ghcr.io/dasomel/charts/ldapium --version 0.1.0
   docker buildx imagetools inspect ghcr.io/dasomel/ldapium:0.1.0
   gh attestation verify oci://ghcr.io/dasomel/ldapium:0.1.0 \
     --repo dasomel/ldapium
   ```

   The `imagetools inspect` output must list both `linux/amd64` and
   `linux/arm64`.

8. **Install the published chart somewhere and test it**, rather than trusting
   that a rendered template means a working release:

   ```sh
   printf 'auth:\n  adminPassword: "%s"\n' "$(openssl rand -base64 24)" |
   helm install smoke oci://ghcr.io/dasomel/charts/ldapium --version 0.1.0 \
     --namespace smoke --create-namespace -f -
   helm test smoke --namespace smoke --logs
   helm uninstall smoke --namespace smoke && kubectl delete ns smoke
   ```

   `helm test` is what verifies the overlays are really loaded on the running
   server — a missing overlay does not stop slapd from starting.

## Going public (once)

Things no file in this repo can set. Do them before, or immediately after,
flipping the repository to public:

- [ ] **Repository → Settings → Actions → Workflow permissions:** read-only by
      default. Each workflow already requests exactly what it needs.
- [ ] **Code security:** enable secret scanning **and push protection**, and
      private vulnerability reporting (SECURITY.md links to the latter, so it
      404s until it is on).

      Done for this repository on 2026-08-19, along with Dependabot security
      updates and vulnerability alerts.

      Note while a repository is still private: **CodeQL, OpenSSF Scorecard
      and the SARIF upload in Security scan cannot pass.** Code scanning needs
      GitHub Advanced Security on a private repo, and Scorecard's
      publish_results needs a public one, so those three report red for a
      reason that has nothing to do with the code — the scans themselves run
      and succeed, only the upload fails. The set that can be green while
      private is **CI and E2E**; expect the other three to go green on the
      flip to public, and check them afterwards rather than assuming.
- [ ] **Branch protection on `main`:** require the CI checks and a review.
      Scorecard grades this, so it also shows up in the badge.
- [ ] **Make the GHCR packages public.** They are private by default, and the
      first release will publish images nobody can pull. Under
      `github.com/users/dasomel/packages`, set `ldapium`,
      `ldapium-ui` and `charts/ldapium` to public, and link each to
      this repository so the provenance attestation is discoverable.
- [ ] **Verify a clean pull from a machine that has never authenticated:**
      `docker pull ghcr.io/dasomel/ldapium:0.1.0` and
      `helm pull oci://ghcr.io/dasomel/charts/ldapium --version 0.1.0`.
      This is the only check that catches package visibility being wrong.
- [ ] Add topics (`openldap`, `ldap`, `kubernetes`, `helm-chart`, `directory`)
      and a description so the repo is findable.

## Bumping OpenLDAP

Separate from a release of this project, though it usually triggers one:

1. Fetch the new tarball and its sha256 directly from openldap.org — take the
   digest from the file you downloaded, not from a mirror's listing.
2. Update `OPENLDAP_VERSION` and `OPENLDAP_SHA256` in `image/Dockerfile` and
   `appVersion` in `charts/ldapium/Chart.yaml`. `./scripts/check-versions.sh`
   asserts those two agree.
3. Build the image and **boot it**, then check the overlays are still loaded
   and replication still converges on a 3-node install. A configure flag being
   renamed upstream shows up at runtime, not at build time.

## What is not automated

- **Nothing is signed by a human key.** Provenance and SBOM attestations are
  signed by GitHub's OIDC identity for this repository, which is what
  `gh attestation verify` checks. There is no separate maintainer GPG key.
- **No backports.** A fix ships in the next release; see SECURITY.md.
- **`:main` is not a release.** It is the weekly rebuild of the current source,
  published so base-image security updates are available between releases.
