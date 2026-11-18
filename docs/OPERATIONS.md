# Operations

What is automated, what must be done by hand, and how to take the repository
live. The pipeline itself is described in [CI.md](CI.md); this page is the
runbook around it. For the architecture, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Automated vs manual

| Concern | Owner |
| --- | --- |
| Build, vet, tests, race detector, coverage floor | `.github/workflows/test.yml` |
| Linting | `.github/workflows/lint.yml` |
| govulncheck, gosec, CodeQL | `.github/workflows/security.yml` |
| Release on tag | `.github/workflows/release.yml` + `.goreleaser.yml` |
| Dependency updates | `renovate.json` (needs the Renovate app installed) |
| **History sanitisation before the first push** | **manual, once, before publication** |
| **Repository settings** | **manual, once** |
| **Secrets for live tests** | **manual, optional** |
| **Cutting a release** | **manual: push a tag** |
| **Credential rotation** | **manual, on your schedule** |

## Before the first push: sanitise the history

The working tree is already clean, but the legacy history is not. A deleted
scratch helper (`cmd/submit`) and a build script (`tools/buildall.sh`) are still
reachable in commits that predate the rewrite, and the helper carried a real
credential, a real certificate signing request and an internal hostname.

Publishing that history would publish a working credential. Treat this as a
release blocker, and treat the credential as compromised regardless: a history
rewrite does not retract objects that already reached any remote, fork or cache.
Rotate it.

The procedure, after the rewrite is committed and the tree is final:

1. **Back up first**, outside the repository:

   ```bash
   git bundle create /path/outside/repo/adcs-preclean.bundle --all
   ```

2. **Remove the offending paths from every commit:**

   ```bash
   git filter-repo --path cmd/ --invert-paths --path tools/ --invert-paths
   ```

3. **Scan every object, not just the working tree.** The scan patterns are the
   credential and identity strings from the incident record — keep them out of
   this file:

   ```bash
   git rev-list --all --objects | git cat-file --batch-check
   git grep -I -n -e '<pattern-from-incident-record>' $(git rev-list --all)
   ```

   The scan must find no credential, no real certificate request
   (`BEGIN CERTIFICATE REQUEST`) outside synthetic test fixtures, no internal
   hostname and no private address.

4. **Repack and confirm the paths are gone:**

   ```bash
   git gc --prune=now --aggressive
   git log --all --oneline -- cmd/ tools/
   ```

   The last command must print nothing.

5. **Push with a lease**, then set up the repository:

   ```bash
   git push --force-with-lease origin main
   ```

Only after that is done should the first tag be created, and only after the
first CI run on `main` is green. If the history was already pushed to a remote,
rotate the credential and treat the internal CA host as disclosed; a rewritten
history is not a recall.

`certsrv/` is a local reference copy of Microsoft's server sources. It must never
be tracked: it is not ours to redistribute and it carries deployment-specific
values. `.gitignore` excludes it; verify with `git log --all -- certsrv/`, which
must be empty.

## Go live, once

1. **Create the repository** and push:

   ```bash
   git remote add origin git@github.com:edanko/adcs-go.git
   git push -u origin main
   ```

   The first push is the first time CI runs. Watch `test.yml` and `lint.yml`
   before tagging anything: those are the only untested-by-construction parts of
   the setup.

2. **Protect `main`** (Settings → Branches → Add branch protection rule):

   - require the status checks listed under
     [Required status checks](CI.md#required-status-checks)
   - require branches to be up to date before merging
   - require conversation resolution
   - do not allow administrators to bypass
   - block force pushes and deletions

   The same settings from the command line, after the first push:

   ```bash
   gh api -X PUT repos/edanko/adcs-go/branches/main/protection --input - <<'JSON'
   {
     "required_status_checks": {
       "strict": true,
       "contexts": ["Test (Go 1.27)", "Test (Go stable)", "Lint"]
     },
     "enforce_admins": true,
     "required_pull_request_reviews": null,
     "restrictions": null,
     "allow_force_pushes": false,
     "allow_deletions": false,
     "required_conversation_resolution": true
   }
   JSON
   ```

   There is deliberately no required review: a sole maintainer cannot approve
   their own pull request, so requiring one would block every merge. Add it when
   a second person can review.

   Once this is in place, direct pushes to `main` are rejected, including your
   own — that is the protection working, not a misconfiguration:

   ```bash
   git switch -c fix/some-change
   git commit -am "fix: ..."
   git push -u origin fix/some-change
   gh pr create --fill
   gh pr merge --squash --delete-branch
   ```

3. **Settings → Actions → General**: set *Workflow permissions* to
   **Read repository contents**. The default is read-only (`contents: read`);
   `release.yml` is the only workflow with `contents: write`, and the
   gosec/CodeQL jobs additionally request `security-events: write` to upload
   SARIF into the Security tab.

4. **Settings → Code security**: enable **Dependabot alerts**, **private
   vulnerability reporting**, **secret scanning** and **secret scanning push
   protection**:

   ```bash
   gh api -X PUT repos/edanko/adcs-go/vulnerability-alerts
   gh api -X PATCH repos/edanko/adcs-go --input - <<'JSON'
   {
     "security_and_analysis": {
       "secret_scanning": {"status": "enabled"},
       "secret_scanning_push_protection": {"status": "enabled"}
     }
   }
   JSON
   ```

   Enable private vulnerability reporting as well, because `SECURITY.md` sends
   reporters to GitHub Security Advisories and that form is unavailable until
   the feature is on.

   Code scanning is free on public repositories; on a private one it needs
   GitHub Advanced Security, and the `Security` workflow skips CodeQL until you
   either make the repository public or set the `ENABLE_CODE_SCANNING`
   repository variable to `true`. On GitHub Free, secret scanning, push
   protection and branch protection are only available on public repositories,
   so a private staging repository will accept neither setting. That is why the
   private-then-public order works: exercise the pipeline privately, then apply
   the settings once the repository is public.

5. **Install the Renovate GitHub App** for the repository. `renovate.json`
   groups Go and GitHub Actions updates, pins actions to commit digests, and
   automerges patch/digest updates once the required checks pass.

6. **Optional — a live-CA test, run manually.** No workflow runs the integration
   test: live CA credentials in CI are a liability, so it stays a manual step.
   Locally, `make test-integration` skips when `ADCS_URL`, `ADCS_USERNAME` and
   `ADCS_PASSWORD` are all unset, and fails on a partial configuration. If you
   later add a CI job for it, it needs repository secrets `ADCS_URL`,
   `ADCS_USERNAME` and `ADCS_PASSWORD` (optionally `ADCS_TEMPLATE`,
   `ADCS_ROOT_CA`), with a dedicated service account whose role may only issue
   against the templates you intend to use.

## First release

The first tag is `v1.0.0`. It is a new module path, so semantic-version history
starts here even though the code descends from `jimmypw/adcs` v1.2.0; the
changelog records that lineage.

```bash
git tag -a v1.0.0 -m "v1.0.0"
git push origin v1.0.0
```

`release.yml` then runs GoReleaser, which builds `adcscli` for the configured
platform matrix and publishes a GitHub Release with:

- archives named `adcs-go_1.0.0_<os>_<arch>.tar.gz` (`zip` on Windows), each
  containing the `adcscli` binary, `LICENSE`, `README` and `CHANGELOG`;
- `adcs-go_1.0.0_checksums.txt`, for `sha256sum -c`;
- a changelog grouped from Conventional Commit prefixes.

The library itself is consumed with
`go get github.com/edanko/adcs-go@v1.0.0`; the binaries are for people who want the
CLI without a toolchain.

Afterwards verify, in this order:

1. the Release page exists and the grouped changelog is correct;
2. the archive names and the checksum file match the template above, and
   `sha256sum -c adcs_1.0.0_checksums.txt` passes on one downloaded archive;
3. `https://pkg.go.dev/github.com/edanko/adcs-go` renders the API docs;
4. the README badges resolve (CI, Go Reference, Go version, license, Go Report
   Card) — they are dead links until the release and the first CI run exist.

## Running the integration test against a lab CA

The integration test is behind the `integration` build tag. It submits a real
request, so point it at a lab CA only, never at a production CA with a
production account.

```sh
export ADCS_URL="https://ca.example.com/certsrv/"
export ADCS_USERNAME="EXAMPLE\\svc-adcs"
export ADCS_PASSWORD="changeme"
export ADCS_TEMPLATE="WebServer"          # optional
export ADCS_INSECURE="false"              # optional, never in production
export ADCS_ROOT_CA="/path/to/lab-root.pem"  # optional, trust the lab CA

go test -tags=integration -v ./...
# or
make test-integration
```

`ADCS_INSECURE` and `ADCS_ROOT_CA` are alternatives. Prefer the lab CA's root
certificate: it exercises the same TLS-trust path a production consumer uses,
whereas `ADCS_INSECURE` proves nothing about verification. The test skips when
`ADCS_URL` is unset, and `make test-integration` additionally refuses a partial
configuration (some of `ADCS_URL`, `ADCS_USERNAME`, `ADCS_PASSWORD` set, not
all), so the test is safe to leave in a default `go test ./...` run.

Do not copy anything from a lab run into the repository: no certificate requests,
no issued certificates, no CRLs, no page dumps. Fixtures in `testdata/` are
synthetic by policy — see [ARCHITECTURE.md](ARCHITECTURE.md#testing-strategy).

## When ADCS scraping breaks

The pages are not an API, so a Windows update, a different locale package or an
IIS customisation can change the markers the parser looks for. The symptom is
usually `StatusUnknown`, an empty template list, or an error that the request ID
could not be found.

1. **Capture the actual page**, with the raw HTML and the HTTP status, from the
   affected CA. Do not paste it into the repository; it can contain hostnames,
   account names and CA names.
2. **Reduce it to the smallest synthetic fixture** that reproduces the
   classification failure: the marker elements the parser uses, with placeholder
   values. Put it in `testdata/` only after it is synthetic.
3. **Decide which layer changed** using
   [ARCHITECTURE.md](ARCHITECTURE.md#page-classification): title text, body
   sentence, request-ID anchor, or disposition message.
4. **Add the new marker to the classification table**, keeping the priority
   order — out-of-band before issued, and title before body-sentence fallback.
5. **Add a table-test case and a regression fixture**, then run
   `go test -race ./...`.
6. **Update [PROTOCOL.md](PROTOCOL.md)** if the request shape or an endpoint
   changed, not only the parser.

If a page genuinely cannot be classified, prefer `StatusUnknown` with the
captured page available to the caller over guessing a status: a wrong
`StatusIssued` is worse than an explicit unknown.

## Ongoing maintenance

| Cadence | Task |
| --- | --- |
| Weekly | Review Renovate PRs. The `go` directive is excluded from them on purpose: bumping it drops older toolchains for every consumer, so it is a decision, not an update. |
| On every ADCS/IIS change in the environment | Run the integration test against the lab CA before rolling the client out; scraping breakage surfaces there first. |
| When the Security tab turns red | Triage gosec/CodeQL findings. `gosec` runs with `-no-fail` on purpose, so nothing blocks a merge; the SARIF results are the signal. |
| When a test fails on the coverage floor | The floor is 90% for the library package; a drop usually means new code arrived without tests. |
| On your credential policy | Rotate the ADCS service-account password. Use a dedicated account limited to the templates you issue against. |
| When the CA root is reissued | Deploy the new root alongside the old one and add both to `Config.RootCAs` before the CA switches, so connections survive the change. |
| When a new ADCS version ships | Re-read the server ASP sources if you have a licensed copy, and re-check the disposition codes and page markers. |

## Known gaps

- **The Renovate app still has to be installed** from its GitHub App page; there
  is no command-line equivalent. Until it is, `renovate.json` is inert.
- **The live-CA integration test is manual, by decision.** No workflow runs it:
  credentials for a real certificate authority in CI are a liability, and a
  failure there would block unrelated merges. Run `make test-integration` on
  demand, before a rollout and after an ADCS or IIS change.
- **No fixture from a real server.** By policy `testdata/` is synthetic, so a
  marker that only appears in a real page is discovered by a lab run, not by the
  unit tests.
