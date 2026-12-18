# CI / CD

All automation lives in `.github/workflows/`. Everything runs on GitHub-hosted
`ubuntu-latest` runners with a Go toolchain that satisfies the `go.mod` floor.

This page describes the pipeline and the release procedure. The one thing CI
deliberately does **not** cover is the live-ADCS integration test: it needs a
real web-enrollment server and credentials, so **there is no automated live-CA
job and CI is not wired to any `ADCS_*` credential**. CI still compiles that test
(`go vet -tags=integration ./...`, no execution, no secrets) so it cannot rot
silently; it runs only on demand via `make test-integration`, as described in
[OPERATIONS.md](OPERATIONS.md).

## Pipelines

| File | Workflow name | Triggers | What it proves |
| --- | --- | --- | --- |
| `.github/workflows/test.yml` | `CI` | push / PR to `main`, manual | `go.mod` + `go.sum` are tidy, the tree vets and builds (including the integration-tagged test file), the tests pass under the race detector in shuffled order on Go 1.27 **and** Go stable, the library package keeps ≥ 90% statement coverage, and the CLI links |
| `.github/workflows/lint.yml` | `Lint` | push / PR to `main`, manual | `golangci-lint` v2.16.0, using this repository's `.golangci.yml`, reports no findings |
| `.github/workflows/security.yml` | `Security` | push / PR to `main`, manual | no known vulnerability is reachable (govulncheck); gosec and CodeQL `security-extended` results land in the Security tab |
| `.github/workflows/release.yml` | `Release` | tag `v*` | GoReleaser publishes CLI archives, a checksum file and a grouped changelog on the GitHub release |

Every workflow declares least-privilege `permissions:` (read-only by default;
`contents: write` only in `release.yml`, `security-events: write` only in the
SARIF/CodeQL jobs) and pins every action to a full commit SHA, with the
release it names in a trailing comment — no floating tags, no `@master`/`@main`
refs. The only credential used anywhere is the workflow-scoped
`GITHUB_TOKEN`; no other secret exists, and none is needed.

### Go version matrix

The matrix is `["1.27", "stable"]` with `fail-fast: false`:

- `1.27` is the floor declared in `go.mod`. It is a deliberate API decision, not
  an accident, so it must keep building.
- `stable` is the canary: it surfaces a deprecation in this code *before* a newer
  toolchain becomes the floor, and one leg failing never hides the other.
- Go 1.27 requires macOS 13 or newer on Darwin. CI only uses Linux runners, so
  the runner image is unaffected; anyone building locally on an older macOS with
  1.27 should upgrade.

## Coverage

The module is both a library (`github.com/edanko/adcs-go`, package `adcs`) and a
small command (`./cli/adcscli`). The gate covers **the library package only**:

```console
$ go test -covermode=atomic -coverprofile=coverage-lib.out .
$ go tool cover -func=coverage-lib.out | tail -1
```

The floor is 90%, set as `COVERAGE_FLOOR` in `test.yml` and mirrored in the
`Makefile`, so `make cover` fails locally at exactly the point CI does. The CLI
package is excluded on purpose: it is a thin flag-parsing wrapper around the same
code the library tests already cover, so counting it would lift the percentage
without proving anything. Its link correctness is covered by the CLI build smoke
step instead.

The full `./...` profile (`coverage.out`) is still collected by the test step and
uploaded, so a reviewer can see per-package detail.

Coverage artifacts are named `coverage-1.27` and `coverage-stable`
(`coverage.out` + `coverage-lib.out`, 14-day retention). There is **no Codecov
upload**, so there is no `CODECOV_TOKEN` to configure and no coverage badge
beyond the Actions status badge.

## Required status checks

Branch protection on `main` should require exactly these check names:

- `Test (Go 1.27)`
- `Test (Go stable)`
- `Lint`

They map one-to-one onto the job names in `test.yml` and `lint.yml`
(`name: Test (Go ${{ matrix.go-version }})` and `name: Lint`); renaming a job
would silently drop the requirement, so treat those names as API.

The `Security` jobs (`govulncheck`, `gosec`, `CodeQL`) are informational by
design and must not be required:

- `gosec` runs with `-no-fail`, and CodeQL only writes to the Security tab, so
  neither can block a merge when the feature is available.
- That depends on there being a Security tab. Code scanning is free on public
  repositories but needs GitHub Advanced Security on private ones, so on a
  private repository CodeQL is skipped and a gosec finding fails the job instead
  of uploading — a finding can never be silently invisible.
- Set the repository variable `ENABLE_CODE_SCANNING` to `true` on a private
  repository that does have code scanning.
- SARIF uploads need `security-events: write`, which a fork PR's token never
  has, so the CodeQL job and the gosec upload are skipped for pull requests from
  forks. Fork PRs still get `govulncheck` and the gosec run itself.

`govulncheck` is deliberately *not* required either: a new CVE published against
a dependency should start a conversation, not block an unrelated merge, and the
`Security` tab is the better place to triage it. If a finding is reachable in
this module's code paths, fix it — the workflow will stay red until the
dependency is bumped.

## Dependencies

[Renovate](https://docs.renovatebot.com/) (`renovate.json`) manages:

- `gomod` — `github.com/Azure/go-ntlmssp`, `golang.org/x/net`, `golang.org/x/crypto`
  and friends. `postUpdateOptions: ["gomodTidy"]` runs `go mod tidy` after every
  update, so the tidy check in `test.yml` never trips on a Renovate PR.
- `github-actions` — with `pinDigests: true`, so an action is pinned to a commit
  digest rather than a movable tag.

Policy:

- minor/patch/digest updates arrive as a single grouped PR
  (`go dependencies (non-major)`, `github actions`)
- major updates get one PR each and are never automerged, because a major bump
  of the NTLM or `x/net` layer is a code change, not a version bump
- patch and digest updates automerge, but only through
  `:automergeRequireAllStatusChecks` — i.e. after every required check above has
  passed. Branch protection, not Renovate, is the real safety net.
- the `go` directive itself is frozen (`golang-version` updates disabled): raising
  the floor is a decision to make by hand.
- updates are scheduled for the weekend in `Europe/Moscow` to keep weekday CI
  quiet.

## Releasing

The repository is a Go module, so any SemVer tag is immediately consumable:

```console
$ go get github.com/edanko/adcs-go@v1.3.0
```

The release adds prebuilt binaries for people who do not want a toolchain.

Procedure:

1. Merge the release commit to `main` and wait for `Test (Go 1.27)`,
   `Test (Go stable)` and `Lint` to pass on that exact commit.
2. Tag it and push the tag:

   ```console
   $ git tag -a v1.3.0 -m "v1.3.0"
   $ git push origin v1.3.0
   ```

3. `release.yml` runs `goreleaser release --clean` and publishes the release.
   No manual asset upload and no second workflow dispatch.

`release.yml` is triggered **only** by `v*` tags and requires `contents: write`;
it does not re-run the tests, because a tag that needs tests is a tag pushed on
the wrong commit. Use a SemVer tag (`vMAJOR.MINOR.PATCH`, optionally with a
pre-release suffix) — Go modules reject anything else.

### What a release contains

`project_name` is `adcs-go`, so assets are named
`adcs-go_<version>_<os>_<arch>.<ext>` where `<version>` is the tag without its `v`
prefix (tag `v1.3.0` → `adcs-go_1.3.0_linux_amd64.tar.gz`). Every archive contains
the `adcscli` binary (`adcscli.exe` on Windows), `LICENSE`, and the README and
changelog files matched by the globs `README*` and `CHANGELOG*`.

| OS | Architectures | Archive |
| --- | --- | --- |
| darwin | amd64, arm64 | `.tar.gz` |
| freebsd | 386, amd64, arm, arm64 | `.tar.gz` |
| linux | 386, amd64, arm, arm64, loong64 | `.tar.gz` |
| netbsd | 386, amd64, arm, arm64 | `.tar.gz` |
| openbsd | 386, amd64, arm, arm64 | `.tar.gz` |
| windows | 386, amd64, arm64 | `.zip` |

22 archives plus `adcs-go_<version>_checksums.txt` (SHA-256, verifiable with
`sha256sum -c adcs_<version>_checksums.txt`) are attached to the release.
`release.draft` is `false`, so the release is public immediately, and
`release.prerelease: auto` marks tags such as `v0.2.0-rc.1` as pre-releases.

This matrix is the old `tools/buildall.sh` list minus the two targets the Go 1.27
toolchain no longer builds:

- `openbsd/mips64` — port removed upstream
- `windows/arm` — 32-bit Windows ARM was dropped in favour of `windows/arm64`

Listing either would fail the whole release, so they are excluded rather than
silently producing nothing. `arm` is built as `GOARM=7`, the baseline every
supported ARM board still receives, and `CGO_ENABLED=0` keeps the binaries
static (no libc dependency) so they run on a minimal container.

Binaries are built with `-trimpath` and `-ldflags "-s -w"`: no build paths and no
debug tables. The reported version comes from the Go build info
(`debug.ReadBuildInfo`), not from `-X`, so a binary built from a checkout reports
what it really is.

## Local parity

`make` targets mirror CI, so a contributor does not need to guess commands:

| Target | Equivalent pipeline step |
| --- | --- |
| `make tidy` | `CI` → tidy check |
| `make fmt` | formatting enforced by `Lint` (gofumpt + goimports) |
| `make vet` | `CI` → Vet |
| `make lint` | `Lint` |
| `make test` | `CI` → test step (race detector, shuffled) |
| `make cover` | `CI` → coverage floor (same 90%, same command) |
| `make build` | `CI` → CLI build smoke test |
| `make security` | `Security` → govulncheck + gosec |
| `make test-integration` | manual only; skips with a message unless `ADCS_USERNAME`, `ADCS_PASSWORD` and at least one of `ADCS_URL`, `ADCS_CEP_URL`, `ADCS_CES_URL`, `ADCS_CEP_USERNAME_URL`, `ADCS_CES_USERNAME_URL` are set |
| `make check` | `make tidy fmt vet lint test` |
| `make all` | `check` + `cover` + `security` |

`make test-integration` fails on a *partially* configured environment (for
example `ADCS_URL` set but no credentials, or credentials without any endpoint)
instead of silently skipping, so a misconfigured run is visible. The three
endpoint variables are independent because a deployment may expose web
enrollment, the policy service, or the enrollment service in any combination.

## What the pipeline does not prove

- **Nothing is executed against a real ADCS server.** Every test runs against
  `httptest` fixtures. The integration-tagged test is compiled by CI but never
  run there; protocol behaviour on a live CA is a manual check.
- **No Windows or macOS runner.** Those binaries are cross-compiled and archived,
  never executed. A platform-specific runtime bug would not be caught here.
- **govulncheck reports reachability, not exploitability**, and only for
  vulnerabilities present in its database at run time.
- **gosec and CodeQL are heuristics.** A clean run is evidence, not proof.
- **Coverage is statement coverage.** 90% of the library package says the code
  was exercised, not that it is correct.

## How this configuration was validated

The pipeline cannot run before the repository exists on GitHub, so every file in
this directory was validated locally with the tool versions below. Re-run these
commands after changing any of them; they need no GitHub token, no tag and no
network beyond the Go module proxy.

| Check | Tool version | Command | Expected result |
| --- | --- | --- | --- |
| Release schema | GoReleaser **v2.20.2** (`go install github.com/goreleaser/goreleaser/v2@latest`) | `goreleaser check` | `1 configuration file(s) validated` |
| Release assets, without publishing | GoReleaser **v2.20.2** | `goreleaser release --snapshot --clean --skip=publish` | 22 archives plus `adcs-go_<version>_checksums.txt` in `dist/` |
| Lint configuration | golangci-lint **v2.16.0** (exactly what `lint.yml` pins) | `golangci-lint config verify` | no output, exit 0 |
| Workflow syntax, expressions, shell | **actionlint 1.7.12** | `actionlint .github/workflows/*.yml` | no findings |
| YAML parses | Python 3 + PyYAML 6.0.3 | `python3 -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))' <file>` | exits 0 |
| JSON parses | Python 3 | `python3 -c 'import json; json.load(open("renovate.json"))'` | exits 0 |
| Makefile targets | GNU make | `make help` and `make -n <target>` | 12 targets, every recipe valid |

Two of these runs caught real defects before the workflows ever executed:

- GoReleaser v2 renamed the `checksums:` block to `checksum:`; the first draft
  failed `goreleaser check` until it was fixed.
- `openbsd/mips64` and `windows/arm` cross-builds fail on Go 1.27, which is why
  they are absent from the matrix rather than being listed and failing the
  release.

The local versions are not the CI ones: the workflows pin actions to commit
SHAs and pass `version: v2.16.0` / `~> v2` to the actions, so CI always runs a
current release of each tool. The point of the table is that the *configuration*
was proven valid against a concrete version that can be reinstalled.

## Changing the pipeline

- Keep job names stable — branch protection references them by string.
- Keep `COVERAGE_FLOOR` identical in `test.yml` and the `Makefile`; the two are
  meant to fail at the same point.
- Any new workflow needs an explicit `permissions:` block and actions pinned to
  commit SHAs. Do not introduce a second credential.
- After changing release assets, update the table above: the names are quoted
  from real GoReleaser output, not from its defaults.
