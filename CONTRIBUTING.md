# Contributing

Thanks for improving `adcs-go`. This document covers the development environment,
the quality gates, and the conventions used here.

## Prerequisites

- Go 1.27 or newer (`go version`).
- `make`.
- [golangci-lint](https://golangci-lint.run/welcome/install/) for `make lint`,
  which is part of `make check`.
- Optional:
  - [gofumpt](https://github.com/mvdan/gofumpt) for `make fmt` (plain `gofmt` is
    used when gofumpt is not installed);
  - [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) and
    [gosec](https://github.com/securego/gosec) for `make security`.

Install the Go-installable tools:

```sh
go install mvdan.cc/gofumpt@latest
go install golang.org/x/vuln/cmd/govulncheck@latest
go install github.com/securego/gosec/v2/cmd/gosec@latest
```

Install golangci-lint by following its
[installation instructions](https://golangci-lint.run/welcome/install/); the
release binary or a package manager is recommended.

## Setup

```sh
git clone https://github.com/edanko/adcs-go.git
cd adcs
go mod download
```

## Common tasks

`make help` lists every target. The most used ones:

| Command | Effect |
| --- | --- |
| `make` / `make help` | List targets. |
| `make tidy` | `go mod tidy`. |
| `make fmt` | Format Go files with gofumpt, falling back to gofmt. |
| `make vet` | `go vet ./...`. |
| `make lint` | `golangci-lint run ./...`. |
| `make test` | `go test -race -shuffle=on ./...`. |
| `make cover` | Tests with coverage profiles (`coverage.out`, `coverage-lib.out`); prints the library total and fails below the 90% floor. |
| `make test-integration` | Live-CA integration tests: skips (exit 0) when all `ADCS_*` variables are unset, fails listing what is missing when only some are set. |
| `make security` | `govulncheck` and `gosec`. |
| `make build` | Build the CLI into `out/adcscli`, statically linked and stripped. |
| `make check` | tidy, fmt, vet, lint and test. |
| `make all` | check, cover and security. |

Run the full gate before opening a pull request:

```sh
make check
```

The equivalent raw commands:

```sh
go mod tidy
gofumpt -l -w .   # or: gofmt -l -w .
go vet ./...
golangci-lint run ./...
go test -race -shuffle=on ./...
```

## Tests

Unit tests run without network access and without credentials, against an
`httptest` server that plays the CA. HTML fixtures live in `testdata/` and are
synthetic: never copy response bodies, certificate requests or page sources from
a real CA.

```sh
go test -race ./...
```

The integration tests live behind the `integration` build tag. They talk to a
real CA and therefore need a lab installation, not production. Configuration
comes from the environment:

```sh
# Web enrollment (the pages under /certsrv/); read-only.
export ADCS_URL="https://ca.example.com/certsrv/"

# Policy service (MS-XCEP); read-only.
export ADCS_CEP_URL="https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"

# Enrollment service (MS-WSTEP). The default checks read only; ADCS_CES_ENROLL
# makes the test submit a request, which creates one on the CA.
export ADCS_CES_URL="https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"
export ADCS_CES_REQUEST_ID=""             # optional, check this request
export ADCS_CES_ENROLL=""                 # optional, "1" submits a request
export ADCS_CES_TEMPLATE="WebServer"      # optional, default WebServer

# SCEP/NDES. The live test enrolls when ADCS_SCEP_CHALLENGE carries the
# challenge password the NDES admin page displays; without it the test skips.
export ADCS_SCEP_URL="https://ca.example.com/certsrv/mscep/mscep.dll"
export ADCS_SCEP_CHALLENGE="changeme"

# Certificate authentication and key-based renewal.
export ADCS_CLIENT_CERT="/path/to/client.pem"
export ADCS_CLIENT_KEY="/path/to/client.key"
export ADCS_CEP_CERTIFICATE_URL="https://ca.example.com/KeyBasedRenewal_ADPolicyProvider_CEP_Certificate/service.svc/CEP"
export ADCS_CES_CERTIFICATE_URL="https://ca.example.com/ca-ca_CES_Certificate/service.svc/CES"
export ADCS_CES_RENEWAL_URL="https://ca.example.com/ca-ca_CES_KeyBasedRenewal/service.svc/CES"

export ADCS_USERNAME="EXAMPLE\\svc-adcs"
export ADCS_PASSWORD="changeme"
export ADCS_TEMPLATE="WebServer"          # optional, web-enrollment template
export ADCS_INSECURE="false"              # optional, never in production
export ADCS_ROOT_CA="/path/to/root.pem"   # optional, trust this CA instead

go test -tags=integration ./...
# or
make test-integration
```

Each test skips when its own endpoint variable is unset, so the suite is harmless
in a default run and a deployment that exposes only one protocol still tests
that one. `make test-integration` exits 0 when no `ADCS_*` variable is set and
exits 1 with the missing names when the configuration is partial: a web or SOAP
endpoint needs `ADCS_USERNAME` and `ADCS_PASSWORD`, while `ADCS_SCEP_URL` is
enough on its own because SCEP enrollment authenticates with its challenge.
`ADCS_INSECURE` and `ADCS_ROOT_CA` are alternatives: use the root certificate of
the lab CA rather than disabling verification.

When you change the parser, add a fixture and a table-test case. When you change
the protocol, update [docs/PROTOCOL.md](docs/PROTOCOL.md), which is the reference
for the request shapes.

## Commit and pull request style

- Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
  `fix:`, `docs:`, `test:`, `refactor:`, `chore:`, `security:`. For example:
  - `feat: add delta CRL retrieval`
  - `fix: order out-of-band title check before issued`
  - `docs: document template flag values`
- Renovate opens dependency updates with the same convention
  (`chore(deps): ...`); do not rewrite automated commit messages.
- Keep pull requests focused and describe the user-visible effect.
- Add or update tests. A behavior change without a test is not complete.
- Update `CHANGELOG.md` under `Unreleased` for user-visible changes.
- Keep `README.md`, package doc comments, and the actual API in sync.

## No secrets, no internal infrastructure

Never commit any of the following:

- usernames, passwords, NTLM hashes or tokens;
- private keys, `.pem`/`.key`/`.crt`/`.csr`/`.p7b`/`.crl` files, or real
  certificate signing requests;
- internal hostnames, IP addresses, domain names, CA names, customer names or
  internal template names;
- copies of the ADCS server sources.

Use environment variables (`ADCS_*`) for anything that authenticates, and the
placeholders from `README.md` in examples: `https://ca.example.com/certsrv/`,
`EXAMPLE\svc-adcs`, `changeme`, `WebServer`.

If a secret reaches a commit, treat it as compromised: rotate it immediately and
report the incident as described in [SECURITY.md](SECURITY.md).

## Reporting security issues

Do not open a public issue for a vulnerability. Use the private process in
[SECURITY.md](SECURITY.md).

## CI

GitHub Actions runs the same checks: unit tests with the race detector,
linting, and security scanners. The pipeline layout is documented in
[docs/CI.md](docs/CI.md).
