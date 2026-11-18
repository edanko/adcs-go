# adcs-go

Go client and command-line tool for Active Directory Certificate Services (ADCS)
web enrollment: submit a PKCS#10 certificate request against a template, collect
the issued certificate, and fetch the CA certificate, chain and CRLs.

It exists for the devices that can generate a key pair and emit a CSR but speak
none of the enrolment protocols — a switch, an appliance, a BMC. ACME and SCEP
assume more than such a device offers (SCEP renewal needs the private key), and
ADCS itself offers a browser UI rather than an API. This client drives that UI
programmatically.

[![CI](https://img.shields.io/github/actions/workflow/status/edanko/adcs-go/test.yml?branch=main)](https://github.com/edanko/adcs-go/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/edanko/adcs-go.svg)](https://pkg.go.dev/github.com/edanko/adcs-go)
[![Go Version](https://img.shields.io/github/go-mod/go-version/edanko/adcs-go)](https://go.dev/)
[![License: Apache 2.0](https://img.shields.io/github/license/edanko/adcs-go)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/edanko/adcs-go)](https://goreportcard.com/report/github.com/edanko/adcs-go)

## Features

- Submits a PEM or raw DER PKCS#10 request against a named template, validating
  the CSR locally — PEM decode, parse, self-signature check — before any request
  is sent. An invalid request is `ErrInvalidCSR`, not a server round trip.
- Polls a pending request until the CA issues or refuses it.
- Retrieves the issued certificate, the CA certificate, the certificate chain as
  a PEM `PKCS#7` bundle, the CRL and the delta CRL.
- Lists the available templates with their enrollment settings parsed into typed
  values: key spec, key flags, enrollment flags, private-key flags, subject
  flags, RA signature count, crypto providers and the certificate-type extension.
- Authenticates with NTLM or Basic auth: an `auto` mode answers whichever
  challenge IIS issues and runs anonymously when no credentials are configured,
  while explicit modes force one scheme.
- Retries transient failures on idempotent operations only, honouring
  `Retry-After`; never retries a submission, which would file a second request.
- Configures TLS trust explicitly: a root CA as PEM or as a pool, or an advanced
  custom transport, with `TLSSkipVerify` for throwaway labs only.
- Takes a `context.Context` on every operation, so cancellation and deadlines
  propagate to the HTTP request.
- Returns sentinel errors for `errors.Is` and typed `*HTTPError` /
  `*DispositionError` values for `errors.As`, so callers never match on strings.
- Is safe for concurrent use: one client, one transport, no per-request state.
- Exports no interfaces, so a caller declares the narrow interface it needs and
  the package keeps its freedom to add methods.
- Ships `adcscli`, which does the same operations from a shell and signals the
  outcome through exit codes.

## How it works

ADCS web enrollment is an IIS virtual directory, conventionally `/certsrv/`: a
set of Classic ASP pages that wrap the certificate authority's request API behind
an HTML form. There is no documented HTTP API, so this client speaks the form:

1. It posts the PKCS#10 request to `certfnsh.asp` as the `CertRequest` field of
   a form-encoded body, with `Mode=newreq` and `CertAttrib=CertificateTemplate:<name>`.
2. The server answers with an HTML page. The client classifies it from its title
   and, failing that, from a body sentence: issued, pending, denied, out of band,
   error or unauthorized.
3. For an issued request it reads the request ID from the page and downloads the
   certificate from `certnew.cer?ReqID=<id>&Enc=b64`; the chain comes from
   `certnew.p7b`, the CRL and delta CRL from `certcrl.crl`, the CA certificate
   from `certnew.cer?ReqID=CACert`, and the template list from `certrqxt.asp`.

Everything the client relies on — form fields, encoding, disposition codes, page
markers — is documented in [docs/PROTOCOL.md](docs/PROTOCOL.md). Because the
contract is HTML, the client is a scraper: a server-side change can break the
classification, which is why the markers are documented and tested rather than
inlined in the code.

## Requirements

- Go 1.27 or newer.

## Install

As a library:

```sh
go get github.com/edanko/adcs-go
```

The module is `adcs-go`, but the Go package name is `adcs` — the convention for
`-go` repositories, since a hyphen is not valid in a Go identifier. So the
import reads `import "github.com/edanko/adcs-go"` while calls read
`adcs.New(cfg)`. See the [quick start](#quick-start) for a complete program.

As a command-line tool, from source:

```sh
go install github.com/edanko/adcs-go/cli/adcscli@latest
```

Or download a binary from the [latest release](https://github.com/edanko/adcs-go/releases/latest).
Release archives are named `adcs-go_<version>_<os>_<arch>.tar.gz` (`zip` on
Windows), contain the `adcscli` binary along with `LICENSE`, `README.md` and
`CHANGELOG.md`, and the release page carries `adcs-go_<version>_checksums.txt` for
`sha256sum -c`.

## Quick start

The program below reads a PEM CSR, submits it against the `WebServer` template,
and writes the issued certificate. Credentials come from the environment.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	resp, err := client.SubmitRequest(ctx, csr, "WebServer")
	if err != nil {
		// A denial, an authorization failure or a server error is an error.
		return fmt.Errorf("submit request: %w", err)
	}

	switch resp.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("cert.pem", resp.Certificate, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}

		fmt.Printf("wrote cert.pem for request %d\n", resp.RequestID)
	case adcs.StatusPending:
		// Not a failure: collect it later with CheckPendingRequest.
		fmt.Printf("request %d is pending approval\n", resp.RequestID)
	case adcs.StatusOutOfBand:
		return fmt.Errorf("request %d: collect the certificate outside web enrollment", resp.RequestID)
	default:
		return fmt.Errorf("request %d: unexpected status %s", resp.RequestID, resp.Status)
	}

	return nil
}
```

`New` validates the configuration and performs no network I/O; the first
operation authenticates. `*Client` holds no resources that need closing, is safe
for concurrent use, and should be created once and reused — NTLM authenticates a
connection, so a client per request repeats the handshake every time. More
recipes — polling a pending request with backoff, building a trust bundle,
picking a template by display name — are in [docs/EXAMPLES.md](docs/EXAMPLES.md).

## Command-line

Global flags come **before** the subcommand: the parser treats everything after
the command as that command's flags and rejects a misplaced global flag with a
pointer to the rule. `-url` (or `ADCS_URL`) is required for every operation that
talks to the CA. Credentials are optional — without them the client runs
anonymously — but a username and a password must be supplied together.

```sh
export ADCS_PASSWORD='changeme'   # or use -password-stdin, or ADCS_PASSWORD_FILE

adcscli -url https://ca.example.com/certsrv/ \
        -username 'EXAMPLE\svc-adcs' \
        new -csr device.csr -template WebServer -out cert.pem
```

| Command | Does |
| --- | --- |
| `new` | Submit a CSR: `-csr PATH` (or `-` for stdin) or `-stdin`, `-template`, `-out`. |
| `pending` | Check a request: `-requestid`, `-out`. |
| `templates` | List the templates as a table with a header line: NAME, KIND, KEY SPEC, KEY FLAGS, ENROLLMENT FLAGS, PRIVATE KEY FLAGS, SUBJECT FLAGS, RA SIGS, OID, VERSION, CSP, DISPLAY NAME. Empty cells print as `-`. |
| `ca-cert` | Fetch the CA certificate: `-out`. |
| `chain` | Fetch the certificate chain: `-requestid`, `-out`. |
| `crl` | Fetch the CRL: `-out`. |
| `delta-crl` | Fetch the delta CRL: `-out`. |
| `version` | Print the version. |

Global flags: `-url`, `-username`, `-password`, `-password-stdin`, `-auth`,
`-insecure`, `-root-ca`, `-timeout`, `-user-agent`, `-retry-attempts`,
`-v`/`-version`. `-h` prints the full usage.

`-timeout` bounds one attempt (default 30s; negative disables it), and
`-retry-attempts 0` keeps the library default of three attempts while `1`
disables retries.

### Authentication

`-auth MODE` selects how the CLI authenticates. It is global, so it precedes the
command, and the value is case-insensitive:

| Mode | Behaviour |
| --- | --- |
| `auto` | The default. Answers whatever challenge the server issues, and runs anonymously when no credentials are configured. |
| `basic` | Sends the password as a Basic authorization header, pre-emptively. This transmits the password to the server, so use it only over TLS. |
| `ntlm` | Performs NTLM/Negotiate only and never falls back to Basic, even when the server offers it. This is the mode to use where credentials must be provably kept out of cleartext. |

`-auth basic` and `-auth ntlm` require a username and a password; anonymous
enrollment is only possible with `-auth auto`.

### Credentials

A username and a password must be given together or not at all: a password
without a username is a usage error, and so is a username without a password.
Exactly one password source may be set — the CLI rejects a conflicting
combination rather than picking one. From safest to least safe:

1. `-password-stdin` reads one line from stdin, so the password never reaches the
   process argument list.
2. `ADCS_PASSWORD` in the environment.
3. `ADCS_PASSWORD_FILE` names a file whose contents are the password.
4. `-password` exists for compatibility and is the least safe option.

`ADCS_URL` and `ADCS_USERNAME` provide defaults for `-url` and `-username`.

### Output and exit codes

Only program data goes to stdout — PEM bytes, or the template listing — and
nothing else is written there. With `-out PATH` the file is the output and stdout
stays empty; `-out -` writes to stdout. Status messages, hints and errors go to
stderr, so this works:

```sh
adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
        pending -requestid 42 -out - | openssl x509 -noout -text
```

Exit codes distinguish outcomes a script must branch on:

| Code | Meaning |
| --- | --- |
| `0` | Success, including `version`, `templates`, `ca-cert`, `chain`, `crl`, `delta-crl`. |
| `1` | Usage error, bad credentials, network or protocol failure, invalid CSR, an interrupted run (Ctrl-C or SIGTERM), or any other error. |
| `2` | The request is still pending. stderr carries a re-check hint with the request ID. |
| `3` | The CA denied the request. stderr carries the disposition message the CA reported. |
| `4` | The certificate was issued out of band; collect it outside this tool. |

`adcscli -v`, `adcscli -version` and `adcscli version` all print one line and
exit 0:

```text
adcscli <version> (library <version>, go <go-version>, <os>/<arch>)
```

## Configuration

`adcs.Config`:

| Field | Default | Meaning |
| --- | --- | --- |
| `BaseURL` | required | IIS web-enrollment virtual directory, for example `https://ca.example.com/certsrv/`. A trailing slash is optional. Must be an absolute `http`/`https` URL without a query or fragment. |
| `Username` | empty | Account for Basic or NTLM authentication, for example `EXAMPLE\svc-adcs`. |
| `Password` | empty | Password for that account. |
| `Auth` | `AuthAuto` | `AuthAuto`, `AuthBasic` or `AuthNTLM`. The two fixed modes require credentials. |
| `Timeout` | `30s` | Per-attempt HTTP timeout. A negative value disables it. |
| `Retry` | 3 attempts, 500 ms backoff, 10 s cap | Retry policy for idempotent operations. See [Retries](#retries). |
| `RootCAs` | system store | `*x509.CertPool` of trusted roots. |
| `RootCAPEM` | empty | PEM bundle of trusted roots, as an alternative to building a pool. |
| `TLSSkipVerify` | `false` | Disables server certificate verification. Test installations only; cannot be combined with `RootCAs`/`RootCAPEM`. |
| `TLSConfig` | internal default | Advanced: base TLS configuration. |
| `Transport` | internal default | Advanced: `http.RoundTripper`. |
| `HTTPClient` | `nil` | Advanced: a complete `*http.Client`, which overrides the timeout and TLS settings above. |
| `UserAgent` | `adcs/<version>` | Overrides the `User-Agent` header. |

`New` returns `ErrInvalidConfig` for an empty or unparsable `BaseURL`, a
non-HTTP scheme, a URL with a query or fragment, `TLSSkipVerify` combined with a
root CA, or a fixed auth mode without credentials. It performs no network I/O.

## Authentication

ADCS web enrollment is protected by IIS, and in practice by either NTLM or Basic
authentication depending on how the virtual directory is configured.

- **`AuthAuto`** is the default: it answers whichever challenge IIS issues,
  sending the credentials as Basic when the server asks for Basic, and
  performing the NTLM/Negotiate exchange when it asks for that.
- **`AuthBasic`** and **`AuthNTLM`** force one scheme, and `New` rejects them
  without a username and password.

NTLM binds authentication to a connection. The client therefore builds one
`*http.Client` and one transport for its whole lifetime, which is what makes NTLM
work reliably; a client per request re-runs the handshake every time.

### IIS Extended Protection

NTLM also has to satisfy IIS **Extended Protection** when the site has it
enabled (`Extended Protection: Required`, the hardened setting). That requires a
TLS channel binding token derived from the server certificate, which
`github.com/Azure/go-ntlmssp` does not implement: against such a site the exchange
completes and is then rejected with
`401 - Unauthorized: Access is denied due to invalid credentials.` — the same
answer as a wrong password.

This module depends on
[`github.com/edanko/go-ntlmssp`](https://github.com/edanko/go-ntlmssp), a fork of
upstream that tracks its `master` and adds that channel binding, **as a direct
requirement rather than through a `replace`**. That distinction matters: a
`replace` is honoured only by the main module, so one here would have fixed this
repository's own builds and been invisible to every program importing this
package. As a direct requirement, every consumer authenticates against a
hardened site with no configuration of its own.

Because the fork tracks upstream `master`, it also carries the fixes upstream has
released since; the 2022 fork previously used here predated the fix for
CVE-2026-32952 and had no advisory entry, so scanners could not see it.

Consequences worth knowing:

- **NTLM requires `https://`.** Over plain `http://` there is no TLS channel to
  bind, and an Extended-Protection site answers `401` regardless of the
  credentials.
- `Config.Auth` selects the mode and works as documented above. Setting
  `Config.HTTPClient` hands the whole stack, authentication included, to the
  caller — see [docs/EXAMPLES.md](docs/EXAMPLES.md#bringing-your-own-transport).
- If credentials are rejected, this package cannot tell an Extended-Protection
  site from a wrong password — both are `401`. Validate the account separately
  (`ldap3`/`ldapsearch`) or check whether Extended Protection is enabled before
  assuming the password is wrong.

Use a dedicated service account restricted to the templates you actually issue
against. NTLM is a legacy protocol and Basic sends the password in the request
(in the clear unless TLS is on) — keep TLS verification enabled, as described in
[TLS trust](#tls-trust).

## Retries

Transient failures are retried for idempotent operations only: `CheckPendingRequest`
and the retrieval GETs. `SubmitRequest` is never retried, because a retry could
file a second certificate request; that is a property of the operation, not a
setting.

Retried: transport errors, `429`, `500`, `502`, `503` and `504`. A `Retry-After`
header, in seconds or as an HTTP date, replaces the computed delay and is capped
at 24 hours. Otherwise the delay grows exponentially with jitter, bounded by
`MaxBackoff`.

Retry defaults and their meaning:

| Field | Default | Meaning |
| --- | --- | --- |
| `MaxAttempts` | `0` (three attempts) | Total attempts, including the first. `1` disables retrying. |
| `InitialBackoff` | `500ms` | Delay before the second attempt; it doubles per attempt. |
| `MaxBackoff` | `10s` | Ceiling for the computed delay. `Retry-After` can ask for up to 24 hours. |

The complete recipe, including how to inspect the typed errors, is in
[docs/EXAMPLES.md](docs/EXAMPLES.md#retry-transient-failures-and-inspect-what-failed).

## TLS trust

A CA installation usually signs its own IIS endpoint with its own root, which
your host does not trust. That is what makes `TLSSkipVerify` tempting; configure
trust instead.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// From the installer or a secret store, not from the server being trusted.
	rootPEM, err := os.ReadFile("lab-root.pem")
	if err != nil {
		return fmt.Errorf("read root certificate: %w", err)
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:   "https://ca.example.com/certsrv/",
		Username:  os.Getenv("ADCS_USERNAME"),
		Password:  os.Getenv("ADCS_PASSWORD"),
		RootCAPEM: rootPEM, // verification stays on
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if _, err := client.GetCACertificate(ctx); err != nil {
		return fmt.Errorf("get CA certificate: %w", err)
	}

	fmt.Println("connection verified against the configured root")

	return nil
}
```

Do not download the root from the server you are trying to authenticate: an
attacker in the middle would serve its own root, and every later connection
would validate against it. Setting `RootCAPEM` or `RootCAs` replaces the system
trust store for that client; start from `x509.SystemCertPool()` and append if
you need the public roots as well.

Certificate-verification failures are not retried: a trust store without the
root will not contain it on the second attempt either.

## Security notes

- `TLSSkipVerify` disables certificate verification for every request, including
  the one that carries the password. Use it only against a throwaway lab CA.
- `-auth ntlm` (or `Config.Auth: adcs.AuthNTLM`) never falls back to Basic, so it
  proves the credentials are not sent as a cleartext header. `-auth basic` sends
  the password pre-emptively, so use it only over TLS.
- Keep the password in an environment variable, a file with restrictive
  permissions, or an interactive prompt — not in the source tree, not in shell
  history, and preferably not in the process argument list. `adcscli
  -password-stdin` exists for that last case.
- The client does not log the password or the `Authorization` header. Redact both
  in any HTTP tracing you add.
- Errors can carry the CA's HTTP status and a truncated response body. Review
  them before sharing logs.
- The web-enrollment protocol is legacy: NTLM and the ASP pages are weak by
  design, and this client cannot fix the server. Restrict the service account,
  keep TLS verification on, and treat the issued private key material as
  sensitive.
- Report security issues privately, as described in [SECURITY.md](SECURITY.md).

## Migration from jimmypw/adcs

This project is a maintained fork and rewrite of
[`github.com/jimmypw/adcs`](https://github.com/jimmypw/adcs) v1.2.0. The wire
protocol is unchanged; the Go API is deliberately cleaner and therefore
incompatible. The module path is new, so it builds alongside the old module
without a `replace` directive.

The main changes, each of which will break a straight copy of old code:

| v1.2.0 (jimmypw/adcs) | v1.0.0 (this module) |
| --- | --- |
| `import "github.com/jimmypw/adcs"` | `import "github.com/edanko/adcs-go"` |
| `NewWebEnrollmentServer(url, user, pass)` | `New(adcs.Config{BaseURL: ..., Username: ..., Password: ...})`, which returns an error |
| Exported mutable struct fields (`URL`, `InsecureSkipVerify`, …) | `Config` fields (`BaseURL`, `TLSSkipVerify`, …); a `Client` is immutable |
| `SubmitNewRequest(ctx, csr, template)` | `SubmitRequest(ctx, csr, template)` |
| `WebEnrollmentResponse` with `GetCertData`/`GetStatus`/… | `*Response` with `Certificate`/`Status`/`RequestID`/`URL` fields |
| `int` statuses `SUCCESS`, `PENDING`, … (`SUCCESS == 0`) | typed `Status` (`StatusIssued`, …); the zero value is `StatusUnknown` |
| `ListTemplates` returns `[]string` | returns `[]Template`; `ListTemplateNames` returns the names |
| Bodies returned exactly as the server sent them | PEM for certificate, CA certificate, CRL and delta CRL; PEM `PKCS#7` for the chain |
| A new `http.Client` per request | one client and transport for the lifetime of the `Client` |
| No retries | idempotent operations retry by default (`Retry: RetryPolicy{MaxAttempts: 1}` opts out) |
| String-matched errors | sentinel and typed errors for `errors.Is` / `errors.As` |
| `-new` / `-pend` CLI switches | `new` / `pending` subcommands, credential sources, distinct exit codes |

The full list, including the removed types and the fixed template field mapping,
is in [CHANGELOG.md](CHANGELOG.md#breaking-changes-vs-jimmypwadcs-v120). For a
migration, read [docs/EXAMPLES.md](docs/EXAMPLES.md) — it is written against the
new API only.

## Documentation

| Resource | Location |
| --- | --- |
| Wire protocol: endpoints, form fields, disposition codes, page markers | [docs/PROTOCOL.md](docs/PROTOCOL.md) |
| Package design, error taxonomy, parser strategy, refactoring decisions | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Task-oriented library and CLI recipes | [docs/EXAMPLES.md](docs/EXAMPLES.md) |
| Release runbook and maintenance when ADCS changes | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
| CI pipeline, required checks, coverage gate | [docs/CI.md](docs/CI.md) |
| User-visible changes and the breaking-change list | [CHANGELOG.md](CHANGELOG.md) |
| Development environment and conventions | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Security policy and private reporting | [SECURITY.md](SECURITY.md) |

API documentation is rendered on
[pkg.go.dev](https://pkg.go.dev/github.com/edanko/adcs-go).

## Versioning

The project follows [Semantic Versioning](https://semver.org). The first release
at this module path is `v1.0.0`; the lineage from `jimmypw/adcs` v1.2.0 is
recorded in the changelog.

The version reported in the `User-Agent` header is read from your build's module
information, so it is the version you actually built against and you do not need
to change your build. `adcs.Version` overrides it, and `dev` is the fallback for
a test binary or a local `replace` directive.

## Testing

Unit tests need no network and no credentials:

```sh
go test -race ./...
# or
make test
```

The integration test is behind the `integration` build tag and talks to a real
lab CA. It reads `ADCS_URL`, `ADCS_USERNAME`, `ADCS_PASSWORD` and the optional
`ADCS_TEMPLATE`, `ADCS_INSECURE`, `ADCS_ROOT_CA` from the environment, and skips
when `ADCS_URL` is unset:

```sh
export ADCS_URL="https://ca.example.com/certsrv/"
export ADCS_USERNAME='EXAMPLE\svc-adcs'
export ADCS_PASSWORD="changeme"

go test -tags=integration ./...
# or
make test-integration
```

CI runs unit tests under the race detector, linters and security scanners, with
a coverage floor on the library package; the pipeline is described in
[docs/CI.md](docs/CI.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). The license is inherited from the
upstream project and is not changed by this fork.

This project is a maintained fork and rewrite of
[`github.com/jimmypw/adcs`](https://github.com/jimmypw/adcs), which is also
Apache-2.0 licensed. The web-enrollment protocol knowledge, the original client
design and the initial command-line surface come from that project; the rewrite
keeps the license and attributes the origin here and in the changelog.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
