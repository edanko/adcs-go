# adcs-go

Go client and command-line tool for Microsoft Active Directory Certificate
Services (ADCS) enrollment: submit a PKCS#10 certificate request against a
template, collect the issued certificate, and fetch the CA certificate, chain and
CRLs.

It speaks both interfaces a modern ADCS deployment can offer:

- **Web enrollment**, the `certsrv` HTML pages: submit a request, classify the
  answer the server renders, and download what it issues.
- **The certificate enrollment web services** Microsoft specifies as
  [MS-XCEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/08ec4475-32c2-457d-8c27-5a176660a210)
  (policy discovery) and
  [MS-WSTEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstep/4766a85d-0d18-4fa1-a51f-e5cb98b752ea)
  (SOAP enrollment): discover the templates a caller may enroll and the CES
  endpoint that issues them, then submit the request over SOAP.

It exists for the devices that can generate a key pair and emit a CSR but speak
none of the enrolment protocols — a switch, an appliance, a BMC. ACME and SCEP
assume more than such a device offers (SCEP renewal needs the private key), and
ADCS itself offers a browser UI rather than an API. This client drives that UI
programmatically, and speaks the documented SOAP services where a deployment
exposes them.

[![CI](https://img.shields.io/github/actions/workflow/status/edanko/adcs-go/test.yml?branch=main)](https://github.com/edanko/adcs-go/actions/workflows/test.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/edanko/adcs-go.svg)](https://pkg.go.dev/github.com/edanko/adcs-go)
[![Go Version](https://img.shields.io/github/go-mod/go-version/edanko/adcs-go)](https://go.dev/)
[![License: Apache 2.0](https://img.shields.io/github/license/edanko/adcs-go)](LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/edanko/adcs-go)](https://goreportcard.com/report/github.com/edanko/adcs-go)

## Features

- Submits a PEM or raw DER PKCS#10 request against a named template, validating
  the CSR locally — PEM decode, parse, self-signature check — before any request
  is sent. An invalid request is `ErrInvalidCSR`, not a server round trip. The
  validation is shared by web enrollment and the web services.
- Polls a pending request until the CA issues or refuses it, whether the request
  went through `CheckPendingRequest` or the CES `CheckRequest`.
- Retrieves the issued certificate, the CA certificate, the certificate chain as
  a PEM `PKCS#7` bundle, the CRL and the delta CRL.
- **Discovers certificate enrollment policies** over MS-XCEP (`PolicyClient`):
  the templates the caller may enroll, their OIDs and flags, and the certificate
  authorities that issue them, each with its CES endpoints, priority and
  accepted authentication modes. `GetPoliciesSince` reports an unchanged
  collection so a caller can cache it. `PolicyResponse.FindPolicy` picks a
  template and `EnrollmentPolicy.SelectEndpoint` (or
  `SelectRenewalEndpoint`) chooses the endpoint that accepts the client's
  authentication, so callers do not reimplement the selection rules.
- **Enrolls over MS-WSTEP** (`EnrollmentClient`): `SubmitRequest` sends a CSR
  for a template to the CES endpoint and maps the answer onto the existing
  `Status` values; the issued certificate and its `PKCS#7` chain come back in
  PEM. `CheckRequest` resolves a request the CA queued.
- **Renews a certificate with its existing key.** `EnrollmentClient.Renew` and
  the `Renewal` type build the PKCS#7 renewal document a renewal-only CES
  requires — the request names the old certificate in its
  `szOID_RENEWAL_CERTIFICATE` attribute and is signed by the key of the
  certificate being renewed, never transmitted — and send it with the
  `#PKCS7` token value type. `Renewal.CSR` builds the request from the
  certificate being replaced, using its subject and requestable extensions. A
  live CA accepts the request and issues the renewed certificate
  (`TestIntegrationCESRenew`); a caller-supplied CSR must use the key of the
  certificate being renewed, and the template must match it. The deployment
  additionally needs its server-side key-based-renewal configuration.
- Lists the available templates with their enrollment settings parsed into typed
  values: key spec, key flags, enrollment flags, private-key flags, subject
  flags, RA signature count, crypto providers and the certificate-type extension.
- **Authenticates the way the deployment expects.** An IIS transport challenge
  (`AuthAuto`, `AuthBasic`, `AuthNTLM`), HTTP Digest (`AuthDigest`, RFC 7616,
  password never on the wire), real Kerberos with a SPNEGO service ticket
  (`AuthKerberos`), a WS-Security username token inside the SOAP message
  (`AuthUsernamePassword`), or a TLS client certificate — the last verified end
  to end for CEP policy discovery, CES certificate authentication and key-based
  renewal. All four clients share the same transport, credentials, retry policy
  and error taxonomy.
- Retries transient failures on idempotent operations only, honouring
  `Retry-After`; never retries a submission, which would file a second request.
- Configures TLS trust explicitly: a root CA as PEM or as a pool, or an advanced
  custom transport, with `TLSSkipVerify` for throwaway labs only.
- Takes a `context.Context` on every operation, so cancellation and deadlines
  propagate to the HTTP request.
- Returns sentinel errors for `errors.Is` and typed `*HTTPError` /
  `*DispositionError` values for `errors.As`, so callers never match on strings.
  A SOAP fault and a SCEP refusal are mapped onto the same values; a policy
  with no usable endpoint is `ErrNoEndpoint`.
- Is safe for concurrent use: one client, one transport, no per-request state.
- Exports no interfaces, so a caller declares the narrow interface it needs and
  the package keeps its freedom to add methods.
- Ships `adcscli`, which does the same operations from a shell and signals the
  outcome through exit codes.

## How it works

### Web enrollment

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
markers — is documented in
[Part I of docs/PROTOCOL.md](docs/PROTOCOL.md#part-i--web-enrollment-certsrv).
Because the contract is HTML, the client is a scraper: a server-side change can
break the classification, which is why the markers are documented and tested
rather than inlined in the code.

### Certificate enrollment web services

A deployment that runs the web services exposes two SOAP endpoints, and they are
configured, not derived: the CEP policy service and the CES enrollment service.
Their virtual directories are named by the administrator, so the client takes
each as a full `Config.BaseURL`.

1. **Discover.** `NewPolicyClient` talks to CEP. `GetPolicies` returns the
   templates the caller may enroll, each resolved against the answer's OID and CA
   tables, and the certificate authorities that issue them. Each authority names
   its CES endpoints with a priority, a renewal-only flag and the authentication
   modes each accepts. `GetPoliciesSince` asks only for changes since a policy
   time the caller already holds.
2. **Choose an endpoint.** `FindPolicy` picks the template and `SelectEndpoint`
   picks the highest-priority CES URI of its authorities that is not
   renewal-only and accepts the authentication the client can present (a
   renewal uses `SelectRenewalEndpoint`, which prefers the renewal-only
   endpoint). Do not derive it from the CA host name: it is deployment-specific,
   and CEP is the supported source.
3. **Enroll.** `NewEnrollmentClient` takes that CES URI as its `BaseURL`.
   `SubmitRequest(ctx, csr, template)` sends the CSR (or `Renew` sends a
   PKCS#7 renewal for an existing certificate) and classifies the
   disposition: issued returns the certificate and its `PKCS#7` chain in PEM,
   pending returns `StatusPending` with a request ID, and a denial is a
   `*DispositionError` carrying the CA's reason.
4. **Poll.** `CheckRequest(ctx, requestID)` asks about a queued request until the
   CA issues or refuses it.

Both services are specified by Microsoft — [MS-XCEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/08ec4475-32c2-457d-8c27-5a176660a210)
and [MS-WSTEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstep/4766a85d-0d18-4fa1-a51f-e5cb98b752ea)
— and the wire format, faults and dispositions are documented in
[Part II of docs/PROTOCOL.md](docs/PROTOCOL.md#part-ii--certificate-enrollment-web-services-ms-xcep-and-ms-wstep).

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

### Enroll through the web services

The program below discovers the policies over CEP, picks the CES endpoint that
issues the `WebServer` template, and submits the CSR over MS-WSTEP. Both
endpoints are read from the environment because they are deployment-specific.

```go
package main

import (
	"context"
	"errors"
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

	cfg := adcs.Config{
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	}

	// Discover the templates and the endpoints that issue them.
	policyCfg := cfg
	policyCfg.BaseURL = os.Getenv("ADCS_CEP_URL")

	policyClient, err := adcs.NewPolicyClient(policyCfg)
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	policies, err := policyClient.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	webServer, ok := policies.FindPolicy("WebServer")
	if !ok {
		return errors.New("the policy service does not publish WebServer")
	}

	// Choose the endpoint of the authorities that grant enrollment permission
	// and accepts the authentication this config presents (NTLM, which a
	// transport-Kerberos endpoint accepts).
	endpoint, err := webServer.SelectEndpoint(cfg)
	if err != nil {
		return fmt.Errorf("select a CES endpoint: %w", err)
	}

	// Enroll through the CES endpoint the policy named.
	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	enrollmentCfg := cfg
	enrollmentCfg.BaseURL = endpoint.URL

	enrollmentClient, err := adcs.NewEnrollmentClient(enrollmentCfg)
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	resp, err := enrollmentClient.SubmitRequest(ctx, csr, webServer.Name)
	if err != nil {
		// A denial is a *DispositionError carrying the CA's reason.
		return fmt.Errorf("submit request: %w", err)
	}

	switch resp.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("cert.pem", resp.Certificate, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}

		fmt.Printf("wrote cert.pem for request %d\n", resp.RequestID)
	case adcs.StatusPending:
		// Not a failure: poll it with CheckRequest and the request ID.
		fmt.Printf("request %d is pending approval\n", resp.RequestID)
	default:
		return fmt.Errorf("request %d: unexpected status %s", resp.RequestID, resp.Status)
	}

	return nil
}
```

The two constructors take the **full service endpoint** as `Config.BaseURL`;
unlike web enrollment, they append no path. CEP is the supported way to discover
the CES endpoint, and the endpoint is never derived from the CA host name. The
same `Status` values and error taxonomy apply as for web enrollment.

## Command-line

Global flags come **before** the subcommand: the parser treats everything after
the command as that command's flags and rejects a misplaced global flag with a
pointer to the rule. Each command names the protocol it speaks:

- `new`, `pending`, `templates`, `ca-cert`, `chain`, `crl` and `delta-crl` use
  the web-enrollment directory, named by `-url` (or `ADCS_URL`);
- `policies` uses the CEP service, named by `-cep-url` (or `ADCS_CEP_URL`);
- `enroll` and `query` use the CES service, named by `-ces-url` (or
  `ADCS_CES_URL`).

Credentials are optional — without them the client runs anonymously — but a
username and a password must be supplied together.

```sh
export ADCS_PASSWORD='changeme'   # or use -password-stdin, or ADCS_PASSWORD_FILE

adcscli -url https://ca.example.com/certsrv/ \
        -username 'EXAMPLE\svc-adcs' \
        new -csr device.csr -template WebServer -out cert.pem
```

| Command | Does |
| --- | --- |
| `policies` | List the CEP policies as a table with a header line: NAME, OID, SCHEMA, ENROLL, AUTO-ENROLL, KEY SPEC, MIN KEY, VALIDITY, RENEWAL, SUBJECT FLAGS, ENROLLMENT FLAGS, PRIVATE KEY FLAGS, GENERAL FLAGS, AUTH, CES URI. `-out`. The CES URI column is the `-ces-url` to give `enroll` and `query`: the highest-priority endpoint of the first authority that is not renewal-only. AUTH lists every endpoint of that authority in order, with `(renewal only)` marking one `enroll` and `query` must not use. |
| `new` | Submit a CSR over web enrollment: `-csr PATH` (or `-` for stdin) or `-stdin`, `-template`, `-out`. |
| `pending` | Check a web-enrollment request: `-requestid`, `-out`. |
| `enroll` | Submit a CSR over CES: `-csr PATH` (or `-` for stdin) or `-stdin`, `-template`, `-out`. Add `-renew-cert` and `-renew-key` (both required together) to renew that certificate with its existing key instead of enrolling anew; the pair also serves as the TLS client certificate unless `-client-cert`/`-client-key` name another. |
| `query` | Check a CES request: `-requestid`, `-out`. |
| `scep-enroll` | Enroll a certificate through a SCEP/NDES endpoint: `-csr PATH` (or `-` for stdin) or `-stdin`, `-requestor-cert`, `-requestor-key`, `-challenge` / `-challenge-stdin` (or `ADCS_SCEP_CHALLENGE` / `ADCS_SCEP_CHALLENGE_FILE`), `-out`. The requestor pair signs the SCEP messages and must use the same key as the CSR. |
| `scep-poll` | Poll a pending SCEP request: `-requestid` (the SCEP transaction ID), `-csr` (the request whose subject is polled), `-requestor-cert`, `-requestor-key`, `-out`. |
| `templates` | List the templates as a table with a header line: NAME, KIND, KEY SPEC, KEY FLAGS, ENROLLMENT FLAGS, PRIVATE KEY FLAGS, SUBJECT FLAGS, RA SIGS, OID, VERSION, CSP, DISPLAY NAME. Empty cells print as `-`. |
| `ca-cert` | Fetch the CA certificate: `-out`. |
| `chain` | Fetch the certificate chain: `-requestid`, `-out`. |
| `crl` | Fetch the CRL: `-out`. |
| `delta-crl` | Fetch the delta CRL: `-out`. |
| `version` | Print the version. |

Global flags: `-url`, `-cep-url`, `-ces-url`, `-scep-url`, `-username`, `-password`,
`-password-stdin`, `-auth`, `-insecure`, `-root-ca`, `-client-cert`,
`-client-key`, `-kerberos-realm`, `-kerberos-config`, `-timeout`,
`-user-agent`, `-retry-attempts`, `-v`/`-version`. `-h` prints the full usage.

`-timeout` bounds one attempt (default 30s; negative disables it), and
`-retry-attempts 0` keeps the library default of three attempts while `1`
disables retries.

`-client-cert` and `-client-key` are given together and present a client
certificate for a certificate-authentication endpoint; they are TLS settings, so
they combine with any `-auth` mode. `-kerberos-realm` (or
`ADCS_KERBEROS_REALM`) is required by `-auth kerberos`, and `-kerberos-config`
(or `ADCS_KERBEROS_CONFIG`) supplies an optional `krb5.conf` when the realm's
KDC cannot be found through DNS SRV records.

Discover the policies and the CES endpoint they name, then enroll over CES:

```sh
adcscli -cep-url https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP \
        -username 'EXAMPLE\svc-adcs' -password-stdin policies

adcscli -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
        -username 'EXAMPLE\svc-adcs' -password-stdin \
        enroll -template WebServer -csr device.csr -out cert.pem
```

Enroll a device through SCEP/NDES, with the challenge password on stdin:

```sh
adcscli -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
        scep-enroll -csr device.csr -requestor-cert requestor.pem \
        -requestor-key requestor.key -challenge-stdin -out device.pem
```

The requestor certificate signs the SCEP messages and must use the same key as
`device.csr`; the challenge password is the one the NDES admin page displays. A
pending request exits 2, and `scep-poll -requestid <id> -csr device.csr` with the
same requestor pair collects it later.

### Authentication

`-auth MODE` selects how the CLI authenticates. It is global, so it precedes the
command, and the value is case-insensitive:

| Mode | Behaviour |
| --- | --- |
| `auto` | The default. Answers whatever challenge the server issues, and runs anonymously when no credentials are configured. |
| `basic` | Sends the password as a Basic authorization header, pre-emptively. This transmits the password to the server, so use it only over TLS. |
| `ntlm` | Performs NTLM/Negotiate only and never falls back to Basic, even when the server offers it. This is the mode to use where credentials must be provably kept out of cleartext. |
| `username` | Sends a WS-Security username token inside the SOAP message, for a CEP or CES virtual directory installed with username authentication. The transport stays anonymous and the password is a plaintext token, so the endpoint must be `https`. Web enrollment rejects it. |
| `digest` | Answers an HTTP Digest challenge (RFC 7616). The password never crosses the wire; the virtual directory must have Digest authentication enabled, and the account must be storable with reversible encryption. Available to all four clients; the live test exercises web enrollment. |
| `kerberos` (alias `spnego`) | Obtains a Kerberos service ticket and presents it as a SPNEGO `Negotiate` token. Requires `-kerberos-realm` (or `ADCS_KERBEROS_REALM`) and a reachable KDC; `-kerberos-config` (or `ADCS_KERBEROS_CONFIG`) names a `krb5.conf` when DNS SRV discovery is not enough. Works with all four clients. |

`basic`, `ntlm`, `username`, `digest` and `kerberos` all require a username and a
password; anonymous use is only possible with `auto`. The error for an unknown
value names the accepted set:
`invalid -auth %q: use auto, basic, ntlm, username, digest or kerberos`.

Client-certificate authentication is not an `-auth` mode: it is a TLS setting
(`-client-cert` + `-client-key`), so it combines with any of the above. See
[Certificate authentication](#certificate-authentication).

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

`ADCS_URL`, `ADCS_CEP_URL`, `ADCS_CES_URL`, `ADCS_SCEP_URL` and `ADCS_USERNAME`
provide defaults for `-url`, `-cep-url`, `-ces-url`, `-scep-url` and `-username`,
and `ADCS_KERBEROS_REALM` / `ADCS_KERBEROS_CONFIG` do the same for the two
Kerberos flags. The SCEP challenge password comes from `-challenge`,
`-challenge-stdin`, `ADCS_SCEP_CHALLENGE` or `ADCS_SCEP_CHALLENGE_FILE`, with
the same one-source rule as the account password. The client certificate has no
environment variable: `-client-cert` and `-client-key` are given on the command
line.

### Output and exit codes

Only program data goes to stdout — PEM bytes, or a template or policy listing —
and nothing else is written there. With `-out PATH` the file is the output and stdout
stays empty; `-out -` writes to stdout. Status messages, hints and errors go to
stderr, so this works:

```sh
adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
        pending -requestid 42 -out - | openssl x509 -noout -text
```

Exit codes distinguish outcomes a script must branch on:

| Code | Meaning |
| --- | --- |
| `0` | Success, including `version`, `policies`, `templates`, `ca-cert`, `chain`, `crl`, `delta-crl`. |
| `1` | Usage error, bad credentials, network or protocol failure, invalid CSR, an interrupted run (Ctrl-C or SIGTERM), or any other error. |
| `2` | The request is still pending, whether it was submitted with `new`, `enroll` or `scep-enroll`, or is being polled. stderr carries a re-check hint with the request ID. |
| `3` | The CA or registration authority denied the request. stderr carries the reason it reported. |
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
| `BaseURL` | required | The endpoint the client talks to. For `New`, the IIS web-enrollment virtual directory, for example `https://ca.example.com/certsrv/`; a trailing slash is optional. For `NewPolicyClient` and `NewEnrollmentClient`, the **full** CEP or CES service endpoint, for example `https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP` — no path is appended. Must be an absolute `http`/`https` URL without a query or fragment. |
| `Username` | empty | Account used to authenticate, for example `EXAMPLE\svc-adcs`. A plain name, a `DOMAIN\user` name or a user principal name all work; the Kerberos and Digest exchanges reduce it to the account name they need. |
| `Password` | empty | Password for that account. With `AuthUsernamePassword` it is a plaintext WS-Security token, so the URL must be `https`. |
| `Auth` | `AuthAuto` | `AuthAuto`, `AuthBasic`, `AuthNTLM`, `AuthUsernamePassword`, `AuthDigest` or `AuthKerberos`. See [Authentication](#authentication-1). |
| `KerberosRealm` | empty | The Kerberos realm, which for Active Directory is the upper-case DNS name of the domain, for example `EXAMPLE.COM`. Required by `AuthKerberos`, ignored otherwise. |
| `KerberosConfigFile` | empty | Path to a `krb5.conf` with the realm-to-KDC mapping. Optional: when empty, the KDC is discovered through the realm's DNS SRV records, which needs a host that can resolve the domain. |
| `KerberosSPN` | empty | The service principal name to request, for example `HTTP/ca.example.com`. Optional: when empty it is built as `HTTP/<request host>`. |
| `Timeout` | `30s` | Per-attempt HTTP timeout. A negative value disables it. |
| `Retry` | 3 attempts, 500 ms backoff, 10 s cap | Retry policy for idempotent operations. See [Retries](#retries). |
| `RootCAs` | system store | `*x509.CertPool` of trusted roots. |
| `RootCAPEM` | empty | PEM bundle of trusted roots, as an alternative to building a pool. |
| `TLSSkipVerify` | `false` | Disables server certificate verification. Test installations only; cannot be combined with `RootCAs`/`RootCAPEM`. |
| `TLSConfig` | internal default | Base TLS configuration. It is cloned and the fields above are applied on top of it, so this is where a client certificate, a minimum TLS version or any other TLS setting is supplied. Ignored for a custom `Transport` that is not an `*http.Transport`. |
| `ClientCertificate` | `nil` | A `*tls.Certificate` presented to a server that requires a client certificate. A convenience for the common certificate-authentication case; it is appended to `TLSConfig.Certificates`, so the two may be used together. |
| `Transport` | internal default | Advanced: `http.RoundTripper`. |
| `HTTPClient` | `nil` | Advanced: a complete `*http.Client`, which overrides the timeout and TLS settings above. |
| `UserAgent` | `adcs/<version>` | Overrides the `User-Agent` header. |

`New`, `NewPolicyClient` and `NewEnrollmentClient` all return `ErrInvalidConfig`
for an empty or unparsable `BaseURL`, a non-HTTP scheme, a URL with a query or
fragment, `TLSSkipVerify` combined with a root CA, an unknown authentication
mode, a fixed auth mode without credentials, or `AuthKerberos` without
`KerberosRealm`. They perform no network I/O.

Credentials are optional for all four: without a username and password the
clients run anonymously, and the services decide whether that is enough. A
policy or enrollment service is normally configured to require authentication,
so a missing credential usually surfaces as `ErrUnauthorized` on the first call,
not as a configuration error.

## Authentication

ADCS endpoints are IIS endpoints, and IIS can be configured with a number of
authentication schemes. `Config.Auth` selects the one the client uses; the
deployment's own configuration decides which ones it will accept. Authentication
is transport machinery, so the same modes serve all four clients — with one
exception: `AuthUsernamePassword` authorises the SOAP message, so it has no
meaning for the web-enrollment pages or for SCEP.

There are four families of credential exchange, plus a TLS-level mechanism that
is not an `AuthMode` at all:

| Family | Mode | What travels | Clients |
| --- | --- | --- | --- |
| Transport challenge | `AuthAuto`, `AuthBasic`, `AuthNTLM` | Basic credentials or the NTLM handshake | all four |
| Transport challenge-response | `AuthDigest` | hashes of the credentials (RFC 7616) | all four |
| Transport ticket | `AuthKerberos` | a Kerberos service ticket as a SPNEGO `Negotiate` token | all four |
| Message token | `AuthUsernamePassword` | a WS-Security username token inside the SOAP header | policy and enrollment (rejected by web enrollment and SCEP) |
| TLS client certificate | `Config.ClientCertificate` / `Config.TLSConfig` | an X.509 certificate in the handshake | verified end to end for CEP discovery, CES certificate-auth enrollment and key-based renewal |

Every mode other than `AuthAuto` requires a username and a password, and
`AuthKerberos` additionally requires `Config.KerberosRealm`. The constructors
reject a configuration that breaks those rules with `ErrInvalidConfig`.

### Transport challenge: auto, basic and NTLM

- **`AuthAuto`** is the default: it answers whichever challenge IIS issues,
  sending the credentials as Basic when the server asks for Basic, and
  performing the NTLM/Negotiate exchange when it asks for that. It runs
  anonymously when no credentials are configured.
- **`AuthBasic`** and **`AuthNTLM`** force one scheme.

NTLM binds authentication to a connection. Each client therefore builds one
`*http.Client` and one transport for its whole lifetime, which is what makes NTLM
work reliably; a client per request re-runs the handshake every time. A hardened
site's Extended Protection requirement applies to this family; see
[IIS Extended Protection](#iis-extended-protection).

### Digest

`AuthDigest` answers an HTTP Digest challenge, RFC 7616, so the password never
crosses the wire: the server sends a challenge, and the client answers with a
hash of the credentials and of the challenge. The implementation is pure Go
(standard library only) and shares nothing with the NTLM negotiator.

- Each request is first sent without credentials and answered with `401` and a
  `WWW-Authenticate: Digest` challenge; the transport then repeats it with an
  `Authorization: Digest` answer. No Basic header is ever sent, so a proxy that
  logs headers never sees the password.
- Qualities of protection the client supports: `qop=auth` (not `auth-int`, which
  would hash the body), and the `MD5`, `MD5-sess`, `SHA-256` and `SHA-256-sess`
  algorithms. When IIS offers several Digest challenges, the strongest algorithm
  this client implements is answered.
- A `DOMAIN\user` account is kept intact, because IIS compares the digest
  username with the account name rather than splitting it into a domain.
- A challenge that cannot be answered (no supported `qop`, an unsupported
  algorithm) is an `ErrUnexpectedResponse`; credentials that are rejected after
  the exchange are an `ErrUnauthorized`. A challenge whose nonce has gone stale
  is answered again with a fresh nonce, never in a loop.

The IIS side needs all three of the following, and a missing one is a
configuration error rather than a client bug:

1. the **Web-Digest-Auth** server feature installed
   (`Install-WindowsFeature Web-Digest-Auth`);
2. **Digest authentication** enabled on the virtual directory;
3. the account stored with **"Store password using reversible encryption"**
   (or advanced-digest credentials), because IIS must be able to compute the
   same digest the client does.

A domain-joined IIS sends a challenge like
`qop="auth", algorithm=MD5-sess, charset=utf-8, realm="Digest"`, which the
client answers as described above.

### Kerberos

`AuthKerberos` performs real Kerberos: the client obtains a service ticket from
the realm's key distribution centre and presents it to IIS as a SPNEGO
`Negotiate` token. This is a different mechanism from the NTLM handshake
`AuthAuto` and `AuthNTLM` perform, even though both arrive as a `Negotiate`
header, and it is the mode to use when the deployment is configured for
transport Kerberos rather than NTLM.

Configuration:

| Field | Required | Meaning |
| --- | --- | --- |
| `KerberosRealm` | yes | The realm, which for Active Directory is the upper-case DNS name of the domain, for example `EXAMPLE.COM`. |
| `KerberosConfigFile` | no | Path to a `krb5.conf` holding the realm-to-KDC mapping. When empty, the client builds a minimal configuration that finds the KDC through the realm's DNS SRV records, which needs a host that can resolve the domain. |
| `KerberosSPN` | no | The service principal name to request, for example `HTTP/ca.example.com`. When empty it is built as `HTTP/<request host>` — lower case, without a port, because the host is part of the principal the KDC knows. |
| `Username` / `Password` | yes | The account. A `DOMAIN\user` or `user@realm` spelling is reduced to the account name, since the realm is configured separately. |

The ticket is obtained before the request is sent rather than in answer to a
`401`: the KDC login does not depend on the HTTP exchange, so waiting for a
challenge would only mean buffering one-shot request bodies for no benefit. The
first request logs in to the KDC, and later requests reuse the session. If
obtaining a ticket fails, the transport discards the cached session, logs in once
more and retries the request once — never in a loop. A `401` from the server is
not retried.

Deployment caveat: this client uses
[`github.com/jcmturner/gokrb5/v8`](https://github.com/jcmturner/gokrb5), which
does **not** compute a TLS channel binding. A WCF binding with
`<extendedProtectionPolicy policyEnforcement="Always" />` combined with IIS
`windowsAuthentication` and `extendedProtection tokenChecking="Require"` will
therefore fail the logon with `STATUS_BAD_BINDINGS (0xC000035B)`, which reaches a
caller as an authentication failure rather than a Kerberos error. Set both to
`WhenSupported` / `Allow` — or use NTLM, whose implementation does provide the
channel binding — to make real Kerberos work. This is an operational
prerequisite, not something the client can negotiate around.

### Message authentication: the WS-Security username token

- **`AuthUsernamePassword`** does not authenticate the transport at all: it
  sends a WS-Security username token inside the SOAP message, which is what a
  CEP or CES virtual directory installed with the username `AuthenticationType`
  expects (`clientAuthentication` bit 4 in a policy answer). The transport is
  left anonymous at TLS, and the password is a plaintext token, so the endpoint
  must be `https`. It is only valid for `NewPolicyClient` and
  `NewEnrollmentClient`; `New` rejects it because the web-enrollment pages have
  no SOAP message to authorise. The command-line spelling is `-auth username`.

### Certificate authentication

A client certificate is presented during the TLS handshake, which is what an
endpoint installed with the certificate `AuthenticationType`
(`clientAuthentication` bit 8) expects. Certificate authentication is **verified
working for CEP policy discovery**: a CA-issued certificate with the Client
Authentication EKU and a UPN SAN, presented to a key-based-renewal CEP instance,
returns a `GetPoliciesResponse` with HTTP 200, and the same request without a
certificate is answered with HTTP 403.

Supply the certificate through `ClientCertificate`, or through a full
`TLSConfig` when other TLS settings are needed as well; the two combine.

```go
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	certificate, err := tls.LoadX509KeyPair("enrollee.pem", "enrollee-key.pem")
	if err != nil {
		return fmt.Errorf("load the client certificate: %w", err)
	}

	client, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:           "https://ca.example.com/KeyBasedRenewal_ADPolicyProvider_CEP_Certificate/service.svc/CEP",
		ClientCertificate: &certificate, // appended to TLSConfig.Certificates
	})
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	policies, err := client.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	// A key-based-renewal instance publishes only the templates configured for
	// key-based renewal, so an empty answer means none is configured yet.
	fmt.Printf("%d policies over a client certificate\n", len(policies.Policies))

	return nil
}
```

The endpoint names are deployment-specific, like every web-service virtual
directory: a certificate instance is conventionally `..._Certificate`, and
installing one with key-based renewal names it after the mode — the CEP instance
becomes `KeyBasedRenewal_ADPolicyProvider_CEP_Certificate` and the CES instance
`<CA>_CES_KeyBasedRenewal`. The CEP instance's `appSettings` then carry
`<add key="KeyBasedRenewal" value="true" />`, which is the quickest way to
confirm a deployment is configured correctly. The exact setup is in the
[recipe](docs/OPERATIONS.md#certificate-authentication-with-key-based-renewal).

Certificate authentication also needs the deployment to be installed for it:

1. **The instance must allow key-based renewal.** Microsoft's documentation
   states that `-AllowKeyBasedRenewal` accepts "valid client certificates for
   authentication that don't directly map to a security principal" — which is
   what a client certificate without an account mapping needs. An instance
   installed without it has `<add key="KeyBasedRenewal" value="false" />` in its
   `web.config` and answers such a certificate with
   `anonymous or un-authenticated caller`. The CEP instance needs
   `-KeyBasedRenewal`; the CES instance needs `-RenewalOnly -AllowKeyBasedRenewal`.
2. **IIS must request the certificate at handshake time.** With
   `clientcertnegotiation` disabled on the HTTP.sys SSL binding, IIS asks for a
   client certificate by TLS *renegotiation*, which Go's `crypto/tls` does not
   implement; the request fails with `local error: tls: no renegotiation`. The
   application's `sslFlags` must include `SslNegotiateCert,SslRequireCert`, and
   the binding is fixed with `netsh http update sslcert ipport=0.0.0.0:443 ...
   clientcertnegotiation=enable`.
3. **The WCF binding must keep `mapClientCertificateToWindowsAccount="true"`**,
   with `revocationMode="NoCheck"` in a lab, where online revocation checks
   fail. In key-based renewal mode the certificate itself may be one that does
   not map to a security principal; the flag above is what permits that.
4. **The CES service account needs constrained delegation**: membership of the
   local `IIS_IUSRS` group, `TrustedToAuthForDelegation`, and
   `msDS-AllowedToDelegateTo` entries for `HOST/<CA-host>` and `RPCSS/<CA-host>`
   for S4U2Self. See the [recipe](docs/OPERATIONS.md#certificate-authentication-with-key-based-renewal).

**Certificate authentication is verified end to end for enrollment.** A
certificate-mode CES (`-AuthenticationType Certificate`) issues a certificate to
a caller that presents a CA-issued client certificate during the TLS handshake,
with no username or password, and refuses the same request without one (HTTP
403). `TestIntegrationCESCertificate` covers both halves against a live CA.

The WCF binding is what makes or breaks this. It must set
`mapClientCertificateToWindowsAccount="true"`: with `"false"` the service cannot
turn the certificate into a Windows identity and every request fails with
`Attempted to perform an unauthorized operation` from
`SecurityTokenService.CheckCaller`. A lab also needs `revocationMode="NoCheck"`,
because online revocation checking fails there.

**SCEP/NDES enrollment is verified end to end.** `NewSCEPClient` speaks MS-SCEP
to a Network Device Enrollment Service endpoint: `GetCACaps`, `GetCACert`, and
`Enroll`, which builds the PKCSReq (a PKCS#10 sealed in CMS EnvelopedData and
SignedData), posts it to `PKIOperation`, and parses the CertRep.
`TestIntegrationSCEP` enrolls against a live NDES and gets a certificate back;
the enrollment carries the one-time-ish challenge password the registration
authority issues, which the NDES admin page (`/certsrv/mscep_admin/`) displays.
Pending requests report `StatusPending` and carry the SCEP transaction ID, which
`Poll` presents again with the same CSR as a GetCertInitial message to collect
the certificate once the CA has decided. A refused CertRep is a
`*DispositionError` wrapping `ErrRequestDenied`, as it is for the other
protocols, with the CertRep's `failInfo` as its `Message` and transaction ID as
its `TransactionID`.

Two details are what a real NDES accepts: the inner content of the PKCSReq is
the raw PKCS#10 (a nested SignedData makes NDES answer "cannot decode an X509
certificate request"), and a request must carry the challenge password (or be
signed by a certificate chaining to the Enterprise store with a matching
subject, which is the alternative NDES offers).

**Key-based renewal is verified end to end.** `EnrollmentClient.Renew` renews a
certificate with the key of the certificate it replaces and the service issues a
new one: `TestIntegrationCESRenew` renews a live certificate and checks that a
different certificate comes back. A renewal-only CES refuses a plain PKCS#10
with `Invalid request.BinarySecurityToken.ValueType: …#PKCS10. It must be
…#PKCS7 or …#CHALLENGERESPONSE`, so `Renew` sends a PKCS#7 document instead.

Three details make the document a renewal rather than a new request:

- the PKCS#10 carries the `szOID_RENEWAL_CERTIFICATE` attribute
  (`1.3.6.1.4.1.311.13.1`) naming the certificate being replaced, and because
  that attribute is covered by the request signature, `Renew` rebuilds and
  re-signs the request with the same key;
- the PKCS#7 is the **version 1** (PKCS#7 v1.5) shape, not CMS v3 — a v3
  document is rejected with `ASN1 bad tag value`;
- the signature covers the content directly, with no signed attributes.

`Renewal.CSR` builds the request from the certificate being replaced: its
subject, the extensions a renewal repeats (key usage, subject alternative name,
extended key usage and the certificate template name), and the
`szOID_RENEWAL_CERTIFICATE` attribute, signed with its key. The request must use
the key of the certificate being renewed and the template must match it, so a
renewal into a different template is refused as a template conflict. The token
is also sent as a WS-Security X.509 `BinarySecurityToken`, and the connection
authenticates with that certificate.

```go
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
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
	// The certificate being renewed and the key that signs the request: the
	// same key pair, loaded from disk.
	pair, err := tls.LoadX509KeyPair("device.pem", "device-key.pem")
	if err != nil {
		return fmt.Errorf("load the current certificate: %w", err)
	}

	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse the current certificate: %w", err)
	}

	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("the private key of device.pem cannot sign")
	}

	// The renewal object names the certificate and carries its key; CSR builds
	// the request that renews it.
	renewal := adcs.Renewal{Certificate: certificate, PrivateKey: signer}

	csr, err := renewal.CSR()
	if err != nil {
		return fmt.Errorf("build the renewal request: %w", err)
	}

	client, err := adcs.NewEnrollmentClient(adcs.Config{
		BaseURL:           "https://ca.example.com/ca-ca_CES_KeyBasedRenewal/service.svc/CES",
		ClientCertificate: &pair, // a certificate-authentication CES
	})
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	response, err := client.Renew(ctx, csr, "WebServer", renewal)
	if err != nil {
		return fmt.Errorf("renew certificate: %w", err)
	}

	if len(response.Certificate) == 0 {
		return fmt.Errorf("request %d: %s: %s",
			response.RequestID, response.Status, response.DispositionMessage)
	}

	if err := os.WriteFile("device-new.pem", response.Certificate, 0o600); err != nil {
		return fmt.Errorf("write the renewed certificate: %w", err)
	}

	fmt.Printf("request %d: %s\n", response.RequestID, response.Status)

	return nil
}
```

The **message-level** X.509 token (a signed SOAP message rather than a TLS client
certificate) is a different mechanism and is not implemented: an endpoint that
offers only that form cannot be used through this package, although a caller can
supply its own `Config.HTTPClient`. `ClientAuthentication` in a `PolicyResponse`
says which modes an endpoint offers, so a discovery-first caller can select the
endpoint whose mode it can satisfy.

Complete programs for the non-default modes are in
[docs/EXAMPLES.md](docs/EXAMPLES.md#authenticate-with-kerberos-digest-or-a-client-certificate).

### IIS Extended Protection

NTLM also has to satisfy IIS **Extended Protection** when the site has it
enabled (`Extended Protection: Required`, the hardened setting). That requires a
TLS channel binding token derived from the server certificate, which upstream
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
- The Kerberos mode does **not** provide the channel binding this section
  describes; against a site that requires it, real Kerberos fails with
  `STATUS_BAD_BINDINGS`. See [Kerberos](#kerberos).

Use a dedicated service account restricted to the templates you actually issue
against. NTLM is a legacy protocol and Basic sends the password in the request
(in the clear unless TLS is on) — keep TLS verification enabled, as described in
[TLS trust](#tls-trust).

## Retries

Transient failures are retried for idempotent operations only:
`CheckPendingRequest` and the retrieval GETs in web enrollment, and
`GetPolicies`, `GetPoliciesSince` and `CheckRequest` in the web services.
`SubmitRequest` and `Renew` are never retried, because a retry could file a
second certificate request; that is a property of the operation, not a setting. A
SOAP fault is never retried either: it is the server's decision.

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

`Config.TLSConfig` is the base the transport is built from, so it is the way to
set any TLS option `Config` does not model — a minimum version, a cipher list, or
`Certificates` for a client certificate. Its settings are cloned and the
`Config` fields above are applied on top, and `Config.ClientCertificate` is a
shortcut that appends one certificate to that list. Setting `TLSSkipVerify` with
a `TLSConfig.RootCAs` is still rejected as contradictory. With a custom
`Transport` that is not an `*http.Transport`, TLS is entirely the caller's, as
the field documentation says.

Certificate-verification failures are not retried: a trust store without the
root will not contain it on the second attempt either.

## Security notes

- `TLSSkipVerify` disables certificate verification for every request, including
  the one that carries the password. Use it only against a throwaway lab CA.
- `-auth ntlm` (or `Config.Auth: adcs.AuthNTLM`) never falls back to Basic, so it
  proves the credentials are not sent as a cleartext header. `-auth basic` sends
  the password pre-emptively, so use it only over TLS.
- `-auth digest` and `-auth kerberos` keep the password off the wire: Digest sends
  only hashes, and Kerberos sends a ticket the KDC issued. Both still require the
  account password locally to perform the exchange, so protect the process
  environment either way.
- `-auth username` is the exception: the WS-Security token is the plaintext
  password, so it must only ever be used over `https` with verification on.
- A client certificate is a credential: keep its private key file unreadable to
  other users, and remember it is presented to any server that asks for one
  during the handshake unless the connection is pinned.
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
- The CES endpoint comes from the CEP answer. It is normally trustworthy because
  the CEP call is itself authenticated over TLS, but treat a policy answer as
  configuration: a compromised or spoofed policy service could name a CES
  endpoint of its choosing. Pin the endpoint when you know it, and keep TLS
  verification on for both calls.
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
| Wire protocol: web-enrollment endpoints and page markers, and the MS-XCEP/MS-WSTEP messages, dispositions and faults | [docs/PROTOCOL.md](docs/PROTOCOL.md) |
| Package design, the shared transport core, the authentication transports, SOAP strategy, error taxonomy, refactoring decisions | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Task-oriented library and CLI recipes, for web enrollment and the web services | [docs/EXAMPLES.md](docs/EXAMPLES.md) |
| Release runbook, maintenance when ADCS changes, and operating against CEP/CES | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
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

The integration tests are behind the `integration` build tag and talk to a real
lab CA. Each test skips when its own endpoint variable is unset, because a
deployment may expose one protocol, one authentication type, or one of each —
never assume that configuring one covers the others:

- web enrollment: `ADCS_URL` (required for that test), with `ADCS_USERNAME`,
  `ADCS_PASSWORD`, the optional `ADCS_TEMPLATE`, `ADCS_INSECURE` and
  `ADCS_ROOT_CA`;
- CEP: `ADCS_CEP_URL` (read-only);
- CES: `ADCS_CES_URL`, with `ADCS_CES_TEMPLATE` (default `WebServer`),
  `ADCS_CES_REQUEST_ID` to check an existing request (read-only), and
  `ADCS_CES_ENROLL=1` to opt in to submitting a new request — **that one is a
  write: it creates a request on the CA**. Without `ADCS_CES_ENROLL` the CES test
  only reads;
- username-token endpoints: `ADCS_CEP_USERNAME_URL` and
  `ADCS_CES_USERNAME_URL`, which read the `ADCS_USERNAME`/`ADCS_PASSWORD`
  credentials and send them as a WS-Security token;
- Kerberos: `ADCS_KERBEROS_REALM` (required to run it), with the optional
  `ADCS_KERBEROS_CONFIG` and `ADCS_KERBEROS_SPN`; it reads against `ADCS_CEP_URL`
  and, with `ADCS_CES_ENROLL`, submits against `ADCS_CES_URL`;
- Digest: `ADCS_DIGEST_USERNAME` (required to run it) and `ADCS_DIGEST_PASSWORD`,
  against `ADCS_URL`. The account must be storable with reversible encryption.

```sh
export ADCS_URL="https://ca.example.com/certsrv/"
export ADCS_USERNAME='EXAMPLE\svc-adcs'
export ADCS_PASSWORD="changeme"

export ADCS_CEP_URL="https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
export ADCS_CES_URL="https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"

go test -tags=integration ./...
# or
make test-integration
```

The credential and TLS variables are shared: `ADCS_USERNAME` and `ADCS_PASSWORD`
authenticate the web-enrollment, CEP and CES tests, and
`ADCS_INSECURE`/`ADCS_ROOT_CA` configure their TLS trust. The Digest and Kerberos
tests have their own account variables — the Digest account needs reversible
encryption, and the Kerberos test needs a realm — so a lab usually cannot reuse
the same account for all of them. `make test-integration` does not set
`ADCS_CES_ENROLL`, so the CES test it runs is read-only; a live submission
happens only when you export the variable yourself.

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
