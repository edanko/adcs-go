# Architecture

How the package is put together, and why it is built this way. The wire protocol
itself is in [PROTOCOL.md](PROTOCOL.md); release and maintenance procedures are in
[OPERATIONS.md](OPERATIONS.md).

## Scope

`adcs-go` is a client for the Microsoft Active Directory Certificate Services (ADCS)
web-enrollment pages. Those pages are an ASP application rendered for a browser,
not a documented API, so the client is a scraper with a typed Go surface: it
submits a PKCS#10 request, classifies the HTML the CA returns, and retrieves the
certificate, chain, CRL or CA certificate that the CA then offers.

The package exposes one concrete client type. It defines no interfaces, so a
caller can declare the narrow interface its own code needs and the package stays
free to add methods.

## Package layout

| File | Responsibility |
| --- | --- |
| `doc.go` | Package documentation: what this is, the scraping constraint, quick example. |
| `config.go` | `Config`, `New`, configuration validation, construction of the one HTTP client and transport. |
| `client.go` | `Client` and the operations: submit, check pending, retrieve certificate material, list templates. |
| `response.go` | `Response`: the classified result of a submit or pending check. |
| `status.go` | `Status` and its constants, `String`, `Issued`. |
| `errors.go` | Sentinel errors, `HTTPError`, `DispositionError`, `ParseCRL`. |
| `retry.go` | `RetryPolicy` and the retry engine. |
| `csr.go` | CSR normalisation and local validation. |
| `parser.go` | HTML parsing and page classification. |
| `template.go` | `Template`, its flag types, `ParseTemplateValue`. |
| `version.go` | Build version and the `User-Agent` value. |
| `cli/adcscli/` | Command-line tool built on the package. |
| `docs/` | Protocol reference, this document, examples, operations, CI. |
| `testdata/` | Synthetic HTML fixtures. No real CA output, no server sources. |

The library has no `internal/` tree: the surface is small enough that one package
keeps the API and its implementation side by side. The CLI is a separate `main`
package so that the library never imports anything CLI-specific.

## The constraint: scraping, not an API

Everything here is derived from the ADCS server-side ASP sources and observed
responses. That has two consequences the code is designed around:

- **The HTML is the contract.** There is no schema, no version negotiation and no
  error code in a body. Classification therefore works from page markers and
  falls back to body sentences, in a fixed priority order.
- **The pages can change.** A Windows update, a different locale package or an
  IIS customisation can rename a marker. This is a maintenance burden, not a bug
  to be fixed once; see [OPERATIONS.md](OPERATIONS.md#when-adcs-scraping-breaks)
  for the procedure when it happens.

Because of that, the parser never guesses: a page it cannot classify becomes
`StatusUnknown` and the caller decides what to do, rather than the client
inventing success.

## Client construction and lifecycle

`New(Config)` validates the configuration and performs no network I/O. A
non-empty `BaseURL`, an absolute `http`/`https` URL without query or fragment,
credentials when a fixed auth mode requires them, and TLS options that do not
contradict each other are all checked up front, so a misconfiguration fails at
startup with `ErrInvalidConfig` rather than deep inside `net/http`.

One `*http.Client`, one transport and one TLS configuration are created per
`Client` and reused for its whole lifetime. This is a correctness requirement,
not just an optimisation: NTLM authenticates a *connection*, so a client built
per request (as the legacy code did) repeats the handshake on every call and is
the usual reason NTLM "works locally, fails through a proxy".

Two transport details are deliberate:

- **HTTP/2 is disabled.** ADCS runs on IIS, and HTTP/2 negotiation is a common
  source of failures against these deployments. The client sets
  `ForceAttemptHTTP2: false` and an empty `TLSNextProto` map.
- **TLS 1.2 is the floor.** `MinVersion` is `tls.VersionTLS12`; nothing here
  needs an older handshake.

`Client` is safe for concurrent use. It carries no per-request mutable state, and
the shared transport is safe by design.

## Request flow

### Submitting a request

1. **Validate the CSR locally.** Accept PEM (`CERTIFICATE REQUEST` or
   `NEW CERTIFICATE REQUEST`) or raw DER, parse it with
   `x509.ParseCertificateRequest`, and verify its self-signature. Anything that
   fails is `ErrInvalidCSR` and no request is sent — the CA would have rejected
   it anyway, and a local error is faster and clearer.
2. **Encode the body once.** The form is built with `url.Values` and sent as
   `application/x-www-form-urlencoded`, so each value is escaped exactly once.
   `CertAttrib` is `CertificateTemplate:<template>` as a single value; the
   template name is *not* pre-escaped, because double escaping turns
   `Web Server` into `Web+Server` and no template matches it.
3. **POST `{base}/certfnsh.asp`** with `Mode=newreq`.
4. **Classify the returned page** (see below) and, when it is issued, fetch the
   certificate with the reported request ID.

Submission is never retried: it is not idempotent, and a retry could file a
second request.

### Checking a pending request

`CheckPendingRequest` POSTs `Mode=chkpnd` with the request ID to the same
endpoint. It is a read, so it *is* retried according to the retry policy. When
the page says the request has been issued, the certificate is fetched in the
same call.

### Retrieving certificate material

All retrieval is a plain authenticated GET against the base URL:

| Operation | Endpoint | Returns |
| --- | --- | --- |
| `GetCertificate` | `certnew.cer?ReqID=<id>&Enc=b64` | PEM certificate |
| `GetCACertificate` | `certnew.cer?ReqID=CACert&Enc=b64` | PEM CA certificate |
| `GetCertificateChain` | `certnew.p7b?ReqID=<id>&Enc=b64` | PEM `PKCS#7` bundle |
| `GetCRL` | `certcrl.crl?Enc=b64` | PEM X.509 CRL |
| `GetDeltaCRL` | `certcrl.crl?Enc=b64&Type=delta` | PEM X.509 CRL |

`Enc=b64` asks the server for `CR_OUT_BASE64HEADER`, which is PEM. The client
normalises the body: if a body arrives without a PEM header it is wrapped, so a
slightly non-conforming server still produces a usable PEM value. Bodies are
returned as PEM, never DER. `ParseCRL` accepts either PEM or DER and returns an
`*x509.RevocationList` when a caller needs the parsed form.

Every response body is capped at 8 MiB, because the server is not trusted to
bound what it sends.

## Page classification

The HTML is parsed once per response into a tree, then classified by explicit
markers in priority order. Title text wins; body sentences are a fallback for
when the title is absent or localised.

| Signal | Status |
| --- | --- |
| HTTP 401 | `HTTPError` wrapping `ErrUnauthorized` |
| Title `Certificate Issued Out Of Band` | `StatusOutOfBand` |
| Title `Certificate Issued` | `StatusIssued` |
| Title `Certificate Pending` | `StatusPending` |
| Title `Certificate Request Denied` | `StatusDenied` |
| Title `Error` | `StatusError` |
| Body `The certificate you requested was issued to you` | `StatusIssued` |
| Body `Your certificate request has been received` / `is still pending` | `StatusPending` |
| Body `Your certificate request was denied` / `was issued, and then revoked` | `StatusDenied` |
| Body `Unauthorized: Access is denied due to invalid credentials` | `StatusUnauthorized` |
| Anything else | `StatusUnknown` |

The out-of-band title is checked before the issued title: `Certificate Issued` is
a substring of `Certificate Issued Out Of Band`, so a `strings.Contains` check in
the wrong order silently downgrades an out-of-band issuance. `Status.Issued()`
reports `StatusIssued` and `StatusOutOfBand` together, which is what a caller
usually wants to ask.

A revoked request lands on the same "denied" page as a denial; the disposition
message in the page distinguishes them, and it is preserved on
`Response.DispositionMessage` rather than flattened into a single status.

## Data model

`Status` is a typed `int` with a `String` method, and its zero value is
`StatusUnknown`. The legacy package used untyped `int` constants with
`SUCCESS = 0`, so a zero-valued response claimed success; that collision is gone.

`Response` carries the classified `Status`, the `RequestID` when the page reports
one, the `Certificate` in PEM when the request is issued, the
`DispositionMessage` (a denial reason, for example), a `Details` block from the
server's error page, and the `URL` the request was sent to.

`Template` models the 14 semicolon-separated fields of a template option value
and parses them into named, typed values: kind, name, display name, key spec, key
flags, enrollment flags, private-key flags, subject flags, RA signature count,
crypto providers and the certificate-type-extension OID and versions. The raw
value is kept on `Template.Raw` so a caller can inspect anything the typed
surface does not model.

## Error taxonomy

Callers never need to match on error strings.

- **Sentinels for `errors.Is`**: `ErrInvalidConfig`, `ErrInvalidCSR`,
  `ErrUnauthorized`, `ErrRequestDenied`, `ErrNotFound`, `ErrUnexpectedResponse`.
- **Typed values for `errors.As`**: `*HTTPError` for a non-2xx response (it
  carries `StatusCode`, `Status` and a truncated `Body`), and
  `*DispositionError` for a classified page that represents a failure (it carries
  the `Status`, `RequestID`, `Message` and `Details`).
- **Wrapping**: `DispositionError.Unwrap` maps to the matching sentinel, so
  `errors.Is(err, ErrRequestDenied)` works as well as
  `errors.As(err, &dispErr)`.

Error bodies are truncated to 512 bytes. A server error page can echo request
detail, so the full body is not copied into an error that is likely to be logged.

## Retries and idempotency

`RetryPolicy` controls total attempts, initial backoff and a maximum backoff.
Defaults are three attempts, 500 ms initial and 10 s cap; `MaxAttempts: 1`
disables retrying.

Which operations retry is decided by the operation, not the policy:

- **Retried** — `CheckPendingRequest` and the retrieval GETs. These are reads; a
  repeat is harmless.
- **Not retried** — `SubmitRequest`. It files a request with the CA; a retry
  could file a second one.

Retryable failures are transport errors and the status codes `429`, `500`,
`502`, `503` and `504`. A `Retry-After` header, given in seconds or as an HTTP
date, replaces the computed delay and is capped at 24 hours. Otherwise the delay
grows exponentially with jitter, bounded by `MaxBackoff`.

Certificate-verification failures are not retried: a trust store that lacks the
root will still lack it on the second attempt.

## Parser strategy

The HTML is parsed with `golang.org/x/net/html` into a tree and queried for
specific elements and text. A real parser is used rather than regular
expressions because the pages are nested HTML with entities and attributes:
regexes over the raw bytes fail on entity encoding, attribute ordering and
whitespace, and they cannot express "the text of the anchor whose `href`
contains `certnew.cer?ReqID=`".

The parser is deliberately narrow. It looks for the documented markers, extracts
the request ID from the certificate link (with the "Your Request Id is N"
sentence as a fallback), reads the disposition message, and turns the error
page's `<DL><DT>/<DD>` list into `Label: value` lines. It does not attempt to
model the rest of the page.

Because the input is untrusted HTML, the parser is fuzz-tested: `FuzzParseResponse`
and `FuzzParseTemplateValue` assert that no input panics.

## The NTLM implementation, and IIS Extended Protection

NTLM is not a standard-library feature, and the constraint that matters is not
that it needs a dependency but *which* one. A hardened ADCS deployment runs the
web enrollment site with IIS **Extended Protection: Required**, which makes NTLM
authentication valid only if the client binds the exchange to the TLS connection
with a `tls-server-end-point` channel binding token. Upstream
`github.com/Azure/go-ntlmssp` does not compute that token. Against such a site the
anonymous request and the negotiate message are answered with the expected `401`
challenges, the authenticate message is rejected, and the client sees a `401` that
is indistinguishable from a wrong password. Verified on a real IIS 10.0
deployment against upstream `v0.0.1`, `v0.1.0` and `v0.1.1`.

`go.mod` therefore requires [`github.com/edanko/go-ntlmssp`](https://github.com/edanko/go-ntlmssp)
**directly**, not through a `replace`. This is deliberate and has a specific
reason: a `replace` directive is honoured only by the main module, so one here
would fix the `adcscli` binary and the tests — everything built from this
repository — and be silently ignored by every program importing the package,
which is the opposite of what a library dependency needs.

That fork tracks upstream `master`, which matters beyond freshness. The 2022 fork
this package previously pinned predated the fix for **CVE-2026-32952**
([GHSA-pjcq-xvwq-hhpj](https://github.com/Azure/go-ntlmssp/security/advisories/GHSA-pjcq-xvwq-hhpj)):
a malformed NTLM challenge could panic the parser and crash any process using the
negotiator as an HTTP transport. Worse, that fork has no advisory entry under its
own module path, so `govulncheck` reported nothing — a dependency that is
vulnerable and invisible to the tools designed to notice is the worst of both.
The fork now in use contains `varField.ReadFrom`'s overflow guard, which is that
fix.

The library still keeps the implementation at arm's length where it can: it uses
only the stable surface of the negotiator, and `Config.HTTPClient` accepts a
complete client, so a caller that prefers a different implementation supplies its
own authenticating transport and is done, with no change here. Because
authentication is then the caller's, nothing is wrapped around it: adding a
wrapper outside their transport would hide the Basic credentials from their
negotiator, since that is where a negotiator reads them from.

Two consequences are documented for users: NTLM requires `https://` (no TLS, no
channel to bind), and `AuthBasic` remains available for sites that run Basic
instead.

## Testing strategy

- A `httptest` server plays the CA: issued, pending, denied, revoked,
  out-of-band, error and unauthorised pages, template listings, certificate,
  chain and CRL retrieval, `Retry-After`, retry-then-success, and the
  no-retry-on-submit rule.
- Parser tests are table-driven over synthetic fixtures in `testdata/`, plus
  inline edge cases such as truncated or empty pages.
- CSR tests cover valid PEM, PEM without the header, DER, garbage and a tampered
  signature.
- Retry tests cover backoff bounds and both `Retry-After` forms.
- `TestClientConcurrentUse` runs parallel calls against the fake server under the
  race detector, which is what backs the concurrency claim in the package doc.
- The parser is fuzz-tested: `FuzzParseResponse` and `FuzzParseTemplateValue`
  must not panic on any input.
- An optional live test behind the `integration` build tag, `TestIntegration`,
  runs against a lab CA; it reads its configuration from `ADCS_*` environment
  variables and skips when they are unset.

Fixtures are synthesised, never copied from a real CA. The untracked `certsrv/`
directory in a developer's checkout is a reference copy of Microsoft's server
sources; it carries a private CA name and is not ours to redistribute, so its
bytes must never reach `testdata/`.

## Refactoring decisions

This release is a rewrite, not a patch. Each decision below states what changed,
why, and what the legacy behaviour actually was — the defects were verified
against the legacy sources rather than inferred.

### Configuration became a struct, and the constructor validates

The legacy API was `NewWebEnrollmentServer(url, username, password string)` over
an exported, mutable struct. Three positional strings cannot grow (TLS trust,
retry, auth mode) without breaking callers, and every field was writable after
construction, which is a data race the moment a client is shared. The rewrite
uses a `Config` struct with a validating `New(Config) (*Client, error)`.

Validation is new, not cosmetic. The legacy code accepted any string as a URL and
discovered the mistake when `net/http` failed mid-request; `TLSSkipVerify`
combined with a root CA, or a fixed auth mode without credentials, failed deep
inside the transport. Those are now configuration errors at startup.

### Status became a typed value with a safe zero

The legacy package exported untyped `int` constants: `SUCCESS`, `PENDING`,
`UNAUTHORIZED`, `FAIL`, `DENIED`. Because `SUCCESS` was `0`, a `WebEnrollmentResponse`
that was never populated — exactly what an error path returns — reported success.
`Status` is now a typed `int` whose zero value is `StatusUnknown`, with
`StatusIssued`, `StatusPending`, `StatusDenied`, `StatusOutOfBand`,
`StatusIncomplete`, `StatusError` and `StatusUnauthorized`, a `String` method and
`Issued()`.

Two classifications the legacy parser could not produce are now explicit:
`StatusOutOfBand` (`CR_DISP_ISSUED_OUT_OF_BAND`, disposition code 4), which the
legacy code reported as an unknown failure, and a revoked request, which lands on
the denied page and is distinguished by its disposition message rather than
reported as a plain denial.

### Getters became exported fields, and bodies are normalised to PEM

`WebEnrollmentResponse` exposed `GetCertData`, `GetStatus`, `GetRequestID` and
`GetRequestURL` over unexported fields. `GetRequestURL` dereferenced a nil
interface on a zero value and panicked. `Response` is a plain struct with
`Status`, `RequestID`, `Certificate`, `DispositionMessage`, `Details` and `URL`.

The certificate returned by the legacy client was whatever bytes the server sent
for `Enc=b64`. The retrieval methods now normalise to PEM and return PEM
deliberately: `GetCertificate`, `GetCACertificate`, `GetCRL` and `GetDeltaCRL`
return PEM, and `GetCertificateChain` returns the PEM `PKCS#7` bundle that
`certnew.p7b` serves. `ParseCRL` is provided for callers that need the parsed
`*x509.RevocationList` and accepts either encoding.

### The HTTP client is built once and reused

The legacy code called `NewClient()` per request, constructing a transport each
time, and re-parsed the same response HTML for every value it needed (up to three
times per response).
Beyond the allocation cost, a fresh client breaks NTLM: the handshake is bound to
a connection, so the client re-authenticates on every call. Its two constructors
also behaved differently: the method applied skip-verify, an optional
root-certificate file and a timeout, while the package-level `NewClient` applied
none of those and silently ignored a failed root-certificate load. Neither set a
minimum TLS version.

One client, one transport and one parse per response are now the rule; HTTP/2 is
disabled on that transport and TLS 1.2 is the floor. Response bodies were read and
never closed, and reads were unbounded; every body is now closed and capped.

### Errors became a taxonomy

The legacy client returned `errors.New` values and `fmt.Errorf` with the status
number interpolated into the message, so callers could only string-match, and the
"request ID not found" and "disposition message not found" errors were discarded
by the callers that needed them. `http.NewRequestWithContext` errors were
discarded as well.

The rewrite defines sentinels for `errors.Is` and `*HTTPError` /
`*DispositionError` for `errors.As`, with `Unwrap` connecting a disposition to
its sentinel. Non-2xx responses now surface the status code and a truncated body
instead of a generic "unable to request certificate".

### Retry was added, with idempotency made explicit

The legacy client had no retry: one dropped connection or `503` failed the
operation. Because retrying a submission can file a second request, the policy is
applied per operation — reads retry, submission does not — rather than globally.
`Retry-After` is honoured, in both its seconds and HTTP-date forms.

### The parser moved from goquery to `x/net/html`, and a field mapping was fixed

`goquery` and its `cascadia` selector dependency were pulled in for a handful of
element lookups. `golang.org/x/net/html` does the same job with one fewer
dependency and one fewer transitive module to track.

The migration also fixed a real correctness bug. A template option value is 14
semicolon-separated fields, and field 7 is the RA signature count while fields
9–12 are the certificate-type extension (OID, major, minor-flag, minor). The
legacy `TemplateInfo` labelled field 7 "reserved" and read `RASignature` from
field 9, so every exported template value was off by two and the OID was never
read from the right place. `ParseTemplateValue` maps the fields correctly and
exposes `RASignatures` and `OID`.

### Form encoding moved to `url.Values`

The legacy body was built by reflecting over a struct's field names, which tied
the wire-format field names to Go identifier casing and broke silently on a
rename; values were then escaped by hand (`+` → `%2B`, space → `+`) on a body
that was already being escaped as a form. Template names were escaped *and* the
body was escaped, so `Web Server` reached the server as `Web+Server` and matched
no template. The body is now built with `url.Values`: each value is escaped
exactly once.

### The NTLM dependency: three attempts, and what each one taught

The rewrite tried to fix this dependency three times, and the sequence is worth
recording because two of the attempts looked correct on paper.

**First** it replaced the legacy `replace` onto a 2022 personal fork with upstream
`v0.1.1`, on the usual grounds that a pinned personal fork is poor dependency
hygiene. Live testing showed why the pin was there: upstream does not implement
the channel binding an Extended-Protection IIS site demands, so authentication
fails with a `401` that looks exactly like a wrong password.

**Second** it restored that fork, first through a `replace` and then as a direct
requirement. The direct requirement was the right mechanism — a `replace` is
honoured only by the main module and would have left consumers broken — but the
fork itself was the wrong code: it is a 2022 snapshot that predates the fix for
CVE-2026-32952, and because it lives under its own module path, no advisory covers
it and `govulncheck` reports it clean. Vulnerable *and* invisible to the scanner
is the worst combination available.

**Third**, and current: upstream `master` was forked to
`github.com/edanko/go-ntlmssp`, which keeps every upstream fix and adds only the
channel binding (plus the target-name AV pair those sites use), and carries a
`v0.2.0` tag so the dependency is a normal, trackable requirement.

Three lessons are worth keeping. Fixtures cannot answer "does this work against a
real IIS": only a live site separates a protocol mismatch from a credential
error. "Unmaintained fork" is a cost to weigh against a functional requirement,
not an automatic defect — but when a fork is chosen, it should be a fork of
current code, not an old snapshot that the security tooling cannot see. And the
mechanism matters as much as the code: a `replace` in a library is a no-op for
its consumers, so a library's dependency choice has to be expressible as a normal
requirement.

`goquery` and its `cascadia` dependency are gone; `golang.org/x/net` is now a
direct dependency for HTML parsing.

### The submission helper command and build script were deleted

`cmd/submit/main.go` was a scratch entry point that contained a real ADCS
credential, a real certificate signing request and an internal hostname; it was
removed as a release blocker, along with the history that carries it.
`tools/buildall.sh` re-implemented release building badly — no archives, no
checksums, no changelog, and `export GOOS` leaking between loop iterations — and
is replaced by GoReleaser.

### The package was modernised to Go 1.27 and documented

The module floor is Go 1.27, which buys `errors.AsType`, `t.Context`,
`min`/`max`, `cmp.Or` and the standard-library `uuid` package among others. Every
exported identifier now carries a godoc comment, the package has a package doc,
and the repository has a README, CHANGELOG, CONTRIBUTING, SECURITY and this
documentation set. The legacy package had none of that, and its only test file
was named `_test.go`, which the Go tool ignores — so the test suite it appeared
to have never ran.

### Not changed

The wire protocol is unchanged: the same endpoints, the same `Mode` values, the
same form fields and the same `Enc=b64` encoding. This is a cleaner API over the
same server behaviour, not a new protocol.
