# Architecture

How the package is put together, and why it is built this way. The wire protocol
itself is in [PROTOCOL.md](PROTOCOL.md); release and maintenance procedures are in
[OPERATIONS.md](OPERATIONS.md).

## Scope

`adcs-go` is a client for Microsoft Active Directory Certificate Services (ADCS)
enrollment. It speaks two protocol families:

- the *web-enrollment pages* of the IIS `certsrv` virtual directory, an ASP
  application rendered for a browser rather than a documented API, so that part
  of the client is a scraper with a typed Go surface;
- the *certificate enrollment web services* Microsoft specifies as
  [MS-XCEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/08ec4475-32c2-457d-8c27-5a176660a210)
  (policy) and
  [MS-WSTEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstep/4766a85d-0d18-4fa1-a51f-e5cb98b752ea)
  (enrollment), SOAP services with a versioned contract.

Both families submit a PKCS#10 request, classify the CA's answer into the same
`Status` values, and retrieve the certificate as PEM. They differ in how they
find the CA and what they put on the wire, not in what a caller does with the
result.

The package exposes four concrete client types — `*Client`, `*PolicyClient`,
`*EnrollmentClient` and `*SCEPClient` — and no interfaces, so a caller can
declare the narrow interface its own code needs and the package stays free to
add methods.

## Package layout

| File | Responsibility |
| --- | --- |
| `doc.go` | Package documentation: the four protocol clients, the behaviour they share, and a CEP-to-CES quick example. |
| `config.go` | `Config`, `New`, `NewPolicyClient`, `NewEnrollmentClient`, configuration validation, construction of the one HTTP client and transport. |
| `core.go` | `core`, the HTTP machinery every client embeds: one `*http.Client`, the normalized retry policy, the credential-carrying request builder and the one retry loop. |
| `client.go` | `Client` and the web-enrollment operations: submit, check pending, retrieve certificate material, list templates. |
| `soap.go` | `soapEnvelope`, the SOAP 1.2 envelope writer, the envelope parser, `soapFault`, and the shared SOAP exchange (`postSOAP`). |
| `cep.go` | `PolicyClient` (MS-XCEP): `GetPolicies`, `GetPoliciesSince`, `PolicyResponse` and the policy/authority/OID model, plus `FindPolicy` and the endpoint selector (`SelectEndpoint`/`SelectRenewalEndpoint`). |
| `enrollment.go` | `EnrollmentClient` (MS-WSTEP): `SubmitRequest`, `CheckRequest`, `Renew`, `EnrollmentResponse`, disposition classification and fault mapping. |
| `renewal.go` | `Renewal`, `Renewal.CSR` and the key-based renewal builder: the renewal-certificate attribute `Renew` adds to the request, `buildRenewalEnvelope`, and the hand-written DER it needs (a PKCS#7 v1.5 SignedData over the PKCS#10). |
| `digest.go` | The HTTP Digest (RFC 7616) transport: challenge parsing, the response hash, the nonce count and the one exchange that answers a challenge. |
| `kerberos.go` | The Kerberos/SPNEGO transport: the lazy gokrb5 session, the service-principal-name lookup, and the one renewal a stale ticket gets. |
| `scep.go` | `SCEPClient` (MS-SCEP/NDES): `GetCACaps`, `GetCACert`, `Enroll` and `Poll`, the PKI-message construction on `smallstep/pkcs7`, and the CertRep checks. |
| `response.go` | `Response`: the classified result of a web-enrollment submit or pending check. |
| `status.go` | `Status` and its constants, `String`, `Issued`. |
| `errors.go` | Sentinel errors, `HTTPError`, `DispositionError`, `ParseCRL`. |
| `retry.go` | `RetryPolicy` and the retry engine. |
| `csr.go` | CSR normalisation and local validation, shared by both protocol families. |
| `parser.go` | HTML parsing and page classification. |
| `template.go` | `Template`, its flag types, `ParseTemplateValue`. |
| `version.go` | Build version and the `User-Agent` value. |
| `cli/adcscli/` | Command-line tool built on the package. |
| `docs/` | Protocol reference, this document, examples, operations, CI. |
| `testdata/` | Synthetic fixtures: HTML pages and SOAP envelopes. No real CA output, no server sources. |

The library has no `internal/` tree: the surface is small enough that one package
keeps the API and its implementation side by side. The CLI is a separate `main`
package so that the library never imports anything CLI-specific.

## The web-enrollment constraint: scraping, not an API

The web-enrollment half of the package is derived from the ADCS server-side ASP
sources and observed responses. That has two consequences the code is designed
around:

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

The web services are the opposite kind of contract: element names, namespaces and
actions are published by Microsoft in MS-XCEP and MS-WSTEP, so a change that
breaks them is a specification breach. The two halves therefore fail differently
and are maintained differently, which is part of why they are separate files
rather than one parser.

## Client construction and lifecycle

`New(Config)`, `NewPolicyClient(Config)` and `NewEnrollmentClient(Config)` all
validate the configuration and perform no network I/O. A non-empty `BaseURL`, an
absolute `http`/`https` URL without query or fragment, credentials when the
protocol or a fixed auth mode requires them, `KerberosRealm` when the Kerberos
mode is selected, and TLS options that do not contradict each other are all
checked up front, so a misconfiguration fails at startup with `ErrInvalidConfig`
rather than deep inside `net/http`.

One `*http.Client`, one transport and one TLS configuration are created per
client and reused for its whole lifetime. This is a correctness requirement,
not just an optimisation: NTLM authenticates a *connection*, so a client built
per request (as the legacy code did) repeats the handshake on every call and is
the usual reason NTLM "works locally, fails through a proxy". The transport is
built from `Config.TLSConfig` as its base, so a client certificate or any other
TLS setting the configuration does not model is honoured; `applyTLS` clones that
base and applies `RootCAs`, `ClientCertificate`, `TLSSkipVerify` and the TLS 1.2
floor on top of it. A custom `RoundTripper` that is not an `*http.Transport` is
used exactly as given, so TLS — including a client certificate — is then the
caller's responsibility, as `Config.Transport` documents.

Two transport details are deliberate:

- **HTTP/2 is disabled.** ADCS runs on IIS, and HTTP/2 negotiation is a common
  source of failures against these deployments. The client sets
  `ForceAttemptHTTP2: false` and an empty `TLSNextProto` map.
- **TLS 1.2 is the floor.** `MinVersion` is `tls.VersionTLS12`; nothing here
  needs an older handshake.

`Client` is safe for concurrent use. It carries no per-request mutable state, and
the shared transport is safe by design.

## The shared core

The four clients differ only in what they send and how they read the answer. The
HTTP client, the retry policy, the credentials and the retry loop are common to
all of them, so they live in one unexported `core` type that each client embeds:

| Concern | Where it lives |
| --- | --- |
| One `*http.Client` and transport | `core.http`, built once by `newCore` from `Config` |
| Credentials on the request | `core.newAuthRequest`, which sets the Basic header a negotiator reads, except for the modes that carry credentials elsewhere |
| Authentication transport | `authTransport`, which wraps the transport in the NTLM negotiator, the Digest exchange or the Kerberos ticket source |
| Retry policy | `core.retry`, normalized from `Config.Retry` |
| The one retry loop | `core.attempts` |
| Request execution | `core.send` / `retrieve` for form operations, `core.exchange` for SOAP |

Embedding rather than duplicating is the point: a fix to retry handling, TLS
construction or error wrapping reaches web enrollment, CEP, CES and SCEP alike,
and the four clients cannot drift apart in behaviour a caller would expect to be
identical. The SOAP path joins the same loop through `core.exchange`, which is
the one place that deliberately does *not* turn a non-2xx response into an
`HTTPError` before reading the body: a SOAP service reports a refused request as
a fault in the body of a 500, so the body has to survive to the classifier.

Configuration validation is shared the same way, not copied. All four
constructors call `normalizeConfig`, so the rules for `BaseURL`, credentials,
`RootCAPEM` and contradictory TLS options are one function and cannot drift; an
anonymous configuration is accepted for every client, and the server, not the
client, decides whether it is enough. Because a client is immutable once built,
`core` never needs a lock: the shared transport is safe by design, and nothing
else is written after construction.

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

## The web-service clients: discovery and lifecycle

The two SOAP clients are independent types over the shared `core`, and the story
between them is discovery.

`NewPolicyClient(Config)` takes the full CEP service endpoint, for example
`https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP`.
`GetPolicies` returns the policies the caller may enroll, each resolved against
the answer's OID and CA tables, and the authorities those policies name. An
authority carries its enrollment endpoints in `CertificateAuthority.URIs` — URL,
priority, renewal-only flag and the `ClientAuthentication` bitmask — and those
URLs are the only supported source of a CES endpoint. A CES virtual directory is
deployment-specific and is named by the administrator, so there is nothing to
derive and no path to append: the caller hands the chosen `URL` to
`NewEnrollmentClient` unchanged.

Two helpers on the result spare every caller from reimplementing the endpoint
selection rules. `PolicyResponse.FindPolicy` resolves a template short name,
case-insensitively, to its `EnrollmentPolicy`;
`EnrollmentPolicy.SelectEndpoint` (and `SelectRenewalEndpoint` for a renewal)
applies the authority's `EnrollPermission`, the endpoint's `RenewalOnly` flag,
the `ClientAuthentication` bitmask against what the `Config` presents, and the
`Priority` order, and returns the chosen `CertificateAuthorityURI` or
`ErrNoEndpoint`. `clientAuthenticationFor` holds the mapping: transport modes
(`AuthAuto`, `AuthBasic`, `AuthNTLM`, `AuthDigest`) reach `Anonymous` and, when
the configuration carries credentials, `Kerberos`; `AuthKerberos` needs
`Kerberos`; `AuthUsernamePassword` needs `UsernamePassword`; and a client
certificate in `Config.ClientCertificate` or `Config.TLSConfig` adds
`Certificate`. A certificate that only a custom `Config.HTTPClient` or
`Config.Transport` presents is invisible to the selector. The CLI's `policies`
table applies the same priority and renewal-only rule to the one URI it prints.

`GetPoliciesSince` exists for a caller that caches the collection: it sends the
time of the cached answer, and a `PolicyResponse.NotChanged` answer means the
cache is still current. The client caches nothing itself, because a library
cannot know where a caller's cache lives or when it is discarded.

`NewEnrollmentClient(Config)` takes the full CES service endpoint.
`SubmitRequest` validates the CSR with the same code web enrollment uses, submits
it, classifies the disposition, and returns the issued certificate and chain as
PEM. `CheckRequest` asks about a request the CA queued. Neither constructor
performs network I/O; the first operation authenticates.

Both clients are immutable after construction and safe for concurrent use, like
`*Client`. Creating one per call would defeat NTLM the same way it would for web
enrollment, so the intended pattern is one client of each kind for the life of
the program. The two clients do not share an HTTP client automatically: each
constructor builds its own, which is what makes the embedded `core` matter. A
caller that wants one transport for both builds a `Config.HTTPClient` and passes
it to both constructors.

The retry split is the same principle as web enrollment:

- **Retried reads** — `GetPolicies`, `GetPoliciesSince` and `CheckRequest`.
- **Never retried** — `SubmitRequest`, because a second submission after an
  ambiguous failure can enroll twice.

A queued request is `StatusPending` with a nil error, and it is the caller's loop
that decides how long to wait before `CheckRequest`; a denial is a
`*DispositionError`. See [PROTOCOL.md](PROTOCOL.md#22-dispositions) for the
disposition table and [EXAMPLES.md](EXAMPLES.md) for the loops.

## The SOAP strategy

The SOAP layer is deliberately small: write one envelope, read one body element,
classify the body before the status, and map faults onto the errors the rest of
the package already uses.

**The envelope is built as text, not marshalled, and without indentation.** The
writer escapes the action, the endpoint and the template, so nothing else needs
quoting, and the result is one line. This is not stylistic. The CES service
rejects an `AdditionalContext` element whose `ContextItem` children are separated
by whitespace text with HTTP 500 and `The attributes are invalid.`, which is
exactly what a pretty-printed envelope produces. A compact writer cannot regress
into that shape; an `encoding/xml` encoder with `Indent` set can. Do not add one
to this path. The full rule, with the verified error, is in
[PROTOCOL.md](PROTOCOL.md#the-envelope-must-be-compact).

**Parsing works from the envelope inward, by local name.** `parseSOAPMessage`
finds the WS-Addressing `Action` header and the first element of the body, and
keeps that element's complete XML — start tag included — rather than its children
alone, because the protocol parser decodes the element itself and a fragment with
several roots would silently keep only the first. The protocol structs then
decode by local element name inside the namespace the protocol fixes: the whole
answer shares one namespace, so the local name is unambiguous and the structs
stay readable. An answer whose body element is not the one the operation expects
— a `Fault` where a `GetPoliciesResponse` belongs, or a differently named element
— is `ErrUnexpectedResponse`, never a partially filled result.

**A fault is a decision, not a transport failure.** `classifySOAP` checks the
body before the status code: a fault is reported as a fault whatever the HTTP
status, and only a body that is not a fault and a status outside 2xx becomes an
`HTTPError`. That ordering is what preserves the CA's explanation, which is the
only stable diagnostic the protocol gives. Faults are never retried — a refused
request stays refused — and a raw fault unwraps to `ErrUnexpectedResponse`. The
CES clients go one step further and translate a fault into a
`*DispositionError`, so a caller branches on the same typed error whether the
refusal came from the HTML pages or from SOAP; a reason beginning with `Denied`
becomes `StatusDenied` and `ErrRequestDenied`, any other becomes `StatusError`
and `ErrUnexpectedResponse`. The fault's reason text is the
`DispositionError.Message`, and the detail block supplies `RequestID` when it
carries one. Parsing the detail block is best-effort: a detail structure the
protocol does not document degrades to the generic fault rather than failing the
error path.

**The pending token is a trap the client cannot hide.** A pending
`RequestSecurityTokenResponse` carries a PKCS#7 `BinarySecurityToken` just as an
issued one does, but for a pending request that token is a CMC status document,
not a chain, and `RequestedSecurityToken` points at the CES URL instead of
carrying a certificate. The protocol has no separate field to distinguish them,
so `EnrollmentResponse.Chain` is populated while the request is pending, and only
`Status` says whether `Chain` is a chain. The client surfaces the protocol rather
than inventing a rule: read `Status`, then `Certificate` (nil until issued), then
`Chain`.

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

The web-service protocols have result types of their own. `PolicyResponse` is
the CEP answer: the collection identity, a `NextUpdate` hint, a `NotChanged`
flag, the resolved `[]EnrollmentPolicy` and the `[]CertificateAuthority`, each
with its endpoints. `EnrollmentResponse` is the CES answer: the same `Status`
type web enrollment uses, the request `RequestID`, the issued `Certificate` in
PEM, the `Chain` in PEM `PKCS#7`, and the CA's `DispositionMessage`. The `Status`
vocabulary is shared deliberately — a caller that branches on a status should
not have to care which protocol produced it.

`EnrollmentPolicy` is the flat, typed form of a policy: template name and OID,
schema and revision, validity and renewal periods, enroll and auto-enroll
permission, key constraints, the `msPKI-*` flag bitmasks as the package's flag
types, crypto providers, extensions and the authorities that publish it. Integer
references into the answer's OID and CA tables are resolved during parsing, so a
caller never indexes a table itself.

## Authentication

Authentication is a transport concern in this package: the credentials are
attached to the HTTP request that carries the protocol message, not modelled
inside the message — with one exception, the WS-Security username token, which
does travel in the SOAP header. `Config.Auth` selects the exchange, and there are
four families of them:

| Family | Mode | Carried by | Clients |
| --- | --- | --- | --- |
| Transport challenge | `AuthAuto` (default), `AuthBasic`, `AuthNTLM` | Basic credentials or the NTLM handshake | all four |
| Transport challenge-response | `AuthDigest` | hashes of the credentials, RFC 7616 | all four |
| Transport ticket | `AuthKerberos` | a Kerberos service ticket as a SPNEGO `Negotiate` token | all four |
| Message token | `AuthUsernamePassword` | a WS-Security username token in the SOAP header | policy and enrollment (rejected by web enrollment and SCEP) |

A client certificate is a fifth mechanism but not an `AuthMode`: it is presented
in the TLS handshake, configured through `Config.ClientCertificate` or
`Config.TLSConfig`, and therefore combines with any mode above. It is
transport-level, so the SOAP layer needs no change for it, and it is verified
working end to end: CEP policy discovery, CES certificate-authentication
enrollment, and key-based renewal (`EnrollmentClient.Renew` completes a renewal
against a renewal-only CES).

The transport families are realised by wrapping the `http.RoundTripper` in
`authTransport`, which keeps the credentials on the connection and lets the
scheme answer IIS: the NTLM negotiator for `AuthAuto`/`AuthNTLM`, the
`digestTransport` for `AuthDigest`, and the `kerberosTransport` for
`AuthKerberos`. A `*http.Client` is built once per client and reused, which NTLM
and Kerberos both need (the former authenticates a connection, the latter caches
a ticket session).

The message mode is realised in the SOAP layer instead: `core.postSOAP` adds
`usernameTokenHeader` to the envelope, and `core.newAuthRequest` deliberately
omits the Basic header for it — `core.sendsBasicAuth` is false for
`AuthUsernamePassword`, `AuthDigest` and `AuthKerberos` — because a username
token authorises the message, and Digest and Kerberos answer a challenge of their
own. Sending Basic as well would leak the password to any proxy that logs headers
and be rejected by those endpoints. `New` rejects the message mode, because the
web-enrollment pages have no SOAP message to authorise; that is why the mode is
validated per constructor rather than in `normalizeConfig` alone.

`AuthDigest` and `AuthKerberos` both require a username and a password, and
`AuthKerberos` additionally requires `KerberosRealm`; `normalizeConfig` rejects a
configuration that violates either rule with `ErrInvalidConfig`.

## Error taxonomy

Callers never need to match on error strings.

- **Sentinels for `errors.Is`**: `ErrInvalidConfig`, `ErrInvalidCSR`,
  `ErrUnauthorized`, `ErrRequestDenied`, `ErrNotFound`, `ErrUnexpectedResponse`,
  `ErrNoEndpoint`.
- **Typed values for `errors.As`**: `*HTTPError` for a non-2xx response (it
  carries `StatusCode`, `Status` and a truncated `Body`), and
  `*DispositionError` for a classified page that represents a failure (it carries
  the `Status`, `RequestID`, `Message` and `Details`; a SCEP refusal puts its
  string transaction id in `TransactionID` instead of the numeric `RequestID`).
- **Wrapping**: `DispositionError.Unwrap` maps to the matching sentinel, so
  `errors.Is(err, ErrRequestDenied)` works as well as
  `errors.As(err, &dispErr)`.
- **Faults**: a SOAP fault is an error of its own; it is never retried and it
  unwraps to `ErrUnexpectedResponse`. The CES clients additionally translate it
  into a `*DispositionError`, so a refusal has the same typed error on either
  protocol. CEP has no disposition, so its faults stay faults.
- **SCEP refusals**: a CertRep whose pkiStatus is failure is a
  `*DispositionError` wrapping `ErrRequestDenied`, with the failInfo and
  failInfoText joined in `Message`, so it is the same typed error as a refusal
  over the other protocols.

Error bodies are truncated to 512 bytes. A server error page can echo request
detail, so the full body is not copied into an error that is likely to be logged.

## Retries and idempotency

`RetryPolicy` controls total attempts, initial backoff and a maximum backoff.
Defaults are three attempts, 500 ms initial and 10 s cap; `MaxAttempts: 1`
disables retrying.

Which operations retry is decided by the operation, not the policy:

- **Retried** — `CheckPendingRequest` and the retrieval GETs in the web-enrollment
  client, and `GetPolicies`, `GetPoliciesSince` and `CheckRequest` in the
  web-service clients. These are reads; a repeat is harmless.
- **Not retried** — `SubmitRequest` in either family, and `Renew`. They file a
  request with the CA; a retry could file a second one. A SOAP fault is never
  retried either: it is the server's decision, not a transient failure.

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

## Digest, Kerberos and client certificates

NTLM is the most involved transport, but it is not the only one a deployment can
demand. Digest, Kerberos and client certificates each need a note of their own,
because each has constraints the NTLM negotiator does not.

**Digest** is implemented in `digest.go` with the standard library only — MD5 and
SHA-256 are all RFC 7616 needs — so it adds no dependency. The transport is
challenge-driven and stateless apart from the nonce count: it sends the request
once without credentials, parses the `WWW-Authenticate` value (a single header
may carry `Negotiate, NTLM, Digest realm=…`, so a comma alone does not separate
challenges from parameters), answers the strongest Digest challenge it
understands, and releases the responses it consumed so the connection is reused.
Two details are correctness rather than polish. A request body is replayed
through `GetBody` when the request has one, or buffered once when it does not — a
form or SOAP body is a one-shot reader and the challenge arrives after it has
been consumed. And the exchange stops after three attempts, so a server that
never accepts the answer cannot keep the client in a loop; a `stale=true`
challenge is the only one answered twice.

**Kerberos** is implemented in `kerberos.go` on
[`github.com/jcmturner/gokrb5/v8`](https://github.com/jcmturner/gokrb5) v8.4.4,
the only new direct dependency of this work, with its own indirect dependencies
(the module already required `go-ntlmssp` and `x/net`). Two design points follow
from the rest of the package. The ticket is obtained *before* the request is sent
rather than in answer to a `401`, because the KDC login does not depend on the
HTTP exchange, so waiting for a challenge would only mean buffering one-shot
request bodies for no benefit; the transport therefore caches a `gokrb5` session
and serialises access to it, since that client is not documented as safe for
concurrent use. And a failed authorization discards the
session and tries once more rather than once per request: a ticket can stop being
accepted before its nominal expiry when the KDC restarts, the clocks move or the
account password changes, and a fresh login is the only repair available. The default
service principal name is built from the request host as `HTTP/<host>` in lower
case, because the host is part of the principal the KDC knows; `KerberosSPN`
overrides it. `KerberosConfigFile` wins when set, and otherwise the client builds
a minimal configuration that discovers the KDC through DNS SRV, which only works
where the domain resolves.

Kerberos carries one real limitation: gokrb5 does not compute a
`tls-server-end-point` channel binding, so a site that enforces Extended
Protection with WCF `policyEnforcement="Always"` and IIS
`tokenChecking="Require"` rejects the logon with `STATUS_BAD_BINDINGS
(0xC000035B)`. NTLM, whose dependency does provide the binding, is the fallback,
and a deployment that wants real Kerberos must relax those two settings to
`WhenSupported` / `Allow`.

**Client certificates** are transport-level and needed no new SOAP path, only a
bug fix: `Config.TLSConfig` was documented as the base TLS configuration but was
never passed to `applyTLS`, so its settings were silently dropped. It is now the
base, which is what makes a client certificate usable, and
`Config.ClientCertificate` is a convenience that appends one certificate to that
base. CEP policy discovery with a client certificate is verified against a
key-based-renewal instance; the deployment side needs several settings, all
documented for operators in [OPERATIONS.md](OPERATIONS.md#certificate-authentication-with-key-based-renewal):
the `-KeyBasedRenewal` / `-RenewalOnly -AllowKeyBasedRenewal` install switches,
an instance that would otherwise answer `anonymous or un-authenticated caller`;
handshake-time certificate negotiation (`clientcertnegotiation=enable`, because
Go's `crypto/tls` does not implement renegotiation); and a WCF binding with
`mapClientCertificateToWindowsAccount="true"`. The CES endpoint accepts and maps
the certificate as well, and a renewal there is a different request — see the
renewal builder below — which is verified end to end too.

## The key-based renewal builder

A renewal-only CES refuses `SubmitRequest` with
`Invalid request.BinarySecurityToken.ValueType: …#PKCS10. It must be …#PKCS7 or
…#CHALLENGERESPONSE`: a key-based renewal is not a new enrollment but a PKCS#7
document signed with the key of the certificate being renewed. `Renewal` and
`EnrollmentClient.Renew` in `renewal.go` build that document, and
`TestIntegrationCESRenew` verifies it end to end against a live CES.

`Renewal.validate` runs first, so a bad input never becomes a server round trip:
a nil certificate, a nil private key, a key that does not match the certificate,
or a key type that cannot be compared is `ErrInvalidConfig`; so is a certificate
whose key algorithm the signature profile does not support (anything but RSA or
ECDSA). The CSR itself is validated by the same code `SubmitRequest` uses
(`ErrInvalidCSR`), and a signing failure is returned as it comes.

`Renewal.CSR` builds the request from the certificate being replaced: its
subject, the extensions a renewal repeats (key usage, subject alternative name,
extended key usage and the certificate template name; issued-certificate-only
extensions are not copied) and the renewal attribute, signed with its key. A
caller that already has a CSR using the old key can pass that to `Renew`
instead; `Renew` adds the attribute itself and replaces one the request already
carries, so a CSR from `Renewal.CSR` passes through unchanged in meaning.

Two steps turn the caller's request into the document the service accepts:

1. **Make the request a renewal.** `addRenewalAttribute` adds the
   `szOID_RENEWAL_CERTIFICATE` attribute (`1.3.6.1.4.1.311.13.1`) carrying the
   certificate being replaced. That attribute is covered by the request
   signature, so the PKCS#10 is rebuilt and re-signed with the same key; a
   request whose key does not match the old certificate is rejected with
   `ErrInvalidConfig`.
2. **Wrap it in the shape the service accepts.** `buildRenewalEnvelope` sends a
   PKCS#7 v1.5 `SignedData` (version 1, not CMS v3) whose `encapContentInfo` is
   `id-data` holding the PKCS#10, and whose `SignerInfo` signs the content digest
   directly with no signed attributes:

| Layer | Contents |
| --- | --- |
| `ContentInfo` | `id-signedData` (1.2.840.113549.1.7.2). |
| `SignedData` | Version 1 (PKCS#7 v1.5); `certificates` carries the old certificate; `signerInfos` carries a signature made with its private key (SHA-256 digest; RSA `1.2.840.113549.1.1.1` or ECDSA `1.2.840.10045.4.3.2`). The key is used locally and never transmitted. |
| `encapContentInfo` | `id-data` (1.2.840.113549.1.7.1), carrying the PKCS#10. |
| `SignerInfo` | Version 1, `IssuerAndSerialNumber` of the old certificate, SHA-256 digest, signature algorithm, signature. No signed attributes. |

The DER is written by hand — `derSequence`, `derSet`, `derContext`, `derOID`,
`derInteger`, `derOctetString`, `derTagged` and a length encoder — rather than
marshalled through `encoding/asn1`. That is deliberate: the structure mixes
IMPLICIT context tags and SET OF members, and the signature covers a specific
byte range, which marshal awkwardly from Go structs; explicit tag-length-value
construction is both easier to read against the specification and easy to check
in a unit test. The encoding has no external dependency.

`issueRequestBodyWith` then renders the `RequestSecurityToken` with a
`BinarySecurityToken` whose `ValueType` is parameterised: `…#PKCS10` for
`SubmitRequest`, `…#PKCS7` for `Renew`. That one parameter is the whole
difference in the SOAP body; everything else — the envelope, the action, the
fault classification, the disposition mapping — is shared.

What the renewal tests pin down matters. `TestRenewalEnvelopeStructure` walks the
DER layers; `TestRenewalEnvelopeSignature` verifies the RSA and ECDSA signatures
over the content digest; `TestRenewalEnvelopeCarriesTheRequest` checks the
PKCS#10 is the encapsulated content; `TestRenewalEnvelopeHasNoSignedAttributes`
and `TestRenewalEnvelopeCarriesRenewalCertificate` pin the signature shape and
the old certificate in the `certificates` set; `TestAddRenewalAttribute` checks
the rebuilt request carries the renewal certificate and still verifies; and
`TestRenewRequestBodyCarriesPKCS7` asserts the token value type. A renewal is
never retried: it files a request, exactly like `SubmitRequest`.

The document shape was settled against a renewal document that Windows
`CertEnroll` produced: a PKCS#7 v1.5 `SignedData` over an `id-data` PKCS#10 signed
with the old key and no signed attributes. The client's earlier CMS v3 / CMC Full
PKI Request envelope was rejected by the service with `ASN1 bad tag value`.

## The SCEP/NDES client

`scep.go` adds a fourth client, `SCEPClient`, for MS-SCEP (RFC 8894), the
protocol a Network Device Enrollment Service speaks for devices that cannot use
SOAP or the web enrollment pages.

`GetCACaps` and `GetCACert` are GETs; `Enroll` builds a PKCSReq — a PKCS#10
sealed in CMS EnvelopedData (encrypted to the RA key-exchange certificate) inside
a SignedData signed by the requestor's own certificate — posts it to
`PKIOperation`, and parses the CertRep. `Poll` re-asks with a GetCertInitial
message for a request the CA answered as pending; it takes the pending
response's transaction id, the CSR the enrollment was made with and the
requestor material, and repeats the CA name and the CSR's raw subject bytes
verbatim.

Design decisions worth knowing:

- **Reuse.** The client embeds the same `core` and `Config` as the others, so
  credentials, TLS trust, retries, timeouts and `AuthMode` behave identically.
  `BaseURL` accepts the mscep endpoint, the server root, or the certsrv/mscep
  directories. `AuthUsernamePassword` is rejected: SCEP has no SOAP message to
  carry a username token.
- **Message construction.** `smallstep/scep` and `smallstep/pkcs7` supply the CMS
  layers and the message/status/failInfo types; the client constructs the PKI
  messages itself so it controls the digest, the transaction ID and the signed
  attributes, and so a pending request can be polled by its own transaction ID.
- **Request content.** The EnvelopedData content is the raw PKCS#10 — a nested
  inner SignedData is rejected by a real NDES ("cannot decode an X509
  certificate request").
- **Authorization.** A request carries the RA's challenge password (the
  `challengePassword` attribute, which the client splices into the PKCS#10 and
  re-signs), or is authorized by a signing certificate chaining to the Enterprise
  store with a matching subject. The client never fabricates a challenge.
- **Refusals are errors too.** A CertRep whose pkiStatus is failure becomes a
  `*DispositionError` wrapping `ErrRequestDenied`, with the failInfo and
  failInfoText in `Message` and the transaction id in `TransactionID`; an issued
  or pending CertRep is the only successful return. One refusal to know: NDES
  rejects a request containing the SID extension (`1.3.6.1.4.1.311.25.2`) copied
  from an issued certificate.
- **Security checks.** The CertRep signature is verified, the signer must be one
  of the certificates the CA published, the transaction ID and nonce must echo
  the request, and an issued certificate must carry the request key. `Enroll` is
  never retried, because a retried PKCSReq could issue twice.

`Enroll` and `Poll` are covered by the fake-CA unit tests in `scep_test.go`;
`TestIntegrationSCEP` enrolls against a live NDES and gets a certificate back.

## Testing strategy

- A `httptest` server plays the CA: issued, pending, denied, revoked,
  out-of-band, error and unauthorised pages, template listings, certificate,
  chain and CRL retrieval, `Retry-After`, retry-then-success, and the
  no-retry-on-submit rule.
- A second fake plays the web services: a CEP answer with policies and
  authorities, a CES issued answer with both tokens, a pending answer with the
  PKCS#7 status document, and a denial fault with a
  `CertificateEnrollmentWSDetail` block. The same server asserts the wire shape:
  SOAP 1.2 content type, the action header, and a compact body.
- Parser tests are table-driven over synthetic fixtures in `testdata/` — the
  HTML pages, and the SOAP envelopes `cep-policies.xml` and `wstep-*.xml` — plus
  inline edge cases such as truncated or empty pages.
- CSR tests cover valid PEM, PEM without the header, DER, garbage and a tampered
  signature; both protocol families validate with the same code, so the suite
  covers both.
- Retry tests cover backoff bounds and both `Retry-After` forms.
- Renewal tests check the envelope structure layer by layer, that the signature
  verifies against the certificate (RSA and ECDSA), that the request token
  carries `#PKCS7` rather than `#PKCS10`, the `Renewal.validate` rejections, the
  CSR `Renewal.CSR` builds (subject, requestable extensions, renewal attribute,
  and its replacement rather than duplication in `Renew`) and the DER helpers on
  their own.
- Endpoint-selection tests pair a policy fixture with configurations covering
  each authentication mode, renewal-only endpoints, `EnrollPermission`, priority
  and listing-order ties, and the `ErrNoEndpoint` paths; discovery, SCEP poll,
  renewal and the CLI's SCEP commands all run against the live lab in
  `integration_services_test.go`.
- Digest tests cover challenge parsing (including several challenges in one
  header), the published RFC 7616 response vectors, algorithm and `qop`
  selection, the nonce counter, stale nonces, body replay, the attempt bound and
  concurrent use. Kerberos tests drive the transport through a fake ticket
  source, so they cover the header, the SPN default, the one renewal and the
  config plumbing without a KDC. `tls_test.go` runs a TLS server that requires a
  client certificate, which is what proves `Config.TLSConfig` is honoured.
- `TestClientConcurrentUse` runs parallel calls against the fake server under the
  race detector, which is what backs the concurrency claim in the package doc.
- The parser is fuzz-tested: `FuzzParseResponse` and `FuzzParseTemplateValue`
  must not panic on any input.
- An optional live test behind the `integration` build tag runs against a lab
  CA, with one test per protocol family and per authentication type, each
  skipping when its own variable is unset: `ADCS_URL`, `ADCS_CEP_URL`,
  `ADCS_CES_URL`, `ADCS_CEP_USERNAME_URL` / `ADCS_CES_USERNAME_URL`,
  `ADCS_KERBEROS_REALM` (with `ADCS_KERBEROS_CONFIG` and `ADCS_KERBEROS_SPN`)
  and `ADCS_DIGEST_USERNAME` / `ADCS_DIGEST_PASSWORD`. `ADCS_CES_ENROLL` is the
  one variable that turns a read-only live test into a write.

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
