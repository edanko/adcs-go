# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet. Changes for the next release are added here.

## [1.2.0] - 2026-12-18

### Breaking changes vs v1.1.0

The SCEP client shipped in v1.1.0 with two conventions that differed from the
other protocols; this release corrects them while that API is still new.

- **`SCEPClient.Poll` signature.** It now takes the pending transaction id, the
  CSR the enrollment was made with and the requestor options:
  `Poll(ctx, requestID, csr, opts)`. The subject is read from the CSR's raw DER,
  so the poll names exactly what the enrollment named, and the expected issued
  key is the CSR's. `SCEPPollOptions` is removed. Callers that built
  `SCEPPollOptions{RequestID, Subject, SelfSigned}` should pass the original
  CSR and `SCEPOptions{SelfSigned: ...}` instead.
- **SCEP refusals are errors**, uniformly with the other protocols: a CertRep
  whose pkiStatus is failure returns a `*DispositionError` wrapping
  `ErrRequestDenied`, with the failInfo and failInfoText in `Message` and the
  transaction id in the new `DispositionError.TransactionID`. `SCEPResponse` no
  longer carries `StatusError` or `FailReason`; it reports only `StatusIssued`
  and `StatusPending`. `adcscli` calls that checked for status `error` should
  treat the error like any other denial (exit code 3 is unchanged).

### Added

- **Policy selection helpers.** `PolicyResponse.FindPolicy` resolves a template
  short name, ignoring case as the certificate authority does.
  `EnrollmentPolicy.SelectEndpoint` and `SelectRenewalEndpoint` choose the CES
  endpoint from the policy's authorities: they apply `EnrollPermission`,
  `RenewalOnly` (skipped for a new enrollment, preferred for a renewal),
  `ClientAuthentication` matched against the client's `Config` — including a
  client certificate supplied there — and `Priority`, and return
  `ErrNoEndpoint` when no endpoint is usable or the policy's `Enroll` is false.
- **`Renewal.CSR`** builds the PKCS#10 request a key-based renewal sends from the
  certificate being replaced: its subject, the extensions a renewal repeats
  (key usage, subject alternative name, extended key usage and the certificate
  template name) and the `szOID_RENEWAL_CERTIFICATE` attribute, signed with its
  key. `TestIntegrationCESRenew` now uses it.
- **`ErrNoEndpoint`** and `DispositionError.TransactionID`, which carries the
  SCEP transaction identifier of a refused CertRep.

### Changed

- **The `policies` CLI command** derives its CES URI from the highest-priority
  endpoint that is not renewal-only, instead of the first endpoint listed, and
  its AUTH column lists each endpoint's authentication with renewal-only
  endpoints marked. The README examples use `FindPolicy` and `SelectEndpoint`
  in place of hand-written selection loops.
- **CI dependencies**: GitHub Actions uses are pinned to commit SHAs, and the
  lint workflow runs golangci-lint v2.16.0.
- Documentation: stale "three clients" references now cover all four clients,
  `AuthUsernamePassword` is noted as rejected by SCEP, and the renewal comments
  that still described the early CMC envelope are replaced with the shipped
  PKCS#7 v1.5 shape.

### Fixed

- `adcscli policies` could point `enroll` and `query` at a renewal-only CES
  endpoint; it now prints an enrollment endpoint.

## [1.1.0] - 2026-12-16

### Added

- **SCEP/NDES enrollment is verified end to end.** `NewSCEPClient` and
  `*SCEPClient` implement MS-SCEP: `GetCACaps`, `GetCACert` and `Enroll`, which
  seals the PKCS#10 in a CMS EnvelopedData and SignedData, posts it to
  `PKIOperation`, and parses the CertRep (issued, pending or refused), and
  `Poll`, which re-asks with a GetCertInitial message for a request the CA
  answered as pending. New dependency: `github.com/smallstep/scep` with
  `github.com/smallstep/pkcs7`. Live test `TestIntegrationSCEP` enrolls against
  a real NDES and issues a certificate (`ADCS_SCEP_URL`,
  `ADCS_SCEP_CHALLENGE`, the challenge the NDES admin page displays).
- **CLI support for SCEP/NDES.** `adcscli` gains `-scep-url` (default
  `ADCS_SCEP_URL`), `scep-enroll` and `scep-poll`. `scep-enroll` takes the CSR,
  the requestor certificate/key that sign the SCEP messages and the challenge
  password (`-challenge`, `-challenge-stdin`, `ADCS_SCEP_CHALLENGE` or
  `ADCS_SCEP_CHALLENGE_FILE`); `scep-poll` repeats the request's transaction ID
  and CSR subject. A pending SCEP request exits 2 and a refused one exits 3,
  like the other protocols.

- **Key-based renewal is verified end to end.** `EnrollmentClient.Renew` renews
  a certificate with the key of the one it replaces and the service issues a new
  one. The PKCS#10 carries the `szOID_RENEWAL_CERTIFICATE` attribute
  (`1.3.6.1.4.1.311.13.1`), which `Renew` adds and re-signs, and the token is a
  version 1 (PKCS#7 v1.5) SignedData signed directly over the content with no
  signed attributes — a CMS v3 document is rejected with `ASN1 bad tag value`.
  New live test `TestIntegrationCESRenew` (`ADCS_CES_RENEWAL_URL`,
  `ADCS_CES_RENEWAL_TEMPLATE`).

- **Certificate authentication is verified end to end for enrollment.** A
  certificate-mode CES issues a certificate to a caller presenting a CA-issued
  client certificate at the TLS handshake, and refuses the request without one.
  New live test `TestIntegrationCESCertificate` covers both halves
  (`ADCS_CES_CERTIFICATE_URL`, `ADCS_CLIENT_CERT`, `ADCS_CLIENT_KEY`).

- **MS-XCEP: certificate enrollment policy discovery.** `NewPolicyClient` and
  `*PolicyClient` speak the Certificate Enrollment Policy web service.
  `GetPolicies` returns a typed `*PolicyResponse` — the policies the caller may
  enroll, the authorities that issue them, and each authority's CES endpoints
  with their priority, renewal-only flag and `ClientAuthentication` bitmask.
  `GetPoliciesSince` asks only for changes after a policy time the caller
  supplies, and `PolicyResponse.NotChanged` reports an unchanged collection so a
  caller can cache it. OID and CA references in the answer are resolved during
  parsing into `EnrollmentPolicy.OID`, `PolicyExtension.OID` and
  `EnrollmentPolicy.Authorities`. The CA signing certificate is parsed into
  `CertificateAuthority.Certificate`.
- **MS-WSTEP: certificate enrollment over SOAP.** `NewEnrollmentClient` and
  `*EnrollmentClient` speak the Certificate Enrollment Service. `SubmitRequest`
  sends a PKCS#10 request and a template for a certificate, `CheckRequest` asks
  the CA about a queued request, and both return a typed `*EnrollmentResponse`
  carrying the classified `Status`, the request ID, the issued certificate in
  PEM, the `PKCS#7` chain in PEM and the CA's disposition text. The
  `RequestSecurityTokenResponseCollection` answer, the pending token trap and the
  free-form disposition text are documented in
  [docs/PROTOCOL.md](docs/PROTOCOL.md); the package maps the disposition onto the
  existing `Status` values and turns a refusal fault into the existing
  `*DispositionError`.
- **Key-based renewal over CES.** `EnrollmentClient.Renew` and the new `Renewal`
  type submit a key-based renewal: `Renewal` carries the certificate being
  renewed and its private key, and `Renew` rejects a nil certificate, a nil key, a
  key that does not match the certificate, a key type that cannot be compared and
  a certificate key algorithm other than RSA or ECDSA
  (`ErrInvalidConfig`), and the CSR is still validated locally (`ErrInvalidCSR`).
  `Renew` adds the `szOID_RENEWAL_CERTIFICATE` attribute
  (`1.3.6.1.4.1.311.13.1`) naming the old certificate and re-signs the request
  with the same key, then wraps it in a PKCS#7 v1.5 `SignedData` (version 1, not
  CMS v3) over the PKCS#10 as `id-data`, signed directly over the content with no
  signed attributes — the shape Windows `CertEnroll` produces and a live CES
  accepts. It is sent with `BinarySecurityToken ValueType` `…#PKCS7` instead of
  `…#PKCS10`. A renewal is never retried.
- **CLI renewal flags.** `enroll` accepts `-renew-cert FILE` and `-renew-key
  FILE` (both required together, loaded with `tls.LoadX509KeyPair`) to select the
  renewal path instead of a new enrollment.
- **A shared transport core for all three clients.** The HTTP client, retry
  policy, credentials and retry loop now live in one embedded `core`, so web
  enrollment, CEP and CES cannot drift apart in retry, TLS or credential
  behaviour. `New`, `NewPolicyClient` and `NewEnrollmentClient` share one
  configuration validation path.
- **CLI commands `policies`, `enroll` and `query`**, with global `-cep-url` and
  `-ces-url` flags and the `ADCS_CEP_URL` / `ADCS_CES_URL` environment defaults.
  `policies` lists the CEP policies as a table whose last column is the CES URI
  for `enroll` and `query`; both take `-csr`/`-stdin`, `-template` and `-out`
  (`enroll`) or `-requestid` and `-out` (`query`), and keep the existing
  `0`/`1`/`2`/`3`/`4` exit-code contract.
- **Message authentication for the web services.** `AuthUsernamePassword` (CLI:
  `-auth username`) authenticates a CEP or CES request with a WS-Security
  username token in the SOAP header, for endpoints installed with the username
  authentication type. The transport stays anonymous and the token is the
  plaintext profile over TLS, which is the form a live CA accepted; a digested
  password is rejected by the service. `New` rejects the mode because the
  web-enrollment pages have no SOAP message to authorise. `Config.Auth` documents
  the message mode alongside the transport modes, and the token construction is
  covered by unit and live integration tests (`ADCS_CEP_USERNAME_URL`,
  `ADCS_CES_USERNAME_URL`).
- **HTTP Digest authentication (RFC 7616).** `AuthDigest` (CLI:
  `-auth digest`) answers an IIS Digest challenge with a hash of the credentials,
  so the password never crosses the wire. It is implemented in `digest.go` with
  the standard library only and adds no dependency. The client answers
  `qop=auth` and the `MD5`, `MD5-sess`, `SHA-256` and `SHA-256-sess` algorithms,
  prefers the strongest challenge offered, keeps a bound per-nonce count and
  replays a request body for the authenticated exchange. It never sends the Basic
  header. Server prerequisites: the Web-Digest-Auth feature, Digest enabled on
  the virtual directory, and the account stored with reversible encryption.
- **Real Kerberos authentication (SPNEGO).** `AuthKerberos` (CLI:
  `-auth kerberos`, alias `spnego`) obtains a Kerberos service ticket from the
  realm's KDC and presents it to IIS as a `Negotiate` token — real Kerberos, not
  the NTLM fallback of `AuthNTLM`. It requires `Config.KerberosRealm`;
  `Config.KerberosConfigFile` optionally names a `krb5.conf` and otherwise the
  KDC is discovered through DNS SRV records; `Config.KerberosSPN` overrides the
  default `HTTP/<request host>`. The ticket is obtained before the request (the
  package's bodies are one-shot readers), the session is reused, and a failed
  authorization renews it once. This adds the module's **only new direct
  requirement in this release**, `github.com/jcmturner/gokrb5/v8` v8.4.4, with
  its own indirect dependencies. Known limitation: it does not compute a TLS
  channel binding, so a site that enforces Extended Protection (WCF
  `policyEnforcement="Always"` with IIS `tokenChecking="Require"`) rejects the
  logon with `STATUS_BAD_BINDINGS (0xC000035B)`; NTLM remains the fallback
  there.
- **New configuration and CLI surface for those modes.**
  `Config.KerberosRealm`, `Config.KerberosConfigFile`, `Config.KerberosSPN` and
  `Config.ClientCertificate`, and the CLI flags `-kerberos-realm`
  (`ADCS_KERBEROS_REALM`), `-kerberos-config` (`ADCS_KERBEROS_CONFIG`),
  `-client-cert` and `-client-key` (given together, loaded with
  `tls.LoadX509KeyPair`). `-auth` now accepts `auto`, `basic`, `ntlm`,
  `username`, `digest` and `kerberos`.
- **Client-certificate authentication, verified for CEP policy discovery.**
  `Config.ClientCertificate` presents an X.509 certificate for a deployment
  installed with certificate authentication (`clientAuthentication` bit 8). A
  CA-issued certificate with the Client Authentication EKU and a UPN SAN is
  accepted by a `KeyBasedRenewal_ADPolicyProvider_CEP_Certificate` instance,
  which returns `GetPoliciesResponse` with HTTP 200 (HTTP 403 without the
  certificate), and `NewPolicyClient(...).GetPolicies(ctx)` succeeds; an empty
  policy list is normal in key-based renewal mode until a KBR template is
  configured. The CES instance (`<CA>_CES_KeyBasedRenewal`) accepts and maps the
  certificate too — authentication succeeds — but a renewal fails authorization
  with `Attempted to perform an unauthorized operation` (most likely template/CA
  permissions). The deployment must install the CEP instance with
  `-KeyBasedRenewal` and the CES with `-RenewalOnly -AllowKeyBasedRenewal` —
  without them an instance answers `anonymous or un-authenticated caller` —
  enable handshake-time certificate negotiation
  (`clientcertnegotiation=enable`), keep the WCF
  `mapClientCertificateToWindowsAccount="true"`, and give the CES service account
  `IIS_IUSRS` plus S4U2Self constrained delegation. `Config.TLSConfig` remains
  the general way to supply TLS settings the configuration does not model (the
  two combine). For a renewal on a certificate-mode CES, `Renew` builds the
  PKCS#7 request that the renewal-only service requires; it is verified end to
  end against a live CES.
- **Integration-test coverage for the web services and every authentication
  mode**, behind the `integration` build tag and independently skippable by its
  own variable: `ADCS_CEP_URL` / `ADCS_CES_URL` (with `ADCS_CES_TEMPLATE`,
  `ADCS_CES_REQUEST_ID` and the opt-in `ADCS_CES_ENROLL`, which submits a
  request), `ADCS_CEP_USERNAME_URL` / `ADCS_CES_USERNAME_URL` for the WS-Security
  token, `ADCS_KERBEROS_REALM` (with `ADCS_KERBEROS_CONFIG` and
  `ADCS_KERBEROS_SPN`) for Kerberos, and `ADCS_DIGEST_USERNAME` /
  `ADCS_DIGEST_PASSWORD` for Digest.

### Fixed

- **`Config.TLSConfig` was documented but silently ignored.** The field was
  described as the base TLS configuration, but `applyTLS` was never given it, so
  its settings — a client certificate, a minimum version, a cipher list, a
  `RootCAs` pool of its own — had no effect. It is now the base the transport is
  built from, cloned and then overridden by the `Config` fields, and
  `TLSSkipVerify` combined with a `TLSConfig.RootCAs` is still rejected as
  contradictory. **This is a behaviour change for callers who set `TLSConfig`**:
  those settings now apply, which is what the documentation always promised.
  Covered by `tls_test.go` against a test server that requires a client
  certificate.

Nothing existing about the wire protocols changed: web enrollment, CEP and CES,
their APIs and their framing are untouched, and the only behaviour change is the
`TLSConfig` fix above. The CEP, CES and username-token work added no module
dependency — the SOAP support is built on the standard library, including its
`uuid` package for the message id. The Kerberos mode is the one exception: it
requires `github.com/jcmturner/gokrb5/v8` v8.4.4, the only new direct requirement
in this release (its indirect dependencies come with it), alongside the existing
`github.com/edanko/go-ntlmssp` and `golang.org/x/net`.

## [1.0.0] - 2026-11-19

First release at `github.com/edanko/adcs-go`. This is a maintained fork and rewrite
of [`github.com/jimmypw/adcs`](https://github.com/jimmypw/adcs) v1.2.0: the
protocol and the intent are the same, the Go API is not. Because the module path
is new, semantic-version history restarts here, and this entry records the
lineage and every deliberate incompatibility.

### Breaking changes vs jimmypw/adcs v1.2.0

- **Module path.** `github.com/jimmypw/adcs` became `github.com/edanko/adcs-go`.
  The package name is still `adcs`; imports change.
- **Client construction.** `NewWebEnrollmentServer(url, username, password
  string) *WebEnrollmentServer` became `New(Config) (*Client, error)`. The
  constructor now validates its input and can fail with `ErrInvalidConfig`.
- **Configuration.** The exported, mutable `WebEnrollmentServer` fields `URL`,
  `Username`, `Password`, `Timeout`, `InsecureSkipVerify` and
  `RootCertificateFile` were replaced by `Config` fields `BaseURL`, `Username`,
  `Password`, `Timeout`, `TLSSkipVerify` and `RootCAs`/`RootCAPEM`. A `Client` is
  not configurable after construction, which is what makes it safe for
  concurrent use.
- **Submission.** `SubmitNewRequest(ctx, csr, template) (WebEnrollmentResponse,
  error)` became `SubmitRequest(ctx, csr, template) (*Response, error)`.
  `CheckPendingRequest` keeps its name and now returns `*Response`.
- **Status.** The untyped `int` constants `SUCCESS`, `PENDING`, `UNAUTHORIZED`,
  `FAIL` and `DENIED` were replaced by the typed `Status` with `StatusIssued`,
  `StatusPending`, `StatusDenied`, `StatusOutOfBand`, `StatusIncomplete`,
  `StatusError`, `StatusUnauthorized` and `StatusUnknown`. The zero value is now
  `StatusUnknown`; it was `SUCCESS`, so a response that was never populated
  reported success. Comparisons against the old `int` constants no longer
  compile.
- **Response access.** The `GetCertData`, `GetStatus`, `GetRequestID` and
  `GetRequestURL` methods were replaced by the exported fields
  `Response.Certificate`, `Status`, `RequestID` and `URL`.
  `GetRequestURL` panicked on a zero value; the field cannot.
- **Template listing.** `ListTemplates(ctx) ([]string, error)` became
  `ListTemplates(ctx) ([]Template, error)`; `ListTemplateNames(ctx) ([]string,
  error)` returns the names for code that only needs them. `TemplateInfo` and
  `ParseTemplateInfo` were replaced by `Template` and `ParseTemplateValue`.
- **Certificate encoding.** `GetCertificate`, `GetCACertificate`, `GetCRL` and
  `GetDeltaCRL` return PEM, and `GetCertificateChain` returns the PEM `PKCS#7`
  bundle from `certnew.p7b`. The legacy methods returned the server body as-is,
  so callers that expected DER must decode the PEM first.
- **HTTP client.** There is no per-request client any more: `NewClient()` and
  `WebEnrollmentServer.NewClient()` were removed, and one client and transport
  are reused for the lifetime of a `Client`. NTLM authentication is
  connection-bound, so this changes behaviour for the better on every call after
  the first.
- **Archive types removed.** `WebEnrollmentRequest`, `WebEnrollmentNewRequest`,
  `WebEnrollmentPendingRequest`, `WebEnrollmentResponse`, `Parser`/`NewParser`,
  `CertificateRequestParams`/`NewCertificateRequestParams`,
  `PendingRequestParams`/`NewPendingRequestParams`, `VersionMaj`/`VersionMin`/
  `VersionPat`/`VersionSuffix`, `BuildVersionString` and `ShowSignature` are
  gone. Their responsibilities are internal to `Client`, or replaced by
  `Response`, `Version` and the `User-Agent` the client sends.
- **Errors.** Operations no longer return bare `errors.New` values that callers
  must string-match. Sentinels (`ErrInvalidConfig`, `ErrInvalidCSR`,
  `ErrUnauthorized`, `ErrRequestDenied`, `ErrNotFound`,
  `ErrUnexpectedResponse`) and typed `*HTTPError` / `*DispositionError` values
  are returned instead. Any error-message matching in a caller will break.
- **Retries.** Idempotent operations are retried by default (three attempts,
  500 ms initial backoff, 10 s cap) and honour `Retry-After`. `SubmitRequest` is
  never retried. A caller that counted on a single attempt should set
  `Retry: RetryPolicy{MaxAttempts: 1}`.
- **CLI.** `adcscli` is now subcommand-based: `adcscli new`, `pending`,
  `templates`, `ca-cert`, `chain`, `crl`, `delta-crl` and `version`, with global
  flags before the command. The legacy `-new`/`-pend` mode switches are gone, as
  is the `-stdin` global switch (`new -stdin` and `new -csr -` replace it).
  Exit codes now distinguish pending (`2`), denied (`3`) and out-of-band (`4`)
  from ordinary failure (`1`); `-v` exits `0` where the legacy CLI exited `1`.
- **Removed commands and scripts.** `cmd/submit` and `tools/buildall.sh` were
  deleted. The former contained a real credential and certificate request; the
  latter is replaced by GoReleaser.
- **Go version.** The module floor is Go 1.27; the legacy module declared Go
  1.25.
- **Dependencies.** `github.com/PuerkitoBio/goquery` and its `cascadia`
  dependency are gone in favour of `golang.org/x/net/html`. NTLM comes from
  `github.com/edanko/go-ntlmssp` v0.2.0, a fork of upstream `master` that adds the
  TLS channel binding IIS Extended Protection requires, required **directly rather
  than through a `replace`** so that consumers get working authentication with no
  directive of their own. Tracking upstream `master` also brings the fix for
  CVE-2026-32952 (a malformed NTLM challenge could panic the process), which the
  previously used 2022 fork predated while remaining invisible to
  `govulncheck`. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#the-ntlm-implementation-and-iis-extended-protection).
- **Go version.** The module floor is Go 1.27; the legacy module declared Go
  1.25.
- **Dependencies.** `github.com/PuerkitoBio/goquery` and its `cascadia`
  dependency are gone in favour of `golang.org/x/net/html`. NTLM comes from
  `github.com/dlorych/go-ntlmssp`, required **directly rather than through a
  `replace`**: it is the implementation that computes the TLS channel binding IIS
  Extended Protection requires, and a `replace` would only have applied to builds
  of this repository, not to programs importing the package. Consumers get
  authentication that works against a hardened site with no directive of their
  own. See
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#the-ntlm-implementation-and-iis-extended-protection).
- **Go version.** The module floor is Go 1.27; the legacy module declared Go
  1.25.

### Fixed

- **Template flags are bitmasks, not enumerations.** The enrollment server
  serialises the template flag fields as *signed* decimal, so a template whose
  highest bit is set arrives negative — the built-in `User` template reports its
  subject name flags as `-1509949440` (`0xA6000000`). The parser rejected those
  values as invalid, which made the client fail to list the templates of a stock
  CA. The fields are now parsed as signed 32-bit values with their bits
  preserved, `SubjectFlags` is the `uint32` bitmask it always was, flag names
  follow the `msPKI-*` definitions (`IncludeSymmetricAlgorithms`,
  `PublishToDS`, `AutoEnrollment`, `EnrolleeSuppliesSubject`,
  `RequireDirectoryPath`, …), and a bit the package does not name is reported as
  `Unknown(0x…)` instead of being hidden.
- **NTLM against IIS Extended Protection.** Authentication works against a site
  with `Extended Protection: Required` out of the box, because the
  channel-binding capable implementation is a direct requirement rather than a
  `replace` that consumers would not inherit. `Config.HTTPClient` additionally
  lets a caller supply an implementation of its own, in which case authentication
  is entirely the caller's. See the dependency note above.
- **A known-vulnerable NTLM dependency was replaced.** The 2022 fork of
  `go-ntlmssp` previously pinned here predated CVE-2026-32952, and no advisory
  covers its module path, so vulnerability scanning could not see it. The
  dependency is now a fork of upstream `master` that carries the fix.
- **Readable errors for HTML responses.** A rejected request is answered by IIS
  with a full HTML page; the error now reports the page title
  (`401 - Unauthorized: Access is denied due to invalid credentials.`) instead of
  the first bytes of its stylesheet.
- **`AuthNTLM` never sends Basic.** The credential refusal is now enforced
  between the negotiator and the network rather than by relying on an option the
  channel-binding implementation does not offer, and is covered by a test
  against a Basic-only server.

### Added

- **Local CSR validation.** `SubmitRequest` accepts a PEM (`CERTIFICATE REQUEST`
  or `NEW CERTIFICATE REQUEST`) or raw DER request, parses it and verifies its
  self-signature before anything is sent. An invalid request is `ErrInvalidCSR`.
- **Retries for idempotent operations**, with exponential backoff and jitter,
  honouring `Retry-After` in seconds or as an HTTP date; configurable through
  `Config.Retry`.
- **Typed errors**: sentinels for `errors.Is`, `*HTTPError` and
  `*DispositionError` for `errors.As`, and `DispositionError.Unwrap`, so a
  denial can be inspected without string matching.
- **`GetDeltaCRL`**, and **`ParseCRL`**, which decodes a PEM or DER CRL into an
  `*x509.RevocationList`.
- **Parsed templates.** `Template` exposes kind, name, display name, key spec,
  key flags, enrollment flags, private-key flags, subject flags, RA signature
  count, crypto providers and the certificate-type extension OID and versions,
  with a `String` method for each flag type.
- **`ListTemplateNames`**, the `[]string` form of the template list.
- **Explicit authentication modes.** `Config.Auth` selects `AuthAuto` (the
  default), `AuthBasic` or `AuthNTLM`, instead of the legacy combination of an
  NTLM negotiator wrapped around every transport plus a basic-auth header on
  every request.
- **TLS trust configuration.** `Config.RootCAs`, `Config.RootCAPEM`,
  `Config.TLSConfig` and `Config.TLSSkipVerify`, with `TLSSkipVerify`
  rejecting a configuration that also sets a root CA.
- **Context support** on every operation, with cancellation and deadlines
  propagating to the HTTP request.
- **Configuration validation** in `New`: `BaseURL` must be an absolute
  `http`/`https` URL with no query or fragment, and a fixed auth mode requires
  credentials.
- **Body size cap** of 8 MiB on every response, and truncation of error bodies.
- **`User-Agent`** identifying the client and its version, derived from the
  build unless `Config.UserAgent` overrides it.
- **Documentation**: package doc, godoc on every exported identifier, README,
  this changelog, CONTRIBUTING, SECURITY, and the `docs/` reference set.

### Changed

- The HTML is parsed once per response with `golang.org/x/net/html`, instead of
  being re-parsed for each value with `goquery`.
- HTTP/2 is disabled on the single transport, and TLS 1.2 is the minimum
  version. The legacy code had two client constructors that applied TLS settings
  differently — one honoured skip-verify, a root-certificate file and a timeout,
  the other applied none of them — and neither set a minimum version.
- Form bodies are built with `url.Values`, so each value is escaped exactly
  once; a template name containing a space is no longer double-escaped.
- The test suite is real. The legacy suite lived in `_test.go`, a name the Go
  tool ignores, so `go test ./...` had never run it.

### Fixed

- Template option fields are mapped correctly: field 7 is the RA signature count
  and fields 9–12 are the certificate-type extension. The legacy parser read
  field 7 as reserved and the RA signature from field 9, so every exported
  template value was wrong.
- Out-of-band issuance (`CR_DISP_ISSUED_OUT_OF_BAND`) is reported as
  `StatusOutOfBand` instead of an unknown failure.
- A revoked request is distinguishable from a denial through the disposition
  message.
- Request IDs and disposition messages are read from the pages that carry them
  for both issued and pending requests, instead of being dropped.
- Response bodies are closed and bounded.
- Errors from request construction and page parsing are returned instead of
  discarded.
- The CLI reads a CSR from stdin into a real buffer; the legacy path read into a
  nil slice and always failed.

### Removed

- `cmd/submit`, `tools/buildall.sh`, `github.com/PuerkitoBio/goquery` and
  `github.com/andybalholm/cascadia`.

### Security

- The `cmd/submit` helper carried a real credential, a real certificate signing
  request and an internal hostname. It was removed from the tree, and the
  repository history was rewritten before publication so the file is not
  published. The credential must be treated as compromised and rotated; rotating
  it is required, not optional, because a published history can be retained
  elsewhere.
- `TLSSkipVerify` is documented as test-only, is never enabled by default, and
  cannot be combined with a root CA.
- Response bodies are capped, and error bodies are truncated to 512 bytes so a
  server error page cannot dump the whole response into a log.
- The test fixtures are synthetic; no real CA output, server source or
  certificate material is tracked.

## [1.2.0] - 2022-12-01

Legacy release at `github.com/jimmypw/adcs`. Retained from the upstream
changelog; formatting only.

### Changed

- **Breaking:** a top-level command, `-new` or `-pend`, is now required.
  Previously `-new` was assumed, which led to surprising behaviour when the
  program ran without any command-line options.
- Refactored CLI logic and added input validation.
- Rebased onto v1.1.2.

### Added

- The certificate signing request can be passed in through stdin.

### Fixed

- Several minor bug fixes.

### Documentation

- Updated documentation.

## [1.1.2] - 2021-07-20

Legacy release at `github.com/jimmypw/adcs`. Retained from the upstream
changelog; formatting only.

### Changed

- Disabled HTTP/2, because it is not enabled in a standard ADCS deployment.
- Simplified the creation of the `net/http` client object.
- Versioning now allows for a version suffix.
- Bumped dependency versions.

### Fixed

- Several minor bug fixes.

## [1.1.1] - 2021-02-05

Legacy release at `github.com/jimmypw/adcs`. Retained from the upstream
changelog; formatting only.

### Fixed

- Fixed printf in `webenrollmentnewrequest`.

## [1.1.0] - 2021-02-05

Legacy release at `github.com/jimmypw/adcs`. Retained from the upstream
changelog; formatting only.

### Added

- Added versioning.

## Before 2021

Legacy releases at `github.com/jimmypw/adcs` were untracked in the changelog.
See the upstream git history.

[Unreleased]: https://github.com/edanko/adcs-go/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/edanko/adcs-go/releases/tag/v1.2.0
[1.1.0]: https://github.com/edanko/adcs-go/releases/tag/v1.1.0
[1.0.0]: https://github.com/edanko/adcs-go/releases/tag/v1.0.0
