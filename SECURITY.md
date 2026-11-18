# Security policy

## Supported versions

`v1.x` is the supported line. Fixes target the latest release and the `main`
branch; older releases are not supported.

| Version | Supported |
| --- | --- |
| `v1.x` (latest) | Yes |
| `main` | Yes (development) |
| `< v1.0.0` | No |

`v1.0.0` is the first release at this module path. The project is a maintained
fork of `github.com/jimmypw/adcs`; vulnerabilities in the upstream module are
fixed here only.

## Reporting a vulnerability

Do not open a public issue, pull request or discussion for a security problem.

Report it privately through GitHub Security Advisories:

https://github.com/edanko/adcs-go/security/advisories/new

Include:

- the affected version or commit;
- a description of the issue and its impact;
- reproduction steps or a proof of concept;
- any suggested fix or mitigation.

Redact credentials, private keys, real certificate signing requests and internal
hostnames from the report; replace them with placeholders such as
`https://ca.example.com/certsrv/`, `EXAMPLE\svc-adcs` and `changeme`.

## What to expect

- Acknowledgement within 3 business days.
- An initial assessment (severity, affected versions, plan) within 7 days.
- A fix or mitigation plan communicated before any public disclosure.
- Credit in the advisory and release notes, if you want it.

Please allow a reasonable window for a fix before publishing details.

## Scope

In scope:

- **Credential handling.** A password reaching a log, an error, the process
  argument list, a temporary file or a core dump when it did not need to; a
  password read from stdin or a file being mishandled; the `Authorization` header
  being copied into diagnostics.
- **TLS verification bypass.** `Config.TLSSkipVerify` being effective without
  being explicitly set by the caller; a custom transport or `HTTPClient`
  silently disabling verification; `RootCAs`/`RootCAPEM` being ignored; the TLS
  minimum version being lowered.
- **Certificate request validation.** Accepting a malformed CSR, skipping the
  local self-signature check, or treating an unverified server response as a
  certificate.
- **Injection.** A template name, request ID or user-supplied `UserAgent`
  escaping its context: form-encoded body fields, query parameters, headers, or
  the request path. A `BaseURL` that is accepted with a query, fragment or
  unexpected scheme.
- **Untrusted server output.** A panic, unbounded allocation or unbounded read
  while parsing an HTML response or a certificate body; an error that copies a
  full response body into a log.
- **Retry safety.** A retry of a non-idempotent operation, or a retry policy
  that can cause a second certificate request to be filed.
- **Secret exposure in output.** Errors or logs that contain passwords, private
  keys or full PEM certificate requests.

Out of scope:

- Vulnerabilities in Active Directory Certificate Services, IIS, or the
  web-enrollment pages themselves. Report those to Microsoft.
- The security properties of the web-enrollment protocol. NTLM authentication
  and the legacy ASP pages are weak by design; this client cannot fix the
  server. Prefer a service account restricted to the templates you issue
  against, and prefer `AuthBasic` only where NTLM is not available.
- Findings that require modifying the client, disabling certificate validation,
  or running it outside its documented configuration.
- Denial of service caused by resource exhaustion on the CA or IIS side.

## Secrets in this repository

- The client never logs the password or the `Authorization` header.
- Never commit credentials, real certificate signing requests, private keys,
  issued certificates, internal hostnames, internal CA names or internal
  template names. Examples and fixtures use the placeholders from
  [README.md](README.md).
- `testdata/` holds synthetic HTML fixtures only. The untracked `certsrv/`
  reference copy of Microsoft's server sources must never be committed: it is not
  ours to redistribute and it carries deployment-specific values.
- Errors can carry the server's HTTP status and a truncated response body.
  Review them before sharing logs.
- If a credential reaches a commit, treat it as compromised: rotate it
  immediately and report the incident as described above.
