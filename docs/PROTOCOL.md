# ADCS protocol reference

This document describes the wire protocols the `adcs` package speaks. There are
two families, and the package implements both:

- **Web enrollment** — the HTML pages of the IIS `certsrv` virtual directory,
  driven with form posts and scraped responses. It is what `adcs.New` and
  `*adcs.Client` speak, and it is described in
  [Part I](#part-i--web-enrollment-certsrv).
- **Certificate enrollment web services** — the SOAP services Microsoft
  specifies as [MS-XCEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xcep/08ec4475-32c2-457d-8c27-5a176660a210)
  (policy) and [MS-WSTEP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wstep/4766a85d-0d18-4fa1-a51f-e5cb98b752ea)
  (enrollment). They are what `adcs.NewPolicyClient` and
  `adcs.NewEnrollmentClient` speak, and they are described in
  [Part II](#part-ii--certificate-enrollment-web-services-ms-xcep-and-ms-wstep).

A deployment may expose either family, or both. They share the CA but not their
addressing: web enrollment appends fixed paths below the `certsrv` directory,
while each web service is its own virtual directory reached at a fully qualified
endpoint URL.

Every host name, template name and identifier in this document is a placeholder.
Part I is derived from the server-side ASP sources that ship with web
enrollment; Part II is derived from the Microsoft Open Specifications and from
behaviour observed on a live CA. Neither the ASP sources nor any real server
output is redistributed with this module.

## Part I — Web enrollment (`certsrv`)

### 1. Base URL

Web enrollment is served from a virtual directory, conventionally `/certsrv/`:

```text
https://ca.example.com/certsrv/
```

The client normalizes the configured URL by removing the trailing slash and
then appends endpoint paths as absolute paths, never by resolving relative
references. A `Config.BaseURL` that carries a query string or a fragment is
rejected, because every endpoint of this protocol adds its own query.

### 2. Endpoints

| Purpose | Method | Path | Query |
| --- | --- | --- | --- |
| Submit a request, or check a pending one | `POST` | `/certfnsh.asp` | — |
| Fetch an issued certificate, or the CA certificate | `GET` | `/certnew.cer` | `ReqID=<id\|CACert>&Enc=b64` |
| Fetch the certificate chain | `GET` | `/certnew.p7b` | `ReqID=<id>&Enc=b64` |
| Fetch a certificate revocation list | `GET` | `/certcrl.crl` | `Enc=b64[&Type=delta]` |
| List the certificate templates | `GET` | `/certrqxt.asp` | — |

`POST` bodies are `application/x-www-form-urlencoded`.

### 3. Encoding of responses

The `Enc` query parameter selects the output encoding and maps onto the
`CR_OUT_*` flags of the server API:

| Value | Meaning |
| --- | --- |
| `b64` | `CR_OUT_BASE64HEADER`: PEM **with** a `-----BEGIN …-----` armour line |
| `bin` | `CR_OUT_BINARY`: raw DER |

This client always requests `b64`. Because the payload is produced by the server
API and not by the client, tolerance is required in two places:

- a deployment behind a rewriting reverse proxy may return the base64 payload
  without the armour lines, so a body with no `-----BEGIN ` marker is wrapped in
  the PEM block type that belongs to the endpoint (`CERTIFICATE` for
  `certnew.cer`, `PKCS7` for `certnew.p7b`, `X509 CRL` for `certcrl.crl`);
- a body that is neither PEM nor base64 is returned unchanged rather than
  guessed at.

`certnew.p7b` with `Enc=b64` yields a PEM-wrapped PKCS#7 (CMS SignedData)
certificate chain, not a sequence of PEM certificates.

### 4. Submitting a request

`POST {base}/certfnsh.asp` with `Mode=newreq`:

| Field | Value |
| --- | --- |
| `Mode` | `newreq` |
| `TargetStoreFlags` | `0` |
| `SaveCert` | `yes` |
| `CertRequest` | the PKCS#10 request |
| `CertAttrib` | `CertificateTemplate:<name>` |
| `FriendlyType` | `Saved-Request Certificate (<RFC 1123 time>)` |
| `ThumbPrint` | empty |

`CertRequest` may be sent as PEM **with** the armour line or as bare base64; the
server chooses the input flag by testing the value for the substring `BEGIN`.
This client normalizes any accepted input (PEM with either label, raw DER, or a
bare base64 body) to canonical PEM before encoding the form, and the form
encoding is applied exactly once. The template name in `CertAttrib` is **not**
pre-escaped: a name containing a space is sent as `CertificateTemplate:Web
Server` and the form encoder turns the space into `+` (or `%20`).

Submitting a certificate request is not idempotent. A second submission after an
ambiguous failure can enroll twice, so the client never retries it.

### 5. Checking a pending request

`POST {base}/certfnsh.asp` with `Mode=chkpnd`:

| Field | Value |
| --- | --- |
| `Mode` | `chkpnd` |
| `ReqID` | the request identifier |
| `SaveCert` | `yes` |

This is a read of server state and is safe to repeat; the client retries it
according to `Config.Retry`.

### 6. Dispositions

The server submits the request to its `CertificateAuthority.Request` object and
receives a disposition code defined in `certcli.h`:

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | `CR_DISP_INCOMPLETE` | the request was not completed |
| 1 | `CR_DISP_ERROR` | the server failed while processing it |
| 2 | `CR_DISP_DENIED` | the request was refused |
| 3 | `CR_DISP_ISSUED` | the certificate was issued |
| 4 | `CR_DISP_ISSUED_OUT_OF_BAND` | issued through another channel |
| 5 | `CR_DISP_UNDER_SUBMISSION` | queued for approval |
| 6 | `CR_DISP_REVOKED` | issued and then revoked |

The disposition is **not** returned as data: it selects the page the server
transfers to, and the client has to classify the page it receives.

| Disposition | Page |
| --- | --- |
| issued | `certrsis.asp` |
| pending | `certrspn.asp` |
| denied, revoked | `certrsdn.asp` |
| issued out of band | `certrsob.asp` |
| error, incomplete, unknown | `certrser.asp` |

Because incomplete and error share a page that titles itself "Error", a parsed
page cannot distinguish them; both classify as `StatusError`.

### 7. Classifying a response page

The pages are Classic ASP templates whose visible text is emitted for every
locale through `LocID` / `locPageTitle` markers. The element ids are stable;
the visible sentences change with the language of the server.

#### 7.1 Page title

The title paragraph carries a fixed id, and its text is the primary marker:

```html
<P ID=locPageTitle> <B> Certificate Issued </B></P>
```

| `locPageTitle` text | Status |
| --- | --- |
| `Certificate Issued Out Of Band` | issued out of band |
| `Certificate Issued` | issued |
| `Certificate Pending` | pending |
| `Certificate Request Denied` | denied |
| `Error` | error |

"Certificate Issued Out Of Band" contains "Certificate Issued", so it has to be
tested first. Any other title falls through to the sentence fallbacks.

#### 7.2 Sentence fallbacks

Only used when the title carried nothing, which happens when a proxy rewrites
the markup or the page is localized in a way the markers do not survive:

| Sentence | Status |
| --- | --- |
| `The certificate you requested was issued to you` | issued |
| `Your certificate request has been received` | pending |
| `is still pending` | pending |
| `Your certificate request was denied` | denied |
| `was issued, and then revoked` | denied |
| `Unauthorized: Access is denied due to invalid credentials` | unauthorized |

Text is compared after collapsing runs of white space, because the ASP sources
wrap sentences across source lines.

#### 7.3 Anything else

A page that matches none of the markers is `StatusUnknown`. The client reports it
and does not invent a status: the caller decides whether an unrecognized page
means a reversed proxy, a different product on the port, or a changed server
version.

### 8. Request identifier

An issued page links the download endpoints with the request id in the query
string:

```html
<A Href="certnew.cer?ReqID=4711&amp;Enc=b64">Base 64 encoded</A>
```

The client prefers this link. When it is absent, the announced id is used:

```html
<P ID=locInfoReqID>Your Request Id is 4712.</P>
```

and on a denial, the same announcement sits inside the paragraph that carries
the reason:

```html
<P ID=locInfoReqIDandReason>
Your Request Id is 4713. The disposition message is "…".
</P>
```

An identifier must be greater than zero to be accepted. Out-of-band issuance
pages carry no identifier at all, so the reported id is zero there.

### 9. Disposition message

A denial page quotes the message the server attached to the decision:

```html
<P ID=locInfoReqIDandReason>
Your Request Id is 4713. The disposition message is "The request was denied…".
</P>
```

The client extracts the quoted text and HTML-unescapes it. It is the only
explanation the server gives, and it is what a `DispositionError` carries in its
`Message` field.

### 10. Error details

The failure page renders a diagnostic block as a definition list. Each label is
a `DT` and each value the following `DD`:

```html
<DL>
  <DT>Request Mode:</DT><DD>newreq - New Request</DD>
  <DT>Disposition:</DT><DD>1 - Error</DD>
  <DT>Disposition message:</DT><DD>…</DD>
  <DT>Result:</DT><DD>…</DD>
</DL>
```

The client pairs each label with the next value, produces one `Label: value`
line per pair in document order, trims it, and joins the lines with `\n`. The
result is what a `DispositionError` carries in its `Details` field. The block
nests a `DL` inside a `DD`, so the outer `DD` has no label and is skipped.

### 11. Template option values

The template selection page renders one `option` per template the CA supports
for its server configuration:

```html
<Select Name=lbCertTemplate ID=lbCertTemplateID>
  <Option Value="E;WebServer;1;1;0;16;0;0;Microsoft Software Key Storage Provider;1.3.6.1.4.1.311.21.7;1;0;0;Web Server">Web Server</Option>
</Select>
```

The value has exactly fourteen semicolon-separated fields:

| # | Field | Type | Notes |
| --- | --- | --- | --- |
| 0 | kind | `E` or `O` | Enterprise (AD-published) or Offline (local store) |
| 1 | real name | string | the name to send in `CertAttrib` |
| 2 | key spec | integer | 1 RSA, 2 DH, 3 DSA, 4 ECDH, 5 ECDSA |
| 3 | key flags | integer | 1 signature, 2 exchange |
| 4 | enrollment flags | integer | `msPKI-Enrollment-Flag` bitmask: 1 include symmetric algorithms, 2 pend all requests, 4 publish to KRA container, 8 publish to DS, 16 check user DS certificate, 32 auto-enrollment |
| 5 | private key flags | integer | `msPKI-Private-Key-Flag` bitmask: 16 exportable, 2^26 strong key protection, 2^27 plain export |
| 6 | subject flags | integer | `msPKI-Certificate-Name-Flag` bitmask: 1 enrollee supplies subject, 2^16 enrollee supplies SAN, 2^22 require domain DNS, 2^23 require SPN, 2^24 require directory GUID, 2^25 require UPN, 2^26 require email SAN, 2^27 require DNS SAN, 2^28 DNS as CN, 2^29 require email, 2^30 require common name, 2^31 require directory path |
| 7 | RA signatures | integer | number of registration authority signatures required |
| 8 | CSP list | string | cryptographic providers separated by `?`, empty when none |
| 9 | CTE OID | string | certificate type extension OID, empty when absent |
| 10 | CTE major | integer | certificate type extension major version |
| 11 | CTE minor flag | integer | whether the minor version is present |
| 12 | CTE minor | integer | certificate type extension minor version |
| 13 | display name | string | human-readable name, may contain `;` |

Three details matter for a parser:

- field 7 is the **RA signature count**, not an OID, and the certificate type
  extension starts at field 9;
- the display name is last and is free text, so a value must be split into at
  most fourteen parts; splitting on every `;` corrupts a display name that
  contains one;
- fields 3 to 6 are 32-bit bitmasks that the server writes as **signed**
  decimal, because the Active Directory attributes they come from are signed
  integers. A template with a high bit set therefore arrives negative: the
  built-in `User` template reports its subject flags as `-1509949440`, which is
  `0xA6000000`. A parser must accept the negative form and keep the bits; it
  must not reject the field as invalid.

A server that has no template to offer, or that fails to enumerate them, emits a
single placeholder option whose value is `X`. It is not a template and must be
skipped. When the CA is a stand-alone CA rather than an enterprise CA, the page
contains no template selector at all.

### 12. Authentication

Every ADCS endpoint — the web-enrollment pages and both web services — sits
behind IIS, and IIS can be configured with several authentication schemes. They
are transport authentication, common to the whole package; the one exception is
the WS-Security username token, which authorises the SOAP message and is
described in [Part II](#the-ws-security-username-token). `Config.Auth` selects
the exchange the client performs.

#### Basic and NTLM

- **Basic**: credentials are sent on every request. IIS requires TLS for this,
  because the credentials are only base64-encoded.
- **NTLM / Negotiate**: an HTTP-level challenge-response exchange that runs over
  several requests on one connection.

Three consequences follow for any client:

1. **One transport for the whole lifetime.** NTLM authentication is bound to the
   connection, so a client that creates an `http.Client` per request defeats it.
2. **The exchange is per request but the connection is shared.** A retry starts a
   new exchange.
3. **HTTP/2 must be disabled.** IIS deployments commonly break on h2, so the
   client pins HTTP/1.1 (`ForceAttemptHTTP2: false` plus an empty, non-nil
   `TLSNextProto` map).

Windows-integrated authentication commonly accepts a `DOMAIN\user` user name; a
user principal name works too.

#### Digest authentication

HTTP Digest, RFC 7616, is a challenge-response exchange in which the password
never crosses the wire:

1. The client sends the request without credentials. IIS answers `401` and a
   `WWW-Authenticate: Digest` challenge carrying `realm`, `nonce`, `qop`,
   `algorithm` and, usually, `opaque`.
2. The client repeats the request with an `Authorization: Digest` header whose
   `response` parameter is a hash over the credentials, the realm, the nonce,
   the request method and the request target. IIS computes the same hash from the
   account's reversibly encrypted password and compares them.

The client answers `qop=auth` (it does not implement `auth-int`, which would hash
the body) and the `MD5`, `MD5-sess`, `SHA-256` and `SHA-256-sess` algorithms; with
several Digest challenges offered, the strongest algorithm it implements wins. A
`stale=true` challenge is answered once more with the new nonce, a repeated
rejection is reported as `ErrUnauthorized`, and a challenge that offers nothing it
can answer is `ErrUnexpectedResponse`. A `DOMAIN\user` name is sent intact as the
digest username, because IIS compares it with the account name rather than
splitting it.

A domain-joined IIS challenges with values like
`qop="auth", algorithm=MD5-sess, charset=utf-8, realm="Digest"`. For the
server side to accept the answer, all of the following must hold: the
**Web-Digest-Auth** feature is installed, Digest authentication is enabled on the
virtual directory, and the account is stored with **reversible encryption**
(`Store password using reversible encryption`) or with advanced-digest
credentials. A missing prerequisite is a deployment error, not something a client
can answer around.

#### Kerberos authentication

Kerberos presents a service ticket obtained from the realm's key distribution
centre (KDC) as a SPNEGO `Negotiate` token. It is real Kerberos, distinct from
the NTLM handshake that also arrives as `Negotiate`:

1. The client logs in to the KDC with the account and the realm
   (`Config.KerberosRealm`), obtaining a ticket-granting ticket.
2. It requests a service ticket for the HTTP service principal name of the
   target. The name defaults to `HTTP/<request host>` — lower case, without a
   port — and `Config.KerberosSPN` overrides it.
3. It sets `Authorization: Negotiate <token>` on the request. IIS accepts the
   ticket and authenticates the caller against the account the application pool
   runs as.
4. The client caches the session and reuses it for later requests; if obtaining
   a ticket fails, it discards the session, logs in once more and retries the
   request once.

The KDC is found through the `krb5.conf` named by `Config.KerberosConfigFile`,
or, when that is empty, through the realm's DNS SRV records — which needs a host
that can resolve the domain. Active Directory's PA-FX-FAST is disabled for the
login, because AD does not support it and gokrb5's attempt to use it is
rejected; password pre-authentication, which is what an AD login uses, is
unaffected.

**Limitation: no TLS channel binding.** This client's Kerberos implementation
(`github.com/jcmturner/gokrb5/v8`) does not compute a `tls-server-end-point`
channel binding. A WCF binding with
`<extendedProtectionPolicy policyEnforcement="Always" />` together with IIS
`windowsAuthentication`/`extendedProtection tokenChecking="Require"` therefore
fails the logon with `STATUS_BAD_BINDINGS (0xC000035B)`, which the caller sees as
an authentication failure. Setting the WCF policy to `WhenSupported` and the IIS
token checking to `Allow` makes real Kerberos work; the NTLM implementation this
package depends on does provide the binding, so NTLM remains the fallback for a
site that insists on it.

#### Certificate authentication

A client certificate is presented during the TLS handshake, for an endpoint
installed with the certificate `AuthenticationType`. Two properties of the
certificate matter to the service: it chains to a CA the service trusts and
carries the Client Authentication EKU, and its subject alternative name holds the
UPN of the account it represents. A verified exchange against a
key-based-renewal CEP instance looks like this:

1. The client opens TLS and presents the certificate; IIS requires one because
   the site's `sslFlags` include `SslNegotiateCert,SslRequireCert`.
2. The service validates the chain and revocation. In a lab, the WCF binding
   sets `revocationMode="NoCheck"`, because online revocation checking fails
   there.
3. WCF maps the certificate to a Windows account. The binding keeps
   `mapClientCertificateToWindowsAccount="true"`, and in key-based renewal mode
   the certificate may be one that does not map directly to a security
   principal.
4. CEP answers `GetPoliciesResponse` with **HTTP 200**. The same request without
   a certificate is answered with **HTTP 403**.

`Config.ClientCertificate` supplies the certificate (or `Config.TLSConfig` when
other TLS settings are needed as well; the two combine).

Handshake-time negotiation is required. If the HTTP.sys SSL binding has
`clientcertnegotiation` disabled, IIS asks for the certificate by TLS
*renegotiation*, which Go's `crypto/tls` does not implement; the connection fails
with `local error: tls: no renegotiation` and no amount of client configuration
fixes it. Enable it on the binding with
`netsh http update sslcert ipport=0.0.0.0:443 ... clientcertnegotiation=enable`,
and make the application's `sslFlags` include `SslNegotiateCert,SslRequireCert`.

The CES endpoint accepts the certificate as well; what fails there is the renewal,
not the authentication. The client produces the required renewal document
(`EnrollmentClient.Renew`), and completing a renewal remains a server-side
configuration story.

#### Key-based renewal

A certificate-authentication instance only works in key-based renewal (KBR) mode,
and that mode has to be chosen at installation time. It is for renewal only — the
instance is installed `-RenewalOnly` and cannot perform an initial enrollment:

- The **CEP** instance is installed with `-AuthenticationType Certificate
  -KeyBasedRenewal`, which creates an instance named
  `KeyBasedRenewal_ADPolicyProvider_CEP_Certificate` and sets
  `KeyBasedRenewal=true` in its `appSettings`.
- The **CES** instance is installed with `-AuthenticationType Certificate
  -RenewalOnly -AllowKeyBasedRenewal`, and is named `<CA>_CES_KeyBasedRenewal`.
  Microsoft's documentation describes
  `-AllowKeyBasedRenewal` as accepting "valid client certificates for
  authentication that don't directly map to a security principal", which is
  exactly the case a certificate-only caller is in.
- The CES service account must be in the local `IIS_IUSRS` group, must have
  `TrustedToAuthForDelegation` set, and must list `HOST/<CA-host>` and
  `RPCSS/<CA-host>` in `msDS-AllowedToDelegateTo` for S4U2Self.
- The template must permit key-based renewal and carry the Client Authentication
  EKU, and the CES service account needs Read and Enroll on it and on the CA.

An instance installed without those switches has `<add key="KeyBasedRenewal"
value="false" />` in its `web.config` and answers a certificate that does not map
to a security principal with `anonymous or un-authenticated caller`. That error
is a missing installation flag, not a client problem.

In KBR mode, CEP "returns only certificate templates that are set for key-based
renewal". A `GetPolicies` answer with no policies and no authorities therefore
means that no KBR template is published, not that authentication failed; the
client reports it normally.

The CA records such an endpoint in its `msPKI-Enrollment-Servers` attribute with
the authentication type and the renewal-only flag in the value: a certificate
endpoint looks like `18<uri>1` (authentication type 8, renewal-only 1), where a
username/password endpoint looks like `14<uri>0` (type 4, not renewal-only).

#### Key-based renewal over CES

A renewal-only CES rejects a new-enrollment request. `SubmitRequest` sends a
PKCS#10 request, which such a service answers with "…invalid request or a new
enrollment request submitted to the Certificate Enrollment Web Service while it
is in renewal-only mode", and the CES trace records
`Invalid request.BinarySecurityToken.ValueType: …#PKCS10. It must be …#PKCS7` (or
`…#CHALLENGERESPONSE`). A key-based renewal must therefore be a CMS document,
presented with `BinarySecurityToken ValueType`
`http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#PKCS7`,
and signed with the key of the certificate being renewed.

`EnrollmentClient.Renew(ctx, csr, template, adcs.Renewal{Certificate: old,
PrivateKey: key})` builds exactly that document. `Renewal.CSR()` builds the CSR
from the certificate being replaced — its subject and the requestable
extensions, signed with its key — for a caller that has no CSR yet. Two steps
turn the caller's request into the document.

First `Renew` adds the `szOID_RENEWAL_CERTIFICATE` attribute
(`1.3.6.1.4.1.311.13.1`) to the PKCS#10, carrying the certificate being replaced.
The request's signature covers that attribute, so the PKCS#10 is rebuilt and
re-signed with the same key; a request whose key does not match the old
certificate is rejected locally with `ErrInvalidConfig`. Without the attribute
the service answers "the requested property value is empty".

Then the wrapped document is a PKCS#7 v1.5 `SignedData` — version **1**, not CMS
v3 — whose `encapContentInfo` is `id-data` holding the PKCS#10 and whose
`SignerInfo` signs the content digest directly, with no signed attributes:

| Layer | Contents |
| --- | --- |
| `ContentInfo` | `id-signedData` (1.2.840.113549.1.7.2). |
| `SignedData` | Version 1 (PKCS#7 v1.5); `certificates` carries the old certificate; the signature is made with its private key, so the key itself is never transmitted. |
| `encapContentInfo` | `id-data` (1.2.840.113549.1.7.1), carrying the PKCS#10. |
| `SignerInfo` | Version 1, `IssuerAndSerialNumber` of the old certificate, SHA-256 digest, RSA `1.2.840.113549.1.1.1` or ECDSA with SHA-256 `1.2.840.10045.4.3.2` signature, and no signed attributes. |

The digest is SHA-256 and the signature algorithm is RSA
(`1.2.840.113549.1.1.1`) or ECDSA with SHA-256 (`1.2.840.10045.4.3.2`), chosen
from the certificate's key type; any other key type is rejected with
`ErrInvalidConfig` before a request is sent.

Before anything leaves the process, `Renew` checks the CSR locally, exactly as
`SubmitRequest` does, and rejects a nil certificate, a nil private key, a key that
does not belong to the certificate, a key type that cannot be compared, and a
certificate key algorithm other than RSA or ECDSA (`ErrInvalidConfig` for each).
A renewal is never retried, like any other submission.

**What has been verified.** `Renew` completes a renewal end to end against a
live renewal-only CES: `TestIntegrationCESRenew` renews a live certificate and
gets a different one back. The shape was settled against a renewal document that
Windows `CertEnroll` produced — a PKCS#7 v1.5 `SignedData` over an `id-data`
PKCS#10 signed directly over the content with the old key; the client's earlier
CMS v3 / CMC Full PKI Request envelope was refused with `ASN1 bad tag value`.
Completing a renewal also needs the server-side key-based-renewal configuration
described above (template with the Client Authentication EKU and KBR permitted,
`-KeyBasedRenewal` on CEP, `-RenewalOnly -AllowKeyBasedRenewal` on CES,
`IIS_IUSRS`, S4U2Self constrained delegation, Read+Enroll on the template,
handshake-time client-certificate negotiation, and a template that matches the
old certificate — a mismatch is denied as a template conflict).

`PolicyClient.GetPolicies` needs none of this and remains the simplest use of
certificate authentication: the authentication works end to end for CEP policy
discovery.

The other profile of bit 8, a *message-level* X.509 token in a signed SOAP
message, is a different mechanism and is not implemented.

Both the key-based-renewal setup and this limitation are documented from
Microsoft's [key-based renewal guide](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-enrollment-certificate-key-based-renewal);
the PKCS#7 wall is the same one a third-party CEP/CES client reports in
[cepces#115](https://github.com/openSUSE/cepces/issues/115).

### 13. Behaviour of this client

| Aspect | Behaviour |
| --- | --- |
| Retries | only for 429, 500, 502, 503, 504 and transport failures; never for a certificate submission |
| `Retry-After` | honoured for both the seconds and the HTTP-date form, capped at 24 hours, and always subordinated to the caller's context deadline |
| Backoff | exponential from `InitialBackoff`, capped by `MaxBackoff`, jittered within its lower half |
| Response size | a successful body is capped at 8 MiB; a failing body keeps at most 512 bytes |
| Status codes | every non-2xx response becomes an `HTTPError`; the enrollment pages themselves are served with 200 and are classified instead |
| TLS | minimum TLS 1.2; HTTP/2 disabled |
| CSR | validated locally, including the self-signature, before anything is sent |

### 14. Compatibility notes

- The protocol is **HTML scraping**: it depends on element ids, option field
  order and page structure, not on a versioned API. The markers in this document
  are the contract, and a server-side change is a breaking change for the
  client.
- Localized servers keep the element ids but translate the visible sentences and
  page titles. The id-based markers (title element, request-id paragraphs,
  download links, template selector) are therefore the reliable ones; the
  sentence fallbacks only cover the case where the ids are stripped.
- `ReqID` is passed through as text, so an identifier the server does not know
  surfaces as a failure page rather than as a distinct error code.
- The CA certificate is fetched through `certnew.cer?ReqID=CACert`, which is the
  same endpoint as an issued certificate with a distinguished identifier.

## Part II — Certificate enrollment web services (MS-XCEP and MS-WSTEP)

Microsoft documents two SOAP web services that modern ADCS deployments expose
next to, or instead of, the HTML pages:

- **MS-XCEP** — Certificate Enrollment Policy (CEP). It publishes the templates
  the caller may enroll and the Certificate Enrollment Service (CES) endpoints
  that issue them. It answers a discovery question, so a client calls it first.
- **MS-WSTEP** — Certificate Enrollment Service (CES). It accepts a PKCS#10
  request and returns the certificate, queues the request for approval, or
  refuses it. The exchange is WS-Trust `RequestSecurityToken` with a Microsoft
  profile on top.

The two are independent services with independent endpoints. CEP names the CES
endpoints it knows, which is how a client discovers where to enroll without
being told the shape of the deployment.

### 15. Service endpoints

Every endpoint is a full URL and must be configured as one: the client appends
no path below it and assumes no path inside it.

```text
https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP
https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES
```

The virtual directory names are chosen by the administrator and, by convention,
encode the authentication the service is configured for (`..._Kerberos`,
`..._UsernamePassword`, …). They differ between deployments: one CA can expose
several CES virtual directories for different authentication modes, and its
policy names one URI per directory. Never derive an endpoint from the CA host
name and never append a fixed suffix to a base URL: configure exactly the URL
that CEP, or the operator, names.

Both services are addressed by configuration:

| Client | Constructor | `Config.BaseURL` |
| --- | --- | --- |
| CEP | `adcs.NewPolicyClient` | the `.../service.svc/CEP` endpoint |
| CES | `adcs.NewEnrollmentClient` | the `.../service.svc/CES` endpoint |

### 16. SOAP envelope and actions

Both services take a SOAP 1.2 request:

- `Content-Type: application/soap+xml; charset=utf-8`;
- an `s:Envelope` in the SOAP 1.2 namespace
  `http://www.w3.org/2003/05/soap-envelope`;
- an `s:Header` carrying WS-Addressing 1.0 headers in
  `http://www.w3.org/2005/08/addressing`:
  - `a:Action` with `s:mustUnderstand="1"`, the operation's action URI;
  - `a:MessageID`, a fresh `urn:uuid:…` per request;
  - `a:To` with `s:mustUnderstand="1"`, the endpoint URL.

The actions of the operations:

| Operation | `a:Action` |
| --- | --- |
| `GetPolicies` request | `http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies` |
| `GetPolicies` reply | `http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse` |
| `SubmitRequest` and `CheckRequest` request | `http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep` |
| CES success reply (`RequestSecurityTokenResponseCollection`) | `http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep` |
| CES fault reply | `http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RequestSecurityTokenCertificateEnrollmentWSDetailFault` |

Every MS-WSTEP request, whether it issues a certificate or queries the state of a
request, carries the single action `.../enrollment/RST/wstep`; the request's
`RequestType` element selects the operation, not the action.

#### The envelope must be compact

The CES service parses `AdditionalContext` strictly, and **whitespace text
between its `ContextItem` children makes it reject the request** with HTTP 500
and the fault reason:

```text
The attributes are invalid.
```

That is exactly what a pretty-printed envelope produces, because indentation
lands inside `AdditionalContext` as text content. The package therefore renders
the whole envelope on one line, with no indentation at all. Indentation
elsewhere in the body is tolerated by the service, but nothing in the client
relies on that tolerance: a change that "improves" the envelope by adding layout
will break CES enrollment, and the error it produces names neither XML nor
indentation.

This is a maintenance-critical fact. Do not put an XML pretty-printer in the
request path, and do not round-trip the request body through an XML library that
preserves or introduces whitespace.

### 17. GetPolicies request

The CEP request body is one `GetPolicies` element in the policy namespace
`http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy`:

```xml
<GetPolicies xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"
             xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <client>
    <lastUpdate>2026-01-02T15:04:05Z</lastUpdate>
    <preferredLanguage>en-US</preferredLanguage>
  </client>
  <requestFilter xsi:nil="true"/>
</GetPolicies>
```

The indentation above is for readability. The package sends the element compact,
like everything else it builds; CEP does not require it, but one rendering rule
for every request is simpler than two.

| Element | Meaning |
| --- | --- |
| `client` | The calling client. Always present. |
| `client/lastUpdate` | The policy time the caller already holds. `xsi:nil="true"` — what `GetPolicies` sends — asks for the full collection; an RFC 3339 UTC timestamp asks only for what changed since it. |
| `client/preferredLanguage` | The language of the friendly names. The client sends `en-US`. |
| `requestFilter` | Restricts the answer to some policies or authorities. `xsi:nil="true"` — what the client sends — asks for everything the caller may enroll. |

`PolicyClient.GetPolicies` sends a nil `lastUpdate`;
`PolicyClient.GetPoliciesSince` sends the time it is given, and a zero time
behaves like `GetPolicies`.

### 18. GetPolicies response

The body is one `GetPoliciesResponse` in the policy namespace with three
collections:

| Element | Contents |
| --- | --- |
| `response` | The policy collection: `policyID`, `policyFriendlyName`, `nextUpdateHours`, `policiesNotChanged` and `policies`. |
| `cAs` | The certificate authorities: `cA` elements carrying the CA signing certificate, the enrollment URI list, `enrollPermission` and `cAReferenceID`. |
| `oIDs` | The OID table the rest of the document refers to: `value`, `group`, `oIDReferenceID`, `defaultName`. |

Policies and extensions reference OIDs and CAs **by integer index**, not by
value: `policyOIDReference`, `oIDReference` and `cAReference` are keys into the
`oIDs` and `cAs` collections. A parser has to resolve them, and the package does:
`EnrollmentPolicy.OID`, `PolicyExtension.OID` and
`EnrollmentPolicy.Authorities` carry the resolved values. A reference with no
table entry resolves to the zero value — an empty OID, no authority — rather
than to a guess.

The tables below follow the local element names of the schema; every element of
the answer is in the policy namespace.

#### The policy collection

| Element | Meaning |
| --- | --- |
| `policyID` | Identifies the collection. Two servers publishing the same collection report the same value. |
| `policyFriendlyName` | The administrator's name for the collection; often nil. |
| `nextUpdateHours` | How many hours the service suggests before asking again. Zero when it suggests nothing; `PolicyResponse.NextUpdate` is that interval. |
| `policiesNotChanged` | `true` when the answer is incremental and nothing changed. The body then carries no `policies`, no `cAs` and no `oIDs`. |
| `policies/policy` | One `CertificateEnrollmentPolicy` per template, described next. |

#### The policy element

| Element | Meaning |
| --- | --- |
| `policyOIDReference` | Index of the template's OID in the `oIDs` table. |
| `cAs/cAReference` | Indices of the CAs that issue this policy. |
| `attributes/commonName` | The template's short name — the `template` argument of a CES submit. |
| `attributes/policySchema` | The template schema version the policy describes. |
| `attributes/certificateValidity/validityPeriodSeconds` | The recommended validity period. |
| `attributes/certificateValidity/renewalPeriodSeconds` | The recommended renewal lead time. |
| `attributes/permission/enroll` | Whether the caller may request this template. |
| `attributes/permission/autoEnroll` | Whether the caller may enroll without user interaction. |
| `attributes/privateKeyAttributes/minimalKeyLength` | Smallest accepted key length, in bits. |
| `attributes/privateKeyAttributes/keySpec` | Provider default key spec: 1 key exchange, 2 signature. |
| `attributes/privateKeyAttributes/keyUsageProperty` | The recommended `pKIKeyUsage` value. |
| `attributes/privateKeyAttributes/cryptoProviders/provider` | Accepted cryptographic providers, in order. |
| `attributes/revision/majorRevision`, `minorRevision` | The policy's own version. |
| `attributes/privateKeyFlags`, `subjectNameFlags`, `enrollmentFlags`, `generalFlags` | Template flag bitmasks: the same `msPKI-*` values Part I describes for a web-enrollment template option. |
| `attributes/extensions/extension` | X.509 extensions the policy prescribes: `oIDReference`, `critical`, and a base64 DER `value`. |

Of the `generalFlags` bits the package names three:
`GeneralFlagMachine` (0x40, an end entity representing a machine),
`GeneralFlagCA` (0x80, a CA certificate) and `GeneralFlagCrossCA` (0x800, a
cross-certification).

#### The OID table

The `oIDs` entries are the vocabulary of the document, and `group` says what
kind of OID an entry names:

| `group` | Kind |
| --- | --- |
| 6 | An X.509 extension OID: `2.5.29.15` is key usage, `1.3.6.1.4.1.311.20.2` is the certificate template name extension. |
| 7 | An enhanced key usage (EKU) OID. |
| 9 | An enrollment object: a certificate template's own OID. |

A caller usually needs only the resolved `EnrollmentPolicy.OID` and
`PolicyExtension.OID` values; the group explains why one table holds extension,
EKU and template identifiers side by side.

#### The CA collection

| Element | Meaning |
| --- | --- |
| `certificate` | The CA signing certificate, base64 DER. Parsed into `CertificateAuthority.Certificate`. |
| `cAReferenceID` | The index the policies use for this CA. |
| `enrollPermission` | Whether the caller may submit to this CA. |
| `uris/cAURI` | One enrollment endpoint each: `uri`, `clientAuthentication`, `priority` and `renewalOnly`. |

The URI elements are the discovery payload:

| Field | Meaning |
| --- | --- |
| `uri` | The absolute CES endpoint URL — exactly the value to configure as `Config.BaseURL` for `NewEnrollmentClient`. |
| `priority` | Orders the endpoints: the lower the value, the higher the preference. |
| `renewalOnly` | The endpoint accepts renewal requests only; it is not used for a new enrollment. |
| `clientAuthentication` | A bitmask of the authentication modes the endpoint accepts, below. |

| Bit | Name | Meaning |
| --- | --- | --- |
| 1 | anonymous | The endpoint accepts anonymous requests. |
| 2 | transport Kerberos | The endpoint authenticates the transport with Kerberos. An IIS endpoint in this mode also accepts NTLM, which is what `AuthAuto` and `AuthNTLM` negotiate. |
| 4 | username/password | The endpoint expects a WS-Security username and password token in the message. |
| 8 | client certificate | The endpoint authenticates the caller with an X.509 client certificate, presented in the TLS handshake (or, in the other profile, as a WS-Security signature in the message). A certificate instance is key-based-renewal only. |

A deployment normally lists several `cAURI` elements — one per configured
virtual directory and authentication mode — and the caller picks one it can
satisfy; the package reports the mask as a `ClientAuthentication` value whose
`String` method names the bits that are set. `clientAuthentication` is a
bitmask, so a single URI can accept more than one mode.

How the client satisfies each bit:

- **mode 1 (anonymous)** is what a `_UsernamePassword` endpoint uses at the
  transport, with the credentials in the message instead.
- **mode 2 (transport Kerberos)** has two client stories, because an IIS
  endpoint in this mode accepts both: real Kerberos (`Config.Auth =
  AuthKerberos`, a SPNEGO `Negotiate` service ticket) and the NTLM handshake
  (`AuthAuto`/`AuthNTLM`). Use Kerberos where the deployment is configured for
  it — the NTLM fallback is what an IIS endpoint allows when NTLM is still
  enabled — and note that real Kerberos fails against a site whose Extended
  Protection requires a channel binding (see
  [Kerberos authentication](#kerberos-authentication)).
- **mode 4 (message Username and Password)** is `Config.Auth =
  AuthUsernamePassword`: a WS-Security username token in the SOAP header, with
  the transport left anonymous.
- **mode 8 (client certificate)** is `Config.ClientCertificate` (or
  `Config.TLSConfig` with `Certificates`): the certificate travels in the TLS
  handshake, so nothing about the SOAP message changes. It is verified working
  end to end: CEP policy discovery, CES certificate-authentication enrollment,
  and key-based renewal (`EnrollmentClient.Renew`). See
  [Certificate authentication](#certificate-authentication) and
  [Key-based renewal over CES](#key-based-renewal-over-ces).

Digest authentication has no bit of its own: it is an IIS option on an endpoint
whose `clientAuthentication` already lets the caller reach it, and the client
selects it with `AuthDigest` rather than by choosing a URI.

A *message-level* X.509 token (a signed SOAP message rather than a TLS client
certificate) is a different mechanism and is not implemented.

### The WS-Security username token

An endpoint installed with the username authentication type uses the
`TransportWithMessageClientAuthUserName` binding: `security mode=
"TransportWithMessageCredential"`, `transport clientCredentialType="None"`,
`message clientCredentialType="UserName"`. IIS is configured for **anonymous**
authentication and the WCF service requires a token in the SOAP header, so a
request without one is answered with a SOAP fault whose reason is `An error
occurred when verifying security for the message.` rather than with HTTP 401.

The token the service accepts is the plaintext form:

```xml
<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
               xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
               s:mustUnderstand="1">
  <wsse:UsernameToken>
    <wsse:Username>EXAMPLE\svc-adcs</wsse:Username>
    <wsse:Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">changeme</wsse:Password>
  </wsse:UsernameToken>
</wsse:Security>
```

The username may be a plain name or `DOMAIN\user`. A **digested** password
(`#PasswordDigest`, with a nonce and a created time) is rejected — verified
against a live CA — so the plaintext form is the only one this client emits. The
token is unprotected beyond TLS, which is why the URL must be `https`; nothing
else in the message is signed or encrypted by this mode.

The token is placed in the SOAP header, after the WS-Addressing headers and
before `<s:Body>`. It is emitted for every request of a client created with
`AuthUsernamePassword`, so a caller that also needs transport authentication
should use one of the other modes instead: the two do not combine.

#### Incremental answers

An answer to a `lastUpdate` at or after the server's policy time carries
`policiesNotChanged=true` and no `cAs` and no `oIDs`, so there is nothing to
resolve. `GetPoliciesSince` exposes this and `PolicyResponse.NotChanged` reports
it; the policy and authority collections are then empty, and a caller that
cached the earlier full answer should keep using it. The client does not cache
anything itself: `GetPoliciesSince` exists so the caller can.

### 19. RequestSecurityToken: issuing a certificate

The CES request body is one `wst:RequestSecurityToken` element in the WS-Trust
namespace `http://docs.oasis-open.org/ws-sx/ws-trust/200512`:

```xml
<wst:RequestSecurityToken
    xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512"
    xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
    xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization">
  <wst:TokenType>…/oasis-200401-wss-x509-token-profile-1.0#X509v3</wst:TokenType>
  <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>
  <wsse:BinarySecurityToken
      ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10"
      EncodingType="…/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">
    BASE64-DER-CSR
  </wsse:BinarySecurityToken>
  <ac:AdditionalContext>
    <ac:ContextItem Name="CertificateTemplate">
      <ac:Value>WebServer</ac:Value>
    </ac:ContextItem>
  </ac:AdditionalContext>
</wst:RequestSecurityToken>
```

| Element | Meaning |
| --- | --- |
| `wst:TokenType` | Asks for an X.509 version 3 certificate: `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3`. |
| `wst:RequestType` | `http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue`. |
| `wsse:BinarySecurityToken` | The PKCS#10 request, base64 DER, with `ValueType` `http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10` and `EncodingType` `…/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary`. |
| `ac:AdditionalContext` | The request attributes. The template is one `ContextItem`. |
| `ac:ContextItem[@Name="CertificateTemplate"]` | `ac:Value` holds the template short name. The namespace `ac` is `http://schemas.xmlsoap.org/ws/2006/12/authorization`. |

The request carries the request as **DER wrapped in base64**, not PEM. The
package normalises any accepted CSR input — PEM with either label, raw DER, bare
base64 — to DER and validates its self-signature before anything is sent, the
same validation web enrollment performs, so a malformed request is `ErrInvalidCSR`
with no round trip.

A key-based renewal uses the same `RequestSecurityToken` element but a different
token: `BinarySecurityToken ValueType` is `…/#PKCS7` and its content is a PKCS#7
v1.5 SignedData carrying the PKCS#10 and the renewal-certificate attribute, not a
bare PKCS#10. See
[Key-based renewal over CES](#key-based-renewal-over-ces).

#### The template attribute

The template can be named in two places, and the CA checks both:

| Source | Shape |
| --- | --- |
| The request attribute | `AdditionalContext/ContextItem[@Name="CertificateTemplate"]/Value`, as above. |
| The PKCS#10 body | The certificate template name extension `1.3.6.1.4.1.311.20.2`, a BMPString, as specified in [MS-WCCE §2.2.2.7.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/3aec3e50-511a-42f9-a5d5-240af503e470). |

The two must agree:

| Which is present | Result |
| --- | --- |
| Only the attribute | Issued or queued, as the template and policy decide. |
| Only the extension | Issued or queued likewise. |
| Both, same value | Issued or queued: the CA accepts the pair. |
| Both, different values | **HTTP 500**, fault reason `The attributes are invalid.` |
| Neither | **Denied**, fault reason `Denied by Policy Module  0x80094800, The request does not contain a certificate template extension or the CertificateTemplate request attribute.` |

(`Denied by Policy Module` is followed by two spaces before the HRESULT in the
CA's text, reproduced above as the server sends it.)

Sending the attribute, as `EnrollmentClient.SubmitRequest` does, covers the
common case; the extension is what a CSR produced by some Windows tooling
already carries. The client sends only the attribute, so a CSR that carries the
same template extension keeps working, and a CSR that carries a different one is
rejected by the CA rather than silently overridden.

### 20. QueryTokenStatus: checking a request

A status query is the same endpoint and the same action with a different
`wst:RequestType`, and it carries the request identifier:

```xml
<wst:RequestSecurityToken
    xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512"
    xmlns:wstep="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">
  <wst:TokenType>…/oasis-200401-wss-x509-token-profile-1.0#X509v3</wst:TokenType>
  <wst:RequestType>http://schemas.microsoft.com/windows/pki/2009/01/enrollment/QueryTokenStatus</wst:RequestType>
  <wstep:RequestID>42</wstep:RequestID>
</wst:RequestSecurityToken>
```

The identifier element is `wstep:RequestID` in the **enrollment** namespace
`http://schemas.microsoft.com/windows/pki/2009/01/enrollment`, not the WS-Trust
`RequestID`. A request that names it in the WS-Trust namespace is answered with
a fault about an empty property value; the two spellings are not interchangeable.

### 21. Tokens and certificates in the response

A CES answer is one `RequestSecurityTokenResponseCollection` in the WS-Trust
namespace, holding one `RequestSecurityTokenResponse` for the request. The
package requires that collection and reports anything else as
`ErrUnexpectedResponse`.

| Element | Meaning |
| --- | --- |
| `DispositionMessage` | The free-form disposition text, in the enrollment namespace with an `xml:lang` attribute. |
| `RequestID` | The CA's request identifier, in the enrollment namespace. |
| `BinarySecurityToken` | A base64 PKCS#7 (CMS) document: the chain for an issued request, and something else for a pending one (below). |
| `RequestedSecurityToken/BinarySecurityToken` | The issued leaf certificate as DER, base64. |
| `RequestedSecurityToken/SecurityTokenReference/Reference[@URI]` | For a pending request: a reference to the CES endpoint, not a certificate. |

The two token types are distinct by `ValueType`:

| Token | `ValueType` | `EncodingType` |
| --- | --- | --- |
| PKCS#7 document | `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#PKCS7` | `…/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary` |
| X.509 certificate | `http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3` | `…/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary` |

The package converts both to PEM: `EnrollmentResponse.Chain` is the PKCS#7
document in a `PKCS7` block, and `EnrollmentResponse.Certificate` is the leaf in
a `CERTIFICATE` block.

#### Issued

An issued answer carries both tokens: the PKCS#7 document with the leaf and its
chain, and the leaf on its own in `RequestedSecurityToken`. The leaf is what a
host installs; the PKCS#7 document is the chain it verifies against. A package
that reports `StatusIssued` but returns no certificate is outside the protocol,
so the client treats that as `ErrUnexpectedResponse` rather than as a success
with an empty field.

#### Pending

A pending answer carries the PKCS#7 `BinarySecurityToken` too, but for a pending
request it holds a **CMC status document, not a chain**, and
`RequestedSecurityToken` points at the CES URL instead of carrying a
certificate. The client therefore populates `EnrollmentResponse.Chain` even when
the request is pending.

That is a genuine trap, and it is in the protocol rather than in the client:
`Chain` is only a chain when `Status` says the request was issued. Read
`EnrollmentResponse.Status` before using `Chain`, and read `RequestID` before
polling. `EnrollmentResponse.Certificate` is nil for a pending request, which is
the reliable signal that nothing was issued.

### 22. Dispositions

The disposition is not an enumerated code: `DispositionMessage` is free-form
text ("the literal string disposition message returned from the server"), and
the client classifies it by its **leading word**, case-insensitively:

| `DispositionMessage` starts with | `Status` | Meaning |
| --- | --- | --- |
| `Issued Out Of Band` | `StatusOutOfBand` | issued through another channel; nothing to download here |
| `Issued` | `StatusIssued` | the certificate is in the response |
| `Taken Under Submission` | `StatusPending` | queued for approval |
| `Under Submission` | `StatusPending` | queued for approval |
| `Submitted` | `StatusPending` | queued for approval |
| `Pending` | `StatusPending` | queued for approval |
| `Denied` | `StatusDenied` | refused |
| `Error` | `StatusError` | the server failed while processing |
| `Failed` | `StatusError` | the server failed while processing |
| anything else | `StatusUnknown` | no known marker; the caller decides |

Three details matter:

- `Taken Under Submission` is what an approval-required CA reports for a queued
  request, and it contains no "pending" word. A prefix check on the leading word
  has to know the phrase, which is why it is listed explicitly.
- The out-of-band phrase is tested before `Issued`, because `Issued Out Of Band`
  starts with `Issued`; checking in the other order silently turns an
  out-of-band issuance into an ordinary one.
- `Issued` may carry a warning suffix: text after the word, appended by the CA.
  The leading word still decides, and the full text stays in
  `EnrollmentResponse.DispositionMessage`.

### 23. Faults

A refused CES request is a SOAP fault carried by a non-2xx response, usually
HTTP 500:

```xml
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Header>
    <a:Action>…/enrollment/RequestSecurityTokenCertificateEnrollmentWSDetailFault</a:Action>
  </s:Header>
  <s:Body>
    <s:Fault>
      <s:Code><s:Value>s:Receiver</s:Value></s:Code>
      <s:Reason>
        <s:Text xml:lang="en-US">Denied by Policy Module  0x80094800, …</s:Text>
      </s:Reason>
      <s:Detail>
        <CertificateEnrollmentWSDetail
            xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">
          <BinaryResponse xsi:nil="true"/>
          <ErrorCode>-2146875392</ErrorCode>
          <InvalidRequest>true</InvalidRequest>
          <RequestID>9</RequestID>
        </CertificateEnrollmentWSDetail>
      </s:Detail>
    </s:Fault>
  </s:Body>
</s:Envelope>
```

| Element | Meaning |
| --- | --- |
| `s:Code/s:Value` | The SOAP fault code, for example `s:Receiver`. |
| `s:Reason/s:Text` | The human-readable explanation, `xml:lang`-tagged. This is the CA's own text and the only stable signal in the answer. |
| `s:Detail/CertificateEnrollmentWSDetail/ErrorCode` | The HRESULT of the failure, as a signed integer. |
| `s:Detail/…/InvalidRequest` | Whether the CA considers the request itself invalid. |
| `s:Detail/…/RequestID` | The request identifier, when the CA assigned one. |

Because the body decides and the status code does not, a client must parse the
body of a failing response before treating the status as a transport error: the
fault is the service's explanation, and discarding it discards the only useful
diagnostic.

Mapping onto the package's error taxonomy:

- A fault is never retried: a refused certificate request stays refused.
- The fault maps onto the existing sentinels: it unwraps to
  `ErrUnexpectedResponse`.
- For CES, `SubmitRequest` and `CheckRequest` turn a fault into a
  `*adcs.DispositionError`:
  - a reason that begins with `Denied` — as the policy module's
    `Denied by Policy Module 0x80094800, …` does — maps to `StatusDenied` and
    thus to `ErrRequestDenied` through `DispositionError.Unwrap`;
  - any other reason maps to `StatusError`;
  - `DispositionError.Message` is the reason text, and
    `DispositionError.RequestID` is the detail block's `RequestID` when it
    carries one. The HRESULT and `InvalidRequest` are in the body but are not
    fields of the public result; the reason text names the failure.
- CEP does not translate faults into a disposition: a policy query has no
  disposition. Its faults are reported as the fault error, whose message
  carries the reason and which still matches `ErrUnexpectedResponse`.

### 24. Behaviour of this client

Both web-service clients are built on the same transport, retry policy,
credentials and body limits as the web-enrollment client.

| Aspect | Behaviour |
| --- | --- |
| Endpoint | `Config.BaseURL` is the full service endpoint; no path is appended. |
| Authentication | `AuthAuto`, `AuthBasic` or `AuthNTLM`, exactly as for web enrollment. Credentials are optional: an anonymous configuration is accepted and usually fails with `ErrUnauthorized` on the first call, because the services are normally configured to require authentication. |
| Transport | one `*http.Client` per client (NTLM is connection-bound), HTTP/2 disabled, TLS 1.2 the floor. |
| Retries | reads only: `GetPolicies`, `GetPoliciesSince` and `CheckRequest`. `SubmitRequest` and `Renew` are never retried — a retry could enroll or renew twice. |
| Faults | never retried. |
| Non-2xx, non-fault | an `*HTTPError`, retried according to the policy for `429`, `500`, `502`, `503` and `504`. |
| `Retry-After` | honoured in both forms, capped at 24 hours. |
| Response size | a successful body is capped at 8 MiB; a failing body keeps at most 512 bytes in an `HTTPError`. |
| CSR | validated locally, including the self-signature, before anything is sent; the validation is shared with web enrollment. |
| XML parsing | matched by local element name inside the namespace the protocol fixes; an answer that is not the expected element is `ErrUnexpectedResponse`, never a partially filled result. |

### 25. Compatibility notes

- The two protocols are **versioned, documented interfaces**, unlike the HTML
  pages of Part I: the element names and namespaces above are specified by
  Microsoft and a server-side change that breaks them is a specification breach,
  not routine maintenance.
- The *deployment* is still not discoverable from a host name: CES virtual
  directories are named by the administrator, and the only reliable source of a
  CES URL is the CEP answer (or the operator). Treat a hard-coded endpoint as a
  configuration item, and prefer the CEP answer.
- CEP may be absent on a CA where the feature was not installed: a policy
  endpoint that answers `404` is an uninstalled feature, not a wrong credential.
- The disposition text is free-form in the specification, so the leading-word
  classification is the Windows-implementation contract rather than a schema. A
  new disposition word surfaces as `StatusUnknown` and has to be added here.
- The template name is checked in both places it can appear, and a mismatch is
  an HTTP 500 rather than a useful message. Send the attribute, or the
  extension, but not two different values.
