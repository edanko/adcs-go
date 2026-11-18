# Web-enrollment protocol

This document describes the HTTP interface the `adcs` package speaks: the
Microsoft Active Directory Certificate Services (ADCS) *web enrollment* pages,
served by Internet Information Services (IIS) from the `certsrv` virtual
directory.

The client targets the wire format only. It does not use COM, RPC or the
Certificate Enrollment API; it submits a PKCS#10 request as a form field and
reads the HTML page that comes back.

Every host name, template name and identifier in this document is a
placeholder. The protocol is derived from the server-side ASP sources that ship
with web enrollment, which are not redistributed with this module.

## 1. Base URL

Web enrollment is served from a virtual directory, conventionally `/certsrv/`:

```text
https://ca.example.com/certsrv/
```

The client normalizes the configured URL by removing the trailing slash and
then appends endpoint paths as absolute paths, never by resolving relative
references. A `Config.BaseURL` that carries a query string or a fragment is
rejected, because every endpoint of this protocol adds its own query.

## 2. Endpoints

| Purpose | Method | Path | Query |
| --- | --- | --- | --- |
| Submit a request, or check a pending one | `POST` | `/certfnsh.asp` | — |
| Fetch an issued certificate, or the CA certificate | `GET` | `/certnew.cer` | `ReqID=<id\|CACert>&Enc=b64` |
| Fetch the certificate chain | `GET` | `/certnew.p7b` | `ReqID=<id>&Enc=b64` |
| Fetch a certificate revocation list | `GET` | `/certcrl.crl` | `Enc=b64[&Type=delta]` |
| List the certificate templates | `GET` | `/certrqxt.asp` | — |

`POST` bodies are `application/x-www-form-urlencoded`.

## 3. Encoding of responses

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

## 4. Submitting a request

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

## 5. Checking a pending request

`POST {base}/certfnsh.asp` with `Mode=chkpnd`:

| Field | Value |
| --- | --- |
| `Mode` | `chkpnd` |
| `ReqID` | the request identifier |
| `SaveCert` | `yes` |

This is a read of server state and is safe to repeat; the client retries it
according to `Config.Retry`.

## 6. Dispositions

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

## 7. Classifying a response page

The pages are Classic ASP templates whose visible text is emitted for every
locale through `LocID` / `locPageTitle` markers. The element ids are stable;
the visible sentences change with the language of the server.

### 7.1 Page title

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

### 7.2 Sentence fallbacks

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

### 7.3 Anything else

A page that matches none of the markers is `StatusUnknown`. The client reports it
and does not invent a status: the caller decides whether an unrecognized page
means a reversed proxy, a different product on the port, or a changed server
version.

## 8. Request identifier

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

## 9. Disposition message

A denial page quotes the message the server attached to the decision:

```html
<P ID=locInfoReqIDandReason>
Your Request Id is 4713. The disposition message is "The request was denied…".
</P>
```

The client extracts the quoted text and HTML-unescapes it. It is the only
explanation the server gives, and it is what a `DispositionError` carries in its
`Message` field.

## 10. Error details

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

## 11. Template option values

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

## 12. Authentication

Web enrollment relies on IIS authentication. Two schemes are common:

- **Basic**: credentials are sent on every request. IIS requires TLS for this,
  because the credentials are only base64-encoded.
- **NTLM / Negotiate**: an HTTP-level challenge-response exchange that runs over
  several requests on one connection.

Three consequences follow for any client:

1. **One transport for the whole lifetime.** NTLM authentication is bound to the
   connection, so a client that creates an `http.Client` per request defeats it.
2. **The exchange is per request but the connection is shared.** A retry starts a
   new exchange.
3. **HTTP/2 must be disabled.** IIS web-enrollment deployments commonly break on
   h2, so the client pins HTTP/1.1 (`ForceAttemptHTTP2: false` plus an empty,
   non-nil `TLSNextProto` map).

Windows-integrated authentication commonly accepts a `DOMAIN\user` user name; a
user principal name works too.

## 13. Behaviour of this client

| Aspect | Behaviour |
| --- | --- |
| Retries | only for 429, 500, 502, 503, 504 and transport failures; never for a certificate submission |
| `Retry-After` | honoured for both the seconds and the HTTP-date form, capped at 24 hours, and always subordinated to the caller's context deadline |
| Backoff | exponential from `InitialBackoff`, capped by `MaxBackoff`, jittered within its lower half |
| Response size | a successful body is capped at 8 MiB; a failing body keeps at most 512 bytes |
| Status codes | every non-2xx response becomes an `HTTPError`; the enrollment pages themselves are served with 200 and are classified instead |
| TLS | minimum TLS 1.2; HTTP/2 disabled |
| CSR | validated locally, including the self-signature, before anything is sent |

## 14. Compatibility notes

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
