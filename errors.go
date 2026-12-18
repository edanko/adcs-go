package adcs

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Error values reported by the client. Every error it returns can be traced
// back to one of them with [errors.Is], either directly or through
// [HTTPError.Unwrap] and [DispositionError.Unwrap].
var (
	// ErrInvalidConfig reports a [Config] that the client cannot work with,
	// for example a missing base URL or credentials that an explicit
	// authentication mode requires.
	ErrInvalidConfig = errors.New("adcs: invalid configuration")
	// ErrInvalidCSR reports input that is not a usable PEM- or DER-encoded
	// PKCS#10 certificate signing request with a valid self-signature.
	ErrInvalidCSR = errors.New("adcs: invalid certificate signing request")
	// ErrUnauthorized reports that the server rejected the client
	// credentials, whether it answered with an HTTP 401/403 or with a page
	// saying so.
	ErrUnauthorized = errors.New("adcs: unauthorized")
	// ErrRequestDenied reports that the certificate authority refused the
	// request, over the web-enrollment pages, the enrollment web service or a
	// SCEP CertRep. The disposition message explains why.
	ErrRequestDenied = errors.New("adcs: certificate request denied")
	// ErrNotFound reports that the server has no such resource, for example a
	// request id the certificate authority does not know.
	ErrNotFound = errors.New("adcs: request not found")
	// ErrUnexpectedResponse reports a response the client could not make sense
	// of: an unexpected status code, a body that is too large, a server-side
	// failure page, or a SOAP answer that is neither the expected element nor a
	// fault.
	ErrUnexpectedResponse = errors.New("adcs: unexpected server response")
	// ErrNoEndpoint reports that a policy has no enrollment endpoint a client
	// can use: no authority grants it enrollment permission, no endpoint accepts
	// the request the caller is making, or none accepts an authentication the
	// client can present. [EnrollmentPolicy.SelectEndpoint] returns it.
	ErrNoEndpoint = errors.New("adcs: no usable enrollment endpoint")
)

// HTTPError is returned for every response the enrollment server answers with a
// status code outside the 2xx range.
//
// The ADCS pages themselves are served with 200 and are classified instead, so
// an HTTPError only ever describes a transport-level refusal: a reverse proxy
// demanding authentication, a wrong virtual directory, a gateway error.
type HTTPError struct {
	// StatusCode is the HTTP status code of the response.
	StatusCode int
	// Status is the HTTP status of the response, for example
	// "401 Unauthorized".
	Status string
	// Body is the start of the response body, trimmed and truncated to 512
	// bytes.
	Body string
	// retryAfter is the delay requested by the Retry-After header, or zero
	// when the header is absent or unusable.
	retryAfter time.Duration
}

// Error returns the status and the start of the response body.
func (e *HTTPError) Error() string {
	status := cmp.Or(strings.TrimSpace(e.Status), strconv.Itoa(e.StatusCode))
	if e.Body == "" {
		return "adcs: unexpected http response: " + status
	}

	return "adcs: unexpected http response: " + status + ": " + e.Body
}

// Unwrap maps the status code onto the error values a caller matches with
// [errors.Is]: [ErrUnauthorized] for 401 and 403, [ErrNotFound] for 404 and
// [ErrUnexpectedResponse] otherwise.
func (e *HTTPError) Unwrap() error {
	switch e.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrUnauthorized
	case http.StatusNotFound:
		return ErrNotFound
	default:
		return ErrUnexpectedResponse
	}
}

// DispositionError reports a request the certificate authority answered without
// issuing a certificate: it was denied, the client was not authorized, or the
// server failed while processing it.
//
// It is reported for the web-enrollment pages, for a SOAP fault of the
// enrollment web service and for a SCEP CertRep whose pkiStatus is failure, so a
// caller branches on [ErrRequestDenied] or a *DispositionError identically
// whichever protocol refused the request.
//
// It carries everything the server reported, so a caller that logs the error
// does not need the [Response] that would otherwise describe the same page.
type DispositionError struct {
	// Status is the status classified from the response page or the disposition
	// message. A SCEP refusal is [StatusDenied].
	Status Status
	// RequestID is the request identifier the server reported, or zero when
	// the page carried none.
	RequestID int
	// TransactionID is the SCEP transaction identifier the CertRep carried when
	// the refusal came from a SCEP/NDES endpoint. It is empty for the other
	// protocols, whose identifier is the numeric RequestID.
	TransactionID string
	// Message is the disposition message the server attached to its decision,
	// which for a denial is normally the reason. For a SCEP refusal it is the
	// failInfo and its failInfoText explanation.
	Message string
	// Details holds the labelled diagnostic block of a server error page, one
	// "Label: value" line per entry.
	Details string
}

// Error describes the failed disposition and includes the server's explanation
// when it gave one.
func (e *DispositionError) Error() string {
	var b strings.Builder

	b.WriteString("adcs: ")

	switch e.Status {
	case StatusDenied:
		b.WriteString("certificate request denied")
	case StatusUnauthorized:
		b.WriteString("unauthorized")
	case StatusError:
		b.WriteString("server failed to process the request")
	case StatusIncomplete:
		b.WriteString("certificate request incomplete")
	default:
		b.WriteString("certificate request failed (")
		b.WriteString(e.Status.String())
		b.WriteString(")")
	}

	if e.RequestID > 0 {
		b.WriteString(" (request ")
		b.WriteString(strconv.Itoa(e.RequestID))
		b.WriteString(")")
	}

	if e.TransactionID != "" {
		b.WriteString(" (SCEP transaction ")
		b.WriteString(e.TransactionID)
		b.WriteString(")")
	}

	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(e.Message)
	}

	if e.Details != "" {
		b.WriteString("; details: ")
		b.WriteString(e.Details)
	}

	return b.String()
}

// Unwrap maps the failed disposition onto the error value a caller matches with
// [errors.Is]: [ErrRequestDenied], [ErrUnauthorized], or [ErrUnexpectedResponse]
// for anything else.
func (e *DispositionError) Unwrap() error {
	switch e.Status {
	case StatusDenied:
		return ErrRequestDenied
	case StatusUnauthorized:
		return ErrUnauthorized
	default:
		return ErrUnexpectedResponse
	}
}

// summarizeErrorBody turns the first bytes of a failing response body into
// something worth putting in an error.
//
// IIS answers a rejected request with a full HTML page, whose useful content is
// the document title ("401 - Unauthorized: Access is denied due to invalid
// credentials.") and whose bulk is stylesheet. Reporting the title keeps the
// error readable; any other body is reported as trimmed text up to
// maxErrorBodyBytes.
func summarizeErrorBody(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}

	lower := bytes.ToLower(trimmed)
	if bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<!doctype")) {
		if title := htmlTitle(trimmed); title != "" {
			return title
		}
	}

	return strings.TrimSpace(string(trimmed))
}

// htmlTitle returns the text of the first title element of an HTML document, or
// an empty string when there is none.
func htmlTitle(document []byte) string {
	const (
		openTag  = "<title>"
		closeTag = "</title>"
	)

	lower := bytes.ToLower(document)
	start := bytes.Index(lower, []byte(openTag))
	if start < 0 {
		return ""
	}

	start += len(openTag)

	end := bytes.Index(lower[start:], []byte(closeTag))
	if end < 0 {
		return ""
	}

	return strings.Join(strings.Fields(html.UnescapeString(string(document[start:start+end]))), " ")
}

// ParseCRL parses a certificate revocation list given either as PEM with an
// "X509 CRL" block or as the raw DER encoding of a CRL.
//
// It is a convenience for callers of [Client.GetCRL] and [Client.GetDeltaCRL],
// which return PEM, and for CRLs obtained elsewhere.
func ParseCRL(pemOrDER []byte) (*x509.RevocationList, error) {
	der := pemOrDER

	if block, _ := pem.Decode(pemOrDER); block != nil {
		der = block.Bytes
	}

	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("adcs: parse certificate revocation list: %w", err)
	}

	return crl, nil
}
