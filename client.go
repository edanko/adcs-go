package adcs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Paths of the web-enrollment virtual directory, appended to
// [Config.BaseURL] as absolute paths.
const (
	pathSubmit       = "/certfnsh.asp"
	pathCertificate  = "/certnew.cer"
	pathChain        = "/certnew.p7b"
	pathCRL          = "/certcrl.crl"
	pathTemplatePage = "/certrqxt.asp"
)

// Protocol constants of the web-enrollment form and query string.
const (
	// modeNewRequest asks the server to submit a certificate request.
	modeNewRequest = "newreq"
	// modeCheckPending asks the server for the state of a queued request.
	modeCheckPending = "chkpnd"
	// certificateAuthorityCertificate is the ReqID value that selects the CA
	// certificate instead of a request.
	certificateAuthorityCertificate = "CACert"
	// encodingBase64 requests CR_OUT_BASE64HEADER, which is PEM with a header.
	encodingBase64 = "b64"
	// crlTypeDelta selects the delta CRL instead of the base CRL.
	crlTypeDelta = "delta"
	// certAttribTemplatePrefix prefixes the template name in CertAttrib. The
	// name itself is not escaped here: the form encoding does that once.
	certAttribTemplatePrefix = "CertificateTemplate:"
	// paramReqID names a request in a form body or a query string.
	paramReqID = "ReqID"
	// paramEnc selects the encoding of a response body.
	paramEnc = "Enc"
)

// PEM block types of the artefacts the GET operations return.
const (
	pemTypeCertificate = "CERTIFICATE"
	pemTypePKCS7       = "PKCS7"
	pemTypeCRL         = "X509 CRL"
)

// Size limits of a response body.
const (
	// maxResponseBytes caps how much of a successful response body is read.
	maxResponseBytes = 8 << 20
	// maxErrorBodyBytes is how much of a failing response body is kept in an
	// [HTTPError].
	maxErrorBodyBytes = 512
)

// Client is an ADCS web-enrollment client. It is safe for concurrent use by
// multiple goroutines.
//
// Create one with [New] and reuse it: the underlying HTTP client and transport
// are shared for the whole lifetime because NTLM authentication is bound to the
// connection.
type Client struct {
	// baseURL is the normalized enrollment URL, without a trailing slash.
	baseURL string
	// username and password authenticate every request.
	username string
	password string
	// auth is the selected authentication mode.
	auth AuthMode
	// userAgent is the User-Agent header of every request.
	userAgent string
	// http performs the requests.
	http *http.Client
	// retry is the normalized retry policy.
	retry retryPolicy
}

// requestBuilder builds a fresh request for one attempt. A retried request has
// to be rebuilt because its body has already been consumed.
type requestBuilder func(ctx context.Context) (*http.Request, error)

// SubmitRequest submits a PKCS#10 certificate signing request for the named
// template and reports what the certificate authority decided.
//
// The request may be PEM (either "CERTIFICATE REQUEST" or "NEW CERTIFICATE
// REQUEST") or raw DER. It is validated locally first, including its
// self-signature, so an unusable request fails with [ErrInvalidCSR] before
// anything is sent.
//
// It is never retried: submitting a request is not idempotent, and a second
// submission after an ambiguous failure would enroll twice.
//
// The result depends on the disposition:
//   - [StatusIssued]: the certificate has already been downloaded and is in
//     Response.Certificate.
//   - [StatusPending] and [StatusOutOfBand]: the response describes the request
//     and the error is nil.
//   - [StatusDenied], [StatusUnauthorized], [StatusError]: the error is a
//     [DispositionError] and the response is nil.
//   - [StatusUnknown]: the page matched no known marker; the response is
//     returned for the caller to inspect and the error is nil.
func (c *Client) SubmitRequest(ctx context.Context, csr []byte, template string) (*Response, error) {
	csrPEM, err := normalizeCSR(csr)
	if err != nil {
		return nil, err
	}

	form := url.Values{
		"Mode":             {modeNewRequest},
		"TargetStoreFlags": {"0"},
		"SaveCert":         {"yes"},
		"CertRequest":      {string(csrPEM)},
		"CertAttrib":       {certAttribTemplatePrefix + template},
		"FriendlyType": {
			"Saved-Request Certificate (" + time.Now().Format(time.RFC1123) + ")",
		},
		"ThumbPrint": {""},
	}

	target := c.endpoint(pathSubmit, nil)

	body, err := c.post(ctx, "submit request", target, form, false)
	if err != nil {
		return nil, err
	}

	return c.finish(ctx, parseResponse(body, target))
}

// CheckPendingRequest asks the certificate authority for the current state of a
// request it queued for approval.
//
// The call is a read and is retried according to [Config.Retry]. The result
// follows the same disposition rules as [Client.SubmitRequest], and an issued
// certificate is downloaded for the caller.
func (c *Client) CheckPendingRequest(ctx context.Context, requestID int) (*Response, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("adcs: request id %d is not positive", requestID)
	}

	form := url.Values{
		"Mode":     {modeCheckPending},
		paramReqID: {strconv.Itoa(requestID)},
		"SaveCert": {"yes"},
	}

	target := c.endpoint(pathSubmit, nil)

	body, err := c.post(ctx, "check pending request", target, form, true)
	if err != nil {
		return nil, err
	}

	response := parseResponse(body, target)
	if response.RequestID == 0 {
		// The pending page always repeats the request id, but a rewritten page
		// might not; the caller already knows it.
		response.RequestID = requestID
	}

	return c.finish(ctx, response)
}

// GetCertificate returns the certificate issued for a request, in PEM encoding.
func (c *Client) GetCertificate(ctx context.Context, requestID int) ([]byte, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("adcs: request id %d is not positive", requestID)
	}

	query := url.Values{
		paramReqID: {strconv.Itoa(requestID)},
		paramEnc:   {encodingBase64},
	}

	return c.getPEM(ctx, "get certificate", pathCertificate, query, pemTypeCertificate)
}

// GetCACertificate returns the CA certificate in PEM encoding.
func (c *Client) GetCACertificate(ctx context.Context) ([]byte, error) {
	query := url.Values{
		paramReqID: {certificateAuthorityCertificate},
		paramEnc:   {encodingBase64},
	}

	return c.getPEM(ctx, "get ca certificate", pathCertificate, query, pemTypeCertificate)
}

// GetCertificateChain returns the certificate chain of a request as PEM-encoded
// PKCS#7, which is what the certificate authority serves for an issued
// certificate.
func (c *Client) GetCertificateChain(ctx context.Context, requestID int) ([]byte, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("adcs: request id %d is not positive", requestID)
	}

	query := url.Values{
		paramReqID: {strconv.Itoa(requestID)},
		paramEnc:   {encodingBase64},
	}

	return c.getPEM(ctx, "get certificate chain", pathChain, query, pemTypePKCS7)
}

// GetCRL returns the base certificate revocation list of the CA, in PEM
// encoding. Use [ParseCRL] to inspect it.
func (c *Client) GetCRL(ctx context.Context) ([]byte, error) {
	query := url.Values{paramEnc: {encodingBase64}}

	return c.getPEM(ctx, "get crl", pathCRL, query, pemTypeCRL)
}

// GetDeltaCRL returns the delta certificate revocation list of the CA, in PEM
// encoding. Use [ParseCRL] to inspect it.
func (c *Client) GetDeltaCRL(ctx context.Context) ([]byte, error) {
	query := url.Values{
		paramEnc: {encodingBase64},
		"Type":   {crlTypeDelta},
	}

	return c.getPEM(ctx, "get delta crl", pathCRL, query, pemTypeCRL)
}

// ListTemplates returns the certificate templates the enrollment server offers.
//
// A stand-alone certificate authority renders no template selector at all, and
// the call then fails wrapping [ErrUnexpectedResponse] rather than reporting an
// empty list, so a caller can tell "nothing offered" from "page not understood".
func (c *Client) ListTemplates(ctx context.Context) ([]Template, error) {
	body, err := c.get(ctx, "list certificate templates", c.endpoint(pathTemplatePage, nil))
	if err != nil {
		return nil, err
	}

	values := parseTemplateOptions(body)
	if len(values) == 0 {
		return nil, fmt.Errorf(
			"%w: the template page lists no certificate template",
			ErrUnexpectedResponse,
		)
	}

	templates := make([]Template, 0, len(values))

	for index, value := range values {
		template, err := ParseTemplateValue(value)
		if err != nil {
			return nil, fmt.Errorf("adcs: certificate template %d: %w", index+1, err)
		}

		templates = append(templates, template)
	}

	return templates, nil
}

// ListTemplateNames returns the names of the offered certificate templates,
// which are the values accepted by [Client.SubmitRequest].
func (c *Client) ListTemplateNames(ctx context.Context) ([]string, error) {
	templates, err := c.ListTemplates(ctx)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(templates))
	for _, template := range templates {
		names = append(names, template.Name)
	}

	return names, nil
}

// finish turns a parsed page into the result of an operation: it downloads the
// issued certificate and surfaces a failed disposition as an error.
func (c *Client) finish(ctx context.Context, response *Response) (*Response, error) {
	switch response.Status {
	case StatusIssued:
		if response.RequestID > 0 {
			certificate, err := c.GetCertificate(ctx, response.RequestID)
			if err != nil {
				return nil, fmt.Errorf("adcs: fetch issued certificate: %w", err)
			}

			response.Certificate = certificate
		}

		return response, nil
	case StatusPending, StatusOutOfBand:
		return response, nil
	case StatusDenied, StatusUnauthorized, StatusIncomplete, StatusError:
		return nil, &DispositionError{
			Status:    response.Status,
			RequestID: response.RequestID,
			Message:   response.DispositionMessage,
			Details:   response.Details,
		}
	default:
		// StatusUnknown: the caller decides what an unrecognised page means.
		return response, nil
	}
}

// endpoint builds an absolute URL for an endpoint of the virtual directory.
func (c *Client) endpoint(path string, query url.Values) string {
	target := c.baseURL + path

	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	return target
}

// newRequest builds one request, carrying the User-Agent and the credentials.
//
// The credentials are always set as Basic authentication, even when NTLM is
// negotiated: the negotiator reads them from that header to run the exchange.
func (c *Client) newRequest(
	ctx context.Context,
	method string,
	target string,
	body io.Reader,
) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("adcs: build %s request for %q: %w", method, target, err)
	}

	request.Header.Set("User-Agent", c.userAgent)

	if c.username != "" {
		request.SetBasicAuth(c.username, c.password)
	}

	return request, nil
}

// get performs a GET and returns the response body.
func (c *Client) get(ctx context.Context, operation, target string) ([]byte, error) {
	response, err := c.doRetry(ctx, operation, func(ctx context.Context) (*http.Request, error) {
		return c.newRequest(ctx, http.MethodGet, target, nil)
	})
	if err != nil {
		return nil, err
	}

	defer func() { _ = response.Body.Close() }()

	return readResponseBody(response.Body)
}

// getPEM performs a GET whose body is returned as PEM with the given block type.
func (c *Client) getPEM(
	ctx context.Context,
	operation string,
	path string,
	query url.Values,
	blockType string,
) ([]byte, error) {
	body, err := c.get(ctx, operation, c.endpoint(path, query))
	if err != nil {
		return nil, err
	}

	pemData := pemResponse(body, blockType)
	if len(pemData) == 0 {
		return nil, fmt.Errorf("%w: %s returned an empty body", ErrUnexpectedResponse, operation)
	}

	return pemData, nil
}

// post submits a form and returns the response body. A non-retryable post is
// attempted exactly once.
func (c *Client) post(
	ctx context.Context,
	operation string,
	target string,
	form url.Values,
	retryable bool,
) ([]byte, error) {
	encoded := form.Encode()

	build := func(ctx context.Context) (*http.Request, error) {
		request, err := c.newRequest(ctx, http.MethodPost, target, strings.NewReader(encoded))
		if err != nil {
			return nil, err
		}

		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		return request, nil
	}

	send := c.doOnce
	if retryable {
		send = c.doRetry
	}

	response, err := send(ctx, operation, build)
	if err != nil {
		return nil, err
	}

	defer func() { _ = response.Body.Close() }()

	return readResponseBody(response.Body)
}

// doOnce performs exactly one attempt.
func (c *Client) doOnce(
	ctx context.Context,
	operation string,
	build requestBuilder,
) (*http.Response, error) {
	response, err := c.roundTrip(ctx, build)
	if err != nil {
		return nil, wrapOperation(operation, err)
	}

	return response, nil
}

// doRetry performs up to the configured number of attempts, waiting between
// them, until the request succeeds, the failure is not retryable, or ctx is
// done.
func (c *Client) doRetry(
	ctx context.Context,
	operation string,
	build requestBuilder,
) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		response, err := c.roundTrip(ctx, build)
		if err == nil {
			return response, nil
		}

		if attempt >= c.retry.maxAttempts || ctx.Err() != nil || !isRetryable(err) {
			return nil, wrapOperation(operation, err)
		}

		if sleepErr := sleepContext(ctx, c.retryDelay(attempt, retryAfterDelay(err))); sleepErr != nil {
			return nil, wrapOperation(operation, sleepErr)
		}
	}
}

// roundTrip performs one HTTP exchange and turns a non-success response into an
// [HTTPError].
func (c *Client) roundTrip(ctx context.Context, build requestBuilder) (*http.Response, error) {
	request, err := build(ctx)
	if err != nil {
		return nil, err
	}

	response, err := c.http.Do(request)
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller wraps transport errors.
	}

	if response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices {
		return response, nil
	}

	defer func() { _ = response.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxErrorBodyBytes))
	if readErr != nil {
		body = nil
	}

	return nil, &HTTPError{
		StatusCode: response.StatusCode,
		Status:     response.Status,
		Body:       summarizeErrorBody(body),
		retryAfter: parseRetryAfter(response.Header.Get("Retry-After")),
	}
}

// readResponseBody reads at most maxResponseBytes from a response body.
func readResponseBody(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("adcs: read response body: %w", err)
	}

	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf(
			"%w: response body exceeds %d bytes",
			ErrUnexpectedResponse, maxResponseBytes,
		)
	}

	return data, nil
}

// wrapOperation adds the operation name to an error. An [HTTPError] already
// names the failure and the status, so it is returned unchanged instead of
// carrying the package prefix twice.
func wrapOperation(operation string, err error) error {
	if _, ok := errors.AsType[*HTTPError](err); ok {
		return err
	}

	return fmt.Errorf("adcs: %s: %w", operation, err)
}
