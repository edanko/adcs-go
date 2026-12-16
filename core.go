package adcs

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// core is the HTTP machinery shared by every client of this package, whatever
// enrolment protocol it speaks.
//
// The protocols differ only in what they send and how they read the answer: the
// one HTTP client, the one retry policy and the credentials are common to all of
// them. Embedding this type keeps a single owner for retries, authentication and
// error wrapping, so a fix here reaches the web-enrolment, the policy (CEP) and
// the enrolment (CES) clients alike.
//
// One HTTP client and one transport are shared for the whole lifetime of a
// client because NTLM authenticates a connection rather than a request: a client
// built per call re-runs the handshake every time.
type core struct {
	// username and password authenticate every request.
	username string
	password string
	// auth is the selected authentication mode. It decides whether credentials
	// travel as Basic or inside the SOAP message.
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

// newCore builds the shared HTTP machinery of a client. It performs no network
// I/O: the first operation authenticates.
func newCore(cfg Config) core {
	return core{
		username:  cfg.Username,
		password:  cfg.Password,
		auth:      cfg.Auth,
		userAgent: cmp.Or(strings.TrimSpace(cfg.UserAgent), defaultUserAgent()),
		http:      newHTTPClient(cfg),
		retry:     normalizeRetryPolicy(cfg.Retry),
	}
}

// newAuthRequest builds one request, carrying the User-Agent and the
// credentials.
//
// The credentials are always set as Basic authentication, even when NTLM is
// negotiated: the negotiator reads them from that header to run the exchange.
func (c *core) newAuthRequest(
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

	// A username token authorises the SOAP message itself and the other two
	// schemes run their own exchange, so Basic is not sent for any of them:
	// sending it as well would leak the password to every proxy that logs
	// headers, and would be rejected by a username-mode endpoint.
	if c.username != "" && c.sendsBasicAuth() {
		request.SetBasicAuth(c.username, c.password)
	}

	return request, nil
}

// sendsBasicAuth reports whether the transport carries the credentials as a
// pre-emptive Basic header.
//
// Only the modes that negotiate for themselves are excluded: a username token
// authorises the message, and the digest and Kerberos transports answer a
// challenge of their own.
func (c *core) sendsBasicAuth() bool {
	switch c.auth {
	case AuthUsernamePassword, AuthDigest, AuthKerberos:
		return false
	default:
		return true
	}
}

// attempts runs attempt until it succeeds, until the failure is not worth
// repeating, or until ctx is done, and wraps the last failure with the operation
// name.
//
// It is the one retry loop of the package. The web-enrolment requests classify
// their response inside attempt and the SOAP services classify theirs, so the
// policy applies identically to both.
func (c *core) attempts(
	ctx context.Context,
	operation string,
	retryable bool,
	attempt func(ctx context.Context) error,
) error {
	for attemptNumber := 1; ; attemptNumber++ {
		err := attempt(ctx)
		if err == nil {
			return nil
		}

		finished := !retryable ||
			attemptNumber >= c.retry.maxAttempts ||
			ctx.Err() != nil ||
			!isRetryable(err)
		if finished {
			return wrapOperation(operation, err)
		}

		delay := c.retryDelay(attemptNumber, retryAfterDelay(err))
		if sleepErr := sleepContext(ctx, delay); sleepErr != nil {
			return wrapOperation(operation, sleepErr)
		}
	}
}

// doOnce performs exactly one attempt.
func (c *core) doOnce(
	ctx context.Context,
	operation string,
	build requestBuilder,
) (*http.Response, error) {
	return c.send(ctx, operation, build, false)
}

// doRetry performs up to the configured number of attempts, waiting between
// them, until the request succeeds, the failure is not retryable, or ctx is
// done.
func (c *core) doRetry(
	ctx context.Context,
	operation string,
	build requestBuilder,
) (*http.Response, error) {
	return c.send(ctx, operation, build, true)
}

// send is the shared body of [core.doOnce] and [core.doRetry]. The returned
// response carries an unread body, which the caller closes.
func (c *core) send(
	ctx context.Context,
	operation string,
	build requestBuilder,
	retryable bool,
) (*http.Response, error) {
	var response *http.Response

	err := c.attempts(ctx, operation, retryable, func(ctx context.Context) error {
		var attemptErr error

		//nolint:bodyclose // roundTrip returns the body unread and the caller closes it.
		response, attemptErr = c.roundTrip(ctx, build)

		return attemptErr
	})
	if err != nil {
		return nil, err
	}

	return response, nil
}

// retrieve fetches a resource and returns its body, reading the whole exchange
// into memory. It is what the form-based operations use.
func (c *core) retrieve(
	ctx context.Context,
	operation string,
	build requestBuilder,
	retryable bool,
) ([]byte, error) {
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

// exchange performs one HTTP exchange and returns the response with its body
// already read and released, without classifying the status.
//
// It exists for the SOAP protocols, which must read the body of a failure
// themselves: a SOAP service reports a refused request as a fault carried by a
// non-2xx response, so discarding the body would discard the server's own
// explanation.
func (c *core) exchange(
	ctx context.Context,
	build requestBuilder,
) (*http.Response, []byte, error) {
	request, err := build(ctx)
	if err != nil {
		return nil, nil, err
	}

	response, err := c.http.Do(request)
	if err != nil {
		return nil, nil, err //nolint:wrapcheck // the caller wraps transport errors.
	}

	defer func() { _ = response.Body.Close() }()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, nil, err
	}

	return response, body, nil
}

// roundTrip performs one HTTP exchange for a form-based operation and turns a
// non-success response into an [HTTPError]. The returned response carries an
// unread body.
func (c *core) roundTrip(ctx context.Context, build requestBuilder) (*http.Response, error) {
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

	httpErr := newHTTPError(response.StatusCode, response.Status, body)
	httpErr.retryAfter = parseRetryAfter(response.Header.Get("Retry-After"))

	return nil, httpErr
}

// retryDelay returns the wait before the attempt that follows the given failed
// attempt, or the delay the server asked for when it sent one.
//
// The exponential schedule is jittered within its lower half so that a fleet of
// clients failing at the same moment does not retry in lockstep.
func (c *core) retryDelay(attempt int, hint time.Duration) time.Duration {
	if hint > 0 {
		return min(hint, maxRetryAfter)
	}

	delay := c.retry.initialBackoff << min(attempt-1, maxBackoffShift)

	if delay <= 0 || delay > c.retry.maxBackoff {
		delay = c.retry.maxBackoff
	}

	half := delay / 2
	if half > 0 {
		// Jitter only: the value decides how long to wait, never a secret. A
		// cryptographic generator would buy nothing and cost entropy.
		delay = half + rand.N(half) // #nosec G404 -- jitter, not a security decision.
	}

	return delay
}

// newHTTPError builds the typed error reported for a non-2xx response, keeping
// the start of the body for the caller to read.
func newHTTPError(statusCode int, status string, body []byte) *HTTPError {
	status = cmp.Or(strings.TrimSpace(status), http.StatusText(statusCode), strconv.Itoa(statusCode))

	if len(body) > maxErrorBodyBytes {
		body = body[:maxErrorBodyBytes]
	}

	return &HTTPError{
		StatusCode: statusCode,
		Status:     status,
		Body:       summarizeErrorBody(body),
	}
}
