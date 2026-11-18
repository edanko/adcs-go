package adcs

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// RetryPolicy controls how often the client repeats an idempotent request after
// a transient failure.
//
// Only reads are repeated: [Client.CheckPendingRequest] and the GET operations.
// [Client.SubmitRequest] is never retried, because submitting a certificate
// request is not idempotent.
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts, including the first. Zero
	// selects the default of 3; 1 disables retries; a negative value is treated
	// as 1.
	MaxAttempts int
	// InitialBackoff is the wait before the second attempt; it doubles for each
	// further attempt. Zero selects the default of 500ms.
	InitialBackoff time.Duration
	// MaxBackoff caps a single waiting period derived from the backoff schedule.
	// A delay the server requests with Retry-After is capped at 24 hours
	// instead. Zero selects the default of 10s.
	MaxBackoff time.Duration
}

// Retry tuning defaults.
const (
	defaultRetryAttempts   = 3
	defaultRetryBackoff    = 500 * time.Millisecond
	defaultMaxRetryBackoff = 10 * time.Second
	// maxRetryAfter caps a delay requested by the server. It bounds how long a
	// single call may block before the caller's context is consulted again.
	maxRetryAfter = 24 * time.Hour
	// maxBackoffShift bounds the exponential growth so that a large attempt
	// count cannot overflow the duration multiplication.
	maxBackoffShift = 8
)

// retryPolicy is the normalised form of [RetryPolicy].
type retryPolicy struct {
	maxAttempts    int
	initialBackoff time.Duration
	maxBackoff     time.Duration
}

// normalizeRetryPolicy applies the documented defaults to policy.
func normalizeRetryPolicy(policy RetryPolicy) retryPolicy {
	attempts := policy.MaxAttempts
	switch {
	case attempts == 0:
		attempts = defaultRetryAttempts
	case attempts < 1:
		attempts = 1
	}

	maxBackoff := cmp.Or(policy.MaxBackoff, defaultMaxRetryBackoff)

	return retryPolicy{
		maxAttempts:    attempts,
		initialBackoff: cmp.Or(policy.InitialBackoff, defaultRetryBackoff),
		maxBackoff:     maxBackoff,
	}
}

// retryDelay returns the wait before the attempt that follows the given failed
// attempt, or the delay the server asked for when it sent one.
//
// The exponential schedule is jittered within its lower half so that a fleet of
// clients failing at the same moment does not retry in lockstep.
func (c *Client) retryDelay(attempt int, hint time.Duration) time.Duration {
	if hint > 0 {
		return min(hint, maxRetryAfter)
	}

	delay := c.retry.initialBackoff << min(attempt-1, maxBackoffShift)

	if delay <= 0 || delay > c.retry.maxBackoff {
		delay = c.retry.maxBackoff
	}

	half := delay / 2
	if half > 0 {
		delay = half + rand.N(half) //nolint:gosec // jitter, not a security decision.
	}

	return delay
}

// retryAfterDelay returns the delay the server asked for, if any.
func retryAfterDelay(err error) time.Duration {
	if httpErr, ok := errors.AsType[*HTTPError](err); ok {
		return httpErr.retryAfter
	}

	return 0
}

// parseRetryAfter interprets a Retry-After header value, which is either a
// number of seconds or an HTTP date. It returns zero when the value is absent,
// malformed or already in the past, and caps the result at maxRetryAfter.
func parseRetryAfter(value string) time.Duration {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0
	}

	if seconds, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		switch {
		case seconds <= 0:
			return 0
		case seconds >= int64(maxRetryAfter/time.Second):
			// Compare before multiplying: an unclamped conversion of a large
			// second count would overflow the duration.
			return maxRetryAfter
		default:
			return time.Duration(seconds) * time.Second
		}
	}

	when, err := http.ParseTime(trimmed)
	if err != nil {
		return 0
	}

	delay := time.Until(when)
	if delay <= 0 {
		return 0
	}

	return min(delay, maxRetryAfter)
}

// isRetryable reports whether err is worth another attempt: a transport failure
// or a response the server itself marks as transient.
func isRetryable(err error) bool {
	if err == nil {
		return false
	}

	// A cancelled or expired context is a decision, not a transient failure.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}

	if httpErr, ok := errors.AsType[*HTTPError](err); ok {
		switch httpErr.StatusCode {
		case http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusBadGateway,
			http.StatusServiceUnavailable,
			http.StatusGatewayTimeout:
			return true
		default:
			return false
		}
	}

	// A certificate the client does not trust will not become trusted by
	// retrying, so report the misconfiguration immediately.
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return false
	}

	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return false
	}

	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return false
	}

	if _, ok := errors.AsType[x509.CertificateInvalidError](err); ok {
		return false
	}

	// Transport-level failures: connection refused, DNS, reset, timeout.
	if _, ok := errors.AsType[*url.Error](err); ok {
		return true
	}

	_, ok := errors.AsType[net.Error](err)

	return ok
}

// sleepContext waits for delay or until ctx is done, whichever comes first.
func sleepContext(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err() //nolint:wrapcheck // the caller wraps it with the operation name.
	}
}
