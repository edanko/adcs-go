package adcs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()

	// http.TimeFormat truncates to whole seconds and the subtests run after this
	// value is formatted, so the margin has to be wide enough that the clock
	// crossing a second boundary cannot turn a future date into a past one.
	future := time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)

	tests := map[string]struct {
		value string
		want  time.Duration
		exact bool
	}{
		"empty":       {value: "", want: 0},
		"seconds":     {value: "5", want: 5 * time.Second, exact: true},
		"padded":      {value: "  7  ", want: 7 * time.Second, exact: true},
		"zero":        {value: "0", want: 0},
		"negative":    {value: "-3", want: 0},
		"garbage":     {value: "soon", want: 0},
		"huge":        {value: "10000000000", want: maxRetryAfter, exact: true},
		"past date":   {value: past, want: 0},
		"future date": {value: future, want: 30 * time.Minute, exact: false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := parseRetryAfter(test.value)

			switch {
			case test.exact && got != test.want:
				t.Errorf("parseRetryAfter(%q) = %v, want %v", test.value, got, test.want)
			case !test.exact && got < test.want:
				t.Errorf("parseRetryAfter(%q) = %v, want at least %v", test.value, got, test.want)
			}
		})
	}
}

func TestNormalizeRetryPolicy(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		policy         RetryPolicy
		wantAttempts   int
		wantBackoff    time.Duration
		wantMaxBackoff time.Duration
	}{
		"zero value": {
			policy:         RetryPolicy{},
			wantAttempts:   defaultRetryAttempts,
			wantBackoff:    defaultRetryBackoff,
			wantMaxBackoff: defaultMaxRetryBackoff,
		},
		"one attempt disables retries": {
			policy:         RetryPolicy{MaxAttempts: 1},
			wantAttempts:   1,
			wantBackoff:    defaultRetryBackoff,
			wantMaxBackoff: defaultMaxRetryBackoff,
		},
		"negative is one attempt": {
			policy:         RetryPolicy{MaxAttempts: -4},
			wantAttempts:   1,
			wantBackoff:    defaultRetryBackoff,
			wantMaxBackoff: defaultMaxRetryBackoff,
		},
		"explicit": {
			policy: RetryPolicy{
				MaxAttempts:    5,
				InitialBackoff: 10 * time.Millisecond,
				MaxBackoff:     time.Minute,
			},
			wantAttempts:   5,
			wantBackoff:    10 * time.Millisecond,
			wantMaxBackoff: time.Minute,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := normalizeRetryPolicy(test.policy)

			if got.maxAttempts != test.wantAttempts {
				t.Errorf("maxAttempts = %d, want %d", got.maxAttempts, test.wantAttempts)
			}

			if got.initialBackoff != test.wantBackoff {
				t.Errorf("initialBackoff = %v, want %v", got.initialBackoff, test.wantBackoff)
			}

			if got.maxBackoff != test.wantMaxBackoff {
				t.Errorf("maxBackoff = %v, want %v", got.maxBackoff, test.wantMaxBackoff)
			}
		})
	}
}

func TestRetryDelay(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, Config{
		BaseURL: "https://ca.example.com/certsrv/",
		Retry: RetryPolicy{
			MaxAttempts:    4,
			InitialBackoff: 100 * time.Millisecond,
			MaxBackoff:     time.Second,
		},
	})

	t.Run("grows and stays within the jitter window", func(t *testing.T) {
		t.Parallel()

		// The delay before attempt n+1 is derived from attempt n and jittered
		// into the lower half of the exponential schedule.
		want := map[int]time.Duration{
			1: 100 * time.Millisecond,
			2: 200 * time.Millisecond,
			3: 400 * time.Millisecond,
			4: 800 * time.Millisecond,
		}

		for attempt := 1; attempt <= 4; attempt++ {
			scheduled := want[attempt]
			got := client.retryDelay(attempt, 0)

			if got < scheduled/2 || got >= scheduled {
				t.Errorf(
					"retryDelay(%d) = %v, want within [%v, %v)",
					attempt, got, scheduled/2, scheduled,
				)
			}
		}
	})

	t.Run("capped by max backoff", func(t *testing.T) {
		t.Parallel()

		got := client.retryDelay(20, 0)
		if got > time.Second {
			t.Errorf("retryDelay(20) = %v, want at most %v", got, time.Second)
		}
	})

	t.Run("server hint wins", func(t *testing.T) {
		t.Parallel()

		if got := client.retryDelay(1, 3*time.Second); got != 3*time.Second {
			t.Errorf("retryDelay(1, 3s) = %v, want 3s", got)
		}
	})

	t.Run("server hint capped at the absolute maximum", func(t *testing.T) {
		t.Parallel()

		if got := client.retryDelay(1, 400*24*time.Hour); got != maxRetryAfter {
			t.Errorf("retryDelay(1, 400d) = %v, want %v", got, maxRetryAfter)
		}
	})
}

func TestRetryAfterDelay(t *testing.T) {
	t.Parallel()

	t.Run("http error carries the header", func(t *testing.T) {
		t.Parallel()

		err := &HTTPError{StatusCode: http.StatusTooManyRequests, retryAfter: 2 * time.Second}
		if got := retryAfterDelay(err); got != 2*time.Second {
			t.Errorf("retryAfterDelay() = %v, want 2s", got)
		}
	})

	t.Run("wrapped http error", func(t *testing.T) {
		t.Parallel()

		err := errors.New("wrapper: " + (&HTTPError{retryAfter: time.Second}).Error())
		if got := retryAfterDelay(err); got != 0 {
			t.Errorf("retryAfterDelay(%v) = %v, want 0", err, got)
		}
	})

	t.Run("other error", func(t *testing.T) {
		t.Parallel()

		if got := retryAfterDelay(errors.New("boom")); got != 0 {
			t.Errorf("retryAfterDelay() = %v, want 0", got)
		}
	})
}

func TestIsRetryable(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  error
		want bool
	}{
		"nil":                     {err: nil, want: false},
		"cancelled":               {err: context.Canceled, want: false},
		"deadline":                {err: context.DeadlineExceeded, want: false},
		"too many requests":       {err: &HTTPError{StatusCode: http.StatusTooManyRequests}, want: true},
		"internal server error":   {err: &HTTPError{StatusCode: http.StatusInternalServerError}, want: true},
		"bad gateway":             {err: &HTTPError{StatusCode: http.StatusBadGateway}, want: true},
		"service unavailable":     {err: &HTTPError{StatusCode: http.StatusServiceUnavailable}, want: true},
		"gateway timeout":         {err: &HTTPError{StatusCode: http.StatusGatewayTimeout}, want: true},
		"bad request":             {err: &HTTPError{StatusCode: http.StatusBadRequest}, want: false},
		"not found":               {err: &HTTPError{StatusCode: http.StatusNotFound}, want: false},
		"transport":               {err: &url.Error{Op: "Post", URL: "https://ca.example.com", Err: errors.New("refused")}, want: true},
		"network":                 {err: &net.DNSError{Err: "no such host"}, want: true},
		"untrusted authority":     {err: x509.UnknownAuthorityError{}, want: false},
		"hostname":                {err: x509.HostnameError{Host: "ca.example.com"}, want: false},
		"tls verification failed": {err: &tls.CertificateVerificationError{Err: errors.New("bad chain")}, want: false},
		"plain error":             {err: errors.New("boom"), want: false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := isRetryable(test.err); got != test.want {
				t.Errorf("isRetryable(%v) = %t, want %t", test.err, got, test.want)
			}
		})
	}
}

func TestSleepContext(t *testing.T) {
	t.Parallel()

	t.Run("no delay on a live context", func(t *testing.T) {
		t.Parallel()

		if err := sleepContext(t.Context(), 0); err != nil {
			t.Errorf("sleepContext(0) = %v, want no error", err)
		}
	})

	t.Run("waits for the delay", func(t *testing.T) {
		t.Parallel()

		if err := sleepContext(t.Context(), time.Millisecond); err != nil {
			t.Errorf("sleepContext(1ms) = %v, want no error", err)
		}
	})

	t.Run("interrupted by cancellation", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		err := sleepContext(ctx, time.Hour)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("sleepContext() = %v, want a cancellation", err)
		}
	})

	// A server hint must never override the caller's deadline: a Retry-After of
	// one day has to yield to a context that expires first.
	t.Run("long delay yields to the context deadline", func(t *testing.T) {
		t.Parallel()

		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()

		start := time.Now()

		err := sleepContext(ctx, maxRetryAfter)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("sleepContext() = %v, want a deadline error", err)
		}

		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("sleepContext() waited %v, want it to honour the deadline", elapsed)
		}
	})
}
