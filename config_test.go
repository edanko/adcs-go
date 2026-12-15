package adcs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ntlmssp "github.com/edanko/go-ntlmssp"
)

// stubTransport is a RoundTripper that is not an *http.Transport, used to check
// that the client leaves a custom transport alone.
type stubTransport struct {
	calls int
}

func (s *stubTransport) RoundTrip(*http.Request) (*http.Response, error) {
	s.calls++

	return nil, errors.New("stub transport")
}

func TestNewValidation(t *testing.T) {
	t.Parallel()

	rootPool := x509.NewCertPool()

	tests := map[string]struct {
		cfg  Config
		want error
	}{
		"missing base url": {
			cfg:  Config{},
			want: ErrInvalidConfig,
		},
		"unparsable base url": {
			cfg:  Config{BaseURL: "://ca.example.com"},
			want: ErrInvalidConfig,
		},
		"non http scheme": {
			cfg:  Config{BaseURL: "ldap://ca.example.com/certsrv/"},
			want: ErrInvalidConfig,
		},
		"missing host": {
			cfg:  Config{BaseURL: "https:///certsrv/"},
			want: ErrInvalidConfig,
		},
		"query string": {
			cfg:  Config{BaseURL: "https://ca.example.com/certsrv/?a=b"},
			want: ErrInvalidConfig,
		},
		"fragment": {
			cfg:  Config{BaseURL: "https://ca.example.com/certsrv/#top"},
			want: ErrInvalidConfig,
		},
		"skip verify with root pool": {
			cfg: Config{
				BaseURL:       "https://ca.example.com/certsrv/",
				RootCAs:       rootPool,
				TLSSkipVerify: true,
			},
			want: ErrInvalidConfig,
		},
		"skip verify with tls config pool": {
			cfg: Config{
				BaseURL:       "https://ca.example.com/certsrv/",
				TLSConfig:     &tls.Config{RootCAs: rootPool},
				TLSSkipVerify: true,
			},
			want: ErrInvalidConfig,
		},
		"basic without credentials": {
			cfg: Config{
				BaseURL: "https://ca.example.com/certsrv/",
				Auth:    AuthBasic,
			},
			want: ErrInvalidConfig,
		},
		"ntlm without password": {
			cfg: Config{
				BaseURL:  "https://ca.example.com/certsrv/",
				Auth:     AuthNTLM,
				Username: "svc-adcs",
			},
			want: ErrInvalidConfig,
		},
		"unknown auth mode": {
			cfg: Config{
				BaseURL: "https://ca.example.com/certsrv/",
				Auth:    AuthMode(42),
			},
			want: ErrInvalidConfig,
		},
		"skip verify with root pem": {
			cfg: Config{
				BaseURL:       "https://ca.example.com/certsrv/",
				TLSSkipVerify: true,
				RootCAPEM:     []byte("-----BEGIN CERTIFICATE-----"),
			},
			want: ErrInvalidConfig,
		},
		"unusable root pem": {
			cfg: Config{
				BaseURL:   "https://ca.example.com/certsrv/",
				RootCAPEM: []byte("not a certificate"),
			},
			want: ErrInvalidConfig,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := New(test.cfg); !errors.Is(err, test.want) {
				t.Fatalf("New() = %v, want an error matching %v", err, test.want)
			}
		})
	}
}

func TestNewDefaults(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, Config{BaseURL: "https://ca.example.com/certsrv/"})

	if client.baseURL != "https://ca.example.com/certsrv" {
		t.Errorf("baseURL = %q, want the trailing slash removed", client.baseURL)
	}

	if client.http.Timeout != defaultTimeout {
		t.Errorf("Timeout = %v, want %v", client.http.Timeout, defaultTimeout)
	}

	if !strings.HasPrefix(client.userAgent, "adcs/") {
		t.Errorf("User-Agent = %q, want an adcs prefix", client.userAgent)
	}

	if client.retry.maxAttempts != defaultRetryAttempts {
		t.Errorf("maxAttempts = %d, want %d", client.retry.maxAttempts, defaultRetryAttempts)
	}

	if client.retry.initialBackoff != defaultRetryBackoff {
		t.Errorf("initialBackoff = %v, want %v", client.retry.initialBackoff, defaultRetryBackoff)
	}

	if client.retry.maxBackoff != defaultMaxRetryBackoff {
		t.Errorf("maxBackoff = %v, want %v", client.retry.maxBackoff, defaultMaxRetryBackoff)
	}

	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T, want an *http.Transport", client.http.Transport)
	}

	if transport.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = true, want HTTP/2 disabled")
	}

	if transport.TLSNextProto == nil || len(transport.TLSNextProto) != 0 {
		t.Error("TLSNextProto must be an empty non-nil map to pin HTTP/1.1")
	}

	if transport.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig = nil, want TLS settings")
	}

	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf(
			"MinVersion = %#x, want TLS 1.2 or later",
			transport.TLSClientConfig.MinVersion,
		)
	}
}

func TestNewNegativeTimeout(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, Config{
		BaseURL: "https://ca.example.com/certsrv/",
		Timeout: -time.Second,
	})

	if client.http.Timeout != 0 {
		t.Errorf("Timeout = %v, want 0 so that the context owns the deadline", client.http.Timeout)
	}
}

func TestNewCustomUserAgent(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, Config{
		BaseURL:   "https://ca.example.com/certsrv/",
		UserAgent: "  my-agent/2.0  ",
	})

	if client.userAgent != "my-agent/2.0" {
		t.Errorf("User-Agent = %q, want the trimmed override", client.userAgent)
	}
}

func TestNewRootCAPEM(t *testing.T) {
	t.Parallel()

	certificatePEM := testCertificatePEM(t)

	client := newTestClient(t, Config{
		BaseURL:   "https://ca.example.com/certsrv/",
		RootCAPEM: certificatePEM,
	})

	transport, ok := client.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport is %T, want an *http.Transport", client.http.Transport)
	}

	if transport.TLSClientConfig.RootCAs == nil {
		t.Fatal("RootCAs = nil, want the pool built from RootCAPEM")
	}
}

func TestNewHTTPClient(t *testing.T) {
	t.Parallel()

	t.Run("used as given", func(t *testing.T) {
		t.Parallel()

		provided := &http.Client{Timeout: 3 * time.Second, Transport: &stubTransport{}}

		client := newTestClient(t, Config{
			BaseURL:    "https://ca.example.com/certsrv/",
			HTTPClient: provided,
			Timeout:    time.Minute,
		})

		// The caller owns the client, including authentication, so it is adopted
		// rather than copied: nothing about it is rewritten.
		if client.http != provided {
			t.Error("the caller's *http.Client must be used as given")
		}

		if client.http.Timeout != 3*time.Second {
			t.Errorf("Timeout = %v, want the caller's 3s", client.http.Timeout)
		}

		stub, ok := client.http.Transport.(*stubTransport)
		if !ok {
			t.Fatalf("Transport is %T, want the caller's transport", client.http.Transport)
		}

		if stub.calls != 0 {
			t.Errorf("stub calls = %d, want the transport to be untouched", stub.calls)
		}
	})

	t.Run("a supplied client is not wrapped in a negotiator", func(t *testing.T) {
		t.Parallel()

		// A caller that supplies a client owns authentication, which is what
		// lets it plug in an NTLM implementation with channel binding support.
		provided := &http.Client{Transport: &stubTransport{}}

		client := newTestClient(t, Config{
			BaseURL:    "https://ca.example.com/certsrv/",
			Username:   `EXAMPLE\svc-adcs`,
			Password:   "changeme",
			Auth:       AuthAuto,
			HTTPClient: provided,
		})

		if _, ok := client.http.Transport.(*stubTransport); !ok {
			t.Fatalf("Transport is %T, want the caller's transport untouched", client.http.Transport)
		}

		if _, ok := client.http.Transport.(ntlmssp.Negotiator); ok {
			t.Error("the caller's transport was wrapped in a negotiator, want it used as given")
		}

		if provided.Transport == nil {
			t.Error("the caller's client was mutated")
		}
	})
}

func TestAuthTransport(t *testing.T) {
	t.Parallel()

	base := &stubTransport{}

	tests := map[string]struct {
		cfg              Config
		wantWrapped      bool
		wantBasicRefused bool
	}{
		"anonymous": {
			cfg:         Config{},
			wantWrapped: false,
		},
		"basic": {
			cfg:         Config{Username: "svc-adcs", Password: "changeme", Auth: AuthBasic},
			wantWrapped: false,
		},
		"ntlm": {
			cfg:              Config{Username: "svc-adcs", Password: "changeme", Auth: AuthNTLM},
			wantWrapped:      true,
			wantBasicRefused: true,
		},
		"auto": {
			cfg:         Config{Username: "svc-adcs", Password: "changeme", Auth: AuthAuto},
			wantWrapped: true,
		},
		"username token": {
			// The message authorises itself, so the transport stays plain.
			cfg:         Config{Username: "svc-adcs", Password: "changeme", Auth: AuthUsernamePassword},
			wantWrapped: false,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := authTransport(base, test.cfg)

			if !test.wantWrapped {
				if got != http.RoundTripper(base) {
					t.Errorf("authTransport() = %T, want the transport unchanged", got)
				}

				return
			}

			negotiator, ok := got.(ntlmssp.Negotiator)
			if !ok {
				t.Fatalf("authTransport() = %T, want an NTLM negotiator", got)
			}

			// AuthAuto must be allowed to answer a Basic challenge; AuthNTLM must not.
			if got := negotiator.AllowBasicAuth; got == test.wantBasicRefused {
				t.Errorf("AllowBasicAuth = %t, want %t", got, !test.wantBasicRefused)
			}

			if _, ok := negotiator.RoundTripper.(*stubTransport); !ok {
				t.Errorf("inner transport is %T, want the wrapped transport", negotiator.RoundTripper)
			}
		})
	}
}

// assertBasicOnlyOutcome checks the result of asking a Basic-only server for the
// template list: a refused exchange reports 401, an accepted one lists templates.
func assertBasicOnlyOutcome(t *testing.T, names []string, err error, wantErr bool) {
	t.Helper()

	if !wantErr {
		if err != nil {
			t.Fatalf("ListTemplateNames() error = %v, want success", err)
		}

		if len(names) != 1 || names[0] != "WebServer" {
			t.Errorf("ListTemplateNames() = %v, want [WebServer]", names)
		}

		return
	}

	if err == nil {
		t.Fatalf("ListTemplateNames() = %v, want an authentication error", names)
	}

	httpError, ok := errors.AsType[*HTTPError](err)
	if !ok {
		t.Fatalf("error = %v, want an *HTTPError", err)
	}

	if httpError.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", httpError.StatusCode, http.StatusUnauthorized)
	}
}

// TestAuthModesAgainstBasicOnlyServer pins the security promise of AuthNTLM: a
// server that offers Basic must not receive the password as a Basic header,
// while AuthAuto may answer it.
func TestAuthModesAgainstBasicOnlyServer(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		mode          AuthMode
		wantBasicSeen bool
		wantErr       bool
	}{
		"auto answers Basic": {
			mode:          AuthAuto,
			wantBasicSeen: true,
		},
		"ntlm refuses Basic": {
			mode:          AuthNTLM,
			wantBasicSeen: false,
			wantErr:       true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var basicSeen bool

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				scheme, _, _ := strings.Cut(request.Header.Get("Authorization"), " ")

				if strings.EqualFold(scheme, "basic") {
					basicSeen = true

					writer.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(writer, `<html><body>
<select name="lbCertTemplate" id="lbCertTemplateID">
<option value="E;WebServer;1;2;0;16;1;1;Microsoft Software Key Storage Provider;1.3.6.1.4.1.311.21.8.1.1;1;0;0;Web Server">Web Server</option>
</select></body></html>`)

					return
				}

				writer.Header().Set("WWW-Authenticate", `Basic realm="certsrv"`)
				writer.WriteHeader(http.StatusUnauthorized)
			}))
			t.Cleanup(server.Close)

			client := newTestClient(t, Config{
				BaseURL:  server.URL + "/certsrv/",
				Username: `EXAMPLE\svc-adcs`,
				Password: "changeme",
				Auth:     test.mode,
			})

			names, err := client.ListTemplateNames(t.Context())

			assertBasicOnlyOutcome(t, names, err, test.wantErr)

			if basicSeen != test.wantBasicSeen {
				t.Errorf("server saw Basic credentials = %t, want %t", basicSeen, test.wantBasicSeen)
			}
		})
	}
}

func TestNewTransport(t *testing.T) {
	t.Parallel()

	t.Run("standard transport is cloned", func(t *testing.T) {
		t.Parallel()

		original := &http.Transport{}
		got := newTransport(Config{Transport: original, TLSSkipVerify: true})

		clone, ok := got.(*http.Transport)
		if !ok {
			t.Fatalf("newTransport() = %T, want an *http.Transport", got)
		}

		if clone == original {
			t.Fatal("newTransport() returned the caller's transport instead of a clone")
		}

		if clone.TLSClientConfig == nil || !clone.TLSClientConfig.InsecureSkipVerify {
			t.Error("the TLS settings were not applied to the clone")
		}

		if clone.ForceAttemptHTTP2 {
			t.Error("ForceAttemptHTTP2 = true on the clone, want HTTP/2 pinned off")
		}

		if clone.TLSNextProto == nil || len(clone.TLSNextProto) != 0 {
			t.Error("the clone must carry an empty non-nil TLSNextProto")
		}

		// http.Transport.Clone initializes fields on the receiver, so the
		// properties that matter are that the clone owns its own TLS config and
		// that verification was never disabled on the caller's transport.
		if original.TLSClientConfig != nil && original.TLSClientConfig.InsecureSkipVerify {
			t.Error("the client disabled certificate verification on the caller's transport")
		}

		if original.TLSClientConfig == clone.TLSClientConfig {
			t.Error("the clone shares the caller's TLS configuration")
		}
	})

	t.Run("standard transport without tls settings is reused", func(t *testing.T) {
		t.Parallel()

		original := &http.Transport{}
		if got := newTransport(Config{Transport: original}); got != http.RoundTripper(original) {
			t.Errorf("newTransport() = %T, want the transport unchanged", got)
		}
	})

	t.Run("custom round tripper is reused", func(t *testing.T) {
		t.Parallel()

		custom := &stubTransport{}

		// A non-standard transport owns its own TLS configuration, so the TLS
		// fields cannot be applied and must not be silently dropped onto it.
		got := newTransport(Config{Transport: custom, TLSSkipVerify: true})
		if got != http.RoundTripper(custom) {
			t.Errorf("newTransport() = %T, want the transport unchanged", got)
		}
	})
}

func TestNormalizeBaseURL(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		raw     string
		want    string
		wantErr bool
	}{
		"trailing slash removed": {
			raw:  "https://ca.example.com/certsrv/",
			want: "https://ca.example.com/certsrv",
		},
		"no trailing slash": {
			raw:  "https://ca.example.com/certsrv",
			want: "https://ca.example.com/certsrv",
		},
		"surrounding space": {
			raw:  "  https://ca.example.com/certsrv/  ",
			want: "https://ca.example.com/certsrv",
		},
		"http scheme": {
			raw:  "http://ca.example.com:8080/certsrv",
			want: "http://ca.example.com:8080/certsrv",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := normalizeBaseURL(test.raw)
			if err != nil {
				t.Fatalf("normalizeBaseURL(%q) = %v, want no error", test.raw, err)
			}

			if got != test.want {
				t.Errorf("normalizeBaseURL(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}

func TestNormalizeTimeout(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		timeout time.Duration
		want    time.Duration
	}{
		"zero selects the default": {timeout: 0, want: defaultTimeout},
		"negative disables":        {timeout: -time.Minute, want: 0},
		"explicit value is kept":   {timeout: 5 * time.Second, want: 5 * time.Second},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := normalizeTimeout(test.timeout); got != test.want {
				t.Errorf("normalizeTimeout(%v) = %v, want %v", test.timeout, got, test.want)
			}
		})
	}
}

func TestRootCertPool(t *testing.T) {
	t.Parallel()

	certificatePEM := testCertificatePEM(t)

	t.Run("valid bundle", func(t *testing.T) {
		t.Parallel()

		pool, err := rootCertPool(certificatePEM)
		if err != nil {
			t.Fatalf("rootCertPool() = %v, want no error", err)
		}

		if pool == nil {
			t.Fatal("rootCertPool() = nil, want a pool")
		}
	})

	t.Run("extra non-certificate block is skipped", func(t *testing.T) {
		t.Parallel()

		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})

		if _, err := rootCertPool(append(keyPEM, certificatePEM...)); err != nil {
			t.Fatalf("rootCertPool() = %v, want no error", err)
		}
	})

	t.Run("no certificate", func(t *testing.T) {
		t.Parallel()

		if _, err := rootCertPool([]byte("garbage")); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("rootCertPool() = %v, want an ErrInvalidConfig", err)
		}
	})

	t.Run("malformed certificate", func(t *testing.T) {
		t.Parallel()

		broken := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")})

		if _, err := rootCertPool(broken); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("rootCertPool() = %v, want an ErrInvalidConfig", err)
		}
	})
}

func TestHasTLSSettings(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cfg  Config
		want bool
	}{
		"none":        {cfg: Config{}, want: false},
		"root pool":   {cfg: Config{RootCAs: x509.NewCertPool()}, want: true},
		"root pem":    {cfg: Config{RootCAPEM: []byte("x")}, want: true},
		"skip verify": {cfg: Config{TLSSkipVerify: true}, want: true},
		"tls config":  {cfg: Config{TLSConfig: &tls.Config{}}, want: true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := hasTLSSettings(test.cfg); got != test.want {
				t.Errorf("hasTLSSettings() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestApplyTLS(t *testing.T) {
	t.Parallel()

	pool := x509.NewCertPool()

	t.Run("nil base", func(t *testing.T) {
		t.Parallel()

		got := applyTLS(nil, Config{})
		if got.MinVersion != tls.VersionTLS12 {
			t.Errorf("MinVersion = %#x, want TLS 1.2", got.MinVersion)
		}
	})

	t.Run("base is cloned and kept", func(t *testing.T) {
		t.Parallel()

		base := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "ca.example.com"}

		got := applyTLS(base, Config{})
		if got == base {
			t.Fatal("applyTLS() returned the caller's config instead of a clone")
		}

		if got.MinVersion != tls.VersionTLS13 {
			t.Errorf("MinVersion = %#x, want the caller's TLS 1.3", got.MinVersion)
		}

		if got.ServerName != "ca.example.com" {
			t.Errorf("ServerName = %q, want it preserved", got.ServerName)
		}
	})

	t.Run("settings are applied", func(t *testing.T) {
		t.Parallel()

		got := applyTLS(nil, Config{RootCAs: pool, TLSSkipVerify: true})

		if got.RootCAs != pool {
			t.Error("RootCAs was not applied")
		}

		if !got.InsecureSkipVerify {
			t.Error("InsecureSkipVerify was not applied")
		}
	})
}

func TestAuthModeName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		mode AuthMode
		want string
	}{
		"auto":  {mode: AuthAuto, want: "AuthAuto"},
		"basic": {mode: AuthBasic, want: "AuthBasic"},
		"ntlm":  {mode: AuthNTLM, want: "AuthNTLM"},
		"other": {mode: AuthMode(9), want: "AuthAuto"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := authModeName(test.mode); got != test.want {
				t.Errorf("authModeName(%d) = %q, want %q", int(test.mode), got, test.want)
			}
		})
	}
}

// roundTripFunc adapts a function to [http.RoundTripper], so a test can answer
// a request without a server.
type roundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip calls the function.
func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// TestSuppliedClientOwnsAuthentication pins the extension point that lets a
// caller bring its own NTLM implementation, which is what a deployment whose IIS
// requires channel binding has to do: the client uses the supplied HTTP client
// as given, and still puts the credentials on the request as a Basic header,
// which is where a negotiator reads them from.
func TestSuppliedClientOwnsAuthentication(t *testing.T) {
	t.Parallel()

	var sawCredentials bool

	negotiator := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		username, password, ok := request.BasicAuth()
		if !ok || username != `EXAMPLE\svc-adcs` || password != "changeme" {
			return nil, errors.New("the supplied transport could not read the credentials")
		}

		sawCredentials = true

		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/html; charset=utf-8"}},
			Body: io.NopCloser(strings.NewReader(`<html><body>
<select name="lbCertTemplate" id="lbCertTemplateID">
<option value="E;WebServer;1;2;0;16;0;0;Provider;;;;;Web Server">Web Server</option>
</select></body></html>`)),
			Request: request,
		}, nil
	})

	client := newTestClient(t, Config{
		BaseURL:    "https://ca.example.com/certsrv/",
		Username:   `EXAMPLE\svc-adcs`,
		Password:   "changeme",
		Auth:       AuthAuto,
		HTTPClient: &http.Client{Transport: negotiator},
	})

	names, err := client.ListTemplateNames(t.Context())
	if err != nil {
		t.Fatalf("ListTemplateNames() error = %v, want success", err)
	}

	if !sawCredentials {
		t.Error("the supplied transport never saw the credentials in a Basic header")
	}

	if len(names) != 1 || names[0] != "WebServer" {
		t.Errorf("ListTemplateNames() = %v, want [WebServer]", names)
	}
}
