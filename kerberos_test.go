package adcs

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jcmturner/gokrb5/v8/config"
)

// kerberosTestToken is the header value the fake ticket source produces, so a
// test can tell the value the transport set apart from one the caller set.
const kerberosTestToken = "Negotiate fake-token"

// fakeKerberosTickets is the [kerberosTicketSource] substitute of the transport
// tests: it records what it was asked for and fails on demand, so that no unit
// test needs a key distribution centre.
type fakeKerberosTickets struct {
	// mu guards the fields below, so that a test can share the fake with a
	// transport whose handlers run on other goroutines.
	mu sync.Mutex
	// authorizeCalls and renewCalls count the calls, which is how a test says
	// "once" or "never".
	authorizeCalls int
	renewCalls     int
	// spns records the service principal name of every authorize call.
	spns []string
	// errs are the failures authorize returns before it starts succeeding,
	// one per call. A nil entry performs the call normally.
	errs []error
}

// authorize records the call, fails when the test asked it to, and otherwise
// sets the token an HTTP service would accept.
func (f *fakeKerberosTickets) authorize(request *http.Request, spn string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.authorizeCalls++
	f.spns = append(f.spns, spn)

	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]

		if err != nil {
			return err
		}
	}

	request.Header.Set("Authorization", kerberosTestToken)

	return nil
}

// renew records the renewal.
func (f *fakeKerberosTickets) renew() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.renewCalls++
}

// snapshot returns the counters and the recorded service principal names.
func (f *fakeKerberosTickets) snapshot() (authorizes, renews int, spns []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.authorizeCalls, f.renewCalls, append([]string(nil), f.spns...)
}

// recordingTransport is an [http.RoundTripper] whose answer the test supplies.
// It records the authorization header of each request, which is how a test
// checks what reached the base transport.
type recordingTransport struct {
	// err, when set, is returned for every request.
	err error
	// calls counts the requests that reached the transport.
	calls int
	// authorizations records the Authorization header of each call.
	authorizations []string
}

// RoundTrip answers the request according to the test's configuration.
func (r *recordingTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	r.calls++
	r.authorizations = append(r.authorizations, request.Header.Get("Authorization"))

	if r.err != nil {
		return nil, r.err
	}

	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       http.NoBody,
		Request:    request,
	}, nil
}

// TestKerberosTransportSetsNegotiateToken checks the property the pre-emptive
// design exists for: the Negotiate token is on the request before the base
// transport sends it, and the body the caller built arrives unchanged.
func TestKerberosTransportSetsNegotiateToken(t *testing.T) {
	t.Parallel()

	const payload = "<soap>body&amp;more</soap>"

	observed := make(chan [2]string, 1)

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		observed <- [2]string{request.Header.Get("Authorization"), string(body)}
		writer.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	tickets := &fakeKerberosTickets{}

	client := &http.Client{Transport: &kerberosTransport{
		base:    http.DefaultTransport,
		tickets: tickets,
	}}

	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, strings.NewReader(payload))
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() = %v, want no error", err)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("client.Do() = %v, want no error", err)
	}

	defer func() { _ = response.Body.Close() }()

	got := <-observed
	if got[0] != kerberosTestToken {
		t.Errorf("Authorization = %q, want %q", got[0], kerberosTestToken)
	}

	if got[1] != payload {
		t.Errorf("body = %q, want the request body unchanged: %q", got[1], payload)
	}

	authorizes, renews, spns := tickets.snapshot()
	if authorizes != 1 {
		t.Errorf("authorize calls = %d, want exactly one pre-emptive call", authorizes)
	}

	if renews != 0 {
		t.Errorf("renew calls = %d, want none for a successful exchange", renews)
	}

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("url.Parse(server.URL) = %v, want no error", err)
	}

	if want := "HTTP/" + serverURL.Hostname(); len(spns) != 1 || spns[0] != want {
		t.Errorf("SPNs = %v, want [%q]", spns, want)
	}
}

// TestKerberosTransportPreservesAuthorizationHeader checks that the transport
// leaves an authenticated request alone: the caller may have supplied a
// credential this transport cannot reproduce.
func TestKerberosTransportPreservesAuthorizationHeader(t *testing.T) {
	t.Parallel()

	const original = "Basic dXNlcjpwYXNz"

	base := &recordingTransport{}
	tickets := &fakeKerberosTickets{}

	transport := &kerberosTransport{base: base, tickets: tickets}

	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/CEP", nil)
	request.Header.Set("Authorization", original)

	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatalf("RoundTrip() = %v, want no error", err)
	}

	defer func() { _ = response.Body.Close() }()

	if want := []string{original}; len(base.authorizations) != 1 || base.authorizations[0] != want[0] {
		t.Errorf("Authorization headers reaching the base transport = %v, want %v", base.authorizations, want)
	}

	authorizes, renews, _ := tickets.snapshot()
	if authorizes != 0 || renews != 0 {
		t.Errorf("authorize calls = %d and renew calls = %d, want both zero", authorizes, renews)
	}
}

// TestKerberosServicePrincipalName pins the derivation of the default service
// principal name and the spelling a configured override receives.
func TestKerberosServicePrincipalName(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		host        string
		requestHost string
		override    string
		want        string
	}{
		"host with port": {
			host: "ca.example.com:8443",
			want: "HTTP/ca.example.com",
		},
		"host without port": {
			host: "ca.example.com",
			want: "HTTP/ca.example.com",
		},
		"uppercase host": {
			host: "CA.Example.COM",
			want: "HTTP/ca.example.com",
		},
		"trailing dot": {
			host: "ca.example.com.",
			want: "HTTP/ca.example.com",
		},
		"trailing dot with port": {
			host: "ca.example.com.:8443",
			want: "HTTP/ca.example.com",
		},
		"ipv6 host with port": {
			host: "[fd97:1625:9eb0::325]:443",
			want: "HTTP/fd97:1625:9eb0::325",
		},
		"ipv6 host without port": {
			host: "[fd97:1625:9eb0::325]",
			want: "HTTP/fd97:1625:9eb0::325",
		},
		"request host fallback": {
			requestHost: "CA.Example.COM:443",
			want:        "HTTP/ca.example.com",
		},
		"explicit override wins": {
			host:     "ca.example.com",
			override: "HTTP/other.example.com",
			want:     "HTTP/other.example.com",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			request := &http.Request{
				Host: test.requestHost,
				URL:  &url.URL{Host: test.host},
			}

			transport := &kerberosTransport{spnOverride: test.override}

			if got := transport.servicePrincipalName(request); got != test.want {
				t.Errorf("servicePrincipalName() = %q, want %q", got, test.want)
			}
		})
	}
}

// TestKerberosNormalizeUsername pins the reduction of a configured user name to
// the account name a principal is built from.
func TestKerberosNormalizeUsername(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		input string
		want  string
	}{
		"plain name":             {input: "svc-adcs", want: "svc-adcs"},
		"domain prefix":          {input: `EXAMPLE\svc-adcs`, want: "svc-adcs"},
		"lowercase domain":       {input: `example\svc-adcs`, want: "svc-adcs"},
		"user principal name":    {input: "svc-adcs@EXAMPLE.COM", want: "svc-adcs"},
		"prefix and realm":       {input: `EXAMPLE\svc-adcs@EXAMPLE.COM`, want: "svc-adcs"},
		"surrounding whitespace": {input: "  svc-adcs  ", want: "svc-adcs"},
		"mixed case account":     {input: `Example\Administrator`, want: "Administrator"},
		"empty name":             {input: "", want: ""},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := normalizeKerberosUsername(test.input); got != test.want {
				t.Errorf("normalizeKerberosUsername(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

// TestKerberosTransportRenewsAndRetriesOnce checks the one repair the transport
// attempts: a stale ticket is followed by a single renewal and a single retry,
// and a second failure is returned instead of looping.
func TestKerberosTransportRenewsAndRetriesOnce(t *testing.T) {
	t.Parallel()

	t.Run("first attempt fails then succeeds", func(t *testing.T) {
		t.Parallel()

		base := &recordingTransport{}
		tickets := &fakeKerberosTickets{errs: []error{errors.New("ticket expired")}}

		transport := &kerberosTransport{base: base, tickets: tickets}

		response, err := transport.RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/CEP", nil))
		if err != nil {
			t.Fatalf("RoundTrip() = %v, want no error", err)
		}

		defer func() { _ = response.Body.Close() }()

		authorizes, renews, _ := tickets.snapshot()
		if authorizes != 2 {
			t.Errorf("authorize calls = %d, want two (one retry)", authorizes)
		}

		if renews != 1 {
			t.Errorf("renew calls = %d, want exactly one", renews)
		}

		if base.calls != 1 {
			t.Errorf("base transport calls = %d, want one, the retry is the only send", base.calls)
		}

		if got := base.authorizations; len(got) != 1 || got[0] != kerberosTestToken {
			t.Errorf("Authorization headers reaching the base transport = %v, want [%q]", got, kerberosTestToken)
		}
	})

	t.Run("both attempts fail", func(t *testing.T) {
		t.Parallel()

		first, second := errors.New("first failure"), errors.New("second failure")

		base := &recordingTransport{}
		tickets := &fakeKerberosTickets{errs: []error{first, second}}

		transport := &kerberosTransport{base: base, tickets: tickets}

		response, err := transport.RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/CEP", nil))
		if response != nil {
			_ = response.Body.Close()
		}

		if !errors.Is(err, second) {
			t.Errorf("RoundTrip() = %v, want the second failure %v", err, second)
		}

		authorizes, renews, _ := tickets.snapshot()
		if authorizes != 2 || renews != 1 {
			t.Errorf("authorize calls = %d and renew calls = %d, want 2 and 1", authorizes, renews)
		}

		if base.calls != 0 {
			t.Errorf("base transport calls = %d, want none: the ticket was never obtained", base.calls)
		}
	})
}

// TestKerberosTransportDoesNotRetryBaseErrors documents where the retry stops.
//
// The retry exists for a stale ticket, which the ticket source reports before
// the request is sent. A failure of the base transport may have consumed the
// request body already, so retrying it could send a truncated request: the
// transport reports it instead.
func TestKerberosTransportDoesNotRetryBaseErrors(t *testing.T) {
	t.Parallel()

	base := &recordingTransport{err: io.ErrUnexpectedEOF}
	tickets := &fakeKerberosTickets{}

	transport := &kerberosTransport{base: base, tickets: tickets}

	response, err := transport.RoundTrip(httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://ca.example.com/CES", strings.NewReader("body")))
	if response != nil {
		_ = response.Body.Close()
	}

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("RoundTrip() = %v, want %v", err, io.ErrUnexpectedEOF)
	}

	authorizes, renews, _ := tickets.snapshot()
	if authorizes != 1 || renews != 0 {
		t.Errorf("authorize calls = %d and renew calls = %d, want 1 and 0", authorizes, renews)
	}

	if base.calls != 1 {
		t.Errorf("base transport calls = %d, want one", base.calls)
	}
}

// TestKerberosTransportWiring checks that the configuration reaches the
// session in the normalized form the login expects, and that the login stays
// lazy.
func TestKerberosTransportWiring(t *testing.T) {
	t.Parallel()

	base := &recordingTransport{}
	transport := newKerberosTransport(base, Config{
		Username:           `  EXAMPLE\svc-adcs  `,
		Password:           "changeme",
		KerberosRealm:      "  EXAMPLE.COM  ",
		KerberosConfigFile: "  /etc/krb5.conf  ",
		KerberosSPN:        "  HTTP/other.example.com  ",
	})

	kerberos, ok := transport.(*kerberosTransport)
	if !ok {
		t.Fatalf("newKerberosTransport() = %T, want *kerberosTransport", transport)
	}

	if kerberos.base != base {
		t.Errorf("base transport is %T, want the supplied one", kerberos.base)
	}

	if got, want := kerberos.spnOverride, "HTTP/other.example.com"; got != want {
		t.Errorf("spnOverride = %q, want %q", got, want)
	}

	session, ok := kerberos.tickets.(*kerberosSession)
	if !ok {
		t.Fatalf("tickets = %T, want *kerberosSession", kerberos.tickets)
	}

	if got, want := session.username, "svc-adcs"; got != want {
		t.Errorf("username = %q, want %q", got, want)
	}

	if got, want := session.realm, "EXAMPLE.COM"; got != want {
		t.Errorf("realm = %q, want %q", got, want)
	}

	if got, want := session.configFile, "/etc/krb5.conf"; got != want {
		t.Errorf("configFile = %q, want %q", got, want)
	}

	if !kerberosSessionHasNoClient(session) {
		t.Error("a client was built before the first request, want a lazy login")
	}
}

// kerberosSessionHasNoClient reports whether the session holds no client.
//
// It exists so the test can assert on the unexported field while taking the
// lock that guards it.
func kerberosSessionHasNoClient(session *kerberosSession) bool {
	session.mu.Lock()
	defer session.mu.Unlock()

	return session.client == nil
}

// TestKerberosSessionLazyClient checks that the session builds its gokrb5 client
// exactly once, with the normalized credentials, and forgets it on renewal.
//
// The client is built from the krb5 configuration alone, and the default
// configuration is generated from the realm, so no KDC is contacted.
func TestKerberosSessionLazyClient(t *testing.T) {
	t.Parallel()

	session := &kerberosSession{
		username: "svc-adcs",
		realm:    "EXAMPLE.COM",
		password: "changeme",
	}

	first, err := session.kerberosClientLocked()
	if err != nil {
		t.Fatalf("kerberosClientLocked() = %v, want no error", err)
	}

	if got, want := first.Credentials.UserName(), "svc-adcs"; got != want {
		t.Errorf("client user name = %q, want %q", got, want)
	}

	if got, want := first.Credentials.Realm(), "EXAMPLE.COM"; got != want {
		t.Errorf("client realm = %q, want %q", got, want)
	}

	if !first.Credentials.HasPassword() {
		t.Error("client has no password credential, want the configured one")
	}

	if session.krb5 == nil || !session.krb5.LibDefaults.DNSLookupKDC {
		t.Error("default krb5 configuration does not look the KDC up through DNS SRV")
	}

	second, err := session.kerberosClientLocked()
	if err != nil {
		t.Fatalf("second kerberosClientLocked() = %v, want no error", err)
	}

	if second != first {
		t.Error("a second client was built, want the cached one")
	}

	session.renew()

	if !kerberosSessionHasNoClient(session) {
		t.Error("client is still cached after renew(), want it discarded")
	}

	if got := first.Credentials.UserName(); got != "" {
		t.Errorf("discarded client user name = %q, want it destroyed", got)
	}

	// A renewal of a session that has no client is not an error and must not
	// panic, because the retry path renews unconditionally.
	session.renew()
}

// TestKerberosSessionConfigFile checks that a configured krb5.conf is loaded and
// that an unreadable one is reported without the password.
func TestKerberosSessionConfigFile(t *testing.T) {
	t.Parallel()

	t.Run("file is loaded", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "krb5.conf")

		const contents = `[libdefaults]
	default_realm = EXAMPLE.COM
	dns_lookup_kdc = false
[realms]
	EXAMPLE.COM = {
		kdc = kdc.example.com:88
	}
`

		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatalf("WriteFile() = %v, want no error", err)
		}

		session := &kerberosSession{
			username:   "svc-adcs",
			realm:      "EXAMPLE.COM",
			password:   "changeme",
			configFile: path,
		}

		kerberosClient, err := session.kerberosClientLocked()
		if err != nil {
			t.Fatalf("kerberosClientLocked() = %v, want no error", err)
		}

		if kerberosClient == nil {
			t.Fatal("kerberosClientLocked() = nil, want a client")
		}

		if got, want := session.krb5.LibDefaults.DefaultRealm, "EXAMPLE.COM"; got != want {
			t.Errorf("default realm = %q, want %q", got, want)
		}

		if len(session.krb5.Realms) != 1 || len(session.krb5.Realms[0].KDC) != 1 {
			t.Fatalf("realms = %+v, want one realm with one KDC", session.krb5.Realms)
		}

		if got, want := session.krb5.Realms[0].KDC[0], "kdc.example.com:88"; got != want {
			t.Errorf("KDC = %q, want %q", got, want)
		}

		// The configuration is loaded once and reused: a second read would
		// re-open the file on every request.
		cached, err := session.krb5ConfigLocked()
		if err != nil {
			t.Fatalf("second krb5ConfigLocked() = %v, want no error", err)
		}

		if cached != session.krb5 {
			t.Error("krb5ConfigLocked() re-read the configuration, want the cached one")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		t.Parallel()

		session := &kerberosSession{
			username:   "svc-adcs",
			realm:      "EXAMPLE.COM",
			password:   "sup3r-s3cret",
			configFile: filepath.Join(t.TempDir(), "missing.conf"),
		}

		_, err := session.kerberosClientLocked()
		if err == nil {
			t.Fatal("kerberosClientLocked() = no error, want a configuration failure")
		}

		if !strings.Contains(err.Error(), "Kerberos configuration") {
			t.Errorf("error = %q, want it to name the Kerberos configuration", err)
		}

		if strings.Contains(err.Error(), "sup3r-s3cret") {
			t.Error("error contains the password, want it never to be reported")
		}

		// The same failure has to reach a caller of the transport unchanged
		// enough to be actionable, without an authorization header left behind
		// on a request that was never authenticated.
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/CEP", nil)

		if err := session.authorize(request, "HTTP/ca.example.com"); err == nil {
			t.Fatal("authorize() = no error, want the configuration failure")
		}

		if got := request.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want none after a failed login", got)
		}
	})

	t.Run("unreachable KDC", func(t *testing.T) {
		t.Parallel()

		// A listener that is closed again yields an address on which nothing
		// listens, so the login fails at once with a connection error instead
		// of reaching a real key distribution centre.
		var listenConfig net.ListenConfig

		listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("Listen() = %v, cannot reserve a closed port", err)
		}

		address := listener.Addr().String()
		_ = listener.Close()

		path := filepath.Join(t.TempDir(), "krb5.conf")

		contents := "[libdefaults]\n\tdefault_realm = EXAMPLE.COM\n" +
			"\tdns_lookup_kdc = false\n" +
			"\tudp_preference_limit = 1\n" +
			"[realms]\n\tEXAMPLE.COM = {\n\t\tkdc = " + address + "\n\t}\n"

		if writeErr := os.WriteFile(path, []byte(contents), 0o600); writeErr != nil {
			t.Fatalf("WriteFile() = %v, want no error", writeErr)
		}

		session := &kerberosSession{
			username:   "svc-adcs",
			realm:      "EXAMPLE.COM",
			password:   "sup3r-s3cret",
			configFile: path,
		}

		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/CEP", nil)

		err = session.authorize(request, "HTTP/ca.example.com")
		if err == nil {
			t.Fatal("authorize() = no error, want a login failure")
		}

		if !strings.Contains(err.Error(), `obtain a Kerberos service ticket for "HTTP/ca.example.com"`) {
			t.Errorf("error = %q, want it to name the service principal name", err)
		}

		if strings.Contains(err.Error(), "sup3r-s3cret") {
			t.Error("error contains the password, want it never to be reported")
		}

		if got := request.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization = %q, want none after a failed login", got)
		}

		// The failed login is not cached, so a renewal is a no-op rather than a
		// panic on a nil client.
		session.renew()
	})
}

// TestKerberosMinimalConfig checks the generated krb5.conf: the realm it is
// built from, and the DNS SRV discovery the package documents as its default.
func TestKerberosMinimalConfig(t *testing.T) {
	t.Parallel()

	parsed, err := config.NewFromString(minimalKerberosConfig("EXAMPLE.COM"))
	if err != nil {
		t.Fatalf("config.NewFromString(minimalKerberosConfig()) = %v, want no error", err)
	}

	if got, want := parsed.LibDefaults.DefaultRealm, "EXAMPLE.COM"; got != want {
		t.Errorf("default realm = %q, want %q", got, want)
	}

	if !parsed.LibDefaults.DNSLookupKDC {
		t.Error("dns_lookup_kdc is off, want the KDC discovered through DNS SRV")
	}
}
