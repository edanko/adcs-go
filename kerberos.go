package adcs

import (
	"cmp"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/jcmturner/gokrb5/v8/client"
	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/spnego"
)

// kerberosSPNPrefix is the service class of the service principal name of an
// HTTP server. It is what IIS matches against the account its application pool
// runs as, so it is what the client has to ask the KDC for.
const kerberosSPNPrefix = "HTTP/"

// newKerberosTransport returns a transport that authenticates requests with a
// Kerberos service ticket presented as a SPNEGO "Negotiate" token.
//
// The ticket is obtained before the request is sent rather than in answer to a
// 401 challenge. This package's request bodies are one-shot io.Readers - a SOAP
// envelope, a form - and a RoundTripper cannot replay one that the server's
// challenge arrived after, so answering a challenge would mean buffering every
// body. Obtaining the ticket up front also keeps the cookie jar, the retry
// policy and the HTTP/1.1 pinning in the one place they already live: the
// *http.Client this transport is installed in.
//
// The transport performs no network I/O of its own and reports no error: the
// first request logs in to the key distribution centre (KDC).
func newKerberosTransport(base http.RoundTripper, cfg Config) http.RoundTripper {
	return &kerberosTransport{
		base:        base,
		spnOverride: strings.TrimSpace(cfg.KerberosSPN),
		tickets: &kerberosSession{
			username:   normalizeKerberosUsername(cfg.Username),
			realm:      strings.TrimSpace(cfg.KerberosRealm),
			password:   cfg.Password,
			configFile: strings.TrimSpace(cfg.KerberosConfigFile),
		},
	}
}

// kerberosTransport sets a Negotiate authorization header on a request and
// forwards it to a base transport.
type kerberosTransport struct {
	// base performs the HTTP exchange once the header is set.
	base http.RoundTripper
	// spnOverride is Config.KerberosSPN, or empty to build the service
	// principal name from the request host.
	spnOverride string
	// tickets obtains the authorization header. It is the seam a unit test
	// replaces, so that the transport's handling of the header and of a stale
	// ticket is testable without a KDC.
	tickets kerberosTicketSource
}

// kerberosTicketSource obtains the authorization header of one request. It is
// an interface rather than the gokrb5 client itself so that a test can drive
// the transport without a KDC.
type kerberosTicketSource interface {
	// authorize sets the "Negotiate" authorization header of request.
	authorize(request *http.Request, spn string) error
	// renew discards the cached session, so that the next authorize performs a
	// fresh authentication against the KDC.
	renew()
}

// RoundTrip adds a Negotiate authorization header to request and performs it.
//
// A request that already carries an Authorization header is forwarded unchanged:
// the caller has decided how to authenticate it, and overwriting the header
// would discard, for example, a Basic or a bearer credential.
func (t *kerberosTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.Header.Get("Authorization") != "" {
		return t.base.RoundTrip(request)
	}

	spn := t.servicePrincipalName(request)

	if err := t.tickets.authorize(request, spn); err != nil {
		// One renewal and one retry, never a loop: a cached ticket can stop
		// being accepted before its nominal expiry, when the KDC was restarted,
		// its clock moved or the account password changed, and a fresh login is
		// the one repair available here. The failure happened before the base
		// transport saw the request, so its body is still intact and the very
		// same request can be tried again, which is why a 401 from the server
		// is not what this retry protects against.
		t.tickets.renew()

		if retryErr := t.tickets.authorize(request, spn); retryErr != nil {
			return nil, retryErr
		}
	}

	return t.base.RoundTrip(request)
}

// servicePrincipalName returns the service principal name to request for
// request.
func (t *kerberosTransport) servicePrincipalName(request *http.Request) string {
	if t.spnOverride != "" {
		return t.spnOverride
	}

	return kerberosSPNPrefix + kerberosHost(request)
}

// kerberosHost returns the host of request as a service principal name spells
// it: lower case, without the port and without a trailing dot.
//
// The spelling matters because the host is part of the principal the ticket is
// issued for: "HTTP/ca.example.com" and "HTTP/CA.EXAMPLE.COM." name two SPNs,
// and the KDC knows only the one registered for the service account.
func kerberosHost(request *http.Request) string {
	host := request.Host
	if request.URL != nil {
		host = cmp.Or(request.URL.Host, request.Host)
	}

	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}

	host = strings.TrimSuffix(strings.ToLower(host), ".")

	// An IPv6 literal is bracketed in a URL without a port. The brackets are
	// URL syntax, not part of the name a principal carries.
	if inner, found := strings.CutPrefix(host, "["); found {
		host = strings.TrimSuffix(inner, "]")
	}

	return host
}

// kerberosSession is the Kerberos state of one transport: the client, and the
// krb5 configuration it was built from.
//
// The client is created on first use rather than by [newKerberosTransport],
// which returns an [http.RoundTripper] and so cannot report an error, and
// because building it may need the network: the DNS SRV lookup that finds the
// KDC when no krb5.conf names one. A mutex serialises that lazy creation and
// every header it produces, because the gokrb5 client keeps its tickets in
// maps and does not document itself as safe for concurrent use.
type kerberosSession struct {
	// username, realm, password and configFile mirror the Config fields the
	// Kerberos login is built from.
	username   string
	realm      string
	password   string
	configFile string

	// mu guards the fields below and serialises access to client.
	mu     sync.Mutex
	krb5   *config.Config
	client *client.Client
}

// authorize sets the Negotiate authorization header of request, logging in to
// the KDC on first use.
func (s *kerberosSession) authorize(request *http.Request, spn string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	kerberosClient, err := s.kerberosClientLocked()
	if err != nil {
		return err
	}

	if err := spnego.SetSPNEGOHeader(kerberosClient, request, spn); err != nil {
		return fmt.Errorf("adcs: obtain a Kerberos service ticket for %q: %w", spn, err)
	}

	return nil
}

// renew discards the Kerberos client so that the next authorize performs a
// fresh login.
//
// The client is destroyed rather than merely forgotten: gokrb5 may have started
// the background goroutine that renews its tickets, and dropping the reference
// without stopping it would leak the goroutine for the life of the process.
func (s *kerberosSession) renew() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil {
		s.client.Destroy()
		s.client = nil
	}
}

// kerberosClientLocked returns the Kerberos client, building it on first use.
// The caller holds s.mu.
func (s *kerberosSession) kerberosClientLocked() (*client.Client, error) {
	if s.client != nil {
		return s.client, nil
	}

	krb5, err := s.krb5ConfigLocked()
	if err != nil {
		return nil, err
	}

	// Active Directory has no PA_FX_FAST support of its own; gokrb5's attempt
	// to use it is rejected by a domain controller, and disabling it is what a
	// client of an AD realm needs. It does not prevent pre-authentication,
	// which is what a password login to AD actually uses.
	s.client = client.NewWithPassword(
		s.username,
		s.realm,
		s.password,
		krb5,
		client.DisablePAFXFAST(true),
	)

	return s.client, nil
}

// krb5ConfigLocked returns the krb5 configuration, loading it on first use. The
// caller holds s.mu.
//
// The configured file wins; without one the realm is configured to discover its
// KDC through the DNS SRV records a domain publishes, which is what a host that
// is joined to the domain can do without any local configuration.
func (s *kerberosSession) krb5ConfigLocked() (*config.Config, error) {
	if s.krb5 != nil {
		return s.krb5, nil
	}

	var (
		krb5 *config.Config
		err  error
	)

	if s.configFile != "" {
		krb5, err = config.Load(s.configFile)
	} else {
		krb5, err = config.NewFromString(minimalKerberosConfig(s.realm))
	}

	if err != nil {
		return nil, fmt.Errorf("adcs: load the Kerberos configuration: %w", err)
	}

	s.krb5 = krb5

	return s.krb5, nil
}

// normalizeKerberosUsername reduces a configured user name to the account name
// a Kerberos principal is built from. The realm is configured separately, so a
// "DOMAIN\user" prefix or an "@realm" suffix is removed: either would otherwise
// become part of the principal name, which would name an account that does not
// exist.
func normalizeKerberosUsername(username string) string {
	username = strings.TrimSpace(username)

	if _, account, found := strings.Cut(username, `\`); found {
		username = account
	}

	if account, _, found := strings.Cut(username, "@"); found {
		username = account
	}

	return username
}

// minimalKerberosConfig renders the krb5.conf used when
// [Config.KerberosConfigFile] is empty: the realm, and the instruction to find
// its KDC through the DNS SRV records a domain publishes for it. A realm is the
// DNS name of the domain, so "_kerberos._udp.<realm>" is where a client is
// expected to look.
func minimalKerberosConfig(realm string) string {
	return fmt.Sprintf(`[libdefaults]
	default_realm = %s
	dns_lookup_kdc = true
`, realm)
}
