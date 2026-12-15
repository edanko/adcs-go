package adcs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	ntlmssp "github.com/edanko/go-ntlmssp"
)

// AuthMode selects how the client authenticates to the enrollment server.
type AuthMode int

// Authentication modes.
const (
	// AuthAuto answers whichever challenge the server issues: it sends the
	// configured credentials as Basic authentication when the server asks for
	// Basic, and performs the NTLM/Negotiate exchange when the server asks for
	// that. It is the default and works with both kinds of IIS configuration.
	AuthAuto AuthMode = iota
	// AuthBasic sends Basic authentication pre-emptively and never attempts
	// NTLM.
	AuthBasic
	// AuthNTLM performs NTLM/Negotiate authentication only, so the credentials
	// are never sent as cleartext Basic authentication even if the server asks
	// for it.
	AuthNTLM
	// AuthUsernamePassword authenticates with a WS-Security username token in
	// the SOAP message rather than at the transport, which is the "Message
	// Username and Password Authentication" that a certificate enrollment web
	// service configured for username authentication accepts. The transport is
	// left anonymous, so the endpoint must be a CEP or CES virtual directory
	// installed with that AuthenticationType; the web-enrollment pages cannot
	// use it and [New] rejects it.
	AuthUsernamePassword
	// AuthDigest authenticates with HTTP Digest authentication (RFC 7616), so
	// the password is never sent: the server sends a challenge and the client
	// answers with a hash of it. The IIS virtual directory must have Digest
	// authentication enabled, and the account must be able to be stored with
	// reversible or advanced-digest credentials.
	AuthDigest
	// AuthKerberos authenticates with a Kerberos service ticket presented as a
	// SPNEGO "Negotiate" token, which is real Kerberos rather than the NTLM
	// fallback of [AuthNTLM]. It needs [Config.KerberosRealm] and a reachable
	// key distribution centre.
	AuthKerberos
)

// Config configures a [Client].
//
// BaseURL is the only required field. Everything else has a documented default.
type Config struct {
	// BaseURL is the endpoint the client talks to: the IIS web-enrollment
	// virtual directory for [New], for example
	// "https://ca.example.com/certsrv/", or the web-service endpoint itself for
	// [NewPolicyClient] and [NewEnrollmentClient], for example
	// "https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES". It must be an
	// absolute http or https URL without a query string or fragment; a trailing
	// slash is optional and normalized away.
	BaseURL string
	// Username is the account used to authenticate. It may be a plain user
	// name, a "DOMAIN\user" name or a user principal name.
	Username string
	// Password is the password of Username.
	//
	// With [AuthUsernamePassword] it is carried in the WS-Security header of
	// the SOAP message, which the protocol defines as a plaintext token over
	// TLS: the connection must use https, because the password is not hashed.
	Password string
	// Auth selects the authentication mode. The zero value, [AuthAuto], lets
	// the server choose between Basic and NTLM. [AuthUsernamePassword] is the
	// exception: it authenticates inside the SOAP message and is only valid for
	// [NewPolicyClient] and [NewEnrollmentClient]. [AuthDigest] and
	// [AuthKerberos] authenticate the transport with a digest exchange and a
	// Kerberos service ticket respectively.
	Auth AuthMode
	// KerberosRealm is the Kerberos realm, which for Active Directory is the
	// DNS name of the domain in upper case, for example "CORP.EXAMPLE.COM". It
	// is required by [AuthKerberos] and ignored otherwise.
	KerberosRealm string
	// KerberosConfigFile is the path of a krb5.conf holding the realm to
	// key-distribution-centre mapping. It is optional: when it is empty the
	// realm's KDC is discovered through DNS SRV records, which works on a host
	// that can resolve the domain.
	KerberosConfigFile string
	// KerberosSPN is the service principal name to request, for example
	// "HTTP/ca.example.com". It is optional: when it is empty the name is built
	// from the request host, which is what a deployment expects.
	KerberosSPN string
	// Timeout bounds a single attempt, including the NTLM exchange. Zero
	// selects the default of 30s; a negative value disables the timeout, so
	// that deadlines come from the caller's context alone.
	Timeout time.Duration
	// Retry configures retries for idempotent requests. The zero value retries
	// transient failures twice, with exponential backoff.
	Retry RetryPolicy
	// RootCAs is the trust store used to verify the TLS certificate of the
	// enrollment server. When nil, the host's system store is used.
	//
	// A certificate authority that signs its own web endpoints needs its root
	// here, or in RootCAPEM. The trust anchor has to come from somewhere
	// trustworthy: do not download it from the server being authenticated.
	//
	// It cannot be combined with TLSSkipVerify.
	RootCAs *x509.CertPool
	// RootCAPEM is a PEM bundle of the certificates to trust, as an alternative
	// to RootCAs. It is ignored when RootCAs is set. A bundle that contains no
	// parsable certificate is rejected by [New] rather than silently trusting
	// nothing.
	RootCAPEM []byte
	// TLSSkipVerify disables verification of the server TLS certificate. Use it
	// only in a test environment: it makes the connection unauthenticated.
	//
	// It cannot be combined with RootCAs, with RootCAPEM, or with a
	// TLSConfig.RootCAs.
	TLSSkipVerify bool
	// TLSConfig is an optional base TLS configuration. It is cloned, never
	// modified, and the TLS settings of this struct are applied on top of it. It
	// is ignored when Transport is set to a non-standard RoundTripper. It is
	// where a client certificate, a minimum TLS version or any other TLS setting
	// that this struct does not model is supplied.
	TLSConfig *tls.Config
	// ClientCertificate is presented to a server that requires a client
	// certificate. It is a convenience for the common case of the certificate
	// authentication type: it is appended to the certificates of TLSConfig, so
	// the two may be used together.
	ClientCertificate *tls.Certificate
	// Transport is an advanced option that replaces the transport the client
	// builds. The TLS fields above are applied to it when it is an
	// *http.Transport, by cloning it; any other RoundTripper is used as given.
	Transport http.RoundTripper
	// HTTPClient is an advanced option that replaces the whole HTTP client. It
	// takes precedence over Transport, Timeout and the TLS fields, which are
	// then the caller's responsibility.
	//
	// It is also the way to supply an authentication transport this package does
	// not provide. The client uses HTTPClient exactly as given and adds no
	// authentication of its own; the credentials are still set as a Basic
	// header on each request, which is the form an NTLM negotiator reads them
	// from, so a negotiator wrapped around HTTPClient.Transport composes with
	// this package. That is how a deployment whose IIS requires NTLM channel
	// binding is supported: the caller supplies an implementation that provides
	// it. The one exception is [AuthNTLM], which still strips the Basic header
	// before the request leaves the process, because that mode promises the
	// password is never sent as cleartext.
	HTTPClient *http.Client
	// UserAgent overrides the User-Agent header. It defaults to
	// "adcs/<version>", where the version is read from the build information of
	// the program that imports this module, or from [Version].
	UserAgent string
}

// Tuning defaults.
const (
	// defaultTimeout bounds one attempt when Config.Timeout is zero.
	defaultTimeout = 30 * time.Second
	// defaultDialTimeout bounds establishing a connection for the default
	// transport.
	defaultDialTimeout = 30 * time.Second
	// defaultIdleConnTimeout closes idle connections of the default transport.
	defaultIdleConnTimeout = 90 * time.Second
	// defaultTLSHandshakeTimeout bounds the TLS handshake of the default
	// transport.
	defaultTLSHandshakeTimeout = 10 * time.Second
	// defaultExpectContinueTimeout bounds waiting for a 100-continue response.
	defaultExpectContinueTimeout = time.Second
	// defaultMaxIdleConns is the connection pool size of the default transport.
	defaultMaxIdleConns = 100
)

// normalizeBaseURL validates and normalizes the enrollment server URL.
func normalizeBaseURL(raw string) (string, error) {
	base := strings.TrimSpace(raw)
	if base == "" {
		return "", fmt.Errorf("%w: BaseURL is required", ErrInvalidConfig)
	}

	parsed, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("%w: parse BaseURL: %w", ErrInvalidConfig, err)
	}

	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf(
			"%w: BaseURL %q must use the http or https scheme",
			ErrInvalidConfig, base,
		)
	}

	if parsed.Host == "" {
		return "", fmt.Errorf("%w: BaseURL %q has no host", ErrInvalidConfig, base)
	}

	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf(
			"%w: BaseURL %q must not carry a query string or fragment",
			ErrInvalidConfig, base,
		)
	}

	return strings.TrimSuffix(parsed.String(), "/"), nil
}

// normalizeTimeout applies the documented default and the "negative disables"
// rule to Config.Timeout.
func normalizeTimeout(timeout time.Duration) time.Duration {
	switch {
	case timeout < 0:
		return 0
	case timeout == 0:
		return defaultTimeout
	default:
		return timeout
	}
}

// rootCertPool builds a trust store from a PEM bundle. It reports malformed
// input instead of silently trusting nothing, which is what
// [x509.CertPool.AppendCertsFromPEM] does when given garbage.
func rootCertPool(pemData []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	rest := pemData
	certificates := 0

	for {
		var block *pem.Block

		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			continue
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse RootCAPEM certificate: %w", ErrInvalidConfig, err)
		}

		pool.AddCert(certificate)

		certificates++
	}

	if certificates == 0 {
		return nil, fmt.Errorf("%w: RootCAPEM contains no certificate", ErrInvalidConfig)
	}

	return pool, nil
}

// hasTLSSettings reports whether cfg asks for any TLS customization.
func hasTLSSettings(cfg Config) bool {
	return cfg.RootCAs != nil ||
		len(cfg.RootCAPEM) > 0 ||
		cfg.TLSSkipVerify ||
		cfg.TLSConfig != nil ||
		cfg.ClientCertificate != nil
}

// applyTLS returns a clone of base carrying the TLS settings of cfg, with a
// minimum version of TLS 1.2 unless the caller pinned a higher one.
func applyTLS(base *tls.Config, cfg Config) *tls.Config {
	out := &tls.Config{}
	if base != nil {
		out = base.Clone()
	}

	if out.MinVersion == 0 {
		out.MinVersion = tls.VersionTLS12
	}

	if cfg.RootCAs != nil {
		out.RootCAs = cfg.RootCAs
	}

	if cfg.ClientCertificate != nil {
		out.Certificates = append(out.Certificates, *cfg.ClientCertificate)
	}

	if cfg.TLSSkipVerify {
		// Config.TLSSkipVerify is an explicit, documented opt-in, which is why
		// the insecure setting is annotated instead of being enabled silently.
		// Explicit, documented opt-in via Config.TLSSkipVerify, and the only way
		// to reach a lab CA whose signing certificate cannot be obtained.
		// #nosec G402 -- deliberate, opt-in, and documented in Config.
		out.InsecureSkipVerify = true
	}

	return out
}

// newTransport returns the transport the client uses, with HTTP/2 disabled
// because IIS web-enrollment deployments commonly break on it.
func newTransport(cfg Config) http.RoundTripper {
	if cfg.Transport != nil {
		standard, ok := cfg.Transport.(*http.Transport)
		if !ok || !hasTLSSettings(cfg) {
			return cfg.Transport
		}

		clone := standard.Clone()

		// Config.TLSConfig is the base for the transport's own TLS settings when
		// it carries none, so a caller can supply client certificates without
		// building a whole transport.
		base := clone.TLSClientConfig
		if base == nil {
			base = cfg.TLSConfig
		}

		clone.TLSClientConfig = applyTLS(base, cfg)
		// Cloning a transport leaves it free to negotiate HTTP/2, which the
		// enrollment pages of IIS deployments commonly break on, so the clone is
		// pinned to HTTP/1.1 as well.
		clone.ForceAttemptHTTP2 = false
		clone.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}

		return clone
	}

	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: defaultDialTimeout, KeepAlive: defaultDialTimeout}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          defaultMaxIdleConns,
		IdleConnTimeout:       defaultIdleConnTimeout,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ExpectContinueTimeout: defaultExpectContinueTimeout,
		// Config.TLSConfig is a documented base for the connection: it is where a
		// client certificate, a minimum TLS version or any other TLS setting
		// that Config does not model is supplied.
		TLSClientConfig: applyTLS(cfg.TLSConfig, cfg),
		// An empty TLSNextProto map pins the connection to HTTP/1.1.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
}

// authTransport wraps transport so that the authentication mode is honoured. It
// returns transport unchanged when no NTLM negotiation is configured.
//
// The NTLM negotiator reads the credentials from the request's Basic
// authentication header, so the request builders always set it.
func authTransport(transport http.RoundTripper, cfg Config) http.RoundTripper {
	if cfg.Username == "" {
		return transport
	}

	switch cfg.Auth {
	case AuthDigest:
		// Digest answers a challenge, so the transport performs the exchange.
		return newDigestTransport(transport, cfg)
	case AuthKerberos:
		// Kerberos obtains a service ticket and presents it as a Negotiate
		// token, which is what makes this real Kerberos rather than NTLM.
		return newKerberosTransport(transport, cfg)
	}

	switch cfg.Auth {
	case AuthNTLM:
		// AllowBasicAuth is false, so the negotiator refuses a Basic challenge
		// and never puts the password on the wire as cleartext.
		return ntlmssp.Negotiator{RoundTripper: transport}
	case AuthAuto:
		// Answer whichever challenge the server issues.
		return ntlmssp.Negotiator{RoundTripper: transport, AllowBasicAuth: true}
	default: // AuthBasic, AuthUsernamePassword
		// Basic is sent pre-emptively and never negotiated; a username token
		// authorises the SOAP message, so the transport stays anonymous.
		return transport
	}
}

// newHTTPClient returns the HTTP client and transport the client uses for its
// whole lifetime.
//
// One client is reused for every request because NTLM authentication is bound to
// the connection: a fresh client per request would defeat it.
func newHTTPClient(cfg Config) *http.Client {
	if cfg.HTTPClient != nil {
		// The caller owns authentication as well as the transport, so the client
		// is used exactly as given: no negotiator is added on top of it, which is
		// what lets a caller plug in an NTLM implementation of its own.
		return cfg.HTTPClient
	}

	return &http.Client{
		Timeout:   normalizeTimeout(cfg.Timeout),
		Transport: authTransport(newTransport(cfg), cfg),
	}
}

// New returns a ready-to-use [Client] for the web-enrollment pages of a
// certificate authority. It validates the configuration but performs no network
// calls.
//
// The returned client is safe for concurrent use by multiple goroutines.
func New(cfg Config) (*Client, error) {
	prepared, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	if prepared.Auth == AuthUsernamePassword {
		return nil, fmt.Errorf(
			"%w: the web-enrollment pages cannot use AuthUsernamePassword: "+
				"it authorises a SOAP message, so it is only valid for NewPolicyClient and NewEnrollmentClient",
			ErrInvalidConfig,
		)
	}

	return &Client{
		baseURL: prepared.BaseURL,
		core:    newCore(prepared),
		auth:    prepared.Auth,
	}, nil
}

// normalizeConfig validates a configuration and returns it ready for a client:
// BaseURL is normalized and a RootCAPEM bundle is resolved into a CertPool.
//
// It is the single validation entry point of the package. Every protocol client
// of the package goes through it, so the TLS, credential and authentication
// rules cannot drift between them.
func normalizeConfig(cfg Config) (Config, error) {
	baseURL, err := normalizeBaseURL(cfg.BaseURL)
	if err != nil {
		return Config{}, err
	}

	cfg.BaseURL = baseURL

	switch cfg.Auth {
	case AuthAuto, AuthBasic, AuthNTLM, AuthUsernamePassword, AuthDigest, AuthKerberos:
	default:
		return Config{}, fmt.Errorf("%w: unknown authentication mode %d", ErrInvalidConfig, cfg.Auth)
	}

	if cfg.Auth != AuthAuto && (cfg.Username == "" || cfg.Password == "") {
		return Config{}, fmt.Errorf(
			"%w: %s requires Config.Username and Config.Password",
			ErrInvalidConfig, authModeName(cfg.Auth),
		)
	}

	if cfg.Auth == AuthKerberos && cfg.KerberosRealm == "" {
		return Config{}, fmt.Errorf(
			"%w: AuthKerberos requires Config.KerberosRealm",
			ErrInvalidConfig,
		)
	}

	tlsRootCAs := cfg.TLSConfig != nil && cfg.TLSConfig.RootCAs != nil
	if cfg.TLSSkipVerify && (cfg.RootCAs != nil || len(cfg.RootCAPEM) > 0 || tlsRootCAs) {
		return Config{}, fmt.Errorf(
			"%w: TLSSkipVerify cannot be combined with a custom root CA pool: "+
				"a trust store has no effect when verification is disabled",
			ErrInvalidConfig,
		)
	}

	if cfg.RootCAs == nil && len(cfg.RootCAPEM) > 0 {
		pool, err := rootCertPool(cfg.RootCAPEM)
		if err != nil {
			return Config{}, err
		}

		cfg.RootCAs = pool
	}

	return cfg, nil
}

// authModeName returns the configuration-field spelling of an [AuthMode].
func authModeName(mode AuthMode) string {
	switch mode {
	case AuthBasic:
		return "AuthBasic"
	case AuthNTLM:
		return "AuthNTLM"
	case AuthUsernamePassword:
		return "AuthUsernamePassword"
	case AuthDigest:
		return "AuthDigest"
	case AuthKerberos:
		return "AuthKerberos"
	default:
		return "AuthAuto"
	}
}
