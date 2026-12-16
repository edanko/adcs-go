package adcs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newSelfSignedCertificate issues a self-signed certificate and returns it as a
// TLS certificate together with its parsed form.
func newSelfSignedCertificate(
	t *testing.T,
	commonName string,
	isCA bool,
	usages []x509.ExtKeyUsage,
	ips ...net.IP,
) (tls.Certificate, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           usages,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create a certificate: %v", err)
	}

	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the certificate: %v", err)
	}

	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed
}

// newMTLSServer starts a TLS server that requires a client certificate and
// records the common name of the certificate it was presented.
func newMTLSServer(t *testing.T) (*httptest.Server, func() string) {
	t.Helper()

	serverCertificate, serverX509 := newSelfSignedCertificate(
		t, "server.example.com", true,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, net.ParseIP("127.0.0.1"),
	)

	var peerCommonName string

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peerCommonName = r.TLS.PeerCertificates[0].Subject.CommonName
		}

		writeTestResponse(t, w, cepFixture(t))
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCertificate},
		ClientAuth:   tls.RequireAnyClientCert,
	}
	server.StartTLS()

	t.Cleanup(server.Close)

	pool := x509.NewCertPool()
	pool.AddCert(serverX509)

	return server, func() string { return peerCommonName }
}

func TestClientCertificateAuthentication(t *testing.T) {
	t.Parallel()

	server, peerCommonName := newMTLSServer(t)

	// A certificate enrollment web service can be installed with certificate
	// authentication: the client presents a certificate during the TLS
	// handshake. Config.TLSConfig is the extension point that carries it, and
	// nothing else in the configuration has to change.
	clientCertificate, _ := newSelfSignedCertificate(
		t, "enrollee.example.com", false,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	)

	// The server certificate is self-signed, so it is its own root; trust it
	// through the same TLSConfig that carries the client certificate.
	pool := x509.NewCertPool()
	pool.AddCert(serverCertificateFrom(t, server))

	policy, err := NewPolicyClient(Config{
		BaseURL: server.URL,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{clientCertificate},
			RootCAs:      pool,
		},
	})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	if _, err := policy.GetPolicies(t.Context()); err != nil {
		t.Fatalf("GetPolicies() with a client certificate = %v, want no error", err)
	}

	if got, want := peerCommonName(), "enrollee.example.com"; got != want {
		t.Errorf("the server was presented %q, want %q", got, want)
	}
}

func TestClientCertificateAuthenticationIsRequired(t *testing.T) {
	t.Parallel()

	server, _ := newMTLSServer(t)

	pool := x509.NewCertPool()
	pool.AddCert(serverCertificateFrom(t, server))

	// Without a certificate the server refuses the handshake, so the failure
	// surfaces before any request is sent.
	policy, err := NewPolicyClient(Config{
		BaseURL:   server.URL,
		TLSConfig: &tls.Config{RootCAs: pool},
	})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	_, err = policy.GetPolicies(t.Context())
	if err == nil {
		t.Fatal("GetPolicies() without a client certificate = nil, want a handshake failure")
	}

	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("GetPolicies() = %v, want it to mention the missing certificate", err)
	}
}

func TestTLSConfigIsTheTransportBase(t *testing.T) {
	t.Parallel()

	// Every setting Config does not model has to reach the connection through
	// TLSConfig, so the transport must be seeded from it rather than from an
	// empty configuration.
	base := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "ca.example.com"}

	transport, ok := newTransport(Config{TLSConfig: base}).(*http.Transport)
	if !ok {
		t.Fatalf("newTransport() = %T, want an *http.Transport", transport)
	}

	if got, want := transport.TLSClientConfig.MinVersion, uint16(tls.VersionTLS13); got != want {
		t.Errorf("MinVersion = %#x, want %#x", got, want)
	}

	if got, want := transport.TLSClientConfig.ServerName, "ca.example.com"; got != want {
		t.Errorf("ServerName = %q, want %q", got, want)
	}

	// The caller's configuration is cloned, never modified.
	if base.MinVersion != tls.VersionTLS13 || base.InsecureSkipVerify {
		t.Error("newTransport() modified the caller's TLSConfig")
	}

	// Config's own fields are applied on top of the base.
	override, ok := newTransport(Config{
		TLSConfig:     &tls.Config{ServerName: "ignored.example.com"},
		TLSSkipVerify: true,
	}).(*http.Transport)
	if !ok {
		t.Fatal("newTransport() is not an *http.Transport")
	}

	if !override.TLSClientConfig.InsecureSkipVerify {
		t.Error("Config.TLSSkipVerify was not applied on top of TLSConfig")
	}
}

// serverCertificateFrom returns the certificate the given test server presents.
func serverCertificateFrom(t *testing.T, server *httptest.Server) *x509.Certificate {
	t.Helper()

	state := server.TLS.Clone()

	if len(state.Certificates) == 0 {
		t.Fatal("the test server carries no certificate")
	}

	certificate, err := x509.ParseCertificate(state.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse the server certificate: %v", err)
	}

	return certificate
}
