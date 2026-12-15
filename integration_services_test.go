//go:build integration

package adcs

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// Environment variables of the SOAP integration tests. They are separate from
// the web-enrollment ones because a deployment may expose one protocol and not
// the other, and because the endpoints are not derivable from one another.
const (
	envCEPURL       = "ADCS_CEP_URL"
	envCESURL       = "ADCS_CES_URL"
	envCESTemplate  = "ADCS_CES_TEMPLATE"
	envCESEnroll    = "ADCS_CES_ENROLL"
	envCESRequestID = "ADCS_CES_REQUEST_ID"
)

// serviceConfig returns the configuration shared by the SOAP integration tests.
// It reads the same credential variables as TestIntegration.
func serviceConfig(t *testing.T, baseURL string) Config {
	t.Helper()

	cfg := Config{
		BaseURL:  baseURL,
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	}

	if os.Getenv("ADCS_INSECURE") != "" {
		cfg.TLSSkipVerify = true
	}

	if path := os.Getenv("ADCS_ROOT_CA"); path != "" {
		pemData, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read ADCS_ROOT_CA: %v", err)
		}

		cfg.RootCAPEM = pemData
	}

	return cfg
}

// TestIntegrationCEP exercises a live certificate enrollment policy service.
//
// It performs one read, so it is safe to point at a production service, and it
// skips when ADCS_CEP_URL is unset.
//
// Run it with:
//
//	ADCS_CEP_URL=https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP \
//	go test -tags=integration -race -run TestIntegrationCEP .
func TestIntegrationCEP(t *testing.T) {
	endpoint := os.Getenv(envCEPURL)
	if endpoint == "" {
		t.Skip("ADCS_CEP_URL is not set, skipping the live policy-service test")
	}

	client, err := NewPolicyClient(serviceConfig(t, endpoint))
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	ctx := t.Context()

	response, err := client.GetPolicies(ctx)
	if err != nil {
		t.Fatalf("GetPolicies() = %v, want no error", err)
	}

	if response.PolicyID == "" {
		t.Error("PolicyID is empty, want the identifier of the collection")
	}

	if response.NextUpdate <= 0 {
		t.Errorf("NextUpdate = %v, want a positive interval", response.NextUpdate)
	}

	if len(response.Policies) == 0 {
		t.Fatal("the service publishes no policy")
	}

	t.Logf("the service publishes %d policies under %s", len(response.Policies), response.PolicyID)

	names := make([]string, 0, len(response.Policies))

	for _, policy := range response.Policies {
		if policy.Name == "" {
			t.Errorf("a policy carries no name: %+v", policy)
		}

		if policy.OID == "" {
			t.Errorf("policy %q carries no resolved template OID", policy.Name)
		}

		if policy.Validity <= 0 {
			t.Errorf("policy %q has validity %v", policy.Name, policy.Validity)
		}

		t.Logf("  %-30s oid=%s enroll=%t autoEnroll=%t schema=%d",
			policy.Name, policy.OID, policy.Enroll, policy.AutoEnroll, policy.Schema)

		names = append(names, policy.Name)
	}

	if len(response.Authorities) == 0 {
		t.Fatal("the answer carries no issuing certificate authority")
	}

	for _, authority := range response.Authorities {
		if authority.Certificate == nil {
			t.Errorf("authority %d carries no certificate", authority.ReferenceID)

			continue
		}

		for _, uri := range authority.URIs {
			if uri.URL == "" {
				t.Errorf("authority %d carries an empty enrollment URI", authority.ReferenceID)
			}

			t.Logf("  CES %s (authentication %v, priority %d, renewalOnly %t)",
				uri.URL, uri.ClientAuthentication, uri.Priority, uri.RenewalOnly)
		}
	}

	t.Run("cached request", func(t *testing.T) {
		// Asking with a last-update time in the future is the documented way to
		// be told that the collection has not changed since the caller's copy.
		cached, err := client.GetPoliciesSince(ctx, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatalf("GetPoliciesSince() = %v, want no error", err)
		}

		if !cached.NotChanged {
			t.Errorf("GetPoliciesSince(future): notChanged = false, want true")
		}
	})
}

// TestIntegrationCES exercises a live certificate enrollment service.
//
// The default check is a request-status read, which is safe. Submitting a
// request creates one on the certificate authority — and, on a template that
// requires approval, a pending request — so it only runs when ADCS_CES_ENROLL is
// explicitly set. ADCS_CES_REQUEST_ID names an existing request to check.
//
// Run it with:
//
//	ADCS_CES_URL=https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
//	ADCS_CES_ENROLL=1 ADCS_CES_TEMPLATE=WebServer \
//	go test -tags=integration -race -run TestIntegrationCES .
func TestIntegrationCES(t *testing.T) {
	endpoint := os.Getenv(envCESURL)
	if endpoint == "" {
		t.Skip("ADCS_CES_URL is not set, skipping the live enrollment-service test")
	}

	client, err := NewEnrollmentClient(serviceConfig(t, endpoint))
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	ctx := t.Context()

	if raw := os.Getenv(envCESRequestID); raw != "" {
		var requestID int
		for _, digit := range raw {
			requestID = requestID*10 + int(digit-'0')
		}

		response, err := client.CheckRequest(ctx, requestID)
		if err != nil {
			t.Fatalf("CheckRequest(%d) = %v, want no error", requestID, err)
		}

		t.Logf("request %d: status=%v disposition=%q certificate=%d bytes",
			response.RequestID, response.Status, response.DispositionMessage, len(response.Certificate))
	}

	if os.Getenv(envCESEnroll) == "" {
		t.Skip("ADCS_CES_ENROLL is not set; a submission would create a request on the CA")
	}

	template := cmp.Or(os.Getenv(envCESTemplate), "WebServer")

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "integration.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create the certificate request: %v", err)
	}

	response, err := client.SubmitRequest(ctx, csrDER, template)
	if err != nil {
		t.Fatalf("SubmitRequest(%q) = %v, want no error", template, err)
	}

	t.Logf("template %q: status=%v request=%d disposition=%q certificate=%d bytes chain=%d bytes",
		template, response.Status, response.RequestID,
		response.DispositionMessage, len(response.Certificate), len(response.Chain))

	if response.Status == StatusUnknown {
		t.Fatalf("the disposition %q was not classified", response.DispositionMessage)
	}

	if response.Status == StatusIssued {
		block, _ := pem.Decode(response.Certificate)
		if block == nil {
			t.Fatal("an issued response carries no PEM certificate")
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("parse the issued certificate: %v", err)
		}

		if got, want := certificate.Subject.CommonName, "integration.example.com"; got != want {
			t.Errorf("issued CommonName = %q, want %q", got, want)
		}
	}

	if response.RequestID > 0 {
		checked, err := client.CheckRequest(ctx, response.RequestID)
		if err != nil {
			t.Fatalf("CheckRequest(%d) = %v, want no error", response.RequestID, err)
		}

		t.Logf("re-checked request %d: status=%v disposition=%q",
			checked.RequestID, checked.Status, checked.DispositionMessage)
	}
}

// Environment variables of the message-authentication tests. They name the
// endpoints the administrator installed with the username AuthenticationType,
// which the client reaches with a WS-Security username token instead of the
// transport.
const (
	envCEPUsernameURL = "ADCS_CEP_USERNAME_URL"
	envCESUsernameURL = "ADCS_CES_USERNAME_URL"
)

// usernameServiceConfig returns the configuration for a username-mode endpoint.
func usernameServiceConfig(t *testing.T, baseURL string) Config {
	t.Helper()

	cfg := serviceConfig(t, baseURL)
	cfg.Auth = AuthUsernamePassword

	if cfg.Username == "" || cfg.Password == "" {
		t.Skip("ADCS_USERNAME and ADCS_PASSWORD are required by the username-mode tests")
	}

	return cfg
}

// TestIntegrationCEPUsername exercises a policy service installed with username
// authentication, which authenticates with a WS-Security token in the message
// rather than at the transport.
//
// It performs one read and skips when ADCS_CEP_USERNAME_URL is unset.
func TestIntegrationCEPUsername(t *testing.T) {
	endpoint := os.Getenv(envCEPUsernameURL)
	if endpoint == "" {
		t.Skip("ADCS_CEP_USERNAME_URL is not set, skipping the live username-mode policy-service test")
	}

	client, err := NewPolicyClient(usernameServiceConfig(t, endpoint))
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	response, err := client.GetPolicies(t.Context())
	if err != nil {
		t.Fatalf("GetPolicies() with a WS-Security token = %v, want no error", err)
	}

	if response.PolicyID == "" || len(response.Policies) == 0 {
		t.Fatalf("GetPolicies() = %+v, want a policy collection", response)
	}

	t.Logf("username-mode policy service publishes %d policies under %s",
		len(response.Policies), response.PolicyID)
}

// TestIntegrationCESUsername exercises an enrollment service installed with
// username authentication.
//
// The status check is a read; a submission creates a request on the CA, so it
// only runs when ADCS_CES_ENROLL is also set.
func TestIntegrationCESUsername(t *testing.T) {
	endpoint := os.Getenv(envCESUsernameURL)
	if endpoint == "" {
		t.Skip("ADCS_CES_USERNAME_URL is not set, skipping the live username-mode enrollment-service test")
	}

	client, err := NewEnrollmentClient(usernameServiceConfig(t, endpoint))
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	ctx := t.Context()

	if raw := os.Getenv(envCESRequestID); raw != "" {
		requestID := 0
		for _, digit := range raw {
			requestID = requestID*10 + int(digit-'0')
		}

		response, err := client.CheckRequest(ctx, requestID)
		if err != nil {
			t.Fatalf("CheckRequest(%d) = %v, want no error", requestID, err)
		}

		t.Logf("username-mode request %d: status=%v disposition=%q",
			response.RequestID, response.Status, response.DispositionMessage)
	}

	if os.Getenv(envCESEnroll) == "" {
		t.Skip("ADCS_CES_ENROLL is not set; a submission would create a request on the CA")
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "username-mode.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create the certificate request: %v", err)
	}

	response, err := client.SubmitRequest(ctx, csrDER, cmp.Or(os.Getenv(envCESTemplate), "WebServer"))
	if err != nil {
		t.Fatalf("SubmitRequest() with a WS-Security token = %v, want no error", err)
	}

	t.Logf("username-mode enrollment: status=%v request=%d disposition=%q certificate=%d bytes",
		response.Status, response.RequestID, response.DispositionMessage, len(response.Certificate))

	if response.Status == StatusUnknown {
		t.Fatalf("the disposition %q was not classified", response.DispositionMessage)
	}

	if response.Status == StatusIssued && len(response.Certificate) == 0 {
		t.Fatal("an issued username-mode response carries no certificate")
	}
}

// Environment variables of the Kerberos integration test. Kerberos needs the
// realm to authenticate against and, on a host whose resolver does not serve the
// domain's SRV records, an explicit krb5.conf naming the KDC.
const (
	envKerberosRealm = "ADCS_KERBEROS_REALM"
	envKerberosConf  = "ADCS_KERBEROS_CONFIG"
	envKerberosSPN   = "ADCS_KERBEROS_SPN"
)

// TestIntegrationKerberos exercises real Kerberos authentication, which differs
// from AuthNTLM in that the client obtains a service ticket from the key
// distribution centre instead of negotiating the NTLM handshake.
//
// It performs one read and skips when ADCS_KERBEROS_REALM is unset.
func TestIntegrationKerberos(t *testing.T) {
	realm := os.Getenv(envKerberosRealm)
	if realm == "" {
		t.Skip("ADCS_KERBEROS_REALM is not set, skipping the live Kerberos test")
	}

	endpoint := os.Getenv(envCEPURL)
	if endpoint == "" {
		t.Skip("ADCS_CEP_URL is not set, skipping the live Kerberos test")
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthKerberos
	cfg.KerberosRealm = realm
	cfg.KerberosConfigFile = os.Getenv(envKerberosConf)
	cfg.KerberosSPN = os.Getenv(envKerberosSPN)

	if cfg.Username == "" || cfg.Password == "" {
		t.Skip("ADCS_USERNAME and ADCS_PASSWORD are required by the Kerberos test")
	}

	t.Run("policy service", func(t *testing.T) {
		client, err := NewPolicyClient(cfg)
		if err != nil {
			t.Fatalf("NewPolicyClient() = %v, want no error", err)
		}

		response, err := client.GetPolicies(t.Context())
		if err != nil {
			t.Fatalf("GetPolicies() over Kerberos = %v, want no error", err)
		}

		if len(response.Policies) == 0 {
			t.Fatal("the policy service published no policy")
		}

		t.Logf("Kerberos policy discovery: %d policies under %s", len(response.Policies), response.PolicyID)
	})

	t.Run("enrollment service", func(t *testing.T) {
		cesEndpoint := os.Getenv(envCESURL)
		if cesEndpoint == "" {
			t.Skip("ADCS_CES_URL is not set")
		}

		if os.Getenv(envCESEnroll) == "" {
			t.Skip("ADCS_CES_ENROLL is not set; a submission would create a request on the CA")
		}

		enrollmentConfig := cfg
		enrollmentConfig.BaseURL = cesEndpoint

		client, err := NewEnrollmentClient(enrollmentConfig)
		if err != nil {
			t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
		}

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate a key: %v", err)
		}

		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "kerberos.example.com"},
		}, key)
		if err != nil {
			t.Fatalf("create the certificate request: %v", err)
		}

		response, err := client.SubmitRequest(t.Context(), csrDER, cmp.Or(os.Getenv(envCESTemplate), "WebServer"))
		if err != nil {
			t.Fatalf("SubmitRequest() over Kerberos = %v, want no error", err)
		}

		t.Logf("Kerberos enrollment: status=%v request=%d certificate=%d bytes",
			response.Status, response.RequestID, len(response.Certificate))

		if response.Status == StatusIssued && len(response.Certificate) == 0 {
			t.Fatal("an issued Kerberos response carries no certificate")
		}
	})
}

// Environment variables of the Digest integration test. Digest authenticates
// against the web-enrollment pages (the SOAP services negotiate Windows or
// message credentials instead), so it reuses ADCS_URL and takes its own
// credentials: the account must be stored with reversible encryption.
const (
	envDigestUsername = "ADCS_DIGEST_USERNAME"
	envDigestPassword = "ADCS_DIGEST_PASSWORD"
)

// TestIntegrationDigest exercises HTTP Digest authentication against the
// web-enrollment pages. The password never crosses the wire, so this is the
// non-NTLM option for a deployment that offers Digest on its virtual directory.
//
// It skips when ADCS_DIGEST_USERNAME is unset.
func TestIntegrationDigest(t *testing.T) {
	username := os.Getenv(envDigestUsername)
	if username == "" {
		t.Skip("ADCS_DIGEST_USERNAME is not set, skipping the live Digest test")
	}

	endpoint := os.Getenv("ADCS_URL")
	if endpoint == "" {
		t.Skip("ADCS_URL is not set, skipping the live Digest test")
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthDigest
	cfg.Username = username
	cfg.Password = os.Getenv(envDigestPassword)

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() = %v, want no error", err)
	}

	// Listing templates is a read on an authenticated page, so it proves the
	// digest exchange completed and the response was not a challenge.
	templates, err := client.ListTemplates(t.Context())
	if err != nil {
		t.Fatalf("ListTemplates() over Digest = %v, want no error", err)
	}

	t.Logf("Digest authentication: %d templates offered", len(templates))

	// A second call must reuse what it already learned rather than start over.
	if _, err := client.GetCACertificate(t.Context()); err != nil {
		t.Fatalf("GetCACertificate() over Digest = %v, want no error", err)
	}
}

// Environment variables of the certificate-authentication test. Certificate
// authentication on a certificate enrollment web service is the key-based
// renewal mode: the instance is installed with -KeyBasedRenewal and the client
// presents a certificate instead of credentials.
const (
	envCEPCertificateURL = "ADCS_CEP_CERTIFICATE_URL"
	envCESCertificateURL = "ADCS_CES_CERTIFICATE_URL"
	// envCESCertificateTemplate names the template the certificate-auth test
	// enrolls into. It is separate from envCESTemplate so that setting the
	// template for this test cannot change what the other enrollment tests use.
	envCESCertificateTemplate = "ADCS_CES_CERTIFICATE_TEMPLATE"
	envClientCertFile         = "ADCS_CLIENT_CERT"
	envClientKeyFile          = "ADCS_CLIENT_KEY"
	// envCESRenewalURL names a certificate enrollment web service installed for
	// key-based renewal, and envCESRenewalTemplate the template to renew into.
	envCESRenewalURL      = "ADCS_CES_RENEWAL_URL"
	envCESRenewalTemplate = "ADCS_CES_RENEWAL_TEMPLATE"
	// envSCEPURL names a SCEP/NDES endpoint, and envSCEPChallenge the shared
	// secret the registration authority issues for an enrollment.
	envSCEPURL       = "ADCS_SCEP_URL"
	envSCEPChallenge = "ADCS_SCEP_CHALLENGE"
)

// TestIntegrationCEPCertificate exercises certificate authentication against a
// policy service installed in key-based-renewal mode.
//
// The certificate is presented during the TLS handshake, so neither a username
// nor a password is configured. In key-based renewal mode the service publishes
// only templates configured for key-based renewal, so an empty policy list is a
// valid answer; what the test proves is that the certificate was accepted.
//
// It skips when ADCS_CEP_CERTIFICATE_URL is unset.
func TestIntegrationCEPCertificate(t *testing.T) {
	endpoint := os.Getenv(envCEPCertificateURL)
	if endpoint == "" {
		t.Skip("ADCS_CEP_CERTIFICATE_URL is not set, skipping the live certificate-auth test")
	}

	certFile := os.Getenv(envClientCertFile)
	keyFile := os.Getenv(envClientKeyFile)
	if certFile == "" || keyFile == "" {
		t.Skip("ADCS_CLIENT_CERT and ADCS_CLIENT_KEY are required by the certificate-auth test")
	}

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load the client certificate: %v", err)
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthAuto
	cfg.Username = ""
	cfg.Password = ""
	cfg.ClientCertificate = &certificate

	client, err := NewPolicyClient(cfg)
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	response, err := client.GetPolicies(t.Context())
	if err != nil {
		t.Fatalf("GetPolicies() with a client certificate = %v, want no error", err)
	}

	// The policy identifier is what an empty key-based-renewal answer still
	// carries, so it distinguishes "accepted, nothing to publish" from a
	// failure that happened to parse.
	if response.PolicyID == "" {
		t.Error("PolicyID is empty, want the identifier of the policy collection")
	}

	t.Logf("certificate authentication accepted: %d policies, %d authorities",
		len(response.Policies), len(response.Authorities))
}

// TestIntegrationCESCertificate exercises certificate authentication against a
// certificate enrollment web service.
//
// The certificate is presented during the TLS handshake instead of a username
// and password, so this proves the transport-level mechanism end to end: a
// certificate is issued, and the same request without the certificate is
// refused by the server.
//
// It skips when ADCS_CES_CERTIFICATE_URL is unset.
func TestIntegrationCESCertificate(t *testing.T) {
	endpoint := os.Getenv(envCESCertificateURL)
	if endpoint == "" {
		t.Skip("ADCS_CES_CERTIFICATE_URL is not set, skipping the live certificate-auth test")
	}

	certFile := os.Getenv(envClientCertFile)
	keyFile := os.Getenv(envClientKeyFile)

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load the client certificate: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "certificate-auth.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create the CSR: %v", err)
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthAuto
	cfg.Username = ""
	cfg.Password = ""
	cfg.ClientCertificate = &certificate

	client, err := NewEnrollmentClient(cfg)
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	response, err := client.SubmitRequest(t.Context(), csr, cmp.Or(os.Getenv(envCESCertificateTemplate), "ClientAuth"))
	if err != nil {
		t.Fatalf("SubmitRequest() with a client certificate = %v, want no error", err)
	}

	if len(response.Certificate) == 0 {
		t.Fatal("the certificate authentication enrollment returned no certificate")
	}

	block, _ := pem.Decode(response.Certificate)
	if block == nil {
		t.Fatal("the issued certificate is not PEM encoded")
	}

	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse the issued certificate: %v", err)
	}

	t.Logf("certificate authentication issued %q from %q", leaf.Subject, leaf.Issuer)

	// Without the certificate the same endpoint must refuse the request: that is
	// what makes the test above evidence of certificate authentication rather
	// than of an anonymous endpoint.
	anonymous := serviceConfig(t, endpoint)
	anonymous.Auth = AuthAuto
	anonymous.Username = ""
	anonymous.Password = ""

	anonymousClient, err := NewEnrollmentClient(anonymous)
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	if _, err := anonymousClient.SubmitRequest(t.Context(), csr, cmp.Or(os.Getenv(envCESCertificateTemplate), "ClientAuth")); err == nil {
		t.Fatal("SubmitRequest() without a client certificate succeeded, want a refusal")
	}
}

// TestIntegrationCESRenew exercises key-based renewal end to end.
//
// The client authenticates with the certificate it is about to replace, wraps a
// renewal request in a PKCS#7 document signed by that certificate's key, and
// the service issues a new certificate. The renewal request itself must be
// built from the existing certificate (its subject and its extensions), which
// is what the certificate being replaced supplies.
//
// It skips when ADCS_CES_RENEWAL_URL is unset.
func TestIntegrationCESRenew(t *testing.T) {
	endpoint := os.Getenv(envCESRenewalURL)
	if endpoint == "" {
		t.Skip("ADCS_CES_RENEWAL_URL is not set, skipping the live renewal test")
	}

	existing, err := tls.LoadX509KeyPair(
		os.Getenv(envClientCertFile),
		os.Getenv(envClientKeyFile),
	)
	if err != nil {
		t.Fatalf("load the certificate to renew: %v", err)
	}

	leaf, err := x509.ParseCertificate(existing.Certificate[0])
	if err != nil {
		t.Fatalf("parse the certificate to renew: %v", err)
	}

	signer, ok := existing.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatal("the certificate to renew has no signer")
	}

	// Build the renewal request from the certificate being replaced: it carries
	// that certificate's subject and the extensions that make it a renewal for
	// the same template. Issued-certificate-only extensions (subject key
	// identifier, authority key identifier, CRL distribution points, AIA) are
	// left out: they describe a certificate, not a request.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         leaf.Subject,
		ExtraExtensions: renewalRequestExtensions(leaf),
	}, signer)
	if err != nil {
		t.Fatalf("create the renewal request: %v", err)
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthAuto
	cfg.Username = ""
	cfg.Password = ""
	cfg.ClientCertificate = &existing

	client, err := NewEnrollmentClient(cfg)
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	response, err := client.Renew(
		t.Context(),
		csr,
		cmp.Or(os.Getenv(envCESRenewalTemplate), "User"),
		Renewal{Certificate: leaf, PrivateKey: signer},
	)
	if err != nil {
		t.Fatalf("Renew() = %v, want no error", err)
	}

	if len(response.Certificate) == 0 {
		t.Fatal("the renewal returned no certificate")
	}

	renewedBlock, _ := pem.Decode(response.Certificate)
	if renewedBlock == nil {
		t.Fatal("the renewed certificate is not PEM encoded")
	}

	renewed, err := x509.ParseCertificate(renewedBlock.Bytes)
	if err != nil {
		t.Fatalf("parse the renewed certificate: %v", err)
	}

	if renewed.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Error("the renewed certificate has the same serial as the one it replaced")
	}

	if renewed.NotAfter.Before(leaf.NotAfter) {
		t.Errorf("the renewed certificate expires sooner (%v) than the original (%v)",
			renewed.NotAfter, leaf.NotAfter)
	}

	t.Logf("renewed %q (serial %v) into serial %v",
		leaf.Subject, leaf.SerialNumber, renewed.SerialNumber)
}

// renewalRequestExtensions returns the extensions of an issued certificate that
// also belong in a renewal request.
//
// A certificate carries extensions a request may not: its key identifiers, its
// revocation and authority information. Copying those into a request produces a
// request the enrollment service refuses, so only the ones that describe the
// enrollment itself are kept.
func renewalRequestExtensions(certificate *x509.Certificate) []pkix.Extension {
	requestable := map[string]bool{
		"2.5.29.15":            true, // key usage
		"2.5.29.17":            true, // subject alternative name
		"2.5.29.37":            true, // extended key usage
		"1.3.6.1.4.1.311.21.7": true, // certificate template name
	}

	extensions := make([]pkix.Extension, 0, len(certificate.Extensions))

	for _, extension := range certificate.Extensions {
		if requestable[extension.Id.String()] {
			extensions = append(extensions, extension)
		}
	}

	return extensions
}

// TestIntegrationSCEP enrolls through a SCEP/NDES endpoint.
//
// The registration authority may require a challenge password; it is read from
// ADCS_SCEP_CHALLENGE and omitted when unset, which an authority that allows
// another form of authorization accepts.
//
// It skips when ADCS_SCEP_URL is unset.
func TestIntegrationSCEP(t *testing.T) {
	endpoint := os.Getenv(envSCEPURL)
	if endpoint == "" {
		t.Skip("ADCS_SCEP_URL is not set, skipping the live SCEP test")
	}

	cfg := serviceConfig(t, endpoint)
	cfg.Auth = AuthAuto
	cfg.Username = ""
	cfg.Password = ""

	client, err := NewSCEPClient(cfg)
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	caps, err := client.GetCACaps(t.Context())
	if err != nil {
		t.Fatalf("GetCACaps() = %v, want no error", err)
	}

	if len(caps) == 0 {
		t.Error("GetCACaps() returned no capabilities")
	}

	authorities, err := client.GetCACert(t.Context())
	if err != nil {
		t.Fatalf("GetCACert() = %v, want no error", err)
	}

	if len(authorities) == 0 {
		t.Fatal("GetCACert() returned no certificates")
	}

	// SCEP carries the request in a CMS envelope that the CA re-encrypts to the
	// requester, so the requester needs an RSA key and a self-signed
	// certificate for it.
	requestKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate the request key: %v", err)
	}

	selfSignedTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scep-requester"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}

	selfSignedDER, err := x509.CreateCertificate(
		rand.Reader, selfSignedTemplate, selfSignedTemplate, &requestKey.PublicKey, requestKey,
	)
	if err != nil {
		t.Fatalf("create the self-signed certificate: %v", err)
	}

	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "scep-enrolled"},
	}, requestKey)
	if err != nil {
		t.Fatalf("create the CSR: %v", err)
	}

	response, err := client.Enroll(t.Context(), csr, SCEPOptions{
		Challenge: os.Getenv(envSCEPChallenge),
		SelfSigned: &tls.Certificate{
			Certificate: [][]byte{selfSignedDER},
			PrivateKey:  requestKey,
		},
	})
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	// A refusal is a status, not an error. An authority that requires a
	// challenge password answers badRequest when none was supplied; that still
	// proves the protocol layers work, so it is reported rather than failed only
	// when the challenge was deliberately left unset.
	if response.Status == StatusError {
		if os.Getenv(envSCEPChallenge) == "" && strings.Contains(response.FailReason, "badRequest") {
			t.Skipf(
				"the registration authority requires a challenge password (set %s to the password the NDES admin page at /certsrv/mscep_admin/ displays): %s",
				envSCEPChallenge, response.FailReason,
			)
		}

		t.Fatalf("Enroll() was refused: %s", response.FailReason)
	}

	if response.Status == StatusPending {
		t.Logf("SCEP request %s is pending approval", response.RequestID)
		return
	}

	if len(response.Certificate) == 0 {
		t.Fatal("the SCEP enrollment returned no certificate")
	}

	block, _ := pem.Decode(response.Certificate)
	if block == nil {
		t.Fatal("the issued certificate is not PEM encoded")
	}

	issued, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse the issued certificate: %v", err)
	}

	if !publicKeysEqual(issued.PublicKey, &requestKey.PublicKey) {
		t.Error("the issued certificate does not carry the request key")
	}

	t.Logf("SCEP issued %q from %q", issued.Subject, issued.Issuer)
}
