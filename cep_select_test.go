package adcs

import (
	"crypto/tls"
	"errors"
	"testing"
)

// Endpoints of the policy fixture below. They are placeholders, not real hosts.
const (
	selectionKBRURL         = "https://ca.example.com/ca_KBR_CES/service.svc/CES"
	selectionKerberosURL    = "https://ca.example.com/ca_Kerberos_CES/service.svc/CES"
	selectionUsernameURL    = "https://ca.example.com/ca_UsernamePassword_CES/service.svc/CES"
	selectionCertificateURL = "https://ca.example.com/ca_Certificate_CES/service.svc/CES"
	selectionAnonymousURL   = "https://ca.example.com/ca_Anonymous_CES/service.svc/CES"
)

// selectionPolicy returns a policy shaped like a deployment that publishes one
// endpoint per authentication type plus a renewal-only one, with the endpoint
// order a real policy service returned: the renewal-only endpoint first.
func selectionPolicy() EnrollmentPolicy {
	return EnrollmentPolicy{
		Name:   "WebServer",
		Enroll: true,
		Authorities: []CertificateAuthority{{
			EnrollPermission: true,
			URIs: []CertificateAuthorityURI{
				{
					URL:                  selectionKBRURL,
					ClientAuthentication: ClientAuthenticationCertificate,
					Priority:             1,
					RenewalOnly:          true,
				},
				{
					URL:                  selectionKerberosURL,
					ClientAuthentication: ClientAuthenticationKerberos,
					Priority:             1,
				},
				{
					URL:                  selectionUsernameURL,
					ClientAuthentication: ClientAuthenticationUsernamePassword,
					Priority:             2,
				},
				{
					URL:                  selectionCertificateURL,
					ClientAuthentication: ClientAuthenticationCertificate,
					Priority:             1,
				},
				{
					URL:                  selectionAnonymousURL,
					ClientAuthentication: ClientAuthenticationAnonymous,
					Priority:             3,
				},
			},
		}},
	}
}

func TestPolicyResponseFindPolicy(t *testing.T) {
	t.Parallel()

	response := &PolicyResponse{
		Policies: []EnrollmentPolicy{
			{Name: "WebServer"},
			{Name: "User"},
		},
	}

	tests := []struct {
		name  string
		query string
		want  string
		found bool
	}{
		{name: "exact name", query: "WebServer", want: "WebServer", found: true},
		{name: "case differs", query: "webserver", want: "WebServer", found: true},
		{name: "other policy", query: "User", want: "User", found: true},
		{name: "missing", query: "Machine", found: false},
		{name: "empty", query: "", found: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			policy, found := response.FindPolicy(test.query)
			if found != test.found {
				t.Fatalf("FindPolicy(%q) found = %v, want %v", test.query, found, test.found)
			}

			if policy.Name != test.want {
				t.Errorf("FindPolicy(%q).Name = %q, want %q", test.query, policy.Name, test.want)
			}
		})
	}

	t.Run("nil response", func(t *testing.T) {
		t.Parallel()

		if _, found := (*PolicyResponse)(nil).FindPolicy("WebServer"); found {
			t.Error("FindPolicy on a nil response found a policy, want none")
		}
	})
}

func TestSelectEndpoint(t *testing.T) {
	t.Parallel()

	clientCertificate := &tls.Certificate{}

	tests := map[string]struct {
		policy EnrollmentPolicy
		cfg    Config
		want   string
	}{
		"credentials choose the transport-Kerberos endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{Username: "user", Password: "secret"},
			want:   selectionKerberosURL,
		},
		"NTLM chooses the transport-Kerberos endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{Auth: AuthNTLM, Username: "user", Password: "secret"},
			want:   selectionKerberosURL,
		},
		"real Kerberos chooses the transport-Kerberos endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{Auth: AuthKerberos, Username: "user", Password: "secret", KerberosRealm: "EXAMPLE.COM"},
			want:   selectionKerberosURL,
		},
		"Digest reaches a transport endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{Auth: AuthDigest, Username: "user", Password: "secret"},
			want:   selectionKerberosURL,
		},
		"username token chooses the username endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{Auth: AuthUsernamePassword, Username: "user", Password: "secret"},
			want:   selectionUsernameURL,
		},
		"no credentials choose the anonymous endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{},
			want:   selectionAnonymousURL,
		},
		"client certificate chooses the certificate endpoint": {
			policy: selectionPolicy(),
			cfg:    Config{ClientCertificate: clientCertificate},
			want:   selectionCertificateURL,
		},
		"certificate in the TLS configuration is seen": {
			policy: selectionPolicy(),
			cfg:    Config{TLSConfig: &tls.Config{Certificates: []tls.Certificate{{}}}},
			want:   selectionCertificateURL,
		},
		"GetClientCertificate counts as a certificate": {
			policy: selectionPolicy(),
			cfg: Config{TLSConfig: &tls.Config{
				GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{}, nil
				},
			}},
			want: selectionCertificateURL,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			endpoint, err := test.policy.SelectEndpoint(test.cfg)
			if err != nil {
				t.Fatalf("SelectEndpoint() = %v, want no error", err)
			}

			if endpoint.URL != test.want {
				t.Errorf("SelectEndpoint().URL = %q, want %q", endpoint.URL, test.want)
			}
		})
	}
}

func TestSelectEndpointRanking(t *testing.T) {
	t.Parallel()

	t.Run("lower priority wins regardless of listing order", func(t *testing.T) {
		t.Parallel()

		policy := EnrollmentPolicy{
			Name:   "WebServer",
			Enroll: true,
			Authorities: []CertificateAuthority{{
				EnrollPermission: true,
				URIs: []CertificateAuthorityURI{
					{
						URL:                  "https://ca.example.com/later/service.svc/CES",
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             5,
					},
					{
						URL:                  "https://ca.example.com/earlier/service.svc/CES",
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             2,
					},
				},
			}},
		}

		endpoint, err := policy.SelectEndpoint(Config{Username: "user", Password: "secret"})
		if err != nil {
			t.Fatalf("SelectEndpoint() = %v, want no error", err)
		}

		if want := "https://ca.example.com/earlier/service.svc/CES"; endpoint.URL != want {
			t.Errorf("SelectEndpoint().URL = %q, want %q", endpoint.URL, want)
		}
	})

	t.Run("listing order wins a tie", func(t *testing.T) {
		t.Parallel()

		policy := selectionPolicy()

		// Both the Kerberos and the certificate endpoint have priority 1; a
		// client presenting both reaches both, and the one listed first wins.
		endpoint, err := policy.SelectEndpoint(Config{
			Username:          "user",
			Password:          "secret",
			ClientCertificate: &tls.Certificate{},
		})
		if err != nil {
			t.Fatalf("SelectEndpoint() = %v, want no error", err)
		}

		if endpoint.URL != selectionKerberosURL {
			t.Errorf("SelectEndpoint().URL = %q, want the first listed endpoint %q", endpoint.URL, selectionKerberosURL)
		}
	})

	t.Run("renewal-only endpoint is skipped for a new enrollment", func(t *testing.T) {
		t.Parallel()

		// With only the renewal-only endpoint matching, a new enrollment finds
		// nothing even though the endpoint accepts the certificate.
		policy := EnrollmentPolicy{
			Name:   "WebServer",
			Enroll: true,
			Authorities: []CertificateAuthority{{
				EnrollPermission: true,
				URIs: []CertificateAuthorityURI{{
					URL:                  selectionKBRURL,
					ClientAuthentication: ClientAuthenticationCertificate,
					Priority:             1,
					RenewalOnly:          true,
				}},
			}},
		}

		_, err := policy.SelectEndpoint(Config{ClientCertificate: &tls.Certificate{}})
		if !errors.Is(err, ErrNoEndpoint) {
			t.Errorf("SelectEndpoint() = %v, want ErrNoEndpoint", err)
		}
	})

	t.Run("authority without enrollment permission is skipped", func(t *testing.T) {
		t.Parallel()

		policy := EnrollmentPolicy{
			Name:   "WebServer",
			Enroll: true,
			Authorities: []CertificateAuthority{
				{
					EnrollPermission: false,
					URIs: []CertificateAuthorityURI{{
						URL:                  "https://ca.example.com/denied/service.svc/CES",
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             1,
					}},
				},
				{
					EnrollPermission: true,
					URIs: []CertificateAuthorityURI{{
						URL:                  selectionKerberosURL,
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             2,
					}},
				},
			},
		}

		endpoint, err := policy.SelectEndpoint(Config{Username: "user", Password: "secret"})
		if err != nil {
			t.Fatalf("SelectEndpoint() = %v, want no error", err)
		}

		if endpoint.URL != selectionKerberosURL {
			t.Errorf("SelectEndpoint().URL = %q, want the permitted authority's endpoint %q", endpoint.URL, selectionKerberosURL)
		}
	})
}

func TestSelectEndpointRefusal(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		policy EnrollmentPolicy
		cfg    Config
	}{
		"policy not open to the account": {
			policy: EnrollmentPolicy{
				Name:   "WebServer",
				Enroll: false,
				Authorities: []CertificateAuthority{{
					EnrollPermission: true,
					URIs: []CertificateAuthorityURI{{
						URL:                  selectionKerberosURL,
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             1,
					}},
				}},
			},
			cfg: Config{Username: "user", Password: "secret"},
		},
		"no authority grants enrollment permission": {
			policy: EnrollmentPolicy{
				Name:        "WebServer",
				Enroll:      true,
				Authorities: []CertificateAuthority{{EnrollPermission: false, URIs: []CertificateAuthorityURI{{URL: selectionKerberosURL, ClientAuthentication: ClientAuthenticationKerberos}}}},
			},
			cfg: Config{Username: "user", Password: "secret"},
		},
		"no endpoint matches the authentication": {
			policy: EnrollmentPolicy{
				Name:   "WebServer",
				Enroll: true,
				Authorities: []CertificateAuthority{{
					EnrollPermission: true,
					URIs: []CertificateAuthorityURI{{
						URL:                  selectionUsernameURL,
						ClientAuthentication: ClientAuthenticationUsernamePassword,
					}},
				}},
			},
			cfg: Config{Username: "user", Password: "secret"},
		},
		"no authorities": {
			policy: EnrollmentPolicy{Name: "WebServer", Enroll: true},
			cfg:    Config{},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := test.policy.SelectEndpoint(test.cfg)
			if !errors.Is(err, ErrNoEndpoint) {
				t.Errorf("SelectEndpoint() = %v, want ErrNoEndpoint", err)
			}

			_, err = test.policy.SelectRenewalEndpoint(test.cfg)
			if !errors.Is(err, ErrNoEndpoint) {
				t.Errorf("SelectRenewalEndpoint() = %v, want ErrNoEndpoint", err)
			}
		})
	}
}

func TestSelectRenewalEndpoint(t *testing.T) {
	t.Parallel()

	t.Run("renewal-only endpoint is preferred", func(t *testing.T) {
		t.Parallel()

		endpoint, err := selectionPolicy().SelectRenewalEndpoint(Config{ClientCertificate: &tls.Certificate{}})
		if err != nil {
			t.Fatalf("SelectRenewalEndpoint() = %v, want no error", err)
		}

		if endpoint.URL != selectionKBRURL {
			t.Errorf("SelectRenewalEndpoint().URL = %q, want the renewal-only endpoint %q", endpoint.URL, selectionKBRURL)
		}

		if !endpoint.RenewalOnly {
			t.Error("SelectRenewalEndpoint() returned an endpoint that is not renewal-only")
		}
	})

	t.Run("renewal-only endpoint is preferred even with a worse priority", func(t *testing.T) {
		t.Parallel()

		policy := EnrollmentPolicy{
			Name:   "WebServer",
			Enroll: true,
			Authorities: []CertificateAuthority{{
				EnrollPermission: true,
				URIs: []CertificateAuthorityURI{
					{
						URL:                  selectionCertificateURL,
						ClientAuthentication: ClientAuthenticationCertificate,
						Priority:             1,
					},
					{
						URL:                  selectionKBRURL,
						ClientAuthentication: ClientAuthenticationCertificate,
						Priority:             5,
						RenewalOnly:          true,
					},
				},
			}},
		}

		endpoint, err := policy.SelectRenewalEndpoint(Config{ClientCertificate: &tls.Certificate{}})
		if err != nil {
			t.Fatalf("SelectRenewalEndpoint() = %v, want no error", err)
		}

		if endpoint.URL != selectionKBRURL {
			t.Errorf("SelectRenewalEndpoint().URL = %q, want the renewal-only endpoint %q", endpoint.URL, selectionKBRURL)
		}
	})

	t.Run("ordinary endpoint is used when no renewal-only one matches", func(t *testing.T) {
		t.Parallel()

		policy := selectionPolicy()

		// The policy's only renewal-only endpoint accepts a certificate; the
		// username-token client falls back to the ordinary endpoint that accepts
		// its token.
		endpoint, err := policy.SelectRenewalEndpoint(Config{
			Auth:     AuthUsernamePassword,
			Username: "user",
			Password: "secret",
		})
		if err != nil {
			t.Fatalf("SelectRenewalEndpoint() = %v, want no error", err)
		}

		if endpoint.URL != selectionUsernameURL {
			t.Errorf("SelectRenewalEndpoint().URL = %q, want the ordinary endpoint %q", endpoint.URL, selectionUsernameURL)
		}
	})

	t.Run("priority breaks ties among ordinary endpoints", func(t *testing.T) {
		t.Parallel()

		policy := EnrollmentPolicy{
			Name:   "WebServer",
			Enroll: true,
			Authorities: []CertificateAuthority{{
				EnrollPermission: true,
				URIs: []CertificateAuthorityURI{
					{
						URL:                  "https://ca.example.com/slow/service.svc/CES",
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             3,
					},
					{
						URL:                  "https://ca.example.com/fast/service.svc/CES",
						ClientAuthentication: ClientAuthenticationKerberos,
						Priority:             1,
					},
				},
			}},
		}

		endpoint, err := policy.SelectRenewalEndpoint(Config{Username: "user", Password: "secret"})
		if err != nil {
			t.Fatalf("SelectRenewalEndpoint() = %v, want no error", err)
		}

		if want := "https://ca.example.com/fast/service.svc/CES"; endpoint.URL != want {
			t.Errorf("SelectRenewalEndpoint().URL = %q, want %q", endpoint.URL, want)
		}
	})
}
