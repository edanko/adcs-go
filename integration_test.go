//go:build integration

package adcs

import (
	"cmp"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"testing"
)

// TestIntegration exercises a real web-enrollment endpoint described by the
// environment:
//
//	ADCS_URL       base URL of the virtual directory, e.g.
//	               "https://ca.example.com/certsrv/" (required to run)
//	ADCS_USERNAME  account used to authenticate
//	ADCS_PASSWORD  password of that account
//	ADCS_TEMPLATE  template name to list, defaults to "User"
//	ADCS_INSECURE  set to "1" to skip TLS verification
//	ADCS_ROOT_CA   path to a PEM file with the CA certificate to trust
//
// It only performs read operations, so it never enrolls a certificate. Without
// ADCS_URL it skips, which is what keeps the unit suite hermetic.
//
// Run it with:
//
//	go test -tags=integration -race -run TestIntegration .
func TestIntegration(t *testing.T) {
	baseURL := os.Getenv("ADCS_URL")
	if baseURL == "" {
		t.Skip("ADCS_URL is not set, skipping the live web-enrollment test")
	}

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

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() = %v, want no error", err)
	}

	ctx := t.Context()

	t.Run("ca certificate", func(t *testing.T) {
		pemData, err := client.GetCACertificate(ctx)
		if err != nil {
			t.Fatalf("GetCACertificate() = %v, want no error", err)
		}

		block, _ := pem.Decode(pemData)
		if block == nil {
			t.Fatal("GetCACertificate() did not return PEM")
		}

		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			t.Fatalf("parse the CA certificate: %v", err)
		}
	})

	t.Run("revocation list", func(t *testing.T) {
		pemData, err := client.GetCRL(ctx)
		if err != nil {
			t.Fatalf("GetCRL() = %v, want no error", err)
		}

		if _, err := ParseCRL(pemData); err != nil {
			t.Fatalf("ParseCRL(GetCRL()) = %v, want no error", err)
		}
	})

	t.Run("templates", func(t *testing.T) {
		templates, err := client.ListTemplates(ctx)
		if errors.Is(err, ErrUnexpectedResponse) {
			// A stand-alone CA renders no template selector at all.
			t.Skipf("the server lists no certificate template: %v", err)
		}

		if err != nil {
			t.Fatalf("ListTemplates() = %v, want no error", err)
		}

		wanted := cmp.Or(os.Getenv("ADCS_TEMPLATE"), "User")

		names := make([]string, 0, len(templates))
		for _, template := range templates {
			names = append(names, template.Name)
		}

		t.Logf("the server offers %d templates: %v", len(templates), names)

		if _, err := client.ListTemplateNames(ctx); err != nil {
			t.Fatalf("ListTemplateNames() = %v, want no error", err)
		}

		for _, name := range names {
			if name == wanted {
				return
			}
		}

		t.Logf("the requested template %q is not offered by this CA", wanted)
	})
}
