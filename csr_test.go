package adcs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCSR(t *testing.T) {
	t.Parallel()

	pemData, der := testCSR(t)

	t.Run("pem", func(t *testing.T) {
		t.Parallel()

		got, err := normalizeCSR(pemData)
		if err != nil {
			t.Fatalf("normalizeCSR(PEM) = %v, want no error", err)
		}

		assertCSRPEM(t, got, der)
	})

	t.Run("new certificate request label", func(t *testing.T) {
		t.Parallel()

		relabelled := pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeNewCertificateRequest,
			Bytes: der,
		})

		got, err := normalizeCSR(relabelled)
		if err != nil {
			t.Fatalf("normalizeCSR(NEW CERTIFICATE REQUEST) = %v, want no error", err)
		}

		assertCSRPEM(t, got, der)
	})

	t.Run("raw der", func(t *testing.T) {
		t.Parallel()

		got, err := normalizeCSR(der)
		if err != nil {
			t.Fatalf("normalizeCSR(DER) = %v, want no error", err)
		}

		assertCSRPEM(t, got, der)
	})

	t.Run("base64 without armour", func(t *testing.T) {
		t.Parallel()

		bare := base64.StdEncoding.EncodeToString(der)

		got, err := normalizeCSR([]byte(bare))
		if err != nil {
			t.Fatalf("normalizeCSR(base64) = %v, want no error", err)
		}

		assertCSRPEM(t, got, der)
	})

	t.Run("surrounding whitespace", func(t *testing.T) {
		t.Parallel()

		got, err := normalizeCSR([]byte("\n\t " + string(pemData) + "\r\n\n"))
		if err != nil {
			t.Fatalf("normalizeCSR(padded) = %v, want no error", err)
		}

		assertCSRPEM(t, got, der)
	})

	t.Run("tampered signature", func(t *testing.T) {
		t.Parallel()

		tampered := make([]byte, len(der))
		copy(tampered, der)

		// The signature is the last element of the DER structure, so flipping
		// its final byte keeps the encoding valid and invalidates only the
		// proof of possession.
		tampered[len(tampered)-1] ^= 0xFF

		_, err := normalizeCSR(tampered)
		if !errors.Is(err, ErrInvalidCSR) {
			t.Fatalf("normalizeCSR(tampered) = %v, want an ErrInvalidCSR", err)
		}
	})

	t.Run("invalid inputs", func(t *testing.T) {
		t.Parallel()

		tests := map[string][]byte{
			"empty":            nil,
			"only whitespace":  []byte("   \n\t "),
			"garbage":          []byte("this is not a request"),
			"truncated der":    der[:len(der)/2],
			"certificate pem":  testCertificatePEM(t),
			"unexpected bytes": {0x01, 0x02, 0x03, 0x04},
		}

		for name, input := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				if _, err := normalizeCSR(input); !errors.Is(err, ErrInvalidCSR) {
					t.Fatalf("normalizeCSR() = %v, want an ErrInvalidCSR", err)
				}
			})
		}
	})
}

// assertCSRPEM checks that got is PEM of the expected kind that decodes back to
// der.
func assertCSRPEM(t *testing.T, got, der []byte) {
	t.Helper()

	block, _ := pem.Decode(got)
	if block == nil {
		t.Fatalf("normalizeCSR result is not PEM: %q", got)
	}

	if block.Type != pemTypeCertificateRequest {
		t.Errorf("PEM block type = %q, want %q", block.Type, pemTypeCertificateRequest)
	}

	if string(block.Bytes) != string(der) {
		t.Error("normalized request does not decode back to the original DER")
	}

	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse normalized request: %v", err)
	}

	if err := request.CheckSignature(); err != nil {
		t.Errorf("normalized request signature does not verify: %v", err)
	}

	if !strings.HasPrefix(string(got), "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Errorf("PEM does not start with the expected header: %q", got)
	}
}

// testCSR returns a synthetic PKCS#10 request in PEM and DER form.
func testCSR(t *testing.T) (pemData, der []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "adcs.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create certificate request: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificateRequest, Bytes: der}), der
}

// testCertificatePEM returns a synthetic certificate in PEM encoding, which is
// a valid PEM document of the wrong type for a signing request.
func testCertificatePEM(t *testing.T) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "adcs.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: der})
}
