package adcs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHTTPErrorError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err  *HTTPError
		want string
	}{
		"with body": {
			err:  &HTTPError{StatusCode: 401, Status: "401 Unauthorized", Body: "denied"},
			want: "adcs: unexpected http response: 401 Unauthorized: denied",
		},
		"without body": {
			err:  &HTTPError{StatusCode: 500, Status: "500 Internal Server Error"},
			want: "adcs: unexpected http response: 500 Internal Server Error",
		},
		"status missing": {
			err:  &HTTPError{StatusCode: 418},
			want: "adcs: unexpected http response: 418",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := test.err.Error(); got != test.want {
				t.Errorf("Error() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestHTTPErrorUnwrap(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		code int
		want error
	}{
		"unauthorized": {code: http.StatusUnauthorized, want: ErrUnauthorized},
		"forbidden":    {code: http.StatusForbidden, want: ErrUnauthorized},
		"not found":    {code: http.StatusNotFound, want: ErrNotFound},
		"server error": {code: http.StatusInternalServerError, want: ErrUnexpectedResponse},
		"bad gateway":  {code: http.StatusBadGateway, want: ErrUnexpectedResponse},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := &HTTPError{StatusCode: test.code, Status: http.StatusText(test.code)}
			if !errors.Is(err, test.want) {
				t.Errorf("errors.Is(%v, %v) = false, want true", err, test.want)
			}
		})
	}
}

func TestDispositionErrorError(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		err      *DispositionError
		contains []string
	}{
		"denied with message": {
			err: &DispositionError{
				Status:    StatusDenied,
				RequestID: 4713,
				Message:   "policy refused it",
			},
			contains: []string{
				"certificate request denied",
				"(request 4713)",
				"policy refused it",
			},
		},
		"denied without message": {
			err:      &DispositionError{Status: StatusDenied},
			contains: []string{"certificate request denied"},
		},
		"unauthorized": {
			err:      &DispositionError{Status: StatusUnauthorized, Message: "invalid credentials"},
			contains: []string{"unauthorized", "invalid credentials"},
		},
		"server error with details": {
			err: &DispositionError{
				Status:  StatusError,
				Details: "Request Mode: newreq",
			},
			contains: []string{"server failed to process the request", "details: Request Mode: newreq"},
		},
		"incomplete": {
			err:      &DispositionError{Status: StatusIncomplete},
			contains: []string{"certificate request incomplete"},
		},
		"unknown status": {
			err:      &DispositionError{Status: Status(42)},
			contains: []string{"certificate request failed (Status(42))"},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := test.err.Error()
			if !strings.HasPrefix(got, "adcs: ") {
				t.Errorf("Error() = %q, want an adcs prefix", got)
			}

			for _, want := range test.contains {
				if !strings.Contains(got, want) {
					t.Errorf("Error() = %q, want it to contain %q", got, want)
				}
			}
		})
	}
}

func TestDispositionErrorUnwrap(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status Status
		want   error
	}{
		"denied":       {status: StatusDenied, want: ErrRequestDenied},
		"unauthorized": {status: StatusUnauthorized, want: ErrUnauthorized},
		"error":        {status: StatusError, want: ErrUnexpectedResponse},
		"incomplete":   {status: StatusIncomplete, want: ErrUnexpectedResponse},
		"unknown":      {status: StatusUnknown, want: ErrUnexpectedResponse},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := &DispositionError{Status: test.status}
			if !errors.Is(err, test.want) {
				t.Errorf("%s unwraps to %v, want %v", test.status, err, test.want)
			}
		})
	}
}

func TestParseCRL(t *testing.T) {
	t.Parallel()

	der, pemData := testCRL(t)

	t.Run("pem", func(t *testing.T) {
		t.Parallel()

		crl, err := ParseCRL(pemData)
		if err != nil {
			t.Fatalf("ParseCRL(PEM) = %v, want no error", err)
		}

		if crl.Number.Cmp(big.NewInt(7)) != 0 {
			t.Errorf("ParseCRL(PEM).Number = %v, want 7", crl.Number)
		}
	})

	t.Run("der", func(t *testing.T) {
		t.Parallel()

		crl, err := ParseCRL(der)
		if err != nil {
			t.Fatalf("ParseCRL(DER) = %v, want no error", err)
		}

		if crl.Number.Cmp(big.NewInt(7)) != 0 {
			t.Errorf("ParseCRL(DER).Number = %v, want 7", crl.Number)
		}
	})

	t.Run("garbage", func(t *testing.T) {
		t.Parallel()

		if _, err := ParseCRL([]byte("not a revocation list")); err == nil {
			t.Fatal("ParseCRL(garbage) = nil error, want a parse error")
		}
	})
}

// testCRL returns a synthetic revocation list in DER and PEM form.
func testCRL(t *testing.T) (der, pemData []byte) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Example Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	issuerDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create issuer certificate: %v", err)
	}

	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		t.Fatalf("parse issuer certificate: %v", err)
	}

	der, err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(7),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	}, issuer, key)
	if err != nil {
		t.Fatalf("create revocation list: %v", err)
	}

	return der, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestSummarizeErrorBody(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body []byte
		want string
	}{
		"empty": {body: nil, want: ""},
		"plain text": {
			body: []byte("  server exploded\n"),
			want: "server exploded",
		},
		"iis unauthorized page reports its title": {
			body: []byte(`<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN">
<html><head><title>401 - Unauthorized: Access is denied due to invalid credentials.</title>
<style type="text/css">body{margin:0;font-size:.7em;}</style></head><body>…</body></html>`),
			want: "401 - Unauthorized: Access is denied due to invalid credentials.",
		},
		"html without a title is reported as text": {
			body: []byte("<html><body>plain</body></html>"),
			want: "<html><body>plain</body></html>",
		},
		"title entities are decoded and whitespace collapsed": {
			body: []byte("<html><title>\n  Request &amp; failed\n</title></html>"),
			want: "Request & failed",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := summarizeErrorBody(test.body); got != test.want {
				t.Errorf("summarizeErrorBody() = %q, want %q", got, test.want)
			}
		})
	}
}
