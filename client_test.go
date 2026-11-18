package adcs

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// clientTests holds the configuration used by the request tests.
const testBasePath = "/certsrv"

// newTestClient returns a client for cfg, defaulting the base URL so that a test
// only states what it exercises.
func newTestClient(t *testing.T, cfg Config) *Client {
	t.Helper()

	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://ca.example.com" + testBasePath + "/"
	}

	client, err := New(cfg)
	if err != nil {
		t.Fatalf("New() = %v, want no error", err)
	}

	return client
}

// fakeEnrollment is an in-process implementation of the web-enrollment pages.
type fakeEnrollment struct {
	// mu guards the mutable state below, which the concurrency test shares.
	mu sync.Mutex
	// requests counts the requests served per path.
	requests map[string]int
	// forms records the form body of every POST.
	forms []url.Values
	// queries records the query string of every GET.
	queries []url.Values
	// transient maps a path to the number of failures to serve before
	// answering normally.
	transient map[string]int
	// alwaysStatus, when non-zero, is served for every request instead of the
	// normal handler.
	alwaysStatus int
	// failureStatus is the status of a transient failure, default 503.
	failureStatus int
	// retryAfter is the Retry-After header sent with a failure.
	retryAfter string
	// failureBody is the body sent with a failure.
	failureBody string

	submitPage   string
	checkPage    string
	templatePage string
	certificate  []byte
	caCert       []byte
	chain        []byte
	crl          []byte
}

func newFakeEnrollment(t *testing.T, templateBody string) (*fakeEnrollment, *httptest.Server) {
	t.Helper()

	certificatePEM := testCertificatePEM(t)

	fake := &fakeEnrollment{
		requests:     map[string]int{},
		transient:    map[string]int{},
		submitPage:   string(readTestdata(t, "issued.html")),
		checkPage:    string(readTestdata(t, "pending-check.html")),
		templatePage: templateBody,
		certificate:  certificatePEM,
		caCert:       certificatePEM,
		chain:        testChainPEM(),
		crl:          testCRLPEM(t),
	}

	server := httptest.NewServer(fake)

	t.Cleanup(server.Close)

	return fake, server
}

// ServeHTTP implements the enrollment pages.
func (f *fakeEnrollment) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}
	}

	f.mu.Lock()

	f.requests[path]++

	if r.Method == http.MethodPost {
		f.forms = append(f.forms, r.PostForm)
	}

	f.queries = append(f.queries, r.URL.Query())

	alwaysStatus := f.alwaysStatus
	failureStatus := f.failureStatus
	if failureStatus == 0 {
		failureStatus = http.StatusServiceUnavailable
	}

	remaining := f.transient[path]
	if remaining > 0 {
		f.transient[path] = remaining - 1
	}

	retryAfter := f.retryAfter
	failureBody := f.failureBody

	f.mu.Unlock()

	switch {
	case alwaysStatus != 0:
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(alwaysStatus)
		_, _ = io.WriteString(w, failureBody)

		return
	case remaining > 0:
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(failureStatus)
		_, _ = io.WriteString(w, failureBody)

		return
	}

	switch path {
	case testBasePath + pathSubmit:
		f.serveSubmit(w, r)
	case testBasePath + pathCertificate:
		if r.URL.Query().Get(paramReqID) == certificateAuthorityCertificate {
			_, _ = w.Write(f.caCert)

			return
		}

		_, _ = w.Write(f.certificate)
	case testBasePath + pathChain:
		_, _ = w.Write(f.chain)
	case testBasePath + pathCRL:
		_, _ = w.Write(f.crl)
	case testBasePath + pathTemplatePage:
		_, _ = io.WriteString(w, f.templatePage)
	default:
		http.NotFound(w, r)
	}
}

// serveSubmit answers a submission or a pending check.
func (f *fakeEnrollment) serveSubmit(w http.ResponseWriter, r *http.Request) {
	if r.PostForm.Get("Mode") == modeCheckPending {
		_, _ = io.WriteString(w, f.checkPage)

		return
	}

	_, _ = io.WriteString(w, f.submitPage)
}

// callCount returns how often path was requested.
func (f *fakeEnrollment) callCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.requests[path]
}

// lastForm returns the form body of the most recent POST.
func (f *fakeEnrollment) lastForm(t *testing.T) url.Values {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.forms) == 0 {
		t.Fatal("no form was posted")
	}

	return f.forms[len(f.forms)-1]
}

// lastQuery returns the query string of the most recent GET.
func (f *fakeEnrollment) lastQuery(t *testing.T) url.Values {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.queries) == 0 {
		t.Fatal("no request was made")
	}

	return f.queries[len(f.queries)-1]
}

// testChainPEM returns a synthetic PKCS#7-style PEM block, which is what the
// certificate chain endpoint serves.
func testChainPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemTypePKCS7, Bytes: []byte("synthetic chain payload")})
}

// testCRLPEM returns the synthetic revocation list used by the fixture helpers.
func testCRLPEM(t *testing.T) []byte {
	t.Helper()

	_, pemData := testCRL(t)

	return pemData
}

func TestSubmitRequest(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		page            string
		wantStatus      Status
		wantRequestID   int
		wantCertificate bool
		wantErr         error
	}{
		"issued": {
			page:            string(readTestdata(t, "issued.html")),
			wantStatus:      StatusIssued,
			wantRequestID:   4711,
			wantCertificate: true,
		},
		"pending": {
			page:          string(readTestdata(t, "pending-new.html")),
			wantStatus:    StatusPending,
			wantRequestID: 4712,
		},
		"issued out of band": {
			page:       string(readTestdata(t, "outofband.html")),
			wantStatus: StatusOutOfBand,
		},
		"denied": {
			page:          string(readTestdata(t, "denied.html")),
			wantStatus:    StatusDenied,
			wantRequestID: 4713,
			wantErr:       ErrRequestDenied,
		},
		"revoked": {
			page:          string(readTestdata(t, "revoked.html")),
			wantStatus:    StatusDenied,
			wantRequestID: 4714,
			wantErr:       ErrRequestDenied,
		},
		"unauthorized": {
			page:       string(readTestdata(t, "unauthorized.html")),
			wantStatus: StatusUnauthorized,
			wantErr:    ErrUnauthorized,
		},
		"server error": {
			page:       string(readTestdata(t, "error.html")),
			wantStatus: StatusError,
			wantErr:    ErrUnexpectedResponse,
		},
		"unknown page": {
			page:       string(readTestdata(t, "unknown.html")),
			wantStatus: StatusUnknown,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, server := newFakeEnrollment(t, string(readTestdata(t, "templates.html")))
			fake.submitPage = test.page

			client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})
			_, der := testCSR(t)

			response, err := client.SubmitRequest(t.Context(), der, "WebServer")

			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("SubmitRequest() = %v, want an error matching %v", err, test.wantErr)
				}

				if response != nil {
					t.Errorf("SubmitRequest() returned a response %+v alongside the error", response)
				}

				var disposition *DispositionError
				if !errors.As(err, &disposition) {
					t.Fatalf("error %v is not a *DispositionError", err)
				}

				if disposition.Status != test.wantStatus {
					t.Errorf("DispositionError.Status = %v, want %v", disposition.Status, test.wantStatus)
				}

				return
			}

			if err != nil {
				t.Fatalf("SubmitRequest() = %v, want no error", err)
			}

			if response.Status != test.wantStatus {
				t.Errorf("Status = %v, want %v", response.Status, test.wantStatus)
			}

			if response.RequestID != test.wantRequestID {
				t.Errorf("RequestID = %d, want %d", response.RequestID, test.wantRequestID)
			}

			if got := response.Certificate != nil; got != test.wantCertificate {
				t.Errorf("Certificate present = %t, want %t", got, test.wantCertificate)
			}

			if test.wantCertificate {
				if block, _ := pem.Decode(response.Certificate); block == nil {
					t.Errorf("Certificate is not PEM: %q", response.Certificate)
				}
			}

			if !strings.Contains(response.URL, pathSubmit) {
				t.Errorf("URL = %q, want the submission endpoint", response.URL)
			}
		})
	}
}

func TestSubmitRequestForm(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, string(readTestdata(t, "templates.html")))

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})
	csrPEM, _ := testCSR(t)

	if _, err := client.SubmitRequest(t.Context(), csrPEM, "Web Server"); err != nil {
		t.Fatalf("SubmitRequest() = %v, want no error", err)
	}

	form := fake.lastForm(t)

	tests := map[string]string{
		"Mode":             modeNewRequest,
		"TargetStoreFlags": "0",
		"SaveCert":         "yes",
		"ThumbPrint":       "",
	}

	for field, want := range tests {
		if got := form.Get(field); got != want {
			t.Errorf("%s = %q, want %q", field, got, want)
		}
	}

	// The template must not be pre-escaped: the form encoding escapes it once,
	// and a space stays a space until then.
	if got := form.Get("CertAttrib"); got != "CertificateTemplate:Web Server" {
		t.Errorf("CertAttrib = %q, want %q", got, "CertificateTemplate:Web Server")
	}

	if got := form.Get("CertRequest"); !strings.Contains(got, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Errorf("CertRequest = %q, want a PEM request", got)
	}

	if got := form.Get("FriendlyType"); !strings.HasPrefix(got, "Saved-Request Certificate (") {
		t.Errorf("FriendlyType = %q, want a Saved-Request Certificate label", got)
	}
}

func TestSubmitRequestInvalidCSR(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	if _, err := client.SubmitRequest(t.Context(), []byte("garbage"), "WebServer"); !errors.Is(err, ErrInvalidCSR) {
		t.Fatalf("SubmitRequest() = %v, want an ErrInvalidCSR", err)
	}

	if got := fake.callCount(testBasePath + pathSubmit); got != 0 {
		t.Errorf("the server saw %d submissions, want 0", got)
	}
}

func TestSubmitRequestIsNotRetried(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")
	fake.transient[testBasePath+pathSubmit] = 5
	fake.failureStatus = http.StatusServiceUnavailable

	client := newTestClient(t, Config{
		BaseURL: server.URL + testBasePath,
		Retry:   RetryPolicy{MaxAttempts: 4, InitialBackoff: time.Millisecond},
	})

	_, der := testCSR(t)

	_, err := client.SubmitRequest(t.Context(), der, "WebServer")
	if err == nil {
		t.Fatal("SubmitRequest() = nil error, want an HTTP error")
	}

	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("error %v is not an *HTTPError", err)
	}

	if httpErr.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("StatusCode = %d, want %d", httpErr.StatusCode, http.StatusServiceUnavailable)
	}

	if got := fake.callCount(testBasePath + pathSubmit); got != 1 {
		t.Errorf("the server saw %d submissions, want exactly 1", got)
	}
}

func TestCheckPendingRequest(t *testing.T) {
	t.Parallel()

	t.Run("still pending", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		response, err := client.CheckPendingRequest(t.Context(), 4712)
		if err != nil {
			t.Fatalf("CheckPendingRequest() = %v, want no error", err)
		}

		if response.Status != StatusPending {
			t.Errorf("Status = %v, want %v", response.Status, StatusPending)
		}

		if response.RequestID != 4712 {
			t.Errorf("RequestID = %d, want 4712", response.RequestID)
		}

		form := fake.lastForm(t)

		if got := form.Get("Mode"); got != modeCheckPending {
			t.Errorf("Mode = %q, want %q", got, modeCheckPending)
		}

		if got := form.Get(paramReqID); got != "4712" {
			t.Errorf("ReqID = %q, want %q", got, "4712")
		}

		if got := form.Get("SaveCert"); got != "yes" {
			t.Errorf("SaveCert = %q, want %q", got, "yes")
		}
	})

	t.Run("now issued", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.checkPage = string(readTestdata(t, "issued.html"))

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		response, err := client.CheckPendingRequest(t.Context(), 4711)
		if err != nil {
			t.Fatalf("CheckPendingRequest() = %v, want no error", err)
		}

		if response.Status != StatusIssued {
			t.Errorf("Status = %v, want %v", response.Status, StatusIssued)
		}

		if response.Certificate == nil {
			t.Error("Certificate = nil, want the issued certificate")
		}

		if got := fake.callCount(testBasePath + pathCertificate); got != 1 {
			t.Errorf("the certificate endpoint was called %d times, want 1", got)
		}
	})

	t.Run("denied", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.checkPage = string(readTestdata(t, "denied.html"))

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		_, err := client.CheckPendingRequest(t.Context(), 4713)
		if !errors.Is(err, ErrRequestDenied) {
			t.Fatalf("CheckPendingRequest() = %v, want an ErrRequestDenied", err)
		}
	})

	t.Run("invalid id", func(t *testing.T) {
		t.Parallel()

		_, server := newFakeEnrollment(t, "")

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		for _, id := range []int{0, -1} {
			if _, err := client.CheckPendingRequest(t.Context(), id); err == nil {
				t.Errorf("CheckPendingRequest(%d) = nil error, want an error", id)
			}
		}
	})

	t.Run("request id recovered from the caller", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.checkPage = `<p id=locPageTitle> Certificate Pending </p>`

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		response, err := client.CheckPendingRequest(t.Context(), 9001)
		if err != nil {
			t.Fatalf("CheckPendingRequest() = %v, want no error", err)
		}

		if response.RequestID != 9001 {
			t.Errorf("RequestID = %d, want the requested id 9001", response.RequestID)
		}
	})
}

func TestCheckPendingRequestIsRetried(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")
	fake.transient[testBasePath+pathSubmit] = 2
	fake.failureStatus = http.StatusBadGateway

	client := newTestClient(t, Config{
		BaseURL: server.URL + testBasePath,
		Retry:   RetryPolicy{MaxAttempts: 4, InitialBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond},
	})

	response, err := client.CheckPendingRequest(t.Context(), 4712)
	if err != nil {
		t.Fatalf("CheckPendingRequest() = %v, want no error after retries", err)
	}

	if response.Status != StatusPending {
		t.Errorf("Status = %v, want %v", response.Status, StatusPending)
	}

	if got := fake.callCount(testBasePath + pathSubmit); got != 3 {
		t.Errorf("the server saw %d attempts, want 3", got)
	}
}

func TestCheckPendingRequestRetryAfterYieldsToContext(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")
	fake.alwaysStatus = http.StatusTooManyRequests
	fake.retryAfter = "86400"

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := client.CheckPendingRequest(ctx, 4712)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("CheckPendingRequest() = %v, want a deadline error", err)
	}

	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("CheckPendingRequest() blocked for %v, want the context deadline to win", elapsed)
	}

	if got := fake.callCount(testBasePath + pathSubmit); got != 1 {
		t.Errorf("the server saw %d attempts, want 1", got)
	}
}

func TestGetOperations(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		call       func(*Client) ([]byte, error)
		wantPath   string
		wantQuery  map[string]string
		wantPrefix string
	}{
		"certificate": {
			call:       func(c *Client) ([]byte, error) { return c.GetCertificate(t.Context(), 4711) },
			wantPath:   pathCertificate,
			wantQuery:  map[string]string{paramReqID: "4711", paramEnc: encodingBase64},
			wantPrefix: "-----BEGIN CERTIFICATE-----",
		},
		"ca certificate": {
			call:       func(c *Client) ([]byte, error) { return c.GetCACertificate(t.Context()) },
			wantPath:   pathCertificate,
			wantQuery:  map[string]string{paramReqID: certificateAuthorityCertificate, paramEnc: encodingBase64},
			wantPrefix: "-----BEGIN CERTIFICATE-----",
		},
		"chain": {
			call:       func(c *Client) ([]byte, error) { return c.GetCertificateChain(t.Context(), 4711) },
			wantPath:   pathChain,
			wantQuery:  map[string]string{paramReqID: "4711", paramEnc: encodingBase64},
			wantPrefix: "-----BEGIN PKCS7-----",
		},
		"crl": {
			call:       func(c *Client) ([]byte, error) { return c.GetCRL(t.Context()) },
			wantPath:   pathCRL,
			wantQuery:  map[string]string{paramEnc: encodingBase64},
			wantPrefix: "-----BEGIN X509 CRL-----",
		},
		"delta crl": {
			call:       func(c *Client) ([]byte, error) { return c.GetDeltaCRL(t.Context()) },
			wantPath:   pathCRL,
			wantQuery:  map[string]string{paramEnc: encodingBase64, "Type": crlTypeDelta},
			wantPrefix: "-----BEGIN X509 CRL-----",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, server := newFakeEnrollment(t, "")
			client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

			got, err := test.call(client)
			if err != nil {
				t.Fatalf("call = %v, want no error", err)
			}

			if !strings.HasPrefix(string(got), test.wantPrefix) {
				t.Errorf("result = %q, want a %s header", got, test.wantPrefix)
			}

			query := fake.lastQuery(t)

			for name, want := range test.wantQuery {
				if value := query.Get(name); value != want {
					t.Errorf("query %s = %q, want %q", name, value, want)
				}
			}

			if got := fake.callCount(testBasePath + test.wantPath); got == 0 {
				t.Errorf("the server never saw a request to %s", test.wantPath)
			}
		})
	}
}

func TestGetCertificateWrapsBareBase64(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")

	// A rewriting proxy can drop the PEM armour and leave only the payload.
	block, _ := pem.Decode(fake.certificate)
	fake.certificate = []byte(base64.StdEncoding.EncodeToString(block.Bytes))

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	got, err := client.GetCertificate(t.Context(), 4711)
	if err != nil {
		t.Fatalf("GetCertificate() = %v, want no error", err)
	}

	if block, _ := pem.Decode(got); block == nil || block.Type != pemTypeCertificate {
		t.Fatalf("GetCertificate() = %q, want a CERTIFICATE PEM block", got)
	}
}

func TestGetCertificateCRL(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")

	block, _ := pem.Decode(fake.crl)
	fake.crl = []byte(base64.StdEncoding.EncodeToString(block.Bytes))

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	got, err := client.GetCRL(t.Context())
	if err != nil {
		t.Fatalf("GetCRL() = %v, want no error", err)
	}

	crl, err := ParseCRL(got)
	if err != nil {
		t.Fatalf("ParseCRL(GetCRL()) = %v, want a parsable revocation list", err)
	}

	if crl.Number == nil {
		t.Error("parsed revocation list has no number")
	}
}

func TestGetCertificateErrors(t *testing.T) {
	t.Parallel()

	t.Run("invalid id", func(t *testing.T) {
		t.Parallel()

		_, server := newFakeEnrollment(t, "")
		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.GetCertificate(t.Context(), 0); err == nil {
			t.Error("GetCertificate(0) = nil error, want an error")
		}

		if _, err := client.GetCertificateChain(t.Context(), -1); err == nil {
			t.Error("GetCertificateChain(-1) = nil error, want an error")
		}
	})

	t.Run("empty body", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.certificate = nil

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.GetCertificate(t.Context(), 4711); !errors.Is(err, ErrUnexpectedResponse) {
			t.Errorf("GetCertificate() = %v, want an ErrUnexpectedResponse", err)
		}
	})

	t.Run("not found", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.alwaysStatus = http.StatusNotFound

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.GetCertificate(t.Context(), 4711); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetCertificate() = %v, want an ErrNotFound", err)
		}
	})

	t.Run("unauthorized status", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.alwaysStatus = http.StatusUnauthorized

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.GetCertificate(t.Context(), 4711); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("GetCertificate() = %v, want an ErrUnauthorized", err)
		}
	})

	t.Run("non-retryable status is attempted once", func(t *testing.T) {
		t.Parallel()

		fake, server := newFakeEnrollment(t, "")
		fake.alwaysStatus = http.StatusBadRequest

		client := newTestClient(t, Config{
			BaseURL: server.URL + testBasePath,
			Retry:   RetryPolicy{MaxAttempts: 4, InitialBackoff: time.Millisecond},
		})

		if _, err := client.GetCRL(t.Context()); err == nil {
			t.Fatal("GetCRL() = nil error, want an HTTP error")
		}

		if got := fake.callCount(testBasePath + pathCRL); got != 1 {
			t.Errorf("the server saw %d attempts, want 1", got)
		}
	})
}

func TestListTemplates(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, string(readTestdata(t, "templates.html")))

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	templates, err := client.ListTemplates(t.Context())
	if err != nil {
		t.Fatalf("ListTemplates() = %v, want no error", err)
	}

	if len(templates) != 3 {
		t.Fatalf("ListTemplates() returned %d templates, want 3", len(templates))
	}

	if templates[0].Name != "WebServer" || templates[0].Kind != TemplateEnterprise {
		t.Errorf("first template = %+v, want the enterprise WebServer template", templates[0])
	}

	if templates[1].Name != "OfflineRouter" || templates[1].Kind != TemplateOffline {
		t.Errorf("second template = %+v, want the offline router template", templates[1])
	}

	if got := fake.callCount(testBasePath + pathTemplatePage); got != 1 {
		t.Errorf("the template page was requested %d times, want 1", got)
	}

	names, err := client.ListTemplateNames(t.Context())
	if err != nil {
		t.Fatalf("ListTemplateNames() = %v, want no error", err)
	}

	want := []string{"WebServer", "OfflineRouter", "MachineEnrollment"}

	if len(names) != len(want) {
		t.Fatalf("ListTemplateNames() = %v, want %v", names, want)
	}

	for index, name := range want {
		if names[index] != name {
			t.Errorf("name %d = %q, want %q", index, names[index], name)
		}
	}
}

func TestListTemplatesErrors(t *testing.T) {
	t.Parallel()

	t.Run("no templates", func(t *testing.T) {
		t.Parallel()

		_, server := newFakeEnrollment(t, string(readTestdata(t, "templates-empty.html")))

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.ListTemplates(t.Context()); !errors.Is(err, ErrUnexpectedResponse) {
			t.Errorf("ListTemplates() = %v, want an ErrUnexpectedResponse", err)
		}

		if _, err := client.ListTemplateNames(t.Context()); !errors.Is(err, ErrUnexpectedResponse) {
			t.Errorf("ListTemplateNames() = %v, want an ErrUnexpectedResponse", err)
		}
	})

	t.Run("malformed option", func(t *testing.T) {
		t.Parallel()

		_, server := newFakeEnrollment(t, `
<select id=lbCertTemplateID>
<option value="E;Broken">Broken</option>
</select>`)

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

		if _, err := client.ListTemplates(t.Context()); err == nil {
			t.Error("ListTemplates() = nil error, want a template parse error")
		}
	})
}

func TestResponseBodyLimit(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")

	// A body over the cap must be refused rather than buffered without bound.
	fake.submitPage = strings.Repeat("A", maxResponseBytes+1)

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	_, der := testCSR(t)

	if _, err := client.SubmitRequest(t.Context(), der, "WebServer"); !errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("SubmitRequest() = %v, want an ErrUnexpectedResponse", err)
	}
}

func TestHTTPErrorBodyIsTruncated(t *testing.T) {
	t.Parallel()

	fake, server := newFakeEnrollment(t, "")
	fake.alwaysStatus = http.StatusInternalServerError
	fake.failureBody = strings.Repeat("B", maxErrorBodyBytes*4)
	fake.retryAfter = "1"

	client := newTestClient(t, Config{
		BaseURL: server.URL + testBasePath,
		Retry:   RetryPolicy{MaxAttempts: 1},
	})

	_, err := client.GetCRL(t.Context())

	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("GetCRL() = %v, want an *HTTPError", err)
	}

	if len(httpErr.Body) > maxErrorBodyBytes {
		t.Errorf("Body length = %d, want at most %d", len(httpErr.Body), maxErrorBodyBytes)
	}

	if httpErr.retryAfter != time.Second {
		t.Errorf("retryAfter = %v, want 1s", httpErr.retryAfter)
	}
}

func TestUserAgentAndBasicAuth(t *testing.T) {
	t.Parallel()

	var (
		seenUserAgent string
		seenAuth      string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenUserAgent = r.Header.Get("User-Agent")
		seenAuth = r.Header.Get("Authorization")

		_, _ = w.Write(readTestdata(t, "templates.html"))
	}))

	t.Cleanup(server.Close)

	client := newTestClient(t, Config{
		BaseURL:   server.URL + testBasePath,
		Username:  "svc-adcs",
		Password:  "changeme",
		Auth:      AuthBasic,
		UserAgent: "adcs-test/1.0",
	})

	if _, err := client.ListTemplates(t.Context()); err != nil {
		t.Fatalf("ListTemplates() = %v, want no error", err)
	}

	if seenUserAgent != "adcs-test/1.0" {
		t.Errorf("User-Agent = %q, want %q", seenUserAgent, "adcs-test/1.0")
	}

	if !strings.HasPrefix(seenAuth, "Basic ") {
		t.Errorf("Authorization = %q, want Basic authentication", seenAuth)
	}
}

func TestTLSSettings(t *testing.T) {
	t.Parallel()

	newServer := func(t *testing.T) *httptest.Server {
		t.Helper()

		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(readTestdata(t, "templates.html"))
		}))

		t.Cleanup(server.Close)

		return server
	}

	t.Run("skip verify", func(t *testing.T) {
		t.Parallel()

		server := newServer(t)
		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath, TLSSkipVerify: true})

		if _, err := client.ListTemplates(t.Context()); err != nil {
			t.Fatalf("ListTemplates() = %v, want no error", err)
		}
	})

	t.Run("pinned root", func(t *testing.T) {
		t.Parallel()

		server := newServer(t)

		rootPEM := pem.EncodeToMemory(&pem.Block{
			Type:  pemTypeCertificate,
			Bytes: server.Certificate().Raw,
		})

		client := newTestClient(t, Config{BaseURL: server.URL + testBasePath, RootCAPEM: rootPEM})

		if _, err := client.ListTemplates(t.Context()); err != nil {
			t.Fatalf("ListTemplates() = %v, want no error", err)
		}
	})

	t.Run("untrusted server is not retried", func(t *testing.T) {
		t.Parallel()

		server := newServer(t)

		client := newTestClient(t, Config{
			BaseURL: server.URL + testBasePath,
			Retry:   RetryPolicy{MaxAttempts: 4, InitialBackoff: time.Millisecond},
		})

		if _, err := client.ListTemplates(t.Context()); err == nil {
			t.Fatal("ListTemplates() = nil error, want a certificate verification error")
		}
	})
}

func TestClientConcurrentUse(t *testing.T) {
	t.Parallel()

	_, server := newFakeEnrollment(t, string(readTestdata(t, "templates.html")))

	client := newTestClient(t, Config{BaseURL: server.URL + testBasePath})

	_, der := testCSR(t)

	const workers = 12

	var wg sync.WaitGroup

	errs := make(chan error, workers*3)

	for range workers {
		wg.Go(func() {
			if _, err := client.ListTemplates(t.Context()); err != nil {
				errs <- err
			}

			if _, err := client.CheckPendingRequest(t.Context(), 4712); err != nil {
				errs <- err
			}

			if _, err := client.SubmitRequest(t.Context(), der, "WebServer"); err != nil {
				errs <- err
			}
		})
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("concurrent call = %v, want no error", err)
	}
}

// Compile-time check that the fake server is a usable HTTP handler.
var _ http.Handler = (*fakeEnrollment)(nil)
