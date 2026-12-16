package adcs

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// wstepFixture substitutes the placeholders of a synthesized MS-WSTEP answer.
func wstepFixture(t *testing.T, name string) []byte {
	t.Helper()

	body := string(readTestdata(t, name))

	if strings.Contains(body, "{{CERTIFICATE_BASE64}}") {
		block, _ := pem.Decode(testCertificatePEM(t))
		if block == nil {
			t.Fatal("testCertificatePEM() is not PEM")
		}

		body = strings.ReplaceAll(body, "{{CERTIFICATE_BASE64}}", base64.StdEncoding.EncodeToString(block.Bytes))
		body = strings.ReplaceAll(body, "{{PKCS7_BASE64}}", base64.StdEncoding.EncodeToString(block.Bytes))
	}

	return []byte(body)
}

// certificateConcatenation returns the layout x509.ParseCertificates accepts
// when a token carries more than one certificate: the DER encodings back to back.
func certificateConcatenation(ders ...[]byte) []byte {
	return bytes.Join(ders, nil)
}

// newTestEnrollmentClient returns an enrollment client for the given endpoint.
func newTestEnrollmentClient(t *testing.T, baseURL string) *EnrollmentClient {
	t.Helper()

	client, err := NewEnrollmentClient(Config{
		BaseURL:  baseURL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
	})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	return client
}

func TestIssueRequestBody(t *testing.T) {
	t.Parallel()

	_, der := testCSR(t)

	body := issueRequestBody(der, "Web Server")

	for _, want := range []string{
		`<wst:RequestSecurityToken xmlns:wst="` + nsWSTrust + `"`,
		`<wst:TokenType>` + tokenTypeX509v3 + `</wst:TokenType>`,
		`<wst:RequestType>` + requestTypeIssue + `</wst:RequestType>`,
		`<wsse:BinarySecurityToken ValueType="` + valueTypePKCS10 + `"`,
		`EncodingType="` + encodingBase64Binary + `">` + base64.StdEncoding.EncodeToString(der) +
			`</wsse:BinarySecurityToken>`,
		`<ac:AdditionalContext><ac:ContextItem Name="CertificateTemplate"><ac:Value>Web Server</ac:Value>` +
			`</ac:ContextItem></ac:AdditionalContext>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("issueRequestBody() does not contain %q:\n%s", want, body)
		}
	}

	// The service rejects whitespace between the ContextItems, so the request
	// must be a single line.
	if strings.Contains(body, "\n") {
		t.Errorf("issueRequestBody() contains a newline:\n%s", body)
	}

	// A template name is XML text: an ampersand must be escaped exactly once.
	escaped := issueRequestBody(der, "R&D")
	if !strings.Contains(escaped, `<ac:Value>R&amp;D</ac:Value>`) {
		t.Errorf("issueRequestBody() does not escape the template name:\n%s", escaped)
	}
}

func TestIssueRequestBodyWithoutTemplate(t *testing.T) {
	t.Parallel()

	_, der := testCSR(t)

	body := issueRequestBody(der, "")
	if strings.Contains(body, "AdditionalContext") {
		t.Errorf("issueRequestBody(no template) carries an AdditionalContext:\n%s", body)
	}

	if !strings.Contains(body, `</wst:RequestSecurityToken>`) {
		t.Errorf("issueRequestBody() is not terminated:\n%s", body)
	}
}

func TestQueryStatusRequestBody(t *testing.T) {
	t.Parallel()

	body := queryStatusRequestBody(77)

	for _, want := range []string{
		`<wst:RequestType>` + requestTypeQueryStatus + `</wst:RequestType>`,
		`<wstep:RequestID>77</wstep:RequestID>`,
		`xmlns:wstep="` + nsEnrollment + `"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("queryStatusRequestBody() does not contain %q:\n%s", want, body)
		}
	}

	// The request identifier belongs to the enrollment namespace: the ws-trust
	// spelling is answered with a fault about an empty property value.
	if strings.Contains(body, "<wst:RequestID>") {
		t.Errorf("queryStatusRequestBody() uses the ws-trust RequestID:\n%s", body)
	}
}

func TestParseTokenResponseIssued(t *testing.T) {
	t.Parallel()

	response, err := parseTokenResponse(wstepEnvelopeBody(t, "wstep-issued.xml"), 0)
	if err != nil {
		t.Fatalf("parseTokenResponse() = %v, want no error", err)
	}

	if response.Status != StatusIssued {
		t.Errorf("Status = %v, want issued", response.Status)
	}

	if response.RequestID != 42 {
		t.Errorf("RequestID = %d, want the one the answer carries", response.RequestID)
	}

	if response.DispositionMessage != "Issued" {
		t.Errorf("DispositionMessage = %q, want Issued", response.DispositionMessage)
	}

	block, rest := pem.Decode(response.Certificate)
	if block == nil || block.Type != pemTypeCertificate {
		t.Fatalf("Certificate is not a PEM certificate: %q", response.Certificate)
	}

	if len(rest) != 0 {
		t.Errorf("Certificate carries trailing data: %q", rest)
	}

	if len(response.Chain) == 0 {
		t.Error("Chain is empty, want the PKCS#7 document")
	}

	chainBlock, _ := pem.Decode(response.Chain)
	if chainBlock == nil || chainBlock.Type != pemTypePKCS7 {
		t.Errorf("Chain is not a PEM PKCS#7 document: %q", response.Chain)
	}

	// The chain is the PKCS#7 token: the value type is what tells the two
	// BinarySecurityTokens of an issued answer apart.
	body := wstepFixture(t, "wstep-issued.xml")
	if !strings.Contains(string(body), `ValueType="`+valueTypePKCS7+`"`) {
		t.Errorf("the fixture does not carry a %s token", valueTypePKCS7)
	}
}

func TestParseTokenResponsePending(t *testing.T) {
	t.Parallel()

	response, err := parseTokenResponse(wstepEnvelopeBody(t, "wstep-pending.xml"), 0)
	if err != nil {
		t.Fatalf("parseTokenResponse() = %v, want no error", err)
	}

	if response.Status != StatusPending {
		t.Errorf("Status = %v, want pending", response.Status)
	}

	if response.RequestID != 7 {
		t.Errorf("RequestID = %d, want 7", response.RequestID)
	}

	// A pending answer carries a CMC status blob in the PKCS#7 token and no
	// certificate at all. The distinction is what lets a caller tell "not yet"
	// from "issued".
	if len(response.Certificate) != 0 {
		t.Errorf("Certificate = %q, want none for a pending answer", response.Certificate)
	}

	if len(response.Chain) == 0 {
		t.Error("Chain is empty, want the token the answer carried")
	}

	if got, want := response.DispositionMessage, "Taken Under Submission"; got != want {
		t.Errorf("DispositionMessage = %q, want %q", got, want)
	}
}

func TestParseTokenResponseOutOfBand(t *testing.T) {
	t.Parallel()

	// Out of band means the certificate is collected elsewhere, so the answer
	// carries none and the parser must not insist on one.
	body := []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
		`<RequestSecurityTokenResponse><DispositionMessage>Issued Out Of Band</DispositionMessage>` +
		`<RequestID xmlns="` + nsEnrollment + `">11</RequestID></RequestSecurityTokenResponse>` +
		`</RequestSecurityTokenResponseCollection>`)

	response, err := parseTokenResponse(body, 0)
	if err != nil {
		t.Fatalf("parseTokenResponse() = %v, want no error", err)
	}

	if response.Status != StatusOutOfBand {
		t.Errorf("Status = %v, want out of band", response.Status)
	}

	if response.RequestID != 11 {
		t.Errorf("RequestID = %d, want 11", response.RequestID)
	}
}

func TestParseTokenResponseKeepsTheCallerRequestID(t *testing.T) {
	t.Parallel()

	// The answer repeats the identifier only when it has one; a rewritten
	// service might not, and the caller already knows it.
	body := []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
		`<RequestSecurityTokenResponse><DispositionMessage>Issued</DispositionMessage>` +
		`<RequestedSecurityToken><BinarySecurityToken>` + testCertificateBase64(t) + `</BinarySecurityToken>` +
		`</RequestedSecurityToken></RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>`)

	response, err := parseTokenResponse(body, 1234)
	if err != nil {
		t.Fatalf("parseTokenResponse() = %v, want no error", err)
	}

	if response.RequestID != 1234 {
		t.Errorf("RequestID = %d, want the caller's 1234", response.RequestID)
	}
}

func TestParseTokenResponseWithACertificateChainDocument(t *testing.T) {
	t.Parallel()

	// A service that returns several certificates in the one token is doing no
	// observable harm; the first is the issued certificate.
	firstBlock, _ := pem.Decode(testCertificatePEM(t))
	secondBlock, _ := pem.Decode(testCertificatePEM(t))

	sequence := certificateConcatenation(firstBlock.Bytes, secondBlock.Bytes)

	body := []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
		`<RequestSecurityTokenResponse><DispositionMessage>Issued</DispositionMessage>` +
		`<RequestedSecurityToken><BinarySecurityToken>` +
		base64.StdEncoding.EncodeToString(sequence) +
		`</BinarySecurityToken></RequestedSecurityToken></RequestSecurityTokenResponse>` +
		`</RequestSecurityTokenResponseCollection>`)

	response, err := parseTokenResponse(body, 0)
	if err != nil {
		t.Fatalf("parseTokenResponse() = %v, want no error", err)
	}

	if response.Certificate == nil {
		t.Fatal("Certificate is nil, want the first certificate of the sequence")
	}

	block, _ := pem.Decode(response.Certificate)
	if block == nil || !bytes.Equal(block.Bytes, firstBlock.Bytes) {
		t.Error("Certificate is not the first certificate of the sequence")
	}
}

func TestParseTokenResponseErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body []byte
	}{
		{
			name: "malformed XML",
			body: []byte(`<RequestSecurityTokenResponseCollection>`),
		},
		{
			name: "no response",
			body: []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `"/>`),
		},
		{
			name: "issued without a certificate",
			body: []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
				`<RequestSecurityTokenResponse><DispositionMessage>Issued</DispositionMessage>` +
				`</RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>`),
		},
		{
			name: "certificate is not base64",
			body: []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
				`<RequestSecurityTokenResponse><DispositionMessage>Issued</DispositionMessage>` +
				`<RequestedSecurityToken><BinarySecurityToken>!!</BinarySecurityToken>` +
				`</RequestedSecurityToken></RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>`),
		},
		{
			name: "certificate is not a certificate",
			body: []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
				`<RequestSecurityTokenResponse><DispositionMessage>Issued</DispositionMessage>` +
				`<RequestedSecurityToken><BinarySecurityToken>AAAA</BinarySecurityToken>` +
				`</RequestedSecurityToken></RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>`),
		},
		{
			name: "chain document is not base64",
			body: []byte(`<RequestSecurityTokenResponseCollection xmlns="` + nsWSTrust + `">` +
				`<RequestSecurityTokenResponse><DispositionMessage>Pending</DispositionMessage>` +
				`<BinarySecurityToken>!!</BinarySecurityToken></RequestSecurityTokenResponse>` +
				`</RequestSecurityTokenResponseCollection>`),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseTokenResponse(test.body, 0); !errors.Is(err, ErrUnexpectedResponse) {
				t.Errorf("parseTokenResponse() = %v, want ErrUnexpectedResponse", err)
			}
		})
	}
}

func TestClassifyDisposition(t *testing.T) {
	t.Parallel()

	tests := []struct {
		disposition string
		want        Status
	}{
		{"Issued", StatusIssued},
		{"Issued 0x80094004, The Enrollee has no E-Mail name registered", StatusIssued},
		{"issued", StatusIssued},
		{"Taken Under Submission", StatusPending},
		{"Pending", StatusPending},
		{"Submitted", StatusPending},
		{"Under Submission", StatusPending},
		{"Denied by Policy Module  0x80094800", StatusDenied},
		{"Error Parsing Request", StatusError},
		{"Failed", StatusError},
		{"Issued Out Of Band", StatusOutOfBand},
		{"", StatusUnknown},
		{"Something New", StatusUnknown},
	}

	for _, test := range tests {
		if got := classifyDisposition(test.disposition); got != test.want {
			t.Errorf("classifyDisposition(%q) = %v, want %v", test.disposition, got, test.want)
		}
	}
}

func TestFaultDisposition(t *testing.T) {
	t.Parallel()

	message, err := parseSOAPMessage(readTestdata(t, "wstep-denied.xml"))
	if err != nil {
		t.Fatalf("parseSOAPMessage() = %v, want no error", err)
	}

	fault, err := parseSOAPFault(message)
	if err != nil {
		t.Fatalf("parseSOAPFault() = %v, want no error", err)
	}

	disposition := faultDisposition(fault)

	if disposition.Status != StatusDenied {
		t.Errorf("Status = %v, want denied", disposition.Status)
	}

	if disposition.RequestID != 9 {
		t.Errorf("RequestID = %d, want the id from the fault detail", disposition.RequestID)
	}

	if !strings.HasPrefix(disposition.Message, "Denied by Policy Module") {
		t.Errorf("Message = %q, want the server reason", disposition.Message)
	}

	if !errors.Is(disposition, ErrRequestDenied) {
		t.Error("a denial does not unwrap to ErrRequestDenied")
	}

	// A fault that is not a denial is a processing failure.
	processing := faultDisposition(&soapFaultError{Reason: "The service is unavailable"})
	if processing.Status != StatusError {
		t.Errorf("Status = %v for a non-denial fault, want error", processing.Status)
	}

	if !errors.Is(processing, ErrUnexpectedResponse) {
		t.Error("a processing failure does not unwrap to ErrUnexpectedResponse")
	}

	// A fault without a detail block carries no request id.
	plain := faultDisposition(&soapFaultError{Reason: "Denied by Policy Module"})
	if plain.RequestID != 0 {
		t.Errorf("RequestID = %d, want 0 for a fault without detail", plain.RequestID)
	}
}

func TestEnrollmentError(t *testing.T) {
	t.Parallel()

	original := errors.New("boom")

	if got := enrollmentError(original); !errors.Is(got, original) {
		t.Errorf("enrollmentError(non-fault) = %v, want it unchanged", got)
	}

	wrapped := &soapFaultError{Reason: "Denied by Policy Module  0x80094800"}

	if got := enrollmentError(wrapped); !errors.Is(got, ErrRequestDenied) {
		t.Errorf("enrollmentError(fault) = %v, want ErrRequestDenied", got)
	}
}

func TestNormalizeCSRDER(t *testing.T) {
	t.Parallel()

	csrPEM, csrDER := testCSR(t)

	got, err := normalizeCSRDER(csrPEM)
	if err != nil {
		t.Fatalf("normalizeCSRDER(PEM) = %v, want no error", err)
	}

	if !bytes.Equal(got, csrDER) {
		t.Error("normalizeCSRDER(PEM) is not the DER of the request")
	}

	if _, err := normalizeCSRDER(csrDER); err != nil {
		t.Errorf("normalizeCSRDER(DER) = %v, want no error", err)
	}

	if _, err := normalizeCSRDER([]byte("garbage")); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("normalizeCSRDER(garbage) = %v, want ErrInvalidCSR", err)
	}
}

func TestParseIssuedCertificate(t *testing.T) {
	t.Parallel()

	first := testCertificatePEM(t)
	second := testCertificatePEM(t)

	firstBlock, _ := pem.Decode(first)
	secondBlock, _ := pem.Decode(second)

	got, err := parseIssuedCertificate(firstBlock.Bytes)
	if err != nil {
		t.Fatalf("parseIssuedCertificate(certificate) = %v, want no error", err)
	}

	if !bytes.Equal(got, firstBlock.Bytes) {
		t.Error("parseIssuedCertificate() did not return the certificate")
	}

	sequence := certificateConcatenation(firstBlock.Bytes, secondBlock.Bytes)

	got, err = parseIssuedCertificate(sequence)
	if err != nil {
		t.Fatalf("parseIssuedCertificate(sequence) = %v, want no error", err)
	}

	if !bytes.Equal(got, firstBlock.Bytes) {
		t.Error("parseIssuedCertificate(sequence) did not return the first certificate")
	}

	if _, err := parseIssuedCertificate([]byte("not a certificate")); !errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("parseIssuedCertificate(garbage) = %v, want ErrUnexpectedResponse", err)
	}
}

func TestPemDocument(t *testing.T) {
	t.Parallel()

	if got := pemDocument(nil, pemTypeCertificate); got != nil {
		t.Errorf("pemDocument(nil) = %q, want nil", got)
	}

	block, _ := pem.Decode(pemDocument([]byte("der"), pemTypeCRL))
	if block == nil || block.Type != pemTypeCRL {
		t.Errorf("pemDocument() = %q, want a %s block", pemDocument([]byte("der"), pemTypeCRL), pemTypeCRL)
	}
}

func TestNewEnrollmentClientValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
	}{
		{"no base URL", Config{}},
		{"not an absolute URL", Config{BaseURL: "ca.example.com/CES"}},
		{
			name: "explicit auth mode without credentials",
			cfg:  Config{BaseURL: "https://ca.example.com/CES", Auth: AuthBasic},
		},
		{
			name: "TLSSkipVerify with a root CA",
			cfg: Config{
				BaseURL:       "https://ca.example.com/CES",
				TLSSkipVerify: true,
				RootCAPEM:     testCertificatePEM(t),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewEnrollmentClient(test.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("NewEnrollmentClient() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestEnrollmentSubmitRequest(t *testing.T) {
	t.Parallel()

	var body string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readRequestBody(t, r)

		writeTestResponse(t, w, wstepFixture(t, "wstep-issued.xml"))
	}))
	t.Cleanup(server.Close)

	csrPEM, _ := testCSR(t)

	response, err := newTestEnrollmentClient(t, server.URL).SubmitRequest(t.Context(), csrPEM, "WebServer")
	if err != nil {
		t.Fatalf("SubmitRequest() = %v, want no error", err)
	}

	if response.Status != StatusIssued {
		t.Errorf("Status = %v, want issued", response.Status)
	}

	if response.RequestID != 42 {
		t.Errorf("RequestID = %d, want 42", response.RequestID)
	}

	if len(response.Certificate) == 0 || len(response.Chain) == 0 {
		t.Errorf("Certificate/Chain = %d/%d bytes, want both",
			len(response.Certificate), len(response.Chain))
	}

	parsed, err := parseSOAPMessage([]byte(body))
	if err != nil {
		t.Fatalf("parseSOAPMessage(request) = %v, want no error", err)
	}

	if parsed.Action != actionRequestToken {
		t.Errorf("request action = %q, want %q", parsed.Action, actionRequestToken)
	}

	if !strings.Contains(string(parsed.Body), `<ac:Value>WebServer</ac:Value>`) {
		t.Errorf("request does not carry the template:\n%s", parsed.Body)
	}
}

func TestEnrollmentSubmitRequestPending(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, readTestdata(t, "wstep-pending.xml"))
	}))
	t.Cleanup(server.Close)

	_, csrDER := testCSR(t)

	response, err := newTestEnrollmentClient(t, server.URL).SubmitRequest(t.Context(), csrDER, "CEPPendingTest")
	if err != nil {
		t.Fatalf("SubmitRequest() = %v, want no error for a pending request", err)
	}

	if response.Status != StatusPending {
		t.Errorf("Status = %v, want pending", response.Status)
	}

	if response.RequestID != 7 {
		t.Errorf("RequestID = %d, want 7", response.RequestID)
	}

	if len(response.Certificate) != 0 {
		t.Errorf("Certificate = %q, want none", response.Certificate)
	}
}

func TestEnrollmentSubmitRequestDenied(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		writeTestResponse(t, w, readTestdata(t, "wstep-denied.xml"))
	}))
	t.Cleanup(server.Close)

	_, csrDER := testCSR(t)

	_, err := newTestEnrollmentClient(t, server.URL).SubmitRequest(t.Context(), csrDER, "NoSuchTemplate")
	if err == nil {
		t.Fatal("SubmitRequest() = nil, want a denial")
	}

	disposition, ok := errors.AsType[*DispositionError](err)
	if !ok {
		t.Fatalf("SubmitRequest() = %v, want a *DispositionError", err)
	}

	if disposition.Status != StatusDenied {
		t.Errorf("Status = %v, want denied", disposition.Status)
	}

	if disposition.RequestID != 9 {
		t.Errorf("RequestID = %d, want 9", disposition.RequestID)
	}

	if !errors.Is(err, ErrRequestDenied) {
		t.Error("the denial does not unwrap to ErrRequestDenied")
	}
}

func TestEnrollmentSubmitRequestInvalidCSR(t *testing.T) {
	t.Parallel()

	var requested atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requested.Add(1)
		writeTestResponse(t, w, readTestdata(t, "wstep-pending.xml"))
	}))
	t.Cleanup(server.Close)

	_, err := newTestEnrollmentClient(t, server.URL).SubmitRequest(t.Context(), []byte("garbage"), "WebServer")
	if !errors.Is(err, ErrInvalidCSR) {
		t.Fatalf("SubmitRequest(garbage) = %v, want ErrInvalidCSR", err)
	}

	if got := requested.Load(); got != 0 {
		t.Errorf("requests = %d, want 0: an invalid CSR is rejected locally", got)
	}
}

func TestEnrollmentSubmitRequestIsNotRetried(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(server.Close)

	client, err := NewEnrollmentClient(Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Retry:    RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	_, csrDER := testCSR(t)

	if _, err := client.SubmitRequest(t.Context(), csrDER, "WebServer"); err == nil {
		t.Fatal("SubmitRequest() = nil, want an error")
	}

	if got := attempts.Load(); got != 1 {
		t.Errorf("attempts = %d, want 1: a submission is never retried", got)
	}
}

func TestEnrollmentCheckRequest(t *testing.T) {
	t.Parallel()

	var (
		body     string
		attempts atomic.Int32
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readRequestBody(t, r)

		if attempts.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)

			return
		}

		writeTestResponse(t, w, wstepFixture(t, "wstep-issued.xml"))
	}))
	t.Cleanup(server.Close)

	client, err := NewEnrollmentClient(Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Retry:    RetryPolicy{MaxAttempts: 2, InitialBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	response, err := client.CheckRequest(t.Context(), 42)
	if err != nil {
		t.Fatalf("CheckRequest() = %v, want no error after a retry", err)
	}

	if response.Status != StatusIssued {
		t.Errorf("Status = %v, want issued", response.Status)
	}

	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2: a status query is a read", got)
	}

	if !strings.Contains(body, `<wstep:RequestID>42</wstep:RequestID>`) {
		t.Errorf("CheckRequest does not carry the request id:\n%s", body)
	}
}

func TestEnrollmentCheckRequestRejectsNonPositiveID(t *testing.T) {
	t.Parallel()

	client, err := NewEnrollmentClient(Config{BaseURL: "https://ca.example.com/CES"})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	for _, requestID := range []int{0, -1} {
		if _, err := client.CheckRequest(t.Context(), requestID); err == nil {
			t.Errorf("CheckRequest(%d) = nil, want an error", requestID)
		}
	}
}

func TestEnrollmentSubmitRequestWrongAnswer(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, []byte(`<s:Envelope xmlns:s="`+nsSOAPEnvelope+`"><s:Body>`+
			`<SomethingElse/></s:Body></s:Envelope>`))
	}))
	t.Cleanup(server.Close)

	_, csrDER := testCSR(t)

	_, err := newTestEnrollmentClient(t, server.URL).SubmitRequest(t.Context(), csrDER, "WebServer")
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("SubmitRequest() = %v, want ErrUnexpectedResponse", err)
	}

	if !strings.Contains(err.Error(), "RequestSecurityTokenResponseCollection") {
		t.Errorf("SubmitRequest() = %v, want it to name the expected element", err)
	}
}

// wstepEnvelopeBody extracts the body element of a WSTEP fixture.
func wstepEnvelopeBody(t *testing.T, name string) []byte {
	t.Helper()

	message, err := parseSOAPMessage(wstepFixture(t, name))
	if err != nil {
		t.Fatalf("parseSOAPMessage(%s) = %v, want no error", name, err)
	}

	return message.Body
}
