package adcs

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// soapBodyTemplate is the smallest SOAP envelope the parser tests can use, so
// that a case states only the part it is about.
const soapBodyTemplate = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:a="http://www.w3.org/2005/08/addressing"><s:Header>` +
	`<a:Action s:mustUnderstand="1">` + actionGetPolicies + `</a:Action></s:Header>` +
	`<s:Body>%s</s:Body></s:Envelope>`

func TestSOAPEnvelope(t *testing.T) {
	t.Parallel()

	envelope := soapEnvelope(actionRequestToken, "https://ca.example.com/ces?a=1&b=2", "<x>body</x>", "")

	for _, want := range []string{
		`<?xml version="1.0" encoding="utf-8"?>`,
		`<s:Envelope xmlns:s="` + nsSOAPEnvelope + `" xmlns:a="` + nsAddressing + `">`,
		`<a:Action s:mustUnderstand="1">` + actionRequestToken + `</a:Action>`,
		`<a:MessageID>urn:uuid:`,
		`<a:To s:mustUnderstand="1">https://ca.example.com/ces?a=1&amp;b=2</a:To>`,
		`<s:Body><x>body</x></s:Body>`,
	} {
		if !strings.Contains(envelope, want) {
			t.Errorf("soapEnvelope() does not contain %q:\n%s", want, envelope)
		}
	}

	// The envelope must be compact: the certificate enrollment service rejects
	// an AdditionalContext that contains whitespace between its ContextItems,
	// and indentation is the usual way that happens.
	if strings.Contains(envelope, "\n") {
		t.Errorf("soapEnvelope() contains a newline, so it is not compact:\n%s", envelope)
	}
}

func TestSOAPEnvelopeIsValidXML(t *testing.T) {
	t.Parallel()

	envelope := soapEnvelope(actionGetPolicies, "https://ca.example.com/CEP", `<GetPolicies/>`, "")

	parsed, err := parseSOAPMessage([]byte(envelope))
	if err != nil {
		t.Fatalf("parseSOAPMessage(soapEnvelope()) = %v, want no error", err)
	}

	if parsed.Action != actionGetPolicies {
		t.Errorf("Action = %q, want %q", parsed.Action, actionGetPolicies)
	}

	if parsed.BodyName != "GetPolicies" || parsed.BodyNamespace != "" {
		t.Errorf("body = %s in %q, want GetPolicies without a namespace",
			parsed.BodyName, parsed.BodyNamespace)
	}
}

func TestEscapeXML(t *testing.T) {
	t.Parallel()

	tests := []struct {
		value string
		want  string
	}{
		{"plain", "plain"},
		{"a&b", "a&amp;b"},
		{"<tag>", "&lt;tag&gt;"},
		{`"quoted"`, "&#34;quoted&#34;"},
		{"'single'", "&#39;single&#39;"},
		{"", ""},
	}

	for _, test := range tests {
		if got := escapeXML(test.value); got != test.want {
			t.Errorf("escapeXML(%q) = %q, want %q", test.value, got, test.want)
		}
	}
}

func TestParseSOAPMessage(t *testing.T) {
	t.Parallel()

	t.Run("namespace-qualified body", func(t *testing.T) {
		t.Parallel()

		parsed, err := parseSOAPMessage([]byte(fmt.Sprintf(soapBodyTemplate,
			`<q:Thing xmlns:q="urn:example"><q:Child/></q:Thing>`)))
		if err != nil {
			t.Fatalf("parseSOAPMessage() = %v, want no error", err)
		}

		if parsed.BodyName != "Thing" || parsed.BodyNamespace != "urn:example" {
			t.Errorf("body = %s in %q, want Thing in urn:example",
				parsed.BodyName, parsed.BodyNamespace)
		}

		if got, want := string(parsed.Body), `<q:Thing xmlns:q="urn:example"><q:Child/></q:Thing>`; got != want {
			t.Errorf("Body = %q, want %q", got, want)
		}
	})

	t.Run("whitespace around the body element", func(t *testing.T) {
		t.Parallel()

		input := strings.Replace(fmt.Sprintf(soapBodyTemplate, "<A/>"), "<s:Body>", "<s:Body>\n\t  ", 1)

		parsed, err := parseSOAPMessage([]byte(input))
		if err != nil {
			t.Fatalf("parseSOAPMessage() = %v, want no error", err)
		}

		if parsed.BodyName != "A" {
			t.Errorf("BodyName = %q, want A", parsed.BodyName)
		}

		if got, want := string(parsed.Body), "<A/>"; got != want {
			t.Errorf("Body = %q, want %q", got, want)
		}
	})

	t.Run("fault", func(t *testing.T) {
		t.Parallel()

		parsed, err := parseSOAPMessage(readTestdata(t, "wstep-denied.xml"))
		if err != nil {
			t.Fatalf("parseSOAPMessage(fault) = %v, want no error", err)
		}

		if !parsed.isFault() {
			t.Errorf("isFault() = false for body %s in %q", parsed.BodyName, parsed.BodyNamespace)
		}
	})

	t.Run("not a SOAP envelope", func(t *testing.T) {
		t.Parallel()

		_, err := parseSOAPMessage([]byte("<html><body>gateway</body></html>"))
		if !errors.Is(err, ErrUnexpectedResponse) {
			t.Fatalf("parseSOAPMessage(html) = %v, want ErrUnexpectedResponse", err)
		}
	})

	t.Run("malformed XML", func(t *testing.T) {
		t.Parallel()

		_, err := parseSOAPMessage([]byte("<s:Envelope><s:Body>"))
		if !errors.Is(err, ErrUnexpectedResponse) {
			t.Fatalf("parseSOAPMessage(broken) = %v, want ErrUnexpectedResponse", err)
		}
	})

	t.Run("no body", func(t *testing.T) {
		t.Parallel()

		_, err := parseSOAPMessage([]byte(
			`<s:Envelope xmlns:s="` + nsSOAPEnvelope + `"><s:Header/></s:Envelope>`))
		if !errors.Is(err, ErrUnexpectedResponse) {
			t.Fatalf("parseSOAPMessage(no body) = %v, want ErrUnexpectedResponse", err)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		t.Parallel()

		_, err := parseSOAPMessage([]byte(
			`<s:Envelope xmlns:s="` + nsSOAPEnvelope + `"><s:Body/></s:Envelope>`))
		if !errors.Is(err, ErrUnexpectedResponse) {
			t.Fatalf("parseSOAPMessage(empty body) = %v, want ErrUnexpectedResponse", err)
		}
	})

	t.Run("empty document", func(t *testing.T) {
		t.Parallel()

		_, err := parseSOAPMessage(nil)
		if !errors.Is(err, ErrUnexpectedResponse) {
			t.Fatalf("parseSOAPMessage(nil) = %v, want ErrUnexpectedResponse", err)
		}
	})
}

func TestParseSOAPFault(t *testing.T) {
	t.Parallel()

	message, err := parseSOAPMessage(readTestdata(t, "wstep-denied.xml"))
	if err != nil {
		t.Fatalf("parseSOAPMessage() = %v, want no error", err)
	}

	fault, err := parseSOAPFault(message)
	if err != nil {
		t.Fatalf("parseSOAPFault() = %v, want no error", err)
	}

	if fault.Action != actionTokenFault {
		t.Errorf("Action = %q, want %q", fault.Action, actionTokenFault)
	}

	if fault.Code != "s:Receiver" {
		t.Errorf("Code = %q, want s:Receiver", fault.Code)
	}

	if want := "Denied by Policy Module"; !strings.HasPrefix(fault.Reason, want) {
		t.Errorf("Reason = %q, want it to start with %q", fault.Reason, want)
	}

	if len(fault.Detail) == 0 {
		t.Error("Detail is empty, want the CertificateEnrollmentWSDetail block")
	}

	if !errors.Is(fault, ErrUnexpectedResponse) {
		t.Error("a fault does not unwrap to ErrUnexpectedResponse")
	}

	if got := fault.Error(); !strings.Contains(got, "Denied by Policy Module") {
		t.Errorf("Error() = %q, want it to carry the server reason", got)
	}
}

func TestSoapFaultError(t *testing.T) {
	t.Parallel()

	if got, want := (&soapFaultError{Reason: "boom"}).Error(),
		"adcs: the service reported a SOAP fault: boom"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	if got, want := (&soapFaultError{}).Error(), "adcs: the service reported a SOAP fault"; got != want {
		t.Errorf("Error() of an empty fault = %q, want %q", got, want)
	}
}

func TestClassifySOAP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		status    int
		statusStr string
		payload   []byte
		check     func(*testing.T, *soapMessage, error)
	}{
		{
			name:      "success",
			status:    http.StatusOK,
			statusStr: "200 OK",
			payload:   readTestdata(t, "wstep-pending.xml"),
			check: func(t *testing.T, message *soapMessage, err error) {
				t.Helper()

				if err != nil {
					t.Fatalf("classifySOAP() = %v, want no error", err)
				}

				if message == nil || message.BodyName != "RequestSecurityTokenResponseCollection" {
					t.Fatalf("classifySOAP() = %v, want a token response", message)
				}
			},
		},
		{
			name:      "fault on 500",
			status:    http.StatusInternalServerError,
			statusStr: "500 Internal Server Error",
			payload:   readTestdata(t, "wstep-denied.xml"),
			check: func(t *testing.T, _ *soapMessage, err error) {
				t.Helper()

				if _, ok := errors.AsType[*soapFaultError](err); !ok {
					t.Fatalf("classifySOAP() = %v, want a *soapFaultError", err)
				}
			},
		},
		{
			name:      "fault wins over a success status",
			status:    http.StatusOK,
			statusStr: "200 OK",
			payload:   readTestdata(t, "wstep-denied.xml"),
			check: func(t *testing.T, _ *soapMessage, err error) {
				t.Helper()

				if _, ok := errors.AsType[*soapFaultError](err); !ok {
					t.Fatalf("classifySOAP() = %v, want a *soapFaultError", err)
				}
			},
		},
		{
			name:      "gateway page",
			status:    http.StatusBadGateway,
			statusStr: "502 Bad Gateway",
			payload:   []byte("<html><title>502 Bad Gateway</title></html>"),
			check: func(t *testing.T, _ *soapMessage, err error) {
				t.Helper()

				httpErr, ok := errors.AsType[*HTTPError](err)
				if !ok {
					t.Fatalf("classifySOAP() = %v, want an *HTTPError", err)
				}

				if httpErr.StatusCode != http.StatusBadGateway {
					t.Errorf("StatusCode = %d, want 502", httpErr.StatusCode)
				}

				if !strings.Contains(httpErr.Body, "502 Bad Gateway") {
					t.Errorf("Body = %q, want the page title", httpErr.Body)
				}
			},
		},
		{
			name:      "non-2xx with a well-formed but foreign answer",
			status:    http.StatusServiceUnavailable,
			statusStr: "503 Service Unavailable",
			payload: []byte(`<s:Envelope xmlns:s="` + nsSOAPEnvelope +
				`"><s:Body><Other/></s:Body></s:Envelope>`),
			check: func(t *testing.T, _ *soapMessage, err error) {
				t.Helper()

				var httpErr *HTTPError
				if !errors.As(err, &httpErr) {
					t.Fatalf("classifySOAP() = %v, want an *HTTPError", err)
				}

				if httpErr.StatusCode != http.StatusServiceUnavailable {
					t.Errorf("StatusCode = %d, want 503", httpErr.StatusCode)
				}
			},
		},
		{
			name:      "unparsable success",
			status:    http.StatusOK,
			statusStr: "200 OK",
			payload:   []byte("not xml"),
			check: func(t *testing.T, _ *soapMessage, err error) {
				t.Helper()

				if !errors.Is(err, ErrUnexpectedResponse) {
					t.Fatalf("classifySOAP() = %v, want ErrUnexpectedResponse", err)
				}

				if _, ok := errors.AsType[*HTTPError](err); ok {
					t.Errorf("classifySOAP() = %v, want a parse error, not an HTTPError", err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			message, err := classifySOAP(test.status, test.statusStr, test.payload)
			if message == nil && err == nil {
				t.Fatal("classifySOAP() returned neither a message nor an error")
			}

			test.check(t, message, err)
		})
	}
}

func TestMustFaultDegrades(t *testing.T) {
	t.Parallel()

	fault := mustFault(&soapMessage{
		Action:        actionTokenFault,
		BodyName:      "Fault",
		BodyNamespace: nsSOAPEnvelope,
		Body:          []byte("<Fault><broken>"),
	})

	if fault.Action != actionTokenFault {
		t.Errorf("Action = %q, want %q", fault.Action, actionTokenFault)
	}

	if fault.Reason == "" {
		t.Error("Reason is empty, want the parse failure to be reported")
	}
}

// TestPostSOAPRetry exercises the retry wiring of a SOAP call: a transient
// transport failure is repeated for a read, a fault never is.
func TestPostSOAPRetry(t *testing.T) {
	t.Parallel()

	t.Run("retries a transient failure", func(t *testing.T) {
		t.Parallel()

		var attempts atomic.Int32

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) < 3 {
				http.Error(w, "try again", http.StatusServiceUnavailable)

				return
			}

			writeTestResponse(t, w, readTestdata(t, "wstep-pending.xml"))
		}))
		t.Cleanup(server.Close)

		client := newTestClient(t, Config{
			Retry: RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond},
		})

		message, err := client.postSOAP(t.Context(), "test", server.URL, actionRequestToken, "<x/>", true)
		if err != nil {
			t.Fatalf("postSOAP() = %v, want no error", err)
		}

		if message.BodyName != "RequestSecurityTokenResponseCollection" {
			t.Errorf("BodyName = %q", message.BodyName)
		}

		if got := attempts.Load(); got != 3 {
			t.Errorf("attempts = %d, want 3", got)
		}
	})

	t.Run("a fault is not retried", func(t *testing.T) {
		t.Parallel()

		var attempts atomic.Int32

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)

			w.WriteHeader(http.StatusInternalServerError)
			writeTestResponse(t, w, readTestdata(t, "wstep-denied.xml"))
		}))
		t.Cleanup(server.Close)

		client := newTestClient(t, Config{
			Retry: RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond},
		})

		_, err := client.postSOAP(t.Context(), "test", server.URL, actionRequestToken, "<x/>", true)
		if _, ok := errors.AsType[*soapFaultError](err); !ok {
			t.Fatalf("postSOAP() = %v, want a *soapFaultError", err)
		}

		if got := attempts.Load(); got != 1 {
			t.Errorf("attempts = %d, want 1: a fault is a decision, not a failure", got)
		}
	})
}

// TestPostSOAPRequest checks the wire shape of a SOAP request the package emits.
func TestPostSOAPRequest(t *testing.T) {
	t.Parallel()

	var (
		received *http.Request
		body     []byte
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received = r
		body, _ = io.ReadAll(r.Body)
		writeTestResponse(t, w, readTestdata(t, "wstep-pending.xml"))
	}))
	t.Cleanup(server.Close)

	client := newTestClient(t, Config{Username: `EXAMPLE\svc-adcs`, Password: "changeme"})

	if _, err := client.postSOAP(
		t.Context(), "test", server.URL, actionRequestToken, "<wst:RequestSecurityToken/>", false,
	); err != nil {
		t.Fatalf("postSOAP() = %v, want no error", err)
	}

	if received == nil {
		t.Fatal("the server received no request")
	}

	if got, want := received.Method, http.MethodPost; got != want {
		t.Errorf("Method = %q, want %q", got, want)
	}

	if got, want := received.Header.Get("Content-Type"), soapContentType; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}

	// The negotiator consumes the Basic header to learn the credentials, so
	// what must survive is the identity of the client.
	if got := received.Header.Get("User-Agent"); !strings.HasPrefix(got, "adcs/") {
		t.Errorf("User-Agent = %q, want the package default", got)
	}

	parsed, err := parseSOAPMessage(body)
	if err != nil {
		t.Fatalf("parseSOAPMessage(request) = %v, want no error", err)
	}

	if parsed.Action != actionRequestToken {
		t.Errorf("request action = %q, want %q", parsed.Action, actionRequestToken)
	}

	if got := string(parsed.Body); got != "<wst:RequestSecurityToken/>" {
		t.Errorf("request body = %q", got)
	}
}

// TestSOAPTransportError checks that an unreachable service surfaces the
// transport failure instead of a parse failure.
func TestSOAPTransportError(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, Config{Transport: &erroringTransport{}})

	_, err := client.postSOAP(
		t.Context(), "test", "https://ca.example.com/CEP", actionGetPolicies, "<x/>", false,
	)
	if err == nil {
		t.Fatal("postSOAP() = nil, want a transport error")
	}

	if errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("postSOAP() = %v, want the transport failure", err)
	}
}

// TestSOAPBodyTooLarge checks the body cap of a SOAP exchange.
func TestSOAPBodyTooLarge(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, []byte(strings.Repeat("A", maxResponseBytes+1)))
	}))
	t.Cleanup(server.Close)

	client := newTestClient(t, Config{})

	_, err := client.postSOAP(t.Context(), "test", server.URL, actionRequestToken, "<x/>", false)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("postSOAP() = %v, want ErrUnexpectedResponse", err)
	}
}

// testCertificateBase64 returns the base64 encoding of the test certificate, as
// the SOAP protocols carry it.
func testCertificateBase64(t *testing.T) string {
	t.Helper()

	block, _ := pem.Decode(testCertificatePEM(t))
	if block == nil {
		t.Fatal("testCertificatePEM() is not PEM")
	}

	return base64.StdEncoding.EncodeToString(block.Bytes)
}

// writeTestResponse writes body as a successful response.
func writeTestResponse(t *testing.T, w http.ResponseWriter, body []byte) {
	t.Helper()

	w.Header().Set("Content-Type", soapContentType)
	_, _ = w.Write(body)
}

// erroringTransport is a transport that fails every request.
type erroringTransport struct{}

// RoundTrip always fails with a transport error.
func (*erroringTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestUsernameTokenHeader(t *testing.T) {
	t.Parallel()

	header := usernameTokenHeader(`EXAMPLE\svc-adcs`, "p&ss<word>")

	for _, want := range []string{
		`<wsse:Security xmlns:wsse="` + nsWSSecurity + `"`,
		`xmlns:wsu="` + nsWSSecurityUtility + `"`,
		`s:mustUnderstand="1"`,
		`<wsse:UsernameToken>`,
		`<wsse:Username>EXAMPLE\svc-adcs</wsse:Username>`,
		`<wsse:Password Type="` + passwordTextType + `">p&amp;ss&lt;word&gt;</wsse:Password>`,
		`</wsse:UsernameToken></wsse:Security>`,
	} {
		if !strings.Contains(header, want) {
			t.Errorf("usernameTokenHeader() does not contain %q:\n%s", want, header)
		}
	}

	if strings.Contains(header, "\n") {
		t.Errorf("usernameTokenHeader() contains a newline, so it is not compact:\n%s", header)
	}

	// A done rightly rejects a digested password, so the plaintext form the
	// service accepts is the only one emitted.
	if strings.Contains(header, "#PasswordDigest") {
		t.Errorf("usernameTokenHeader() emitted a digested password:\n%s", header)
	}
}

func TestSOAPEnvelopeWithSecurity(t *testing.T) {
	t.Parallel()

	security := usernameTokenHeader("user", "pass")
	envelope := soapEnvelope(actionGetPolicies, "https://ca.example.com/CEP", `<GetPolicies/>`, security)

	if _, err := parseSOAPMessage([]byte(envelope)); err != nil {
		t.Fatalf("parseSOAPMessage() = %v, want no error", err)
	}

	// The security header must sit in the SOAP header, before the body.
	headerEnd := strings.Index(envelope, `</s:Header>`)
	securityAt := strings.Index(envelope, `<wsse:Security`)

	if headerEnd < 0 || securityAt < 0 || securityAt > headerEnd {
		t.Errorf("the security header is not inside the SOAP header:\n%s", envelope)
	}
}
