package adcs

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cepFixture returns the synthesized policy fixture with the CA certificate
// substituted. The fixture keeps a placeholder because a certificate cannot be a
// readable literal in a text file.
func cepFixture(t *testing.T) []byte {
	t.Helper()

	body := strings.ReplaceAll(
		string(readTestdata(t, "cep-policies.xml")),
		"{{CA_CERTIFICATE_BASE64}}",
		testCertificateBase64(t),
	)

	return []byte(body)
}

// parsePolicyBody is the whole answer path of the parser tests: split the SOAP
// envelope, then parse the GetPoliciesResponse element it carries.
func parsePolicyBody(t *testing.T, envelope []byte) (*PolicyResponse, error) {
	t.Helper()

	message, err := parseSOAPMessage(envelope)
	if err != nil {
		return nil, err
	}

	return parsePolicyResponse(message.Body)
}

// newTestPolicyClient returns a policy client for the given endpoint.
func newTestPolicyClient(t *testing.T, baseURL string) *PolicyClient {
	t.Helper()

	client, err := NewPolicyClient(Config{
		BaseURL:  baseURL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
	})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	return client
}

func TestGetPoliciesBody(t *testing.T) {
	t.Parallel()

	full := getPoliciesBody(time.Time{})

	for _, want := range []string{
		`<GetPolicies xmlns="` + nsPolicy + `"`,
		`<client><lastUpdate xsi:nil="true"/><preferredLanguage>en-US</preferredLanguage></client>`,
		`<requestFilter xsi:nil="true"/></GetPolicies>`,
	} {
		if !strings.Contains(full, want) {
			t.Errorf("getPoliciesBody(zero) does not contain %q:\n%s", want, full)
		}
	}

	since := getPoliciesBody(time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("MSK", 3*60*60)))

	if !strings.Contains(since, `<lastUpdate>2026-03-04T02:06:07Z</lastUpdate>`) {
		t.Errorf("getPoliciesBody() does not carry the update time in UTC:\n%s", since)
	}

	if strings.Contains(since, `lastUpdate xsi:nil="true"`) {
		t.Errorf("getPoliciesBody(non-zero) still sends a nil lastUpdate:\n%s", since)
	}

	// The request must be renderable as one line: the service reads it with a
	// decoder that is sensitive to nothing here, but a compact body keeps the
	// package's requests uniform.
	if strings.Contains(since, "\n") {
		t.Errorf("getPoliciesBody() contains a newline:\n%s", since)
	}
}

func TestParsePolicyResponse(t *testing.T) {
	t.Parallel()

	response, err := parsePolicyBody(t, cepFixture(t))
	if err != nil {
		t.Fatalf("parsePolicyBody() = %v, want no error", err)
	}

	if response.PolicyID != "{11111111-2222-3333-4444-555555555555}" {
		t.Errorf("PolicyID = %q", response.PolicyID)
	}

	if response.FriendlyName != "" {
		t.Errorf("FriendlyName = %q, want empty for a nil element", response.FriendlyName)
	}

	if response.NextUpdate != 8*time.Hour {
		t.Errorf("NextUpdate = %v, want 8h", response.NextUpdate)
	}

	if response.NotChanged {
		t.Error("NotChanged = true for a full answer")
	}

	if len(response.Policies) != 2 {
		t.Fatalf("len(Policies) = %d, want 2", len(response.Policies))
	}

	webServer := response.Policies[0]

	tests := []struct {
		name string
		got  any
		want any
	}{
		{"Name", webServer.Name, "WebServer"},
		{"OID", webServer.OID, "1.3.6.1.4.1.311.21.8.1.1.1.1.1.1.1.16"},
		{"Schema", webServer.Schema, 1},
		{"RevisionMajor", webServer.RevisionMajor, 4},
		{"RevisionMinor", webServer.RevisionMinor, 1},
		{"Validity", webServer.Validity, 63072000 * time.Second},
		{"Renewal", webServer.Renewal, 3628800 * time.Second},
		{"Enroll", webServer.Enroll, true},
		{"AutoEnroll", webServer.AutoEnroll, false},
		{"MinKeyLength", webServer.MinKeyLength, 2048},
		{"KeySpec", webServer.KeySpec, 1},
		{"KeyUsageProperty", webServer.KeyUsageProperty, uint32(160)},
		{"PrivateKeyFlags", webServer.PrivateKeyFlags, PrivateKeyFlagExportable},
		{"SubjectNameFlags", webServer.SubjectNameFlags, SubjectFlagEnrolleeSuppliesSubject},
		{"EnrollmentFlags", webServer.EnrollmentFlags, EnrollmentFlags(0)},
		{"GeneralFlags", webServer.GeneralFlags, uint32(66113)},
		{"len(CryptoProviders)", len(webServer.CryptoProviders), 2},
		{"len(Extensions)", len(webServer.Extensions), 2},
		{"len(Authorities)", len(webServer.Authorities), 1},
	}

	for _, test := range tests {
		if test.got != test.want {
			t.Errorf("%s = %v, want %v", test.name, test.got, test.want)
		}
	}

	if got, want := webServer.CryptoProviders[0], "Microsoft Enhanced Cryptographic Provider v1.0"; got != want {
		t.Errorf("CryptoProviders[0] = %q, want %q", got, want)
	}

	if got, want := webServer.Extensions[0].OID, "1.3.6.1.4.1.311.20.2"; got != want {
		t.Errorf("Extensions[0].OID = %q, want %q", got, want)
	}

	if webServer.Extensions[0].Critical {
		t.Error("Extensions[0].Critical = true, want false")
	}

	if len(webServer.Extensions[0].Value) == 0 {
		t.Error("Extensions[0].Value is empty, want the decoded DER")
	}

	if !webServer.Extensions[1].Critical {
		t.Error("Extensions[1].Critical = false, want true")
	}

	// The second policy carries nil-valued optional elements, which must decode
	// as zero values rather than as errors.
	user := response.Policies[1]

	if user.Name != "User" || user.Schema != 2 {
		t.Errorf("Policies[1] = %q schema %d, want User schema 2", user.Name, user.Schema)
	}

	if user.OID != "1.3.6.1.4.1.311.21.8.1.1.1.1.1.1.1.1" {
		t.Errorf("Policies[1].OID = %q", user.OID)
	}

	if user.RevisionMinor != 0 || user.KeySpec != 0 || user.MinKeyLength != 3072 {
		t.Errorf("Policies[1] numeric fields = %+v", user)
	}

	if user.CryptoProviders != nil || user.Extensions != nil {
		t.Errorf("Policies[1] nil collections decoded as %v/%v", user.CryptoProviders, user.Extensions)
	}

	if user.Enroll || !user.AutoEnroll {
		t.Errorf("Policies[1] permission = enroll %t auto %t, want false/true",
			user.Enroll, user.AutoEnroll)
	}

	if len(response.Authorities) != 1 {
		t.Fatalf("len(Authorities) = %d, want 1", len(response.Authorities))
	}

	authority := response.Authorities[0]

	if authority.ReferenceID != 0 || !authority.EnrollPermission {
		t.Errorf("authority = %+v", authority)
	}

	if authority.Certificate == nil {
		t.Fatal("Authorities[0].Certificate is nil, want the parsed CA certificate")
	}

	if got, want := authority.Certificate.Subject.CommonName, "adcs.example.com"; got != want {
		t.Errorf("Authorities[0].Certificate.Subject.CommonName = %q, want %q", got, want)
	}

	if len(authority.URIs) != 2 {
		t.Fatalf("len(URIs) = %d, want 2", len(authority.URIs))
	}

	if got, want := authority.URIs[0].URL, "https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"; got != want {
		t.Errorf("URIs[0].URL = %q, want %q", got, want)
	}

	if authority.URIs[0].ClientAuthentication != ClientAuthenticationKerberos {
		t.Errorf("URIs[0].ClientAuthentication = %v", authority.URIs[0].ClientAuthentication)
	}

	if authority.URIs[0].Priority != 1 || authority.URIs[0].RenewalOnly {
		t.Errorf("URIs[0] priority/renewalOnly = %d/%t, want 1/false",
			authority.URIs[0].Priority, authority.URIs[0].RenewalOnly)
	}

	if !authority.URIs[1].RenewalOnly {
		t.Error("URIs[1].RenewalOnly = false, want true")
	}
}

func TestParsePolicyResponseUnchanged(t *testing.T) {
	t.Parallel()

	body := []byte(`<GetPoliciesResponse xmlns="` + nsPolicy + `"><response>` +
		`<policyID>{x}</policyID><policyFriendlyName>lab</policyFriendlyName>` +
		`<nextUpdateHours>4</nextUpdateHours><policiesNotChanged>true</policiesNotChanged>` +
		`<policies xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>` +
		`</response><cAs xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>` +
		`<oIDs xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/></GetPoliciesResponse>`)

	response, err := parsePolicyResponse(body)
	if err != nil {
		t.Fatalf("parsePolicyResponse() = %v, want no error", err)
	}

	if !response.NotChanged {
		t.Error("NotChanged = false, want true")
	}

	if response.FriendlyName != "lab" {
		t.Errorf("FriendlyName = %q, want lab", response.FriendlyName)
	}

	if response.NextUpdate != 4*time.Hour {
		t.Errorf("NextUpdate = %v, want 4h", response.NextUpdate)
	}

	if len(response.Policies) != 0 || len(response.Authorities) != 0 {
		t.Errorf("an unchanged answer carries %d policies and %d authorities, want none",
			len(response.Policies), len(response.Authorities))
	}
}

func TestParsePolicyResponseAuthorities(t *testing.T) {
	t.Parallel()

	t.Run("authority without a certificate", func(t *testing.T) {
		t.Parallel()

		body := []byte(`<GetPoliciesResponse xmlns="` + nsPolicy + `"><response>` +
			`<policyID>{x}</policyID><policiesNotChanged>false</policiesNotChanged><policies/></response>` +
			`<cAs><cA><uris><cAURI><clientAuthentication>1</clientAuthentication>` +
			`<uri>https://ca.example.com/CES</uri><priority>3</priority>` +
			`<renewalOnly>false</renewalOnly></cAURI></uris><enrollPermission>false</enrollPermission>` +
			`<cAReferenceID>5</cAReferenceID></cA><cA/></cAs><oIDs/></GetPoliciesResponse>`)

		response, err := parsePolicyResponse(body)
		if err != nil {
			t.Fatalf("parsePolicyResponse() = %v, want no error", err)
		}

		if len(response.Authorities) != 2 {
			t.Fatalf("len(Authorities) = %d, want 2", len(response.Authorities))
		}

		if response.Authorities[0].Certificate != nil {
			t.Error("Authorities[0].Certificate is set for an authority without one")
		}

		if response.Authorities[0].ReferenceID != 5 || response.Authorities[0].EnrollPermission {
			t.Errorf("Authorities[0] = %+v", response.Authorities[0])
		}

		if got := response.Authorities[0].URIs[0].ClientAuthentication; got != ClientAuthenticationAnonymous {
			t.Errorf("ClientAuthentication = %v, want Anonymous", got)
		}

		if len(response.Authorities[1].URIs) != 0 {
			t.Errorf("Authorities[1].URIs = %v, want none", response.Authorities[1].URIs)
		}
	})

	t.Run("unresolved references", func(t *testing.T) {
		t.Parallel()

		body := []byte(`<GetPoliciesResponse xmlns="` + nsPolicy + `"><response>` +
			`<policyID>{x}</policyID><policiesNotChanged>false</policiesNotChanged><policies><policy>` +
			`<policyOIDReference>9</policyOIDReference><cAs><cAReference>7</cAReference></cAs>` +
			`<attributes><commonName>Orphan</commonName><policySchema>1</policySchema>` +
			`<certificateValidity><validityPeriodSeconds>1</validityPeriodSeconds>` +
			`<renewalPeriodSeconds>1</renewalPeriodSeconds></certificateValidity>` +
			`<permission><enroll>true</enroll><autoEnroll>false</autoEnroll></permission>` +
			`<privateKeyAttributes><minimalKeyLength>2048</minimalKeyLength></privateKeyAttributes>` +
			`<revision><majorRevision>1</majorRevision></revision>` +
			`<extensions><extension><oIDReference>8</oIDReference><critical>false</critical>` +
			`<value>AAAA</value></extension></extensions></attributes></policy></policies></response>` +
			`<cAs/><oIDs/></GetPoliciesResponse>`)

		response, err := parsePolicyResponse(body)
		if err != nil {
			t.Fatalf("parsePolicyResponse() = %v, want no error", err)
		}

		if len(response.Policies) != 1 {
			t.Fatalf("len(Policies) = %d, want 1", len(response.Policies))
		}

		policy := response.Policies[0]

		if policy.OID != "" {
			t.Errorf("OID = %q, want empty for an unresolved reference", policy.OID)
		}

		if len(policy.Authorities) != 0 {
			t.Errorf("Authorities = %v, want none for an unresolved reference", policy.Authorities)
		}

		if len(policy.Extensions) != 1 || policy.Extensions[0].OID != "" {
			t.Errorf("Extensions = %+v, want one with an empty OID", policy.Extensions)
		}
	})
}

func TestParsePolicyResponseErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
	}{
		{
			name: "malformed XML",
			body: `<GetPoliciesResponse><response>`,
		},
		{
			name: "CA certificate is not base64",
			body: `<GetPoliciesResponse xmlns="` + nsPolicy +
				`"><response><policyID>{x}</policyID></response><cAs><cA>` +
				`<certificate>!!not-base64!!</certificate></cA></cAs><oIDs/></GetPoliciesResponse>`,
		},
		{
			name: "CA certificate is not a certificate",
			body: `<GetPoliciesResponse xmlns="` + nsPolicy +
				`"><response><policyID>{x}</policyID></response><cAs><cA>` +
				`<certificate>AAAA</certificate></cA></cAs><oIDs/></GetPoliciesResponse>`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parsePolicyResponse([]byte(test.body)); !errors.Is(err, ErrUnexpectedResponse) {
				t.Errorf("parsePolicyResponse() = %v, want ErrUnexpectedResponse", err)
			}
		})
	}
}

func TestDecodeExtensionValue(t *testing.T) {
	t.Parallel()

	if got := decodeExtensionValue("  "); got != nil {
		t.Errorf("decodeExtensionValue(blank) = %v, want nil", got)
	}

	if got := decodeExtensionValue("not base64!"); got != nil {
		t.Errorf("decodeExtensionValue(garbage) = %v, want nil", got)
	}

	if got := decodeExtensionValue("AAAA"); len(got) != 3 {
		t.Errorf("decodeExtensionValue(AAAA) = %v, want three bytes", got)
	}
}

func TestDereference(t *testing.T) {
	t.Parallel()

	if got := dereference(nil); got != 0 {
		t.Errorf("dereference(nil) = %d, want 0", got)
	}

	value := uint32(66113)

	if got := dereference(&value); got != value {
		t.Errorf("dereference(&%d) = %d", value, got)
	}
}

func TestClientAuthenticationString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		authentication ClientAuthentication
		want           string
	}{
		{0, "None"},
		{ClientAuthenticationAnonymous, "Anonymous"},
		{ClientAuthenticationKerberos, "Kerberos"},
		{ClientAuthenticationUsernamePassword, "UsernamePassword"},
		{ClientAuthenticationCertificate, "Certificate"},
		{ClientAuthenticationAnonymous | ClientAuthenticationKerberos, "Anonymous|Kerberos"},
		{
			ClientAuthenticationAnonymous | ClientAuthenticationKerberos |
				ClientAuthenticationUsernamePassword | ClientAuthenticationCertificate,
			"Anonymous|Kerberos|UsernamePassword|Certificate",
		},
	}

	for _, test := range tests {
		if got := test.authentication.String(); got != test.want {
			t.Errorf("ClientAuthentication(%d).String() = %q, want %q",
				test.authentication, got, test.want)
		}
	}
}

func TestNewPolicyClientValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "no base URL",
			cfg:  Config{},
		},
		{
			name: "relative base URL",
			cfg:  Config{BaseURL: "/certsrv/"},
		},
		{
			name: "TLS skip verify with a root CA",
			cfg: Config{
				BaseURL:       "https://ca.example.com/CEP",
				TLSSkipVerify: true,
				RootCAPEM:     testCertificatePEM(t),
				Auth:          AuthBasic,
				Username:      "u",
				Password:      "p",
			},
		},
		{
			name: "explicit auth mode without credentials",
			cfg: Config{
				BaseURL: "https://ca.example.com/CEP",
				Auth:    AuthNTLM,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewPolicyClient(test.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("NewPolicyClient() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestNewPolicyClientAnonymous(t *testing.T) {
	t.Parallel()

	// The protocol lets a deployment accept anonymous callers, so the
	// constructor must not force credentials on one that does.
	client, err := NewPolicyClient(Config{BaseURL: "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP/"})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	if client.endpoint != "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP" {
		t.Errorf("endpoint = %q, want the trailing slash removed", client.endpoint)
	}
}

func TestGetPolicies(t *testing.T) {
	t.Parallel()

	var (
		action      string
		contentType string
		body        string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action = r.Header.Get("SOAPAction")
		contentType = r.Header.Get("Content-Type")
		body = readRequestBody(t, r)

		writeTestResponse(t, w, cepFixture(t))
	}))
	t.Cleanup(server.Close)

	response, err := newTestPolicyClient(t, server.URL).GetPolicies(t.Context())
	if err != nil {
		t.Fatalf("GetPolicies() = %v, want no error", err)
	}

	if len(response.Policies) != 2 {
		t.Errorf("len(Policies) = %d, want 2", len(response.Policies))
	}

	if contentType != soapContentType {
		t.Errorf("Content-Type = %q, want %q", contentType, soapContentType)
	}

	// SOAP 1.2 carries the action in the content type or in the envelope, not
	// in a SOAPAction header, and this client uses the envelope.
	_ = action

	parsed, err := parseSOAPMessage([]byte(body))
	if err != nil {
		t.Fatalf("parseSOAPMessage(request) = %v, want no error", err)
	}

	if parsed.Action != actionGetPolicies {
		t.Errorf("request action = %q, want %q", parsed.Action, actionGetPolicies)
	}

	if !strings.Contains(string(parsed.Body), `<lastUpdate xsi:nil="true"/>`) {
		t.Errorf("GetPolicies request does not ask for the whole collection:\n%s", parsed.Body)
	}

	if !strings.Contains(string(parsed.Body), `<requestFilter xsi:nil="true"/>`) {
		t.Errorf("GetPolicies request does not send a nil request filter:\n%s", parsed.Body)
	}
}

func TestGetPoliciesSince(t *testing.T) {
	t.Parallel()

	var body string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readRequestBody(t, r)

		writeTestResponse(t, w, []byte(`<s:Envelope xmlns:s="`+nsSOAPEnvelope+`"><s:Body>`+
			`<GetPoliciesResponse xmlns="`+nsPolicy+`"><response><policyID>{x}</policyID>`+
			`<policiesNotChanged>true</policiesNotChanged></response>`+
			`<cAs xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>`+
			`<oIDs xsi:nil="true" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>`+
			`</GetPoliciesResponse></s:Body></s:Envelope>`))
	}))
	t.Cleanup(server.Close)

	since := time.Date(2026, 12, 15, 12, 30, 0, 0, time.UTC)

	response, err := newTestPolicyClient(t, server.URL).GetPoliciesSince(t.Context(), since)
	if err != nil {
		t.Fatalf("GetPoliciesSince() = %v, want no error", err)
	}

	if !response.NotChanged {
		t.Error("NotChanged = false, want true")
	}

	if !strings.Contains(body, `<lastUpdate>2026-12-15T12:30:00Z</lastUpdate>`) {
		t.Errorf("GetPoliciesSince request does not carry the time:\n%s", body)
	}
}

func TestGetPoliciesWrongAnswer(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeTestResponse(t, w, []byte(`<s:Envelope xmlns:s="`+nsSOAPEnvelope+`"><s:Body>`+
			`<SomethingElse/></s:Body></s:Envelope>`))
	}))
	t.Cleanup(server.Close)

	_, err := newTestPolicyClient(t, server.URL).GetPolicies(t.Context())
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("GetPolicies() = %v, want ErrUnexpectedResponse", err)
	}

	if !strings.Contains(err.Error(), "GetPoliciesResponse") {
		t.Errorf("GetPolicies() = %v, want it to name the expected element", err)
	}
}

func TestGetPoliciesFault(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		writeTestResponse(t, w, readTestdata(t, "wstep-denied.xml"))
	}))
	t.Cleanup(server.Close)

	_, err := newTestPolicyClient(t, server.URL).GetPolicies(t.Context())
	if err == nil {
		t.Fatal("GetPolicies() = nil, want a fault")
	}

	if _, ok := errors.AsType[*soapFaultError](err); !ok {
		t.Errorf("GetPolicies() = %v, want the fault to stay typed", err)
	}

	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("GetPolicies() = %v, want it to unwrap to ErrUnexpectedResponse", err)
	}
}

func TestGetPoliciesRetries(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)

			return
		}

		writeTestResponse(t, w, cepFixture(t))
	}))
	t.Cleanup(server.Close)

	client, err := NewPolicyClient(Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Retry:    RetryPolicy{MaxAttempts: 2, InitialBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	if _, err := client.GetPolicies(t.Context()); err != nil {
		t.Fatalf("GetPolicies() = %v, want no error after a retry", err)
	}

	if got := attempts.Load(); got != 2 {
		t.Errorf("attempts = %d, want 2", got)
	}
}

// readRequestBody reads a request body into a string.
func readRequestBody(t *testing.T, r *http.Request) string {
	t.Helper()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatalf("read the request body: %v", err)
	}

	return string(body)
}

// TestParsePolicyResponseCertificateChain checks that the CA certificate the
// policy service returns is parsed, not merely decoded.
func TestParsePolicyResponseCertificateChain(t *testing.T) {
	t.Parallel()

	body := cepFixture(t)

	response, err := parsePolicyBody(t, body)
	if err != nil {
		t.Fatalf("parsePolicyBody() = %v, want no error", err)
	}

	certificate := response.Authorities[0].Certificate

	if _, err := x509.ParseCertificate(certificate.Raw); err != nil {
		t.Errorf("the parsed CA certificate does not round-trip: %v", err)
	}

	const (
		openTag  = "<certificate>"
		closeTag = "</certificate>"
	)

	start := bytes.Index(body, []byte(openTag))
	if start < 0 {
		t.Fatal("the fixture carries no certificate")
	}

	start += len(openTag)

	end := bytes.Index(body[start:], []byte(closeTag))
	if end < 0 {
		t.Fatal("the fixture certificate is not terminated")
	}

	if got, want := base64.StdEncoding.EncodeToString(certificate.Raw), string(body[start:start+end]); got != want {
		t.Error("the parsed CA certificate is not the one the answer carried")
	}
}

func TestNewPolicyClientUsernamePasswordAuth(t *testing.T) {
	t.Parallel()

	// A username-mode endpoint is anonymous at the transport: the credentials
	// travel in the SOAP security header instead.
	var (
		body        string
		authorized  string
		contentType string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readRequestBody(t, r)
		authorized = r.Header.Get("Authorization")
		contentType = r.Header.Get("Content-Type")

		writeTestResponse(t, w, cepFixture(t))
	}))
	t.Cleanup(server.Close)

	client, err := NewPolicyClient(Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Auth:     AuthUsernamePassword,
	})
	if err != nil {
		t.Fatalf("NewPolicyClient() = %v, want no error", err)
	}

	if _, err := client.GetPolicies(t.Context()); err != nil {
		t.Fatalf("GetPolicies() = %v, want no error", err)
	}

	if contentType != soapContentType {
		t.Errorf("Content-Type = %q, want %q", contentType, soapContentType)
	}

	if authorized != "" {
		t.Errorf("Authorization = %q, want none: a username token must not also send Basic", authorized)
	}

	if !strings.Contains(body, `<wsse:UsernameToken>`) {
		t.Fatalf("the request carries no WS-Security username token:\n%s", body)
	}

	if !strings.Contains(body, `<wsse:Username>EXAMPLE\svc-adcs</wsse:Username>`) {
		t.Errorf("the request carries the wrong username:\n%s", body)
	}

	if !strings.Contains(body, `<wsse:Password Type="`+passwordTextType+`">changeme</wsse:Password>`) {
		t.Errorf("the request carries no plaintext password token:\n%s", body)
	}
}

func TestNewEnrollmentClientUsernamePasswordAuth(t *testing.T) {
	t.Parallel()

	var body string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body = readRequestBody(t, r)

		writeTestResponse(t, w, wstepFixture(t, "wstep-issued.xml"))
	}))
	t.Cleanup(server.Close)

	client, err := NewEnrollmentClient(Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Auth:     AuthUsernamePassword,
	})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	_, csrDER := testCSR(t)

	if _, err := client.SubmitRequest(t.Context(), csrDER, "WebServer"); err != nil {
		t.Fatalf("SubmitRequest() = %v, want no error", err)
	}

	if !strings.Contains(body, `<wsse:UsernameToken>`) {
		t.Fatalf("the enrollment request carries no WS-Security username token:\n%s", body)
	}
}

func TestNewRejectsUsernamePasswordAuth(t *testing.T) {
	t.Parallel()

	// The web-enrollment pages have no SOAP message to authorise.
	_, err := New(Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: "u",
		Password: "p",
		Auth:     AuthUsernamePassword,
	})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("New() = %v, want ErrInvalidConfig", err)
	}

	if !strings.Contains(err.Error(), "NewPolicyClient") {
		t.Errorf("New() = %v, want it to name the clients that do support the mode", err)
	}
}

func TestNormalizeConfigUsernamePasswordAuth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  Config
	}{
		{
			name: "without username",
			cfg:  Config{BaseURL: "https://ca.example.com/CEP", Password: "p", Auth: AuthUsernamePassword},
		},
		{
			name: "without password",
			cfg:  Config{BaseURL: "https://ca.example.com/CEP", Username: "u", Auth: AuthUsernamePassword},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := NewPolicyClient(test.cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("NewPolicyClient() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
