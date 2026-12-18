package adcs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

// scepTestAuthority is a synthetic certificate authority for the fake SCEP
// endpoint. Its certificate is what GetCACert publishes, the recipient a request
// is encrypted to, and the signer of every CertRep.
type scepTestAuthority struct {
	key   *rsa.PrivateKey
	cert  *x509.Certificate
	certs []*x509.Certificate
}

// scepTestRequest is the material the fake CA recovered from one PKCSReq.
type scepTestRequest struct {
	transactionID scep.TransactionID
	senderNonce   scep.SenderNonce
	messageType   scep.MessageType
	csr           *x509.CertificateRequest
	challenge     string
	signer        *x509.Certificate
	// pollContent is the decrypted IssuerAndSubject of a CertPoll. It is nil for
	// a PKCSReq, where csr holds the decrypted request instead.
	pollContent []byte
}

// scepTestEndpoint is a fake SCEP endpoint: it answers the two reads and calls a
// test-supplied function for each PKIOperation.
type scepTestEndpoint struct {
	t         *testing.T
	authority *scepTestAuthority
	// caps is the GetCACaps body. An empty value leaves the NDES default.
	caps string
	// capsStatus overrides the GetCACaps status, which is how a CA that does
	// not implement the operation is simulated.
	capsStatus int
	// certReply overrides the GetCACert body. A nil value answers with the
	// PKCS#7 chain of the authority, the shape NDES produces.
	certReply []byte
	// answer builds the CertRep for one request; a nil payload makes the
	// endpoint fail the operation with HTTP 500.
	answer func(request *scepTestRequest) []byte
	// pkiCalls counts the PKIOperation requests the endpoint received.
	pkiCalls atomic.Int32
}

// ServeHTTP implements http.Handler.
func (e *scepTestEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	operation := r.URL.Query().Get(paramOperation)

	// The two reads carry the CA identifier; a PKIOperation does not.
	if operation != operationPKIOperation {
		if message := r.URL.Query().Get(paramMessage); message != messageCA {
			e.t.Errorf("SCEP request carries message=%q, want %q", message, messageCA)
		}
	}

	switch operation {
	case operationGetCACaps:
		if e.capsStatus != 0 && e.capsStatus != http.StatusOK {
			w.WriteHeader(e.capsStatus)

			return
		}

		_, _ = w.Write([]byte(e.capsResponse()))
	case operationGetCACert:
		reply := e.certReply
		if reply == nil {
			der, err := scep.DegenerateCertificates(e.authority.certs)
			if err != nil {
				e.t.Errorf("build the test GetCACert reply: %v", err)
				http.Error(w, "cannot build the reply", http.StatusInternalServerError)

				return
			}

			reply = der
		}

		_, _ = w.Write(reply)
	case operationPKIOperation:
		e.pkiCalls.Add(1)

		body := bytes.Buffer{}
		if _, err := body.ReadFrom(r.Body); err != nil {
			e.t.Errorf("read the SCEP request body: %v", err)
			http.Error(w, "cannot read the body", http.StatusBadRequest)

			return
		}

		request, err := e.parseRequest(body.Bytes())
		if err != nil {
			e.t.Errorf("parse the SCEP request: %v", err)
			http.Error(w, "cannot parse the request", http.StatusBadRequest)

			return
		}

		if e.answer == nil {
			http.Error(w, "the test endpoint has no answer", http.StatusInternalServerError)

			return
		}

		payload := e.answer(request)
		if payload == nil {
			http.Error(w, "the test endpoint failed the operation", http.StatusInternalServerError)

			return
		}

		_, _ = w.Write(payload)
	default:
		http.NotFound(w, r)
	}
}

// capsResponse returns the GetCACaps body, defaulting to the capabilities NDES
// advertises.
func (e *scepTestEndpoint) capsResponse() string {
	if e.caps != "" {
		return e.caps
	}

	return "POSTPKIOperation\r\nRenewal\r\nSHA-512\r\nSHA-256\r\nSHA-1\r\nDES3"
}

// parseRequest verifies and decrypts one PKCSReq the way a CA does.
func (e *scepTestEndpoint) parseRequest(payload []byte) (*scepTestRequest, error) {
	message, err := pkcs7.Parse(payload)
	if err != nil {
		return nil, err
	}

	if err := message.Verify(); err != nil {
		return nil, err
	}

	request := &scepTestRequest{signer: message.GetOnlySigner()}
	if request.signer == nil {
		return nil, errors.New("the request is not signed by exactly one certificate")
	}

	if err := message.UnmarshalSignedAttribute(oidSCEPTransactionID, &request.transactionID); err != nil {
		return nil, err
	}

	if err := message.UnmarshalSignedAttribute(oidSCEPMessageType, &request.messageType); err != nil {
		return nil, err
	}

	if request.messageType != scep.PKCSReq && request.messageType != scep.CertPoll {
		return nil, fmt.Errorf("the request is a %s, want a PKCSReq or a CertPoll", request.messageType)
	}

	if err := message.UnmarshalSignedAttribute(oidSCEPSenderNonce, &request.senderNonce); err != nil {
		return nil, err
	}

	envelope, err := pkcs7.Parse(message.Content)
	if err != nil {
		return nil, err
	}

	plaintext, err := envelope.Decrypt(e.authority.cert, e.authority.key)
	if err != nil {
		return nil, err
	}

	// A poll carries the names of the CA and of the certificate requested, so
	// there is no signing request to decode.
	if request.messageType == scep.CertPoll {
		request.pollContent = plaintext

		return request, nil
	}

	request.csr, err = x509.ParseCertificateRequest(plaintext)
	if err != nil {
		return nil, err
	}

	request.challenge = scepTestChallengePassword(plaintext)

	return request, nil
}

// newSCEPTestCA creates a self-signed CA with the usages a SCEP CA publishes: it
// can sign, and its key can decrypt the requests sent to it.
func newSCEPTestCA(t *testing.T) *scepTestAuthority {
	t.Helper()

	key := scepTestRSAKey(t)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "ca.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign |
			x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the test CA certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the test CA certificate: %v", err)
	}

	return &scepTestAuthority{key: key, cert: certificate, certs: []*x509.Certificate{certificate}}
}

// issue signs the certificate a successful enrollment returns.
func (a *scepTestAuthority) issue(t *testing.T, request *x509.CertificateRequest) *x509.Certificate {
	t.Helper()

	return a.issueFor(t, request.Subject, request.PublicKey)
}

// issueFor signs a certificate for an explicit subject and key, which is what a
// poll needs: it carries names, not a signing request.
func (a *scepTestAuthority) issueFor(
	t *testing.T,
	subject pkix.Name,
	publicKey crypto.PublicKey,
) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      subject,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, publicKey, a.key)
	if err != nil {
		t.Fatalf("issue the test certificate: %v", err)
	}

	issued, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the issued test certificate: %v", err)
	}

	return issued
}

// newSCEPTestEndpoint starts a fake SCEP endpoint.
func newSCEPTestEndpoint(t *testing.T, authority *scepTestAuthority, answer func(*scepTestRequest) []byte) (*scepTestEndpoint, *httptest.Server) {
	t.Helper()

	endpoint := &scepTestEndpoint{t: t, authority: authority, answer: answer}
	server := httptest.NewServer(endpoint)

	t.Cleanup(server.Close)

	return endpoint, server
}

// scepTestSignedReply builds one CertRep SignedData.
func scepTestSignedReply(
	t *testing.T,
	authority *scepTestAuthority,
	content []byte,
	attributes []pkcs7.Attribute,
	includeCertificate bool,
) []byte {
	t.Helper()

	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatalf("create the test CertRep signed data: %v", err)
	}

	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)

	if includeCertificate {
		signed.AddCertificate(authority.cert)
	}

	err = signed.AddSigner(authority.cert, authority.key, pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: attributes,
	})
	if err != nil {
		t.Fatalf("sign the test CertRep: %v", err)
	}

	payload, err := signed.Finish()
	if err != nil {
		t.Fatalf("encode the test CertRep: %v", err)
	}

	return payload
}

// scepTestAttributes returns the signed attributes of a CertRep.
func scepTestAttributes(
	t *testing.T,
	request *scepTestRequest,
	status scep.PKIStatus,
) []pkcs7.Attribute {
	t.Helper()

	senderNonce := make(scep.SenderNonce, scepNonceBytes)
	if _, err := rand.Read(senderNonce); err != nil {
		t.Fatalf("generate a CertRep sender nonce: %v", err)
	}

	return []pkcs7.Attribute{
		{Type: oidSCEPTransactionID, Value: request.transactionID},
		{Type: oidSCEPMessageType, Value: scep.CertRep},
		{Type: oidSCEPPKIStatus, Value: status},
		{Type: oidSCEPSenderNonce, Value: senderNonce},
		{Type: oidSCEPRecipientNonce, Value: request.senderNonce},
	}
}

// scepTestIssuedReply builds a successful CertRep that carries the issued
// certificate and, when chain is set, the CA certificate with it.
func scepTestIssuedReply(t *testing.T, authority *scepTestAuthority, request *scepTestRequest, chain bool) []byte {
	t.Helper()

	certificates := []*x509.Certificate{authority.issue(t, request.csr)}
	if chain {
		certificates = append(certificates, authority.cert)
	}

	degenerate, err := scep.DegenerateCertificates(certificates)
	if err != nil {
		t.Fatalf("build the test CertRep certificate: %v", err)
	}

	envelope, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{request.signer})
	if err != nil {
		t.Fatalf("encrypt the test CertRep certificate: %v", err)
	}

	return scepTestSignedReply(t, authority, envelope, scepTestAttributes(t, request, scep.SUCCESS), false)
}

// scepTestIssuedReplyFor builds a successful CertRep for a request that carried
// names rather than a signing request, which is what a poll is answered with.
func scepTestIssuedReplyFor(
	t *testing.T,
	authority *scepTestAuthority,
	request *scepTestRequest,
	subject pkix.Name,
	publicKey crypto.PublicKey,
) []byte {
	t.Helper()

	degenerate, err := scep.DegenerateCertificates([]*x509.Certificate{
		authority.issueFor(t, subject, publicKey),
	})
	if err != nil {
		t.Fatalf("build the test CertRep certificate: %v", err)
	}

	envelope, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{request.signer})
	if err != nil {
		t.Fatalf("encrypt the test CertRep certificate: %v", err)
	}

	return scepTestSignedReply(t, authority, envelope, scepTestAttributes(t, request, scep.SUCCESS), false)
}

// scepTestFailureReply builds a CertRep that reports a refusal.
func scepTestFailureReply(
	t *testing.T,
	authority *scepTestAuthority,
	request *scepTestRequest,
	failInfo scep.FailInfo,
	failText string,
) []byte {
	t.Helper()

	attributes := append(scepTestAttributes(t, request, scep.FAILURE),
		pkcs7.Attribute{Type: oidSCEPFailInfo, Value: failInfo})

	if failText != "" {
		attributes = append(attributes, pkcs7.Attribute{Type: oidSCEPFailInfoText, Value: failText})
	}

	return scepTestSignedReply(t, authority, nil, attributes, false)
}

// scepTestChallengePassword reads the challengePassword attribute of a PKCS#10
// request. crypto/x509 does not expose it, because its value type is a
// DirectoryString rather than an AttributeTypeAndValue.
func scepTestChallengePassword(csrDER []byte) string {
	attributes, err := scepTestRequestAttributes(csrDER)
	if err != nil {
		return ""
	}

	for remaining := attributes; len(remaining) > 0; {
		attribute, rest := readDERValue(remaining)
		if len(attribute.raw) == 0 {
			return ""
		}

		var attributeType asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attribute.content, &attributeType); err != nil ||
			!attributeType.Equal(oidChallengeAttribute) {
			remaining = rest

			continue
		}

		// Attribute ::= SEQUENCE { type, values SET OF }: skip the type to read
		// the one value.
		_, afterType := readDERValue(attribute.content)
		values, _ := readDERValue(afterType)
		encoded, _ := readDERValue(values.content)

		var challenge string
		if _, err := asn1.Unmarshal(encoded.raw, &challenge); err == nil {
			return challenge
		}

		remaining = rest
	}

	return ""
}

// scepTestAttributeCount counts the attributes of a request with the given type.
func scepTestAttributeCount(t *testing.T, csrDER []byte, want asn1.ObjectIdentifier) int {
	t.Helper()

	attributes, err := scepTestRequestAttributes(csrDER)
	if err != nil {
		t.Fatalf("read the rebuilt request attributes: %v", err)
	}

	count := 0

	for remaining := attributes; len(remaining) > 0; {
		attribute, rest := readDERValue(remaining)
		if len(attribute.raw) == 0 {
			break
		}

		var attributeType asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attribute.content, &attributeType); err == nil &&
			attributeType.Equal(want) {
			count++
		}

		remaining = rest
	}

	return count
}

// scepTestRequestAttributes returns the DER of the [0] attributes element of a
// PKCS#10 request, which is where the challengePassword lives.
func scepTestRequestAttributes(csrDER []byte) ([]byte, error) {
	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, err
	}

	// CertificationRequest ::= SEQUENCE { certificationRequestInfo, ... }
	info, _ := readDERValue(request.RawTBSCertificateRequest)
	if info.tag != tagSequence {
		return nil, errors.New("the request info is not a SEQUENCE")
	}

	// version, subject and public key precede the optional attributes.
	_, remaining := readDERValue(info.content)
	_, remaining = readDERValue(remaining)
	_, remaining = readDERValue(remaining)

	if len(remaining) == 0 {
		return nil, errors.New("the request carries no attributes")
	}

	attributes, _ := readDERValue(remaining)
	if attributes.tag != tagContext0 {
		return nil, errors.New("the request attributes are not tagged [0]")
	}

	return attributes.content, nil
}

// scepTestRSAKey returns a fresh RSA key.
func scepTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate an RSA key: %v", err)
	}

	return key
}

// scepTestCSR returns a PKCS#10 request and its DER encoding.
func scepTestCSR(t *testing.T, key crypto.Signer, commonName string) ([]byte, *x509.CertificateRequest) {
	t.Helper()

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: []string{commonName, "alt.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("create the test certificate request: %v", err)
	}

	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatalf("parse the test certificate request: %v", err)
	}

	return der, request
}

// scepTestIdentity returns the self-signed certificate that signs SCEP messages,
// together with its parsed form.
func scepTestIdentity(t *testing.T, key crypto.Signer, commonName string) (*tls.Certificate, *x509.Certificate) {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create the test requestor certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the test requestor certificate: %v", err)
	}

	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: certificate}, certificate
}

// scepTestOptions returns requestor options for an identity carrying key.
func scepTestOptions(t *testing.T, key crypto.Signer) SCEPOptions {
	t.Helper()

	identity, _ := scepTestIdentity(t, key, "requestor.example.com")

	return SCEPOptions{SelfSigned: identity}
}

// scepTestCSRForOptions returns a certificate signing request for the key the
// requestor options carry.
func scepTestCSRForOptions(t *testing.T, options SCEPOptions) []byte {
	t.Helper()

	key := scepTestSigner(t, options.SelfSigned)

	der, _ := scepTestCSR(t, key, "requestor.example.com")

	return der
}

// scepTestSigner returns the private key of a test certificate, asserting its
// crypto.Signer capability explicitly rather than panicking on it.
func scepTestSigner(t *testing.T, certificate *tls.Certificate) crypto.Signer {
	t.Helper()

	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		t.Fatalf("the test requestor key is not a crypto.Signer")
	}

	return signer
}

// scepTestClient returns a client pointed at server.
func scepTestClient(t *testing.T, server *httptest.Server) *SCEPClient {
	t.Helper()

	client, err := NewSCEPClient(Config{BaseURL: server.URL})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	return client
}

// scepTestCertificateWithUsage returns a parsed certificate that states one key
// usage, which is how the encryption-certificate selector is exercised.
func scepTestCertificateWithUsage(t *testing.T, usage x509.KeyUsage) *x509.Certificate {
	t.Helper()

	key := scepTestRSAKey(t)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "certificate.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     usage,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create a certificate with a key usage: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse a certificate with a key usage: %v", err)
	}

	return certificate
}

func TestSCEPEndpoint(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		baseURL string
		want    string
	}{
		{
			name:    "server root",
			baseURL: "https://ca.example.com",
			want:    "https://ca.example.com/certsrv/mscep/mscep.dll",
		},
		{
			name:    "certsrv directory",
			baseURL: "https://ca.example.com/certsrv",
			want:    "https://ca.example.com/certsrv/mscep/mscep.dll",
		},
		{
			name:    "mscep directory",
			baseURL: "https://ca.example.com/certsrv/mscep",
			want:    "https://ca.example.com/certsrv/mscep/mscep.dll",
		},
		{
			name:    "endpoint itself",
			baseURL: "https://ca.example.com/certsrv/mscep/mscep.dll",
			want:    "https://ca.example.com/certsrv/mscep/mscep.dll",
		},
		{
			name:    "host and port",
			baseURL: "http://ca.example.com:8080",
			want:    "http://ca.example.com:8080/certsrv/mscep/mscep.dll",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := scepEndpoint(test.baseURL); got != test.want {
				t.Errorf("scepEndpoint(%q) = %q, want %q", test.baseURL, got, test.want)
			}
		})
	}
}

func TestNewSCEPClient(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		config  Config
		wantErr error
	}{
		{
			name:    "missing base URL",
			config:  Config{},
			wantErr: ErrInvalidConfig,
		},
		{
			name: "username password authentication is rejected",
			config: Config{
				BaseURL:  "https://ca.example.com",
				Username: `EXAMPLE\svc-adcs`,
				Password: "changeme",
				Auth:     AuthUsernamePassword,
			},
			wantErr: ErrInvalidConfig,
		},
		{
			name:   "valid configuration",
			config: Config{BaseURL: "https://ca.example.com"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			client, err := NewSCEPClient(test.config)
			if test.wantErr != nil {
				if !errors.Is(err, test.wantErr) {
					t.Fatalf("NewSCEPClient() = %v, want %v", err, test.wantErr)
				}

				if client != nil {
					t.Errorf("NewSCEPClient() = %v, want nil", client)
				}

				return
			}

			if err != nil {
				t.Fatalf("NewSCEPClient() = %v, want no error", err)
			}

			if client.endpoint != "https://ca.example.com/certsrv/mscep/mscep.dll" {
				t.Errorf("endpoint = %q, want the standard mscep path", client.endpoint)
			}
		})
	}
}

func TestParseSCEPCACaps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "NDES capabilities",
			body: "POSTPKIOperation\r\nRenewal\r\nSHA-512\r\nSHA-256\r\nSHA-1\r\nDES3",
			want: []string{"POSTPKIOperation", "Renewal", "SHA-512", "SHA-256", "SHA-1", "DES3"},
		},
		{
			name: "trailing newline and blank lines",
			body: " SHA-256 \n\nSHA-1\n",
			want: []string{"SHA-256", "SHA-1"},
		},
		{
			name: "empty",
			body: "",
			want: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got := parseSCEPCACaps([]byte(test.body))
			if len(got) != len(test.want) {
				t.Fatalf("parseSCEPCACaps(%q) = %v, want %v", test.body, got, test.want)
			}

			for i := range got {
				if got[i] != test.want[i] {
					t.Errorf("capability %d = %q, want %q", i, got[i], test.want[i])
				}
			}
		})
	}
}

func TestParseSCEPCACert(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	chain, err := scep.DegenerateCertificates(authority.certs)
	if err != nil {
		t.Fatalf("build a test PKCS#7 chain: %v", err)
	}

	tests := []struct {
		name string
		body []byte
		want int
		err  error
	}{
		{
			name: "single certificate",
			body: authority.cert.Raw,
			want: 1,
		},
		{
			name: "PKCS7 chain",
			body: chain,
			want: 1,
		},
		{
			name: "empty body",
			body: nil,
			err:  ErrUnexpectedResponse,
		},
		{
			name: "garbage",
			body: []byte("not a certificate"),
			err:  ErrUnexpectedResponse,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			certificates, err := parseSCEPCACert(test.body)
			if test.err != nil {
				if !errors.Is(err, test.err) {
					t.Fatalf("parseSCEPCACert() = %v, want %v", err, test.err)
				}

				return
			}

			if err != nil {
				t.Fatalf("parseSCEPCACert() = %v, want no error", err)
			}

			if len(certificates) != test.want {
				t.Fatalf("parseSCEPCACert() returned %d certificates, want %d", len(certificates), test.want)
			}

			if !bytes.Equal(certificates[0].Raw, authority.cert.Raw) {
				t.Errorf("parseSCEPCACert() returned a different certificate")
			}
		})
	}
}

func TestSCEPDigestAlgorithm(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		caps []string
		want asn1.ObjectIdentifier
	}{
		{
			name: "SHA-256 preferred over SHA-1",
			caps: []string{"SHA-1", "SHA-256"},
			want: pkcs7.OIDDigestAlgorithmSHA256,
		},
		{
			name: "SHA-1 only",
			caps: []string{"POSTPKIOperation", "SHA-1"},
			want: pkcs7.OIDDigestAlgorithmSHA1,
		},
		{
			name: "case insensitive",
			caps: []string{"sha-256"},
			want: pkcs7.OIDDigestAlgorithmSHA256,
		},
		{
			name: "MD5 is never selected",
			caps: []string{"MD5"},
			want: pkcs7.OIDDigestAlgorithmSHA1,
		},
		{
			name: "no capabilities",
			caps: nil,
			want: pkcs7.OIDDigestAlgorithmSHA1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := scepDigestAlgorithm(test.caps); !got.Equal(test.want) {
				t.Errorf("scepDigestAlgorithm(%v) = %v, want %v", test.caps, got, test.want)
			}
		})
	}
}

func TestSelectEncryptionCertificates(t *testing.T) {
	t.Parallel()

	withoutUsage := scepTestCertificateWithUsage(t, 0)
	signing := scepTestCertificateWithUsage(t, x509.KeyUsageDigitalSignature)
	encryption := scepTestCertificateWithUsage(t, x509.KeyUsageKeyEncipherment)

	tests := []struct {
		name  string
		certs []*x509.Certificate
		want  []*x509.Certificate
		err   error
	}{
		{
			name:  "no certificates",
			certs: nil,
			err:   ErrUnexpectedResponse,
		},
		{
			name:  "encipherment certificate is chosen",
			certs: []*x509.Certificate{signing, encryption},
			want:  []*x509.Certificate{encryption},
		},
		{
			name:  "all certificates when none states a usage",
			certs: []*x509.Certificate{withoutUsage},
			want:  []*x509.Certificate{withoutUsage},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := selectEncryptionCertificates(test.certs)
			if test.err != nil {
				if !errors.Is(err, test.err) {
					t.Fatalf("selectEncryptionCertificates() = %v, want %v", err, test.err)
				}

				return
			}

			if err != nil {
				t.Fatalf("selectEncryptionCertificates() = %v, want no error", err)
			}

			if len(got) != len(test.want) {
				t.Fatalf("selectEncryptionCertificates() returned %d certificates, want %d", len(got), len(test.want))
			}

			for i := range got {
				if !bytes.Equal(got[i].Raw, test.want[i].Raw) {
					t.Errorf("certificate %d differs from the wanted one", i)
				}
			}
		})
	}
}

func TestBuildSCEPRequest(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	key := scepTestRSAKey(t)
	identity, certificate := scepTestIdentity(t, key, "requestor.example.com")
	csrDER, _ := scepTestCSR(t, key, "requestor.example.com")

	payload, transactionID, nonce, err := buildSCEPRequest(
		csrDER, certificate, scepTestSigner(t, identity),
		authority.certs, pkcs7.OIDDigestAlgorithmSHA256,
	)
	if err != nil {
		t.Fatalf("buildSCEPRequest() = %v, want no error", err)
	}

	if transactionID == "" {
		t.Error("buildSCEPRequest() returned an empty transaction id")
	}

	if len(nonce) != scepNonceBytes {
		t.Errorf("sender nonce is %d bytes, want %d", len(nonce), scepNonceBytes)
	}

	message, err := pkcs7.Parse(payload)
	if err != nil {
		t.Fatalf("parse the built request: %v", err)
	}

	if err := message.Verify(); err != nil {
		t.Fatalf("verify the built request: %v", err)
	}

	// The requestor certificate must travel in the SignedData: the CA has no
	// other way to learn the certificate its answer must be encrypted to.
	if signer := message.GetOnlySigner(); signer == nil || !bytes.Equal(signer.Raw, certificate.Raw) {
		t.Errorf("the built request does not carry the requestor certificate")
	}

	var gotTransactionID scep.TransactionID
	if err := message.UnmarshalSignedAttribute(oidSCEPTransactionID, &gotTransactionID); err != nil {
		t.Fatalf("read the transaction id: %v", err)
	}

	if gotTransactionID != transactionID {
		t.Errorf("transaction id = %q, want %q", gotTransactionID, transactionID)
	}

	var messageType scep.MessageType
	if err := message.UnmarshalSignedAttribute(oidSCEPMessageType, &messageType); err != nil {
		t.Fatalf("read the message type: %v", err)
	}

	if messageType != scep.PKCSReq {
		t.Errorf("message type = %s, want the PKCSReq", messageType)
	}

	var gotNonce scep.SenderNonce
	if err := message.UnmarshalSignedAttribute(oidSCEPSenderNonce, &gotNonce); err != nil {
		t.Fatalf("read the sender nonce: %v", err)
	}

	if !bytes.Equal(gotNonce, nonce) {
		t.Errorf("sender nonce = %x, want %x", gotNonce, nonce)
	}

	envelope, err := pkcs7.Parse(message.Content)
	if err != nil {
		t.Fatalf("parse the request envelope: %v", err)
	}

	plaintext, err := envelope.Decrypt(authority.cert, authority.key)
	if err != nil {
		t.Fatalf("decrypt the request envelope: %v", err)
	}

	if !bytes.Equal(plaintext, csrDER) {
		t.Errorf("the envelope does not carry the certificate signing request")
	}

	// The transaction id identifies one enrollment, so two requests must not
	// share it: a pending request is polled by it.
	_, otherTransactionID, _, err := buildSCEPRequest(
		csrDER, certificate, scepTestSigner(t, identity),
		authority.certs, pkcs7.OIDDigestAlgorithmSHA256,
	)
	if err != nil {
		t.Fatalf("buildSCEPRequest() second call = %v, want no error", err)
	}

	if otherTransactionID == transactionID {
		t.Errorf("two requests share transaction id %q", transactionID)
	}
}

func TestAddChallengePassword(t *testing.T) {
	t.Parallel()

	key := scepTestRSAKey(t)
	identity, certificate := scepTestIdentity(t, key, "requestor.example.com")
	signer := scepTestSigner(t, identity)
	csrDER, _ := scepTestCSR(t, key, "requestor.example.com")

	t.Run("no challenge leaves the request untouched", func(t *testing.T) {
		t.Parallel()

		got, err := addChallengePassword(csrDER, "", certificate, signer)
		if err != nil {
			t.Fatalf("addChallengePassword() = %v, want no error", err)
		}

		if !bytes.Equal(got, csrDER) {
			t.Errorf("addChallengePassword() changed the request although no challenge was given")
		}
	})

	t.Run("challenge is added and the request re-signed", func(t *testing.T) {
		t.Parallel()

		got, err := addChallengePassword(csrDER, "changeme", certificate, signer)
		if err != nil {
			t.Fatalf("addChallengePassword() = %v, want no error", err)
		}

		request, err := x509.ParseCertificateRequest(got)
		if err != nil {
			t.Fatalf("parse the rebuilt request: %v", err)
		}

		if err := request.CheckSignature(); err != nil {
			t.Fatalf("the rebuilt request signature does not verify: %v", err)
		}

		if challenge := scepTestChallengePassword(got); challenge != "changeme" {
			t.Errorf("challengePassword = %q, want %q", challenge, "changeme")
		}

		// The requested extensions belong to the request info and must survive
		// the rebuild: dropping them would silently change what is requested.
		if len(request.DNSNames) != 2 || request.DNSNames[1] != "alt.example.com" {
			t.Errorf("DNS names = %v, want the two the original request carried", request.DNSNames)
		}
	})

	t.Run("an existing challenge is replaced", func(t *testing.T) {
		t.Parallel()

		withChallenge, err := addChallengePassword(csrDER, "first", certificate, signer)
		if err != nil {
			t.Fatalf("addChallengePassword() = %v, want no error", err)
		}

		replaced, err := addChallengePassword(withChallenge, "second", certificate, signer)
		if err != nil {
			t.Fatalf("addChallengePassword() = %v, want no error", err)
		}

		if challenge := scepTestChallengePassword(replaced); challenge != "second" {
			t.Errorf("challengePassword = %q, want %q", challenge, "second")
		}

		if count := scepTestAttributeCount(t, replaced, oidChallengeAttribute); count != 1 {
			t.Errorf("the rebuilt request carries %d challengePassword attributes, want 1", count)
		}
	})

	t.Run("mismatched requestor key", func(t *testing.T) {
		t.Parallel()

		otherKey := scepTestRSAKey(t)
		otherIdentity, otherCertificate := scepTestIdentity(t, otherKey, "other.example.com")

		_, err := addChallengePassword(csrDER, "changeme", otherCertificate, scepTestSigner(t, otherIdentity))
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("addChallengePassword() = %v, want ErrInvalidConfig", err)
		}
	})

	t.Run("malformed request", func(t *testing.T) {
		t.Parallel()

		_, err := addChallengePassword([]byte("not a request"), "changeme", certificate, signer)
		if !errors.Is(err, ErrInvalidCSR) {
			t.Fatalf("addChallengePassword() = %v, want ErrInvalidCSR", err)
		}
	})
}

func TestSCEPGetCACaps(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	endpoint, server := newSCEPTestEndpoint(t, authority, nil)
	endpoint.caps = "POSTPKIOperation\nSHA-256\nSHA-1"

	caps, err := scepTestClient(t, server).GetCACaps(t.Context())
	if err != nil {
		t.Fatalf("GetCACaps() = %v, want no error", err)
	}

	want := []string{"POSTPKIOperation", "SHA-256", "SHA-1"}
	if len(caps) != len(want) {
		t.Fatalf("GetCACaps() = %v, want %v", caps, want)
	}

	for i := range want {
		if caps[i] != want[i] {
			t.Errorf("capability %d = %q, want %q", i, caps[i], want[i])
		}
	}
}

func TestSCEPGetCACapsRetries(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "try again", http.StatusServiceUnavailable)

			return
		}

		_, _ = w.Write([]byte("SHA-256"))
	}))
	t.Cleanup(server.Close)

	client, err := NewSCEPClient(Config{
		BaseURL: server.URL,
		Retry: RetryPolicy{
			MaxAttempts:    5,
			InitialBackoff: time.Millisecond,
			MaxBackoff:     2 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	caps, err := client.GetCACaps(t.Context())
	if err != nil {
		t.Fatalf("GetCACaps() = %v, want no error", err)
	}

	if len(caps) != 1 || caps[0] != "SHA-256" {
		t.Errorf("GetCACaps() = %v, want [SHA-256]", caps)
	}

	if got := calls.Load(); got != 3 {
		t.Errorf("the endpoint saw %d requests, want 3", got)
	}
}

func TestSCEPGetCACertShapes(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	tests := []struct {
		name  string
		reply func(t *testing.T) []byte
	}{
		{
			name: "single certificate",
			reply: func(*testing.T) []byte {
				return authority.cert.Raw
			},
		},
		{
			name: "PKCS7 chain",
			reply: func(t *testing.T) []byte {
				t.Helper()

				der, err := scep.DegenerateCertificates(authority.certs)
				if err != nil {
					t.Fatalf("build a test PKCS#7 chain: %v", err)
				}

				return der
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			endpoint, server := newSCEPTestEndpoint(t, authority, nil)
			endpoint.certReply = test.reply(t)

			certificates, err := scepTestClient(t, server).GetCACert(t.Context())
			if err != nil {
				t.Fatalf("GetCACert() = %v, want no error", err)
			}

			if len(certificates) != 1 || !bytes.Equal(certificates[0].Raw, authority.cert.Raw) {
				t.Fatalf("GetCACert() = %v, want the published CA certificate", certificates)
			}
		})
	}
}

func TestSCEPGetCACertMalformed(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	tests := []struct {
		name string
		body []byte
	}{
		{name: "empty", body: []byte{}},
		{name: "garbage", body: []byte("not a certificate")},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			endpoint, server := newSCEPTestEndpoint(t, authority, nil)
			endpoint.certReply = test.body

			_, err := scepTestClient(t, server).GetCACert(t.Context())
			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("GetCACert() = %v, want ErrUnexpectedResponse", err)
			}
		})
	}
}

func TestSCEPEnrollSuccess(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	endpoint, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestIssuedReply(t, authority, request, true)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	options.Challenge = "changeme"
	csrDER := scepTestCSRForOptions(t, options)

	response, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	if response.Status != StatusIssued {
		t.Fatalf("Status = %s, want issued", response.Status)
	}

	if response.RequestID == "" {
		t.Error("RequestID is empty")
	}

	certificate, err := parsePEMCertificate(response.Certificate)
	if err != nil {
		t.Fatalf("parse the issued certificate: %v", err)
	}

	if certificate.Subject.CommonName != "requestor.example.com" {
		t.Errorf("issued subject = %q, want the requested name", certificate.Subject.CommonName)
	}

	if len(response.Chain) == 0 {
		t.Fatal("Chain is empty although the CA sent its certificate")
	}

	chain, err := scep.CACerts(pemBlockBytes(t, response.Chain))
	if err != nil {
		t.Fatalf("parse the certificate chain: %v", err)
	}

	if len(chain) != 1 || !bytes.Equal(chain[0].Raw, authority.cert.Raw) {
		t.Errorf("Chain = %v, want the CA certificate", chain)
	}

	if got := endpoint.pkiCalls.Load(); got != 1 {
		t.Errorf("the endpoint received %d PKIOperations, want 1", got)
	}
}

func TestSCEPEnrollPending(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	response, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	if response.Status != StatusPending {
		t.Fatalf("Status = %s, want pending", response.Status)
	}

	if response.RequestID == "" {
		t.Error("RequestID is empty, so a pending request could not be polled")
	}

	if len(response.Certificate) != 0 {
		t.Error("Certificate is set for a pending request")
	}
}

func TestSCEPEnrollFailure(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestFailureReply(t, authority, request, scep.BadRequest, "the request was not authorised")
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	response, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if response != nil {
		t.Errorf("Enroll() response = %+v, want nil for a refusal", response)
	}

	if !errors.Is(err, ErrRequestDenied) {
		t.Fatalf("Enroll() = %v, want ErrRequestDenied", err)
	}

	disposition, ok := errors.AsType[*DispositionError](err)
	if !ok {
		t.Fatalf("Enroll() = %T, want *DispositionError", err)
	}

	if disposition.Status != StatusDenied {
		t.Errorf("Status = %s, want denied", disposition.Status)
	}

	if disposition.TransactionID == "" {
		t.Error("TransactionID is empty, so the refused request cannot be traced")
	}

	for _, want := range []string{"badRequest (2)", "the request was not authorised"} {
		if !strings.Contains(disposition.Message, want) {
			t.Errorf("Message = %q, want it to contain %q", disposition.Message, want)
		}
	}
}

func TestSCEPEnrollMalformedReply(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(*scepTestRequest) []byte {
		return []byte("not a CertRep")
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollUnknownSigner(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	stranger := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		// The reply names its own signer certificate, so the signature verifies;
		// it is simply not a certificate the CA published.
		return scepTestSignedReply(t, stranger, nil, scepTestAttributes(t, request, scep.PENDING), true)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollNonceMismatch(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		attributes := scepTestAttributes(t, request, scep.PENDING)
		attributes[4] = pkcs7.Attribute{Type: oidSCEPRecipientNonce, Value: scep.SenderNonce{1, 2, 3}}

		return scepTestSignedReply(t, authority, nil, attributes, false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollTransactionIDMismatch(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		attributes := scepTestAttributes(t, request, scep.PENDING)
		attributes[0] = pkcs7.Attribute{Type: oidSCEPTransactionID, Value: scep.TransactionID("not-the-same")}

		return scepTestSignedReply(t, authority, nil, attributes, false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollUnexpectedMessageType(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		attributes := scepTestAttributes(t, request, scep.PENDING)
		attributes[1] = pkcs7.Attribute{Type: oidSCEPMessageType, Value: scep.PKCSReq}

		return scepTestSignedReply(t, authority, nil, attributes, false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollUnknownStatus(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PKIStatus("1")), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollMissingAttributes(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	tests := []struct {
		name   string
		remove asn1.ObjectIdentifier
	}{
		{name: "transaction id", remove: oidSCEPTransactionID},
		{name: "message type", remove: oidSCEPMessageType},
		{name: "pki status", remove: oidSCEPPKIStatus},
		{name: "recipient nonce", remove: oidSCEPRecipientNonce},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
				attributes := scepTestAttributes(t, request, scep.PENDING)
				kept := attributes[:0]

				for _, attribute := range attributes {
					if !attribute.Type.Equal(test.remove) {
						kept = append(kept, attribute)
					}
				}

				return scepTestSignedReply(t, authority, nil, kept, false)
			})

			options := scepTestOptions(t, scepTestRSAKey(t))
			csrDER := scepTestCSRForOptions(t, options)

			_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
			}
		})
	}
}

func TestSCEPEnrollFailureWithoutFailInfo(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.FAILURE), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollRefusedSignature(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		payload := scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
		// Corrupt the signature: the reply stays well-formed DER but no longer
		// verifies.
		payload[len(payload)-1] ^= 0xff

		return payload
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	_, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
	}
}

func TestSCEPEnrollIdentityValidation(t *testing.T) {
	t.Parallel()

	key := scepTestRSAKey(t)
	csrDER, _ := scepTestCSR(t, key, "requestor.example.com")

	validIdentity, _ := scepTestIdentity(t, key, "requestor.example.com")

	otherKey := scepTestRSAKey(t)

	mismatched := *validIdentity
	mismatched.PrivateKey = otherKey

	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate an ECDSA key: %v", err)
	}

	ecdsaIdentity, _ := scepTestIdentity(t, ecdsaKey, "ecdsa.example.com")

	client, err := NewSCEPClient(Config{BaseURL: "https://ca.example.com"})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	tests := []struct {
		name    string
		options SCEPOptions
	}{
		{name: "missing options", options: SCEPOptions{}},
		{name: "mismatched private key", options: SCEPOptions{SelfSigned: &mismatched}},
		{name: "ECDSA requestor key", options: SCEPOptions{SelfSigned: ecdsaIdentity}},
		{
			name: "unparsable certificate",
			options: SCEPOptions{SelfSigned: &tls.Certificate{
				Certificate: [][]byte{{0x30, 0x00}},
				PrivateKey:  key,
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := client.Enroll(t.Context(), csrDER, test.options)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("Enroll() = %v, want ErrInvalidConfig", err)
			}
		})
	}

	if _, _, err := (SCEPOptions{SelfSigned: validIdentity}).identity(); err != nil {
		t.Errorf("identity() rejected a valid requestor: %v", err)
	}

	// A caller that built the tls.Certificate by hand may not have set Leaf, so
	// identity() must also accept the encoded form.
	withoutLeaf := *validIdentity
	withoutLeaf.Leaf = nil

	if _, _, err := (SCEPOptions{SelfSigned: &withoutLeaf}).identity(); err != nil {
		t.Errorf("identity() rejected a requestor without a pre-parsed Leaf: %v", err)
	}
}

func TestSCEPEnrollNonSignerPrivateKey(t *testing.T) {
	t.Parallel()

	key := scepTestRSAKey(t)
	csrDER, _ := scepTestCSR(t, key, "requestor.example.com")
	identity, _ := scepTestIdentity(t, key, "requestor.example.com")

	identity.PrivateKey = struct{}{}

	client, err := NewSCEPClient(Config{BaseURL: "https://ca.example.com"})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	_, err = client.Enroll(t.Context(), csrDER, SCEPOptions{SelfSigned: identity})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Enroll() = %v, want ErrInvalidConfig", err)
	}
}

func TestSCEPEnrollChallengeKeyMismatch(t *testing.T) {
	t.Parallel()

	key := scepTestRSAKey(t)
	csrDER, _ := scepTestCSR(t, key, "requestor.example.com")
	options := scepTestOptions(t, scepTestRSAKey(t))
	options.Challenge = "changeme"

	client, err := NewSCEPClient(Config{BaseURL: "https://ca.example.com"})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	_, err = client.Enroll(t.Context(), csrDER, options)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Enroll() = %v, want ErrInvalidConfig", err)
	}
}

func TestSCEPEnrollInvalidCSR(t *testing.T) {
	t.Parallel()

	client, err := NewSCEPClient(Config{BaseURL: "https://ca.example.com"})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	_, err = client.Enroll(t.Context(), []byte("not a request"), scepTestOptions(t, scepTestRSAKey(t)))
	if !errors.Is(err, ErrInvalidCSR) {
		t.Fatalf("Enroll() = %v, want ErrInvalidCSR", err)
	}
}

func TestSCEPEnrollNeverRetried(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	endpoint, server := newSCEPTestEndpoint(t, authority, func(*scepTestRequest) []byte {
		return nil
	})

	client, err := NewSCEPClient(Config{
		BaseURL: server.URL,
		Retry: RetryPolicy{
			MaxAttempts:    5,
			InitialBackoff: time.Millisecond,
			MaxBackoff:     2 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewSCEPClient() = %v, want no error", err)
	}

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	if _, err := client.Enroll(t.Context(), csrDER, options); err == nil {
		t.Fatal("Enroll() = nil, want an error for a failed PKIOperation")
	}

	if got := endpoint.pkiCalls.Load(); got != 1 {
		t.Errorf("the endpoint received %d PKIOperations, want 1: a PKCSReq must not be retried", got)
	}
}

func TestSCEPEnrollCapsNotImplemented(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	endpoint, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		return scepTestIssuedReply(t, authority, request, false)
	})
	endpoint.capsStatus = http.StatusNotFound

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	response, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error for a CA without GetCACaps", err)
	}

	if response.Status != StatusIssued {
		t.Errorf("Status = %s, want issued", response.Status)
	}

	if len(response.Chain) != 0 {
		t.Error("Chain is set although the CA sent only the issued certificate")
	}
}

func TestSCEPEnrollGetCACertFailure(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get(paramOperation) == operationGetCACaps {
			_, _ = w.Write([]byte("SHA-256"))

			return
		}

		http.Error(w, "no certificate", http.StatusInternalServerError)
	}))
	t.Cleanup(server.Close)

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	if _, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options); err == nil {
		t.Fatal("Enroll() = nil, want an error when GetCACert fails")
	}
}

func TestSCEPFailInfoName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		info scep.FailInfo
		want string
	}{
		{name: "badAlg", info: scep.BadAlg, want: "badAlg (0)"},
		{name: "badMessageCheck", info: scep.BadMessageCheck, want: "badMessageCheck (1)"},
		{name: "badRequest", info: scep.BadRequest, want: "badRequest (2)"},
		{name: "badTime", info: scep.BadTime, want: "badTime (3)"},
		{name: "badCertID", info: scep.BadCertID, want: "badCertID (4)"},
		{name: "unknown", info: scep.FailInfo("9"), want: "9"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := scepFailInfoName(test.info); got != test.want {
				t.Errorf("scepFailInfoName(%q) = %q, want %q", test.info, got, test.want)
			}
		})
	}
}

// parsePEMCertificate parses one PEM-encoded certificate.
func parsePEMCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}

	return x509.ParseCertificate(block.Bytes)
}

// pemBlockBytes returns the DER bytes of the first PEM block.
func pemBlockBytes(t *testing.T, data []byte) []byte {
	t.Helper()

	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("no PEM block in %q", data)
	}

	return block.Bytes
}

func TestSCEPEnrollCertificateReplyVariants(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	stranger := newSCEPTestCA(t)

	degenWithoutCertificates, err := scepTestDegenerateWithoutCertificates()
	if err != nil {
		t.Fatalf("build an empty degenerate SignedData: %v", err)
	}

	tests := []struct {
		name   string
		answer func(t *testing.T, request *scepTestRequest) []byte
	}{
		{
			name: "reply names its own signer",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				certificates := []*x509.Certificate{authority.issue(t, request.csr)}
				degenerate, err := scep.DegenerateCertificates(certificates)
				if err != nil {
					t.Fatalf("build the CertRep certificate: %v", err)
				}

				envelope, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{request.signer})
				if err != nil {
					t.Fatalf("encrypt the CertRep certificate: %v", err)
				}

				return scepTestSignedReply(t, authority, envelope,
					scepTestAttributes(t, request, scep.SUCCESS), true)
			},
		},
		{
			name: "issued certificate is for another key",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				_, otherRequest := scepTestCSR(t, scepTestRSAKey(t), "other.example.com")

				degenerate, err := scep.DegenerateCertificates([]*x509.Certificate{authority.issue(t, otherRequest)})
				if err != nil {
					t.Fatalf("build the CertRep certificate: %v", err)
				}

				envelope, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{request.signer})
				if err != nil {
					t.Fatalf("encrypt the CertRep certificate: %v", err)
				}

				return scepTestSignedReply(t, authority, envelope,
					scepTestAttributes(t, request, scep.SUCCESS), false)
			},
		},
		{
			name: "content is not an envelope",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				return scepTestSignedReply(t, authority, []byte("not an envelope"),
					scepTestAttributes(t, request, scep.SUCCESS), false)
			},
		},
		{
			name: "envelope is encrypted to another key",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				degenerate, err := scep.DegenerateCertificates([]*x509.Certificate{authority.issue(t, request.csr)})
				if err != nil {
					t.Fatalf("build the CertRep certificate: %v", err)
				}

				envelope, err := pkcs7.Encrypt(degenerate, []*x509.Certificate{stranger.cert})
				if err != nil {
					t.Fatalf("encrypt the CertRep certificate: %v", err)
				}

				return scepTestSignedReply(t, authority, envelope,
					scepTestAttributes(t, request, scep.SUCCESS), false)
			},
		},
		{
			name: "decrypted content is not a degenerate SignedData",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				envelope, err := pkcs7.Encrypt([]byte("not a certificate document"), []*x509.Certificate{request.signer})
				if err != nil {
					t.Fatalf("encrypt the CertRep content: %v", err)
				}

				return scepTestSignedReply(t, authority, envelope,
					scepTestAttributes(t, request, scep.SUCCESS), false)
			},
		},
		{
			name: "degenerate SignedData carries no certificate",
			answer: func(t *testing.T, request *scepTestRequest) []byte {
				t.Helper()

				envelope, err := pkcs7.Encrypt(degenWithoutCertificates, []*x509.Certificate{request.signer})
				if err != nil {
					t.Fatalf("encrypt the empty CertRep content: %v", err)
				}

				return scepTestSignedReply(t, authority, envelope,
					scepTestAttributes(t, request, scep.SUCCESS), false)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
				return test.answer(t, request)
			})

			options := scepTestOptions(t, scepTestRSAKey(t))
			csrDER := scepTestCSRForOptions(t, options)

			response, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
			if test.name == "reply names its own signer" {
				if err != nil {
					t.Fatalf("Enroll() = %v, want no error", err)
				}

				if response.Status != StatusIssued {
					t.Errorf("Status = %s, want issued", response.Status)
				}

				return
			}

			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("Enroll() = %v, want ErrUnexpectedResponse", err)
			}
		})
	}
}

// scepTestDegenerateWithoutCertificates builds a certificates-only SignedData
// with no certificate, which a broken CA could send.
func scepTestDegenerateWithoutCertificates() ([]byte, error) {
	signed, err := pkcs7.NewSignedData(nil)
	if err != nil {
		return nil, err
	}

	return signed.Finish()
}

// scepTestPendingThen polls: the enrollment is answered as pending and every
// poll is answered by answer.
func scepTestPendingThen(
	t *testing.T,
	authority *scepTestAuthority,
	answer func(*scepTestRequest) []byte,
) *httptest.Server {
	t.Helper()

	_, server := newSCEPTestEndpoint(t, authority, func(request *scepTestRequest) []byte {
		if request.messageType == scep.PKCSReq {
			return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
		}

		return answer(request)
	})

	return server
}

func TestSCEPPollSuccess(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	subject := pkix.Name{CommonName: "requestor.example.com"}

	server := scepTestPendingThen(t, authority, func(request *scepTestRequest) []byte {
		return scepTestIssuedReplyFor(t, authority, request, subject, request.signer.PublicKey)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	pending, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	if pending.Status != StatusPending {
		t.Fatalf("the enrollment Status = %s, want pending", pending.Status)
	}

	response, err := scepTestClient(t, server).Poll(t.Context(), pending.RequestID, csrDER, options)
	if err != nil {
		t.Fatalf("Poll() = %v, want no error", err)
	}

	if response.Status != StatusIssued {
		t.Fatalf("Status = %s, want issued", response.Status)
	}

	block, _ := pem.Decode(response.Certificate)
	if block == nil {
		t.Fatal("the polled certificate is not PEM encoded")
	}

	issued, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse the polled certificate: %v", err)
	}

	// The certificate answers the original request, so it carries that key.
	key := scepTestSigner(t, options.SelfSigned)
	if !publicKeysEqual(issued.PublicKey, key.Public()) {
		t.Error("the polled certificate does not carry the key of the original request")
	}

	if response.RequestID != pending.RequestID {
		t.Errorf("RequestID = %q, want the pending request's %q", response.RequestID, pending.RequestID)
	}
}

func TestSCEPPollStillPending(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	server := scepTestPendingThen(t, authority, func(request *scepTestRequest) []byte {
		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	pending, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	response, err := scepTestClient(t, server).Poll(t.Context(), pending.RequestID, csrDER, options)
	if err != nil {
		t.Fatalf("Poll() = %v, want no error", err)
	}

	// A still-pending answer is protocol data, not a failure: the caller decides
	// how long to keep asking.
	if response.Status != StatusPending {
		t.Fatalf("Status = %s, want pending", response.Status)
	}

	if len(response.Certificate) != 0 {
		t.Error("Certificate is set for a request that is still pending")
	}
}

func TestSCEPPollRefused(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	server := scepTestPendingThen(t, authority, func(request *scepTestRequest) []byte {
		return scepTestFailureReply(t, authority, request, scep.BadRequest, "the request was rejected")
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	pending, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	response, err := scepTestClient(t, server).Poll(t.Context(), pending.RequestID, csrDER, options)
	if response != nil {
		t.Errorf("Poll() response = %+v, want nil for a refusal", response)
	}

	if !errors.Is(err, ErrRequestDenied) {
		t.Fatalf("Poll() = %v, want ErrRequestDenied", err)
	}

	disposition, ok := errors.AsType[*DispositionError](err)
	if !ok {
		t.Fatalf("Poll() = %T, want *DispositionError", err)
	}

	if disposition.Status != StatusDenied {
		t.Errorf("Status = %s, want denied", disposition.Status)
	}

	if disposition.TransactionID != pending.RequestID {
		t.Errorf("TransactionID = %q, want the pending request's %q", disposition.TransactionID, pending.RequestID)
	}

	if !strings.Contains(disposition.Message, "badRequest") {
		t.Errorf("Message = %q, want it to name badRequest", disposition.Message)
	}
}

// TestSCEPPollRequestShape checks the message a poll sends: a CertPoll that
// repeats the transaction id and carries the IssuerAndSubject in place of a
// signing request.
func TestSCEPPollRequestShape(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	var polled *scepTestRequest

	server := scepTestPendingThen(t, authority, func(request *scepTestRequest) []byte {
		polled = request

		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	pending, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	if _, err := scepTestClient(t, server).Poll(t.Context(), pending.RequestID, csrDER, options); err != nil {
		t.Fatalf("Poll() = %v, want no error", err)
	}

	if polled == nil {
		t.Fatal("the endpoint received no poll")
	}

	if polled.messageType != scep.CertPoll {
		t.Errorf("message type = %s, want a CertPoll", polled.messageType)
	}

	if got := string(polled.transactionID); got != pending.RequestID {
		t.Errorf("transaction id = %q, want the pending request's %q", got, pending.RequestID)
	}

	// IssuerAndSubject ::= SEQUENCE { issuer Name, subject Name }
	var names struct {
		Issuer  asn1.RawValue
		Subject asn1.RawValue
	}

	if _, err := asn1.Unmarshal(polled.pollContent, &names); err != nil {
		t.Fatalf("parse the polled IssuerAndSubject: %v", err)
	}

	if !bytes.Equal(names.Issuer.FullBytes, authority.cert.RawSubject) {
		t.Error("the poll names the wrong issuer: it must name the CA that issues")
	}

	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("parse the CSR: %v", err)
	}

	if !bytes.Equal(names.Subject.FullBytes, request.RawSubject) {
		t.Errorf("the poll names subject %x, want the CSR's %x", names.Subject.FullBytes, request.RawSubject)
	}
}

// TestSCEPPollNamesTheCSRSubjectVerbatim checks that a poll repeats the subject
// bytes the CSR carries instead of re-encoding the parsed name: pkix.Name drops
// attributes it does not model, so a re-encoded subject could name something
// other than what was requested.
func TestSCEPPollNamesTheCSRSubjectVerbatim(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	var polled *scepTestRequest

	server := scepTestPendingThen(t, authority, func(request *scepTestRequest) []byte {
		polled = request

		return scepTestSignedReply(t, authority, nil, scepTestAttributes(t, request, scep.PENDING), false)
	})

	options := scepTestOptions(t, scepTestRSAKey(t))
	key := scepTestSigner(t, options.SelfSigned)

	// The emailAddress attribute is a standard name pkix.Name does not carry in
	// its structured fields, so encoding the parsed name back to DER loses it.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "requestor.example.com",
			ExtraNames: []pkix.AttributeTypeAndValue{{
				Type:  asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1},
				Value: "requestor@example.com",
			}},
		},
	}, key)
	if err != nil {
		t.Fatalf("create the CSR: %v", err)
	}

	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("parse the CSR: %v", err)
	}

	pending, err := scepTestClient(t, server).Enroll(t.Context(), csrDER, options)
	if err != nil {
		t.Fatalf("Enroll() = %v, want no error", err)
	}

	if _, err := scepTestClient(t, server).Poll(t.Context(), pending.RequestID, csrDER, options); err != nil {
		t.Fatalf("Poll() = %v, want no error", err)
	}

	if polled == nil {
		t.Fatal("the endpoint received no poll")
	}

	// IssuerAndSubject ::= SEQUENCE { issuer Name, subject Name }
	var names struct {
		Issuer  asn1.RawValue
		Subject asn1.RawValue
	}

	if _, err := asn1.Unmarshal(polled.pollContent, &names); err != nil {
		t.Fatalf("parse the polled IssuerAndSubject: %v", err)
	}

	if !bytes.Equal(names.Subject.FullBytes, request.RawSubject) {
		t.Errorf("the poll names subject %x, want the CSR's raw subject %x", names.Subject.FullBytes, request.RawSubject)
	}
}

func TestSCEPPollValidation(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)
	_, server := newSCEPTestEndpoint(t, authority, nil)
	client := scepTestClient(t, server)

	options := scepTestOptions(t, scepTestRSAKey(t))
	csrDER := scepTestCSRForOptions(t, options)

	testCases := map[string]struct {
		requestID string
		csr       []byte
		options   SCEPOptions
		want      error
	}{
		"no request id": {
			csr:     csrDER,
			options: options,
			want:    ErrInvalidConfig,
		},
		"no CSR": {
			requestID: "an-id",
			options:   options,
			want:      ErrInvalidCSR,
		},
		"garbage CSR": {
			requestID: "an-id",
			csr:       []byte("not a request"),
			options:   options,
			want:      ErrInvalidCSR,
		},
		"no requestor certificate": {
			requestID: "an-id",
			csr:       csrDER,
			want:      ErrInvalidConfig,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := client.Poll(t.Context(), testCase.requestID, testCase.csr, testCase.options)
			if !errors.Is(err, testCase.want) {
				t.Errorf("Poll() = %v, want %v", err, testCase.want)
			}
		})
	}
}

// TestSCEPPollNoIssuer checks that a poll refuses to guess which certificate
// authority it should name.
func TestSCEPPollNoIssuer(t *testing.T) {
	t.Parallel()

	authority := newSCEPTestCA(t)

	endpoint, server := newSCEPTestEndpoint(t, authority, nil)

	// Publish a certificate that can decrypt a request but states no CA basic
	// constraint, so encryption recipients exist and an issuer does not.
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "not-a-ca.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &authority.key.PublicKey, authority.key)
	if err != nil {
		t.Fatalf("create the non-CA certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the non-CA certificate: %v", err)
	}

	endpoint.certReply, err = scep.DegenerateCertificates([]*x509.Certificate{certificate})
	if err != nil {
		t.Fatalf("build the GetCACert reply: %v", err)
	}

	options := scepTestOptions(t, scepTestRSAKey(t))

	_, err = scepTestClient(t, server).Poll(
		t.Context(),
		"an-id",
		scepTestCSRForOptions(t, options),
		options,
	)
	if !errors.Is(err, ErrUnexpectedResponse) {
		t.Errorf("Poll() = %v, want ErrUnexpectedResponse", err)
	}
}
