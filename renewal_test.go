package adcs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

// renewalCertificate issues a throwaway self-signed certificate and returns it
// with its key, which is all a renewal needs to sign a request.
func renewalCertificate(t *testing.T, algorithm x509.PublicKeyAlgorithm) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	var signer crypto.Signer

	switch algorithm {
	case x509.RSA:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate an RSA key: %v", err)
		}

		signer = key
	case x509.ECDSA:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate an ECDSA key: %v", err)
		}

		signer = key
	default:
		t.Fatalf("unsupported test algorithm %v", algorithm)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1234),
		Subject:               pkix.Name{CommonName: "renewal.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, signer.Public(), signer)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the certificate: %v", err)
	}

	return certificate, signer
}

// derElement is one tag-length-value element read back from an encoding.
type derElement struct {
	tag     byte
	content []byte
	// raw is the whole element, which is what encoding/asn1 expects to decode.
	raw []byte
}

// readDER reads one element and returns it with the remaining bytes.
func readDER(t *testing.T, data []byte) (derElement, []byte) {
	t.Helper()

	if len(data) < 2 {
		t.Fatalf("readDER: %d bytes is not an element", len(data))
	}

	tag := data[0]
	length := int(data[1])
	offset := 2

	if length&0x80 != 0 {
		count := length & 0x7f
		if len(data) < offset+count {
			t.Fatal("readDER: truncated length")
		}

		length = 0
		for i := range count {
			length = length<<8 | int(data[offset+i])
		}

		offset += count
	}

	if len(data) < offset+length {
		t.Fatalf("readDER: truncated content (want %d, have %d)", length, len(data)-offset)
	}

	element := derElement{tag: tag, content: data[offset : offset+length], raw: data[:offset+length]}

	return element, data[offset+length:]
}

// readChildren reads every element of a constructed content.
func readChildren(t *testing.T, content []byte) []derElement {
	t.Helper()

	elements := []derElement{}

	for len(content) > 0 {
		var element derElement
		element, content = readDER(t, content)
		elements = append(elements, element)
	}

	return elements
}

func TestRenewalEnvelopeStructure(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t)

	envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
	}

	// ContentInfo ::= SEQUENCE { contentType OID, content [0] EXPLICIT }
	outer, rest := readDER(t, envelope)
	if outer.tag != 0x30 {
		t.Fatalf("outer tag = %#x, want a SEQUENCE", outer.tag)
	}

	if len(rest) != 0 {
		t.Errorf("the envelope carries %d trailing bytes", len(rest))
	}

	outerChildren := readChildren(t, outer.content)

	if len(outerChildren) != 2 {
		t.Fatalf("ContentInfo has %d children, want 2", len(outerChildren))
	}

	var contentType asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(outerChildren[0].raw, &contentType); err != nil {
		t.Fatalf("decode the content type: %v", err)
	}

	if !contentType.Equal(oidCMSSignedData) {
		t.Errorf("contentType = %v, want id-signedData %v", contentType, oidCMSSignedData)
	}

	if outerChildren[1].tag != 0xa0 {
		t.Fatalf("content tag = %#x, want [0] EXPLICIT", outerChildren[1].tag)
	}

	signedData, _ := readDER(t, outerChildren[1].content)
	signedDataChildren := readChildren(t, signedData.content)

	if len(signedDataChildren) != 5 {
		t.Fatalf("SignedData has %d children, want 5 (version, digests, content, certificates, signers)", len(signedDataChildren))
	}

	// The certificate being renewed travels in the SignedData so the service
	// can identify it; that is what makes the renewal "key-based".
	certificates := signedDataChildren[3]
	if certificates.tag != 0xa0 {
		t.Errorf("certificates tag = %#x, want [0] IMPLICIT", certificates.tag)
	}

	if !bytes.Contains(certificates.content, certificate.Raw) {
		t.Error("the SignedData does not carry the certificate being renewed")
	}
}

func TestRenewalEnvelopeCarriesTheRequest(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t)

	envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
	}

	content, ok := renewalContent(t, envelope)
	if !ok {
		t.Fatal("the envelope carries no encapsulated content")
	}

	// The content is the PKCS#10 exactly as it was passed in.
	if !bytes.Equal(content, csrDER) {
		t.Error("the encapsulated content is not the PKCS#10 passed in")
	}
}

func TestRenewalEnvelopeCarriesRenewalCertificate(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t)

	envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
	}

	outer, _ := readDER(t, envelope)
	outerChildren := readChildren(t, outer.content)
	signedData, _ := readDER(t, outerChildren[1].content)
	children := readChildren(t, signedData.content)

	// Version 1 is PKCS#7 v1.5, which is the shape the enrollment service
	// accepts for a key-based renewal; CMS v3 is rejected with "ASN1 bad tag".
	if version := children[0].content; !bytes.Equal(version, []byte{1}) {
		t.Errorf("SignedData version = % x, want 1 (PKCS#7 v1.5)", version)
	}

	// The certificate being renewed travels in the certificates set: it is what
	// identifies the request as a renewal.
	if !bytes.Contains(children[3].content, certificate.Raw) {
		t.Error("the SignedData does not carry the certificate being renewed")
	}
}

func TestRenewalEnvelopeHasNoSignedAttributes(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t)

	envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
	}

	outer, _ := readDER(t, envelope)
	outerChildren := readChildren(t, outer.content)
	signedData, _ := readDER(t, outerChildren[1].content)
	children := readChildren(t, signedData.content)

	signerInfos := children[4]
	signerInfo, _ := readDER(t, signerInfos.content)
	fields := readChildren(t, signerInfo.content)

	// version, sid, digestAlgorithm, signatureAlgorithm, signature. The
	// signature covers the content directly, so there is no signedAttrs field.
	if len(fields) != 5 {
		t.Fatalf("SignerInfo has %d fields, want 5 (no signed attributes)", len(fields))
	}
}

// renewalContent returns the encapsulated content of the SignedData, and whether
// it was present.
func renewalContent(t *testing.T, envelope []byte) ([]byte, bool) {
	t.Helper()

	outer, _ := readDER(t, envelope)
	outerChildren := readChildren(t, outer.content)
	signedData, _ := readDER(t, outerChildren[1].content)
	children := readChildren(t, signedData.content)

	// encapContentInfo ::= SEQUENCE { eContentType, eContent [0] EXPLICIT OCTET STRING }
	encapChildren := readChildren(t, children[2].content)

	if len(encapChildren) < 2 {
		return nil, false
	}

	octets, _ := readDER(t, encapChildren[1].content)

	return octets.content, true
}

func TestRenewalEnvelopeSignature(t *testing.T) {
	t.Parallel()

	// The service recognises a renewal by the signature, so the signature has to
	// verify against the certificate's own public key.
	for _, algorithm := range []x509.PublicKeyAlgorithm{x509.RSA, x509.ECDSA} {
		t.Run(algorithm.String(), func(t *testing.T) {
			t.Parallel()

			certificate, signer := renewalCertificate(t, algorithm)

			_, csrDER := testCSR(t)

			envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
			if err != nil {
				t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
			}

			signature, err := renewalSignature(t, envelope)
			if err != nil {
				t.Fatalf("read the signature: %v", err)
			}

			content, ok := renewalContent(t, envelope)
			if !ok {
				t.Fatal("the envelope carries no encapsulated content")
			}

			digest := sha256.Sum256(content)

			switch publicKey := certificate.PublicKey.(type) {
			case *rsa.PublicKey:
				if err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA256, digest[:], signature); err != nil {
					t.Errorf("the signature does not verify against the certificate: %v", err)
				}
			case *ecdsa.PublicKey:
				if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
					t.Error("the signature does not verify against the certificate")
				}
			default:
				t.Fatalf("unexpected public key type %T", publicKey)
			}
		})
	}
}

// renewalSignature returns the SignerInfo signature of the envelope.
func renewalSignature(t *testing.T, envelope []byte) ([]byte, error) {
	t.Helper()

	outer, _ := readDER(t, envelope)
	outerChildren := readChildren(t, outer.content)
	signedData, _ := readDER(t, outerChildren[1].content)
	children := readChildren(t, signedData.content)

	signerInfos := children[4]
	signerInfo, _ := readDER(t, signerInfos.content)
	signerInfoChildren := readChildren(t, signerInfo.content)

	// version, sid, digestAlgorithm, signatureAlgorithm, signature
	if len(signerInfoChildren) != 5 {
		return nil, errors.New("the SignerInfo does not have five fields")
	}

	return signerInfoChildren[4].content, nil
}

func TestRenewalValidate(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)
	otherCertificate, _ := renewalCertificate(t, x509.RSA)

	tests := []struct {
		name    string
		renewal Renewal
		wantErr bool
	}{
		{
			name:    "without a certificate",
			renewal: Renewal{PrivateKey: signer},
			wantErr: true,
		},
		{
			name:    "without a private key",
			renewal: Renewal{Certificate: certificate},
			wantErr: true,
		},
		{
			name:    "key of another certificate",
			renewal: Renewal{Certificate: otherCertificate, PrivateKey: signer},
			wantErr: true,
		},
		{
			name:    "complete",
			renewal: Renewal{Certificate: certificate, PrivateKey: signer},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := test.renewal.validate()
			if test.wantErr {
				if !errors.Is(err, ErrInvalidConfig) {
					t.Errorf("validate() = %v, want ErrInvalidConfig", err)
				}

				return
			}

			if err != nil {
				t.Errorf("validate() = %v, want no error", err)
			}
		})
	}
}

func TestRenewRequestBodyCarriesPKCS7(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t)

	envelope, err := buildRenewalEnvelope(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("buildRenewalEnvelope() = %v, want no error", err)
	}

	body := issueRequestBodyWith(envelope, "WebServer", valueTypePKCS7)

	// The value type is what the service checks first: a renewal sent as a
	// PKCS#10 is refused outright.
	if !bytes.Contains([]byte(body), []byte(`ValueType="`+valueTypePKCS7+`"`)) {
		t.Errorf("the request does not carry the PKCS#7 value type:\n%s", body)
	}

	if bytes.Contains([]byte(body), []byte(valueTypePKCS10)) {
		t.Error("the request still carries the PKCS#10 value type")
	}
}

func TestDERHelpers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		length int
		want   []byte
	}{
		{"short form", 0x7f, []byte{0x7f}},
		{"long form, one byte", 0x80, []byte{0x81, 0x80}},
		{"long form, two bytes", 0x1234, []byte{0x82, 0x12, 0x34}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if got := derLength(test.length); !bytes.Equal(got, test.want) {
				t.Errorf("derLength(%d) = % x, want % x", test.length, got, test.want)
			}
		})
	}

	intTests := []struct {
		value int
		want  []byte
	}{
		{0, []byte{0}},
		{1, []byte{1}},
		{0x7f, []byte{0x7f}},
		{0x80, []byte{0, 0x80}},
		{0x1234, []byte{0x12, 0x34}},
	}

	for _, test := range intTests {
		if got := derIntBytes(test.value); !bytes.Equal(got, test.want) {
			t.Errorf("derIntBytes(%d) = % x, want % x", test.value, got, test.want)
		}
	}
}

func TestRenewRejectsABadRequest(t *testing.T) {
	t.Parallel()

	client, err := NewEnrollmentClient(Config{BaseURL: "https://ca.example.com/CES"})
	if err != nil {
		t.Fatalf("NewEnrollmentClient() = %v, want no error", err)
	}

	certificate, signer := renewalCertificate(t, x509.RSA)
	renewal := Renewal{Certificate: certificate, PrivateKey: signer}

	// An invalid CSR is rejected locally, before anything is signed or sent.
	if _, err := client.Renew(t.Context(), []byte("garbage"), "WebServer", renewal); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("Renew(garbage) = %v, want ErrInvalidCSR", err)
	}

	// So is a renewal without its certificate.
	if _, err := client.Renew(t.Context(), []byte("garbage"), "WebServer", Renewal{}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("Renew(no certificate) = %v, want ErrInvalidConfig", err)
	}
}

func TestAddRenewalAttribute(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	// A renewal renews with the key of the certificate being replaced, so the
	// request is built from that same key.
	csrDER, err := x509.CreateCertificateRequest(
		rand.Reader,
		&x509.CertificateRequest{Subject: certificate.Subject},
		signer,
	)
	if err != nil {
		t.Fatalf("create the request: %v", err)
	}

	renewed, err := addRenewalAttribute(csrDER, Renewal{Certificate: certificate, PrivateKey: signer})
	if err != nil {
		t.Fatalf("addRenewalAttribute() = %v, want no error", err)
	}

	// The rebuilt request must still be a valid, correctly signed PKCS#10.
	parsed, err := x509.ParseCertificateRequest(renewed)
	if err != nil {
		t.Fatalf("the rebuilt request does not parse: %v", err)
	}

	if err := parsed.CheckSignature(); err != nil {
		t.Fatalf("the rebuilt request signature does not verify: %v", err)
	}

	// CertificationRequest ::= SEQUENCE { certificationRequestInfo, ... }
	request, _ := readDER(t, renewed)
	info, _ := readDER(t, request.content)

	version, remaining := readDER(t, info.content)
	if version.tag != 0x02 {
		t.Errorf("version tag = %#x, want an INTEGER", version.tag)
	}

	subject, remaining := readDER(t, remaining)
	if subject.tag != 0x30 {
		t.Errorf("subject tag = %#x, want a SEQUENCE", subject.tag)
	}

	// Skip the public key info.
	if _, afterKey := readDER(t, remaining); len(afterKey) > 0 {
		remaining = afterKey
	}

	attributes, _ := readDER(t, remaining)
	if attributes.tag != 0xa0 {
		t.Fatalf("attributes tag = %#x, want [0]", attributes.tag)
	}

	if !bytes.Contains(attributes.content, certificate.Raw) {
		t.Error("the request attributes do not carry the certificate being renewed")
	}
}

func TestAddRenewalAttributeRejectsGarbage(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	if _, err := addRenewalAttribute([]byte("not a request"), Renewal{
		Certificate: certificate,
		PrivateKey:  signer,
	}); !errors.Is(err, ErrInvalidCSR) {
		t.Errorf("addRenewalAttribute(garbage) = %v, want ErrInvalidCSR", err)
	}
}

func TestDERValueReader(t *testing.T) {
	t.Parallel()

	// A short form and a long form element.
	short := derSequence(derOctetString([]byte("abc")))

	element, rest := readDERValue(short)
	if element.tag != 0x30 || len(rest) != 0 {
		t.Fatalf("readDERValue() = tag %#x, %d trailing bytes", element.tag, len(rest))
	}

	inner, _ := readDERValue(element.content)
	if inner.tag != 0x04 || !bytes.Equal(inner.content, []byte("abc")) {
		t.Errorf("inner element = tag %#x content %q", inner.tag, inner.content)
	}

	// Truncated input must not panic or misreport.
	if _, rest := readDERValue([]byte{0x30}); len(rest) != 0 {
		t.Error("readDERValue() on truncated input returned a remainder")
	}
}

func TestAddRenewalAttributeRejectsAnotherKey(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)

	_, csrDER := testCSR(t) // built from an unrelated ECDSA key

	if _, err := addRenewalAttribute(csrDER, Renewal{
		Certificate: certificate,
		PrivateKey:  signer,
	}); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("addRenewalAttribute(foreign key) = %v, want ErrInvalidConfig", err)
	}
}

// renewalAttributeCount returns how many szOID_RENEWAL_CERTIFICATE attributes a
// PKCS#10 request carries.
func renewalAttributeCount(t *testing.T, csrDER []byte) int {
	t.Helper()

	request, _ := readDER(t, csrDER)
	info, _ := readDER(t, request.content)

	_, remaining := readDER(t, info.content) // version
	_, remaining = readDER(t, remaining)     // subject
	_, remaining = readDER(t, remaining)     // public key

	if len(remaining) == 0 {
		return 0
	}

	attributes, _ := readDER(t, remaining)

	count := 0

	for _, attribute := range readChildren(t, attributes.content) {
		var attributeType asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attribute.content, &attributeType); err != nil {
			continue
		}

		if attributeType.Equal(oidRenewalCertificateAttr) {
			count++
		}
	}

	return count
}

func TestRenewalCSR(t *testing.T) {
	t.Parallel()

	templateNameOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 7}

	templateNameValue, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 8, 1, 1})
	if err != nil {
		t.Fatalf("encode the template name extension: %v", err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate an RSA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "device.example.com", Organization: []string{"EXAMPLE"}},
		DNSNames:              []string{"device.example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{1, 2, 3},
		AuthorityKeyId:        []byte{4, 5, 6},
		CRLDistributionPoints: []string{"http://crl.example.com/ca.crl"},
		OCSPServer:            []string{"http://ocsp.example.com"},
		ExtraExtensions: []pkix.Extension{{
			Id:    templateNameOID,
			Value: templateNameValue,
		}},
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the certificate: %v", err)
	}

	renewal := Renewal{Certificate: certificate, PrivateKey: key}

	csrDER, err := renewal.CSR()
	if err != nil {
		t.Fatalf("CSR() = %v, want no error", err)
	}

	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("the CSR does not parse: %v", err)
	}

	if err := request.CheckSignature(); err != nil {
		t.Fatalf("the CSR self-signature does not verify: %v", err)
	}

	if got, want := request.Subject.String(), certificate.Subject.String(); got != want {
		t.Errorf("CSR subject = %q, want the certificate's %q", got, want)
	}

	if !publicKeysEqual(request.PublicKey, key.Public()) {
		t.Error("the CSR does not carry the key of the certificate being renewed")
	}

	present := make(map[string]bool, len(request.Extensions))
	for _, extension := range request.Extensions {
		present[extension.Id.String()] = true
	}

	// The extensions that describe the enrollment are repeated.
	for _, wanted := range []string{
		"2.5.29.15", // key usage
		"2.5.29.17", // subject alternative name
		"2.5.29.37", // extended key usage
		templateNameOID.String(),
	} {
		if !present[wanted] {
			t.Errorf("the renewal CSR is missing extension %s", wanted)
		}
	}

	// The issued-certificate-only ones are not.
	for _, unwanted := range []string{
		"2.5.29.14",         // subject key identifier
		"2.5.29.35",         // authority key identifier
		"2.5.29.31",         // CRL distribution points
		"1.3.6.1.5.5.7.1.1", // authority information access
	} {
		if present[unwanted] {
			t.Errorf("the renewal CSR repeats issued-certificate-only extension %s", unwanted)
		}
	}

	if got := renewalAttributeCount(t, csrDER); got != 1 {
		t.Errorf("the CSR carries %d renewal attributes, want 1", got)
	}

	// Renew adds the renewal attribute itself, so a request built here passes
	// through it unchanged in meaning: still one attribute, still valid.
	rebuilt, err := addRenewalAttribute(csrDER, renewal)
	if err != nil {
		t.Fatalf("addRenewalAttribute(CSR()) = %v, want no error", err)
	}

	rebuiltRequest, err := x509.ParseCertificateRequest(rebuilt)
	if err != nil {
		t.Fatalf("the rebuilt CSR does not parse: %v", err)
	}

	if err := rebuiltRequest.CheckSignature(); err != nil {
		t.Fatalf("the rebuilt CSR signature does not verify: %v", err)
	}

	if got := renewalAttributeCount(t, rebuilt); got != 1 {
		t.Errorf("the rebuilt CSR carries %d renewal attributes, want 1 (replaced, not duplicated)", got)
	}
}

func TestRenewalCSRECDSASigned(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.ECDSA)

	csrDER, err := Renewal{Certificate: certificate, PrivateKey: signer}.CSR()
	if err != nil {
		t.Fatalf("CSR() = %v, want no error", err)
	}

	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatalf("the CSR does not parse: %v", err)
	}

	if err := request.CheckSignature(); err != nil {
		t.Fatalf("the CSR self-signature does not verify: %v", err)
	}
}

func TestRenewalCSRRejectsInvalidRenewal(t *testing.T) {
	t.Parallel()

	certificate, signer := renewalCertificate(t, x509.RSA)
	otherCertificate, _ := renewalCertificate(t, x509.RSA)

	tests := map[string]Renewal{
		"without a certificate":      {PrivateKey: signer},
		"without a private key":      {Certificate: certificate},
		"key of another certificate": {Certificate: otherCertificate, PrivateKey: signer},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := test.CSR(); !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("CSR() = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
