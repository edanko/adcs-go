package adcs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
)

// Object identifiers of the structures a key-based renewal carries.
//
// A certificate enrollment service accepts a renewal as a PKCS#7 v1.5
// SignedData whose content is the PKCS#10 (id-data), signed directly over the
// content with the key of the certificate being renewed. A plain PKCS#10 is
// refused with "BinarySecurityToken.ValueType ... #PKCS10. It must be ... #PKCS7".
var (
	oidCMSSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	// oidRenewalCertificateAttr is szOID_RENEWAL_CERTIFICATE, Microsoft's
	// "renewal certificate" request attribute. A renewal request carries the
	// certificate it replaces in this attribute of the PKCS#10; without it the
	// service cannot tell a renewal from a new enrollment.
	oidRenewalCertificateAttr = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 1}
	// oidSHA256WithRSA and oidSHA256WithECDSA name the signature algorithms a
	// rebuilt request is signed with.
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA256WithECDSA = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	// oidCMSData is the PKCS#7 "data" content type: the SignedData carries the
	// PKCS#10 request directly.
	oidCMSData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSHA256        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECDSASHA256   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
)

// Renewal is the certificate a request renews and the key that signs it.
//
// Key-based renewal replaces a certificate without a new credential exchange:
// the service recognises the caller by the signature the existing key makes, so
// the private key of the certificate being renewed is required and is never
// transmitted. It is the same key that signs the new request, which is what
// "renew using the existing key" means. [Renewal.CSR] builds the request from
// the certificate, and [EnrollmentClient.Renew] sends it.
type Renewal struct {
	// Certificate is the certificate being renewed. Its subject and issuer are
	// recorded in the request and a copy travels with it.
	Certificate *x509.Certificate
	// PrivateKey is the private key of Certificate. It signs the request and
	// proves the caller still holds it.
	PrivateKey crypto.Signer
}

// validate rejects a renewal that cannot be expressed, before any request is
// sent.
func (r Renewal) validate() error {
	if r.Certificate == nil {
		return fmt.Errorf("%w: a renewal needs the certificate being renewed", ErrInvalidConfig)
	}

	if r.PrivateKey == nil {
		return fmt.Errorf("%w: a renewal needs the private key of the certificate being renewed", ErrInvalidConfig)
	}

	// The request is signed with the old key, so the key must be the one the
	// certificate was issued for. A mismatch would produce a request the service
	// rejects for a reason that says nothing about the real mistake.
	matches, err := keyMatchesCertificate(r.PrivateKey, r.Certificate)
	if err != nil {
		return err
	}

	if !matches {
		return fmt.Errorf(
			"%w: the renewal key does not belong to the certificate being renewed",
			ErrInvalidConfig,
		)
	}

	return nil
}

// CSR builds the certificate signing request a key-based renewal sends.
//
// The request carries the subject of the certificate being renewed and the
// extensions a renewal repeats from it — key usage, subject alternative name,
// extended key usage and the certificate template name — and is signed with its
// key. It also carries the szOID_RENEWAL_CERTIFICATE attribute naming the
// certificate being replaced.
//
// It returns DER; [EnrollmentClient.Renew] accepts DER or PEM, and a CSR built
// another way is accepted too as long as it uses the key of the certificate.
func (r Renewal) CSR() ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:         r.Certificate.Subject,
		ExtraExtensions: renewalRequestExtensions(r.Certificate),
	}, r.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("adcs: build the renewal request: %w", err)
	}

	// Adding the attribute re-signs the request, so the result is the document
	// Renew sends.
	return addRenewalAttribute(der, r)
}

// renewalRequestExtensions returns the extensions of a certificate that a
// renewal request repeats.
//
// The request carries what describes the certificate asked for — key usage,
// subject alternative name, extended key usage and the certificate template name.
// Issued-certificate-only extensions (subject key identifier, authority key
// identifier, CRL distribution points, authority information access) are left
// out: they describe a certificate, not a request.
func renewalRequestExtensions(certificate *x509.Certificate) []pkix.Extension {
	requestable := map[string]bool{
		"2.5.29.15":            true, // key usage
		"2.5.29.17":            true, // subject alternative name
		"2.5.29.37":            true, // extended key usage
		"1.3.6.1.4.1.311.21.7": true, // certificate template name
	}

	extensions := make([]pkix.Extension, 0, len(certificate.Extensions))

	for _, extension := range certificate.Extensions {
		if requestable[extension.Id.String()] {
			extensions = append(extensions, extension)
		}
	}

	return extensions
}

// keyMatchesCertificate reports whether signer is the private key of certificate.
func keyMatchesCertificate(signer crypto.Signer, certificate *x509.Certificate) (bool, error) {
	signerPublic, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false, fmt.Errorf(
			"%w: the renewal key is of a type that cannot be compared",
			ErrInvalidConfig,
		)
	}

	return signerPublic.Equal(certificate.PublicKey), nil
}

// Renew submits a key-based renewal: it asks the enrollment service for a new
// certificate for csr, signed by the key of renewal.Certificate.
//
// csr is accepted in PEM or DER and must use the key of the certificate being
// renewed; [Renewal.CSR] builds one from that certificate. Renew adds the
// szOID_RENEWAL_CERTIFICATE attribute naming the certificate and wraps the
// request in the PKCS#7 document the service accepts.
//
// The service must be installed for key-based renewal, and the template must
// permit it; the service answers a plain issue request with a fault when it is
// not. A renewal is not retried, like any other submission.
func (c *EnrollmentClient) Renew(
	ctx context.Context,
	csr []byte,
	template string,
	renewal Renewal,
) (*EnrollmentResponse, error) {
	if err := renewal.validate(); err != nil {
		return nil, err
	}

	der, err := normalizeCSRDER(csr)
	if err != nil {
		return nil, err
	}

	// The request must name the certificate it replaces. The signature is over
	// the request, so adding the attribute means re-signing it with the same key.
	der, err = addRenewalAttribute(der, renewal)
	if err != nil {
		return nil, err
	}

	envelope, err := buildRenewalEnvelope(der, renewal)
	if err != nil {
		return nil, err
	}

	message, err := c.postSOAPWithSecurity(
		ctx,
		"renew certificate",
		c.endpoint,
		actionRequestToken,
		issueRequestBodyWith(envelope, template, valueTypePKCS7),
		certificateTokenHeader(renewal.Certificate.Raw),
		false,
	)
	if err != nil {
		return nil, enrollmentError(err)
	}

	return responseFromMessage(message, 0)
}

// buildRenewalEnvelope builds the PKCS#7 SignedData that carries a renewal.
//
// The layers, from the outside in, are the ones a key-based-renewal CES accepts:
//
//	ContentInfo(id-signedData)
//	  SignedData(version 1, certificates = the old certificate, signer = the old key)
//	    encapContentInfo(id-data) = the PKCS#10
//
// The signature covers the content directly and carries no signed attributes,
// the shape Windows CertEnroll produces. The old certificate travels in the
// certificates set so the service can verify the signature against it; the
// request's szOID_RENEWAL_CERTIFICATE attribute names the certificate replaced.
func buildRenewalEnvelope(csrDER []byte, renewal Renewal) ([]byte, error) {
	// The service accepts the PKCS#7 v1.5 shape that CertEnroll itself produces
	// for a key-based renewal: a SignedData whose content is the PKCS#10 (not a
	// CMC wrapper), signed directly over the content with the key of the
	// certificate being renewed. That certificate travels in the certificates
	// set, and the signature is what marks the request as a renewal.
	return buildCMSSignedData(csrDER, oidCMSData, renewal)
}

// buildCMSSignedData wraps content in a SignedData signed by the renewal key.
func buildCMSSignedData(
	content []byte,
	contentType asn1.ObjectIdentifier,
	renewal Renewal,
) ([]byte, error) {
	// The signature covers the content directly: this shape carries no signed
	// attributes, which is what CertEnroll emits and what the service accepts.
	digest := sha256.Sum256(content)

	signature, err := renewal.PrivateKey.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("adcs: sign the renewal request: %w", err)
	}

	signatureAlgorithm, err := signatureAlgorithmFor(renewal.Certificate)
	if err != nil {
		return nil, err
	}

	serialNumber, err := asn1.Marshal(renewal.Certificate.SerialNumber)
	if err != nil {
		return nil, fmt.Errorf("adcs: encode the certificate serial number: %w", err)
	}

	// IssuerAndSerialNumber identifies the signer: the certificate being renewed.
	issuerAndSerialNumber := derSequence(renewal.Certificate.RawIssuer, serialNumber)

	encapsulatedContent := derSequence(
		derOID(contentType),
		derContext(0, derOctetString(content)),
	)

	signerInfo := derSequence(
		derInteger(1),             // version
		issuerAndSerialNumber,     // sid
		derAlgorithm(oidSHA256),   // digestAlgorithm
		signatureAlgorithm,        // signatureAlgorithm
		derOctetString(signature), // signature
	)

	signedData := derSequence(
		derInteger(1),                          // version: PKCS#7 v1.5, not CMS v3
		derSet(derAlgorithm(oidSHA256)),        // digestAlgorithms
		encapsulatedContent,                    // encapContentInfo
		derContext(0, renewal.Certificate.Raw), // certificates [0] IMPLICIT
		derSet(signerInfo),                     // signerInfos
	)

	return derSequence(derOID(oidCMSSignedData), derContext(0, signedData)), nil
}

// signatureAlgorithmFor returns the CMS signature algorithm that matches the
// certificate's key type.
func signatureAlgorithmFor(certificate *x509.Certificate) ([]byte, error) {
	switch certificate.PublicKeyAlgorithm {
	case x509.RSA:
		return derAlgorithm(oidRSAEncryption), nil
	case x509.ECDSA:
		return derAlgorithm(oidECDSASHA256), nil
	default:
		return nil, fmt.Errorf(
			"%w: a key-based renewal does not support a %s key",
			ErrInvalidConfig, certificate.PublicKeyAlgorithm,
		)
	}
}

// derSequence, derSet and the helpers below write the DER a CMS document needs.
//
// The values are built by hand rather than through encoding/asn1 because the
// structure mixes IMPLICIT tags, a CHOICE and SET OF members, which marshal
// awkwardly from Go structs; explicit lengths are easier to read and to check
// against the specification.
func derSequence(parts ...[]byte) []byte { return derTagged(0x30, derConcat(parts...)) }
func derSet(parts ...[]byte) []byte      { return derTagged(0x31, derConcat(parts...)) }
func derOctetString(value []byte) []byte { return derTagged(0x04, value) }
func derInteger(value int) []byte        { return derTagged(0x02, derIntBytes(value)) }

// derContext writes a context-specific constructed element with the given tag.
//
// The tag is a small constant from the specification, so the narrowing
// conversion is safe.
func derContext(tag int, content []byte) []byte {
	// #nosec G115 -- a context tag is a small constant.
	return derTagged(byte(0xa0|tag), content)
}

// derAlgorithm writes an AlgorithmIdentifier. Every algorithm this file uses
// takes the NULL parameters its specifications require.
func derAlgorithm(oid asn1.ObjectIdentifier) []byte {
	return derSequence(derOID(oid), derTagged(0x05, nil))
}

// derOID encodes an object identifier.
func derOID(oid asn1.ObjectIdentifier) []byte {
	encoded, err := asn1.Marshal(oid)
	if err != nil {
		// An ObjectIdentifier is a compile-time constant here, so a failure
		// would mean the constant itself is malformed.
		panic(fmt.Sprintf("adcs: encode object identifier %v: %v", oid, err))
	}

	return encoded
}

// derConcat joins encoded elements.
//
// The result is grown by appending rather than sized up front: the sum of the
// part lengths would be an allocation size derived from caller data, which the
// DER builders have no reason to compute and no bound to check.
func derConcat(parts ...[]byte) []byte {
	var out []byte
	for _, part := range parts {
		out = append(out, part...)
	}

	return out
}

// derTagged writes one tag-length-value element.
func derTagged(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, derLength(len(content))...)

	return append(out, content...)
}

// derLength encodes a definite DER length.
func derLength(length int) []byte {
	if length < 0x80 {
		// #nosec G115 -- the branch guarantees length fits in a byte.
		return []byte{byte(length)}
	}

	var encoded []byte
	for remaining := length; remaining > 0; remaining >>= 8 {
		encoded = append([]byte{byte(remaining)}, encoded...)
	}

	// #nosec G115 -- a DER length takes at most eight octets, so the count fits.
	return append([]byte{0x80 | byte(len(encoded))}, encoded...)
}

// derIntBytes encodes a non-negative integer as its minimal two's complement
// form, adding a leading zero when the highest bit would otherwise make it
// negative.
func derIntBytes(value int) []byte {
	if value == 0 {
		return []byte{0}
	}

	var out []byte
	for remaining := value; remaining > 0; remaining >>= 8 {
		out = append([]byte{byte(remaining)}, out...)
	}

	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}

	return out
}

// withoutAttribute returns the content of a PKCS#10 attributes element with
// every attribute of the given type removed.
func withoutAttribute(attributes []byte, oid asn1.ObjectIdentifier) []byte {
	kept := make([]byte, 0, len(attributes))

	for remaining := attributes; len(remaining) > 0; {
		attribute, rest := readDERValue(remaining)
		if len(attribute.raw) == 0 {
			// A malformed attribute ends the walk; the caller validated the
			// request with crypto/x509, so this cannot normally happen.
			break
		}

		var attributeType asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(attribute.content, &attributeType); err != nil ||
			!attributeType.Equal(oid) {
			kept = append(kept, attribute.raw...)
		}

		remaining = rest
	}

	return kept
}

// addRenewalAttribute rebuilds a PKCS#10 request with the renewal certificate
// attribute that marks it as a renewal, re-signed with the same key. An
// attribute the request already carries is replaced, so a CSR built by
// [Renewal.CSR] can pass through unchanged.
//
// The service identifies a renewal by the szOID_RENEWAL_CERTIFICATE attribute,
// and the attribute is covered by the request's signature, so the request has
// to be re-signed after it is added.
func addRenewalAttribute(csrDER []byte, renewal Renewal) ([]byte, error) {
	parsed, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}

	// A key-based renewal renews with the key of the certificate being replaced,
	// so the request must carry that same key. Re-signing it with any other key
	// would produce a request the service cannot tie to the old certificate.
	if !publicKeysEqual(parsed.PublicKey, renewal.Certificate.PublicKey) {
		return nil, fmt.Errorf(
			"%w: the renewal request does not use the key of the certificate being renewed",
			ErrInvalidConfig,
		)
	}

	// CertificationRequest ::= SEQUENCE { certificationRequestInfo, algorithm, signature }
	request, rest := readDERValue(csrDER)
	if request.tag != tagSequence || len(rest) != 0 {
		return nil, fmt.Errorf("%w: the request is not a single SEQUENCE", ErrInvalidCSR)
	}

	info, _ := readDERValue(request.content)
	if info.tag != tagSequence {
		return nil, fmt.Errorf("%w: the request has no request info", ErrInvalidCSR)
	}

	// Version, subject, public key and the existing attributes.
	version, remaining := readDERValue(info.content)
	subject, remaining := readDERValue(remaining)
	publicKey, remaining := readDERValue(remaining)

	existingAttributes := []byte{}
	if len(remaining) > 0 {
		attributes, _ := readDERValue(remaining)
		if attributes.tag != tagContext0 {
			return nil, fmt.Errorf("%w: the request attributes are not tagged [0]", ErrInvalidCSR)
		}

		existingAttributes = withoutAttribute(attributes.content, oidRenewalCertificateAttr)
	}

	renewalAttribute, err := derMarshal(oidRenewalCertificateAttr)
	if err != nil {
		return nil, err
	}

	// Attribute ::= SEQUENCE { type, values SET OF }
	attribute := derSequence(
		renewalAttribute,
		derSet(renewal.Certificate.Raw),
	)

	attributes := derContext(0, derConcat(existingAttributes, attribute))

	newInfo := derSequence(
		version.raw,
		subject.raw,
		publicKey.raw,
		attributes,
	)

	digest := sha256.Sum256(newInfo)

	signature, err := renewal.PrivateKey.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("adcs: sign the renewal request: %w", err)
	}

	algorithm, err := requestSignatureAlgorithm(parsed.PublicKey)
	if err != nil {
		return nil, err
	}

	return derSequence(newInfo, algorithm, derBitString(signature)), nil
}

// derTLV is one decoded tag-length-value element.
type derTLV struct {
	tag     byte
	content []byte
	raw     []byte
}

// The DER tags readDERValue understands.
const (
	tagSequence byte = 0x30
	tagContext0 byte = 0xa0
)

// readDERValue reads one DER element and returns it with the remaining bytes.
func readDERValue(data []byte) (derTLV, []byte) {
	if len(data) < 2 {
		return derTLV{}, nil
	}

	tag := data[0]
	lengthByte := data[1]
	offset := 2
	length := int(lengthByte)

	if lengthByte&0x80 != 0 {
		count := int(lengthByte & 0x7f)
		if len(data) < offset+count {
			return derTLV{}, nil
		}

		length = 0
		// #nosec G602 -- the check above bounds offset+count by len(data).
		for _, octet := range data[offset : offset+count] {
			length = length<<8 | int(octet)
		}

		offset += count
	}

	if len(data) < offset+length {
		return derTLV{}, nil
	}

	end := offset + length

	return derTLV{tag: tag, content: data[offset:end], raw: data[:end]}, data[end:]
}

// derMarshal encodes one value as DER.
func derMarshal(value any) ([]byte, error) {
	encoded, err := asn1.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("adcs: encode the renewal attribute: %w", err)
	}

	return encoded, nil
}

// derBitString writes a BIT STRING with no unused bits.
func derBitString(value []byte) []byte {
	return derTagged(0x03, append([]byte{0}, value...))
}

// requestSignatureAlgorithm returns the AlgorithmIdentifier a rebuilt request is
// signed with, chosen from the request's own key.
func requestSignatureAlgorithm(publicKey crypto.PublicKey) ([]byte, error) {
	switch publicKey.(type) {
	case *rsa.PublicKey:
		return derAlgorithm(oidSHA256WithRSA), nil
	case *ecdsa.PublicKey:
		return derAlgorithm(oidSHA256WithECDSA), nil
	default:
		return nil, fmt.Errorf(
			"%w: a key-based renewal does not support a %T key",
			ErrInvalidConfig, publicKey,
		)
	}
}

// publicKeysEqual reports whether two public keys are the same key.
func publicKeysEqual(first, second crypto.PublicKey) bool {
	equaler, ok := first.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}

	return equaler.Equal(second)
}
