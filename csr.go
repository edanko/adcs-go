package adcs

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// PEM block types that carry a PKCS#10 certificate signing request. Windows
// tooling emits the "NEW CERTIFICATE REQUEST" spelling and OpenSSL the shorter
// one, so both are accepted.
const (
	pemTypeCertificateRequest    = "CERTIFICATE REQUEST"
	pemTypeNewCertificateRequest = "NEW CERTIFICATE REQUEST"
)

// derSequenceTag starts every DER-encoded ASN.1 SEQUENCE, which is the outer
// type of a PKCS#10 request.
const derSequenceTag = 0x30

// normalizeCSR validates a certificate signing request and returns it in the
// canonical PEM encoding the enrollment server expects in its form body.
//
// The request may be PEM (either block type) or raw DER, and a body that is only
// the base64 payload of a PEM file is accepted too. The parsed request must
// carry a self-signature that verifies, because the certificate authority is
// entitled to reject a request whose proof of possession does not hold, and
// reporting that here names the real culprit instead of blaming the server.
func normalizeCSR(raw []byte) ([]byte, error) {
	der, err := csrDER(raw)
	if err != nil {
		return nil, err
	}

	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}

	if err := request.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: self-signature does not verify: %w", ErrInvalidCSR, err)
	}

	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: pemTypeCertificateRequest, Bytes: der}); err != nil {
		return nil, fmt.Errorf("%w: re-encode request: %w", ErrInvalidCSR, err)
	}

	return buf.Bytes(), nil
}

// csrDER extracts the DER encoding of a certificate signing request from the
// accepted input forms.
func csrDER(raw []byte) ([]byte, error) {
	// Leading white space is safe to drop, trailing white space is not: a DER
	// body is binary and its last bytes are part of the signature, which can
	// legitimately look like a space or a newline. Trimming those would truncate
	// the request.
	leading := bytes.TrimLeft(raw, " \t\r\n")
	if len(leading) == 0 {
		return nil, fmt.Errorf("%w: request is empty", ErrInvalidCSR)
	}

	if leading[0] == derSequenceTag {
		return leading, nil
	}

	trimmed := bytes.TrimSpace(raw)

	if block, _ := pem.Decode(trimmed); block != nil {
		switch block.Type {
		case pemTypeCertificateRequest, pemTypeNewCertificateRequest:
			return block.Bytes, nil
		default:
			return nil, fmt.Errorf(
				"%w: PEM block is %q, want %q",
				ErrInvalidCSR, block.Type, pemTypeCertificateRequest,
			)
		}
	}

	// A body without PEM armour but with base64 content: accept it rather than
	// making the caller re-armour a request it already has.
	der, err := decodeBase64(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}

	return der, nil
}
