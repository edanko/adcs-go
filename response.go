package adcs

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
)

// Response is the parsed answer of the enrollment server to a submitted
// certificate request or to a pending-request check.
type Response struct {
	// Status is the outcome reported by the server.
	Status Status
	// RequestID is the identifier the certificate authority assigned to the
	// request. It is the value to pass to [Client.GetCertificate] and
	// [Client.GetCertificateChain]. It is zero when the server did not report
	// one, which is the case for out-of-band issuance.
	RequestID int
	// Certificate is the issued certificate in PEM encoding. It is set only
	// when Status is [StatusIssued] and the server reported a request id.
	Certificate []byte
	// DispositionMessage is the explanation the server attached to a decision,
	// for example the reason for a denial. It is empty when the server reported
	// none.
	DispositionMessage string
	// Details holds the labelled diagnostic block the server renders for a
	// failure, one "Label: value" line per entry in document order. It is empty
	// for responses that carry no such block.
	Details string
	// URL is the endpoint the request was sent to.
	URL string
}

// pemHeader marks the start of a PEM armour line.
var pemHeader = []byte("-----BEGIN ")

// pemResponse returns body as PEM text whose blocks carry the given type.
//
// ADCS answers Enc=b64 with CR_OUT_BASE64HEADER, which is PEM that already
// carries a "-----BEGIN ...-----" line. Deployments behind a rewriting proxy
// sometimes return the base64 payload on its own instead, so a body without PEM
// armour is wrapped. A body that is neither PEM nor base64 is returned trimmed
// and unchanged: the caller decides what to do with data it cannot classify.
func pemResponse(body []byte, blockType string) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}

	if bytes.Contains(trimmed, pemHeader) {
		out := make([]byte, len(trimmed)+1)

		copy(out, trimmed)
		out[len(trimmed)] = '\n'

		return out
	}

	der, err := decodeBase64(trimmed)
	if err != nil {
		// Not base64 either: hand the bytes back untouched so that the caller
		// sees exactly what the server sent.
		return trimmed
	}

	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		return trimmed
	}

	return buf.Bytes()
}

// decodeBase64 decodes base64 text that may be wrapped across lines.
func decodeBase64(data []byte) ([]byte, error) {
	cleaned := bytes.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		default:
			return r
		}
	}, data)

	decoded, err := base64.StdEncoding.DecodeString(string(cleaned))
	if err != nil {
		return nil, err //nolint:wrapcheck // caller inspects the failure only to fall back.
	}

	return decoded, nil
}
