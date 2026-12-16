package adcs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"uuid"
)

// XML namespaces of the SOAP 1.2 envelope and of the WS-* stack the certificate
// enrolment protocols use.
const (
	nsSOAPEnvelope = "http://www.w3.org/2003/05/soap-envelope"
	nsAddressing   = "http://www.w3.org/2005/08/addressing"
	nsWSTrust      = "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
	nsWSSecurity   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	nsPolicy       = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"
	nsEnrollment   = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment"
	nsAdditional   = "http://schemas.xmlsoap.org/ws/2006/12/authorization"
	// nsWSSecurityUtility is the namespace of the wsu: attributes the
	// UsernameToken profile defines.
	nsWSSecurityUtility = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
)

// passwordTextType is the type attribute of a plaintext password in a
// WS-Security UsernameToken.
const passwordTextType = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText" // #nosec G101 -- a protocol URI, not a credential.

// SOAP actions of the operations this package performs.
const (
	// actionGetPolicies is the action of the MS-XCEP GetPolicies request.
	actionGetPolicies = nsPolicy + "/IPolicy/GetPolicies"
	// actionRequestToken is the action of every MS-WSTEP
	// RequestSecurityToken request, whatever its RequestType: issuing,
	// renewing and querying a request all share it.
	actionRequestToken = nsEnrollment + "/RST/wstep"
	// actionTokenFault is the action of the MS-WSTEP fault that carries a
	// certificate enrollment detail block.
	actionTokenFault = nsEnrollment + "/RequestSecurityTokenCertificateEnrollmentWSDetailFault"
)

// soapContentType is the media type of a SOAP 1.2 request.
const soapContentType = "application/soap+xml; charset=utf-8"

// soapMessage is the envelope-independent part of a parsed SOAP response: the
// action its header names, and the first element of its body with that element's
// own XML, start tag included.
//
// Keeping the element intact matters: a protocol parser decodes the document into
// the structure of the element, so handing it only the element's children would
// decode a fragment that has several roots and silently drop all but the first.
type soapMessage struct {
	// Action is the value of the WS-Addressing Action header, which names the
	// kind of answer the service produced.
	Action string
	// BodyName is the local name of the body's first element.
	BodyName string
	// BodyNamespace is the namespace of that element.
	BodyNamespace string
	// Body is that element as XML, with its start and end tags.
	Body []byte
}

// isFault reports whether the body is a SOAP fault.
func (m *soapMessage) isFault() bool {
	return m.BodyName == "Fault" && m.BodyNamespace == nsSOAPEnvelope
}

// soapEnvelope renders a SOAP 1.2 envelope carrying one action, one body and an
// optional security header (empty when the transport authenticates).
//
// The envelope is rendered without any indentation on purpose. The certificate
// enrollment service rejects requests whose AdditionalContext element contains
// whitespace text between its ContextItem children, and a pretty-printed
// envelope is the easiest way to produce exactly that; a compact envelope cannot
// regress into it. Verified against a live Windows Server 2025 CA: an
// AdditionalContext indented across lines is answered with HTTP 500 and "The
// attributes are invalid", while the same request on one line is issued.
func soapEnvelope(action, to, body, security string) string {
	var envelope strings.Builder

	envelope.Grow(len(body) + 512)

	envelope.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	envelope.WriteString(`<s:Envelope xmlns:s="` + nsSOAPEnvelope + `" xmlns:a="` + nsAddressing + `">`)
	envelope.WriteString(`<s:Header>`)
	envelope.WriteString(`<a:Action s:mustUnderstand="1">`)
	envelope.WriteString(escapeXML(action))
	envelope.WriteString(`</a:Action><a:MessageID>urn:uuid:`)
	envelope.WriteString(uuid.New().String())
	envelope.WriteString(`</a:MessageID><a:To s:mustUnderstand="1">`)
	envelope.WriteString(escapeXML(to))
	envelope.WriteString(`</a:To>`)
	envelope.WriteString(security)
	envelope.WriteString(`</s:Header><s:Body>`)
	envelope.WriteString(body)
	envelope.WriteString(`</s:Body></s:Envelope>`)

	return envelope.String()
}

// usernameTokenHeader renders the WS-Security header a username-mode
// certificate enrollment web service expects.
//
// The token carries the password as plaintext, which is what the service
// accepted on a live deployment: the protocol pairs it with transport security,
// so the connection is TLS and the message is not protected in any other way. A
// digested password is rejected by ADCS, so a caller must not assume the more
// careful form would work.
//
// The element namespaces and the attribute spellings are those the OASIS
// UsernameToken profile defines; only the parts the service requires are
// emitted (no timestamp, no nonce, no signature), because anything extra is
// either rejected or requires a security token the service did not ask for.
func usernameTokenHeader(username, password string) string {
	var header strings.Builder

	header.Grow(len(username) + len(password) + 256)

	header.WriteString(`<wsse:Security xmlns:wsse="`)
	header.WriteString(nsWSSecurity)
	header.WriteString(`" xmlns:wsu="`)
	header.WriteString(nsWSSecurityUtility)
	header.WriteString(`" s:mustUnderstand="1"><wsse:UsernameToken><wsse:Username>`)
	header.WriteString(escapeXML(username))
	header.WriteString(`</wsse:Username><wsse:Password Type="`)
	header.WriteString(passwordTextType)
	header.WriteString(`">`)
	header.WriteString(escapeXML(password))
	header.WriteString(`</wsse:Password></wsse:UsernameToken></wsse:Security>`)

	return header.String()
}

// escapeXML escapes s for use as XML text or as a quoted attribute value.
func escapeXML(s string) string {
	var escaped strings.Builder

	// xml.EscapeText cannot fail when writing to a strings.Builder.
	_ = xml.EscapeText(&escaped, []byte(s))

	return escaped.String()
}

// parseSOAPMessage splits a SOAP envelope into its action and its body element.
//
// A document that is not a SOAP envelope is reported as
// [ErrUnexpectedResponse]: everything this package sends expects one back, so
// anything else means the endpoint is not the service it was configured with.
func parseSOAPMessage(payload []byte) (*soapMessage, error) {
	decoder := xml.NewDecoder(bytes.NewReader(payload))

	var action string

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: the answer carries no SOAP body", ErrUnexpectedResponse)
		}

		if err != nil {
			return nil, fmt.Errorf("%w: parse SOAP envelope: %w", ErrUnexpectedResponse, err)
		}

		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}

		switch {
		case start.Name.Local == "Action" && start.Name.Space == nsAddressing && action == "":
			if err := decoder.DecodeElement(&action, &start); err != nil {
				return nil, fmt.Errorf("%w: parse the SOAP action: %w", ErrUnexpectedResponse, err)
			}

			action = strings.TrimSpace(action)
		case start.Name.Local == "Body" && start.Name.Space == nsSOAPEnvelope:
			return readSOAPBody(decoder, payload, action)
		}
	}
}

// readSOAPBody consumes the first element of a SOAP body and returns the whole
// element, aligned with the offset bookkeeping of the decoder.
func readSOAPBody(decoder *xml.Decoder, payload []byte, action string) (*soapMessage, error) {
	for {
		before := decoder.InputOffset()

		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: the SOAP body is empty", ErrUnexpectedResponse)
		}

		if err != nil {
			return nil, fmt.Errorf("%w: parse SOAP body: %w", ErrUnexpectedResponse, err)
		}

		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}

		var element struct {
			XML []byte `xml:",innerxml"`
		}

		if err := decoder.DecodeElement(&element, &start); err != nil {
			return nil, fmt.Errorf("%w: parse SOAP body element: %w", ErrUnexpectedResponse, err)
		}

		offset := min(before, int64(len(payload)))

		return &soapMessage{
			Action:        action,
			BodyName:      start.Name.Local,
			BodyNamespace: start.Name.Space,
			Body:          bytes.TrimLeft(payload[offset:decoder.InputOffset()], " \t\r\n"),
		}, nil
	}
}

// soapFaultError is the fault a SOAP service reports for a request it refuses.
//
// It is a decision of the server rather than a transient failure, so it is never
// retried: a refused certificate request stays refused.
type soapFaultError struct {
	// Action is the fault action named by the response header, which identifies
	// the family of the failure.
	Action string
	// Code is the SOAP fault code, for example "s:Receiver".
	Code string
	// Reason is the human-readable explanation the server attached.
	Reason string
	// Detail is the raw XML of the fault's detail element, when it carried one.
	Detail []byte
}

// Error describes the fault and its reason.
func (f *soapFaultError) Error() string {
	reason := strings.TrimSpace(f.Reason)
	if reason == "" {
		return "adcs: the service reported a SOAP fault"
	}

	return "adcs: the service reported a SOAP fault: " + reason
}

// Unwrap maps the fault onto [ErrUnexpectedResponse]: the client understood the
// answer, and the server reported that it could not do what was asked.
func (f *soapFaultError) Unwrap() error { return ErrUnexpectedResponse }

// parseSOAPFault decodes the body of a SOAP fault element.
func parseSOAPFault(message *soapMessage) (*soapFaultError, error) {
	var fault struct {
		Code struct {
			Value string `xml:"Value"`
		} `xml:"Code"`
		Reason struct {
			Text string `xml:"Text"`
		} `xml:"Reason"`
		Detail struct {
			XML []byte `xml:",innerxml"`
		} `xml:"Detail"`
	}

	if err := xml.Unmarshal(message.Body, &fault); err != nil {
		return nil, fmt.Errorf("%w: parse SOAP fault: %w", ErrUnexpectedResponse, err)
	}

	return &soapFaultError{
		Action: message.Action,
		Code:   strings.TrimSpace(fault.Code.Value),
		Reason: strings.TrimSpace(fault.Reason.Text),
		Detail: fault.Detail.XML,
	}, nil
}

// certificateTokenHeader renders the WS-Security header that carries the client
// certificate as an X.509 token.
//
// A key-based renewal authenticates with the certificate it renews, and the
// enrollment service reads that certificate from this header rather than from
// the TLS connection: it is how the service learns which existing certificate
// the request means to replace.
func certificateTokenHeader(certificateDER []byte) string {
	return `<wsse:Security xmlns:wsse="` + nsWSSecurity + `"><wsse:BinarySecurityToken ValueType="` +
		tokenTypeX509v3 + `" EncodingType="` + encodingBase64Binary + `">` +
		base64.StdEncoding.EncodeToString(certificateDER) +
		`</wsse:BinarySecurityToken></wsse:Security>`
}

// postSOAP sends one SOAP request and returns the parsed answer.
//
// The transport is retried according to the retry policy when retryable is set,
// exactly like the form-based requests. A fault is never retried; a non-2xx
// answer that is not a fault becomes an [HTTPError], which the retry policy
// already classifies.
func (c *core) postSOAP(
	ctx context.Context,
	operation string,
	endpoint string,
	action string,
	body string,
	retryable bool,
) (*soapMessage, error) {
	return c.postSOAPWithSecurity(ctx, operation, endpoint, action, body, "", retryable)
}

// postSOAPWithSecurity sends one SOAP request with an explicit security header.
//
// The header is rendered by the caller because it depends on the operation: a
// username token for the username/password mode, and an X.509 token for a
// key-based renewal. When the caller supplies none, the configured
// authentication mode decides.
func (c *core) postSOAPWithSecurity(
	ctx context.Context,
	operation string,
	endpoint string,
	action string,
	body string,
	extraSecurity string,
	retryable bool,
) (*soapMessage, error) {
	security := extraSecurity
	if security == "" && c.auth == AuthUsernamePassword {
		security = usernameTokenHeader(c.username, c.password)
	}

	payload := soapEnvelope(action, endpoint, body, security)

	build := func(ctx context.Context) (*http.Request, error) {
		request, err := c.newAuthRequest(ctx, http.MethodPost, endpoint, strings.NewReader(payload))
		if err != nil {
			return nil, err
		}

		request.Header.Set("Content-Type", soapContentType)

		return request, nil
	}

	var message *soapMessage

	err := c.attempts(ctx, operation, retryable, func(ctx context.Context) error {
		//nolint:bodyclose // exchange closes the body itself and returns it read.
		response, payload, err := c.exchange(ctx, build)
		if err != nil {
			return err
		}

		classified, err := classifySOAP(response.StatusCode, response.Status, payload)
		if err != nil {
			return err
		}

		message = classified

		return nil
	})
	if err != nil {
		return nil, err
	}

	return message, nil
}

// classifySOAP turns one SOAP answer into a parsed message or an error.
//
// The protocol services report a refused request as a SOAP fault carried by a
// non-2xx response, so the body decides before the status does: a fault is
// reported as a [*soapFaultError] whatever the status, and any other non-2xx answer
// is an [*HTTPError] so that the retry policy keeps working for a service that
// is merely unavailable.
func classifySOAP(statusCode int, status string, payload []byte) (*soapMessage, error) {
	message, err := parseSOAPMessage(payload)
	if err != nil {
		if statusCode >= http.StatusOK && statusCode < http.StatusMultipleChoices {
			return nil, err
		}

		return nil, newHTTPError(statusCode, status, payload)
	}

	if message.isFault() {
		return nil, mustFault(message)
	}

	if statusCode < http.StatusOK || statusCode >= http.StatusMultipleChoices {
		return nil, newHTTPError(statusCode, status, payload)
	}

	return message, nil
}

// mustFault parses a fault message, degrading to a generic fault when the detail
// structure is not the one the protocol documents.
func mustFault(message *soapMessage) *soapFaultError {
	fault, err := parseSOAPFault(message)
	if err != nil {
		return &soapFaultError{Action: message.Action, Reason: err.Error()}
	}

	return fault
}
