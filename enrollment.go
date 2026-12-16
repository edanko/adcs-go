package adcs

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Token, request and value types of the MS-WSTEP protocol. They are URIs, and
// the values are fixed by the specification rather than by the deployment.
const (
	// tokenTypeX509v3 asks for an X.509 version 3 certificate.
	tokenTypeX509v3 = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3" // #nosec G101 -- a protocol URI, not a credential.
	// The constant name contains "token" because that is what the protocol calls
	// it, which is also what makes gosec mistake it for a credential: the value
	// is a public specification URI.
	// requestTypeIssue asks the service to issue a certificate for a request.
	requestTypeIssue = nsWSTrust + "/Issue"
	// requestTypeQueryStatus asks the service for the state of a request, and
	// for its certificate when it has been issued.
	requestTypeQueryStatus = nsEnrollment + "/QueryTokenStatus"
	// valueTypePKCS10 marks the token that carries the PKCS#10 request.
	valueTypePKCS10 = nsEnrollment + "#PKCS10"
	// valueTypePKCS7 marks a token that carries a PKCS#7 (CMS) document.
	valueTypePKCS7 = nsWSSecurity + "#PKCS7"
	// encodingBase64Binary marks a token whose content is base64-encoded.
	encodingBase64Binary = nsWSSecurity + "#base64binary"
)

// EnrollmentClient is a client for the Certificate Enrollment (CES) web service,
// which issues certificates over SOAP (MS-WSTEP).
//
// Create one with [NewEnrollmentClient] and reuse it. It is safe for concurrent
// use by multiple goroutines, and it shares the connection, authentication and
// retry behaviour of [Client].
//
// The service endpoint is deployment-specific and is not derivable from the CA
// host: it is named by the certificate enrollment policy, so
// [PolicyClient.GetPolicies] is the supported way to discover it.
type EnrollmentClient struct {
	// endpoint is the absolute URL of the service.svc/CES endpoint.
	endpoint string
	// core carries the HTTP client, the retry policy and the credentials.
	core
}

// EnrollmentResponse is the result of a submission or of a request status
// query.
type EnrollmentResponse struct {
	// Status is the disposition the service reported.
	Status Status
	// RequestID is the identifier the certificate authority assigned to the
	// request. A pending request is resolved with [EnrollmentClient.CheckRequest]
	// and this identifier.
	RequestID int
	// Certificate is the issued certificate in PEM encoding. It is set only
	// when the service issued one, which is the case for [StatusIssued].
	Certificate []byte
	// Chain is the PKCS#7 (CMS) document the service returned, in PEM
	// encoding. For an issued request it carries the issued certificate and its
	// chain; for a request that is still pending the protocol puts a status
	// document there instead, so inspect Status before trusting it.
	Chain []byte
	// DispositionMessage is the disposition text the service attached, for
	// example "Issued" or "Taken Under Submission".
	DispositionMessage string
}

// NewEnrollmentClient returns a client for the CES endpoint named by cfg.BaseURL,
// for example
// "https://ca.example.com/ca-CA_CES_Kerberos/service.svc/CES".
//
// The endpoint is the service itself, not the virtual directory: CES deployments
// name their virtual directories after the authentication they use, so there is
// no fixed path to append.
//
// Credentials, TLS trust and retry behave exactly as they do for [New].
func NewEnrollmentClient(cfg Config) (*EnrollmentClient, error) {
	prepared, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	return &EnrollmentClient{endpoint: prepared.BaseURL, core: newCore(prepared)}, nil
}

// SubmitRequest submits a PKCS#10 certificate signing request for the named
// template and reports what the certificate authority decided.
//
// The request may be PEM (either "CERTIFICATE REQUEST" or "NEW CERTIFICATE
// REQUEST") or raw DER, and its self-signature is validated locally first, so an
// unusable request fails with [ErrInvalidCSR] before anything is sent — exactly
// as with [Client.SubmitRequest].
//
// The template is sent as the request's certificate template attribute. A
// request that already carries the template extension inside the PKCS#10 body is
// accepted too when the two name the same template, but naming it here is the
// supported form: the certificate authority rejects a request that carries no
// template at all, and rejects one that names two.
//
// It is never retried: submitting a request is not idempotent, and a second
// submission after an ambiguous failure would enroll twice.
//
// The result depends on the disposition:
//   - [StatusIssued]: the certificate is in EnrollmentResponse.Certificate.
//   - [StatusPending]: the authority queued the request for approval; the error
//     is nil and the request identifier is set.
//   - [StatusDenied], [StatusUnauthorized], [StatusError]: the error is a
//     [DispositionError] and the response is nil.
func (c *EnrollmentClient) SubmitRequest(
	ctx context.Context,
	csr []byte,
	template string,
) (*EnrollmentResponse, error) {
	der, err := normalizeCSRDER(csr)
	if err != nil {
		return nil, err
	}

	message, err := c.postSOAP(
		ctx,
		"submit certificate request",
		c.endpoint,
		actionRequestToken,
		issueRequestBody(der, template),
		false,
	)
	if err != nil {
		return nil, enrollmentError(err)
	}

	return responseFromMessage(message, 0)
}

// CheckRequest asks the certificate authority for the current state of a request
// it accepted.
//
// The call is a read and is retried according to [Config.Retry]; the authority
// answers with the certificate once it has issued it. The disposition rules are
// the same as for [EnrollmentClient.SubmitRequest], except that a still-pending
// request keeps the identifier the caller supplied.
func (c *EnrollmentClient) CheckRequest(
	ctx context.Context,
	requestID int,
) (*EnrollmentResponse, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("adcs: request id %d is not positive", requestID)
	}

	message, err := c.postSOAP(
		ctx,
		"check certificate request",
		c.endpoint,
		actionRequestToken,
		queryStatusRequestBody(requestID),
		true,
	)
	if err != nil {
		return nil, enrollmentError(err)
	}

	return responseFromMessage(message, requestID)
}

// issueRequestBody renders the RequestSecurityToken element that asks for a
// certificate.
//
// It is rendered on one line on purpose: the certificate enrollment service
// answers an AdditionalContext that contains whitespace text between its
// ContextItem children with HTTP 500 and "The attributes are invalid", which is
// why the envelope is built without indentation too.
func issueRequestBody(csrDER []byte, template string) string {
	return issueRequestBodyWith(csrDER, template, valueTypePKCS10)
}

// issueRequestBodyWith renders the RequestSecurityToken that carries a request.
//
// The value type is a parameter because a key-based renewal cannot send a
// PKCS#10: the service refuses one with "BinarySecurityToken.ValueType ...
// #PKCS10. It must be ... #PKCS7", so a renewal sends a CMS document instead.
func issueRequestBodyWith(requestDER []byte, template, valueType string) string {
	var body strings.Builder

	body.WriteString(`<wst:RequestSecurityToken xmlns:wst="`)
	body.WriteString(nsWSTrust)
	body.WriteString(`" xmlns:wsse="`)
	body.WriteString(nsWSSecurity)
	body.WriteString(`" xmlns:ac="`)
	body.WriteString(nsAdditional)
	body.WriteString(`"><wst:TokenType>`)
	body.WriteString(tokenTypeX509v3)
	body.WriteString(`</wst:TokenType><wst:RequestType>`)
	body.WriteString(requestTypeIssue)
	body.WriteString(`</wst:RequestType><wsse:BinarySecurityToken ValueType="`)
	body.WriteString(valueType)
	body.WriteString(`" EncodingType="`)
	body.WriteString(encodingBase64Binary)
	body.WriteString(`">`)
	body.WriteString(base64.StdEncoding.EncodeToString(requestDER))
	body.WriteString(`</wsse:BinarySecurityToken>`)

	if template != "" {
		body.WriteString(`<ac:AdditionalContext><ac:ContextItem Name="CertificateTemplate"><ac:Value>`)
		body.WriteString(escapeXML(template))
		body.WriteString(`</ac:Value></ac:ContextItem></ac:AdditionalContext>`)
	}

	body.WriteString(`</wst:RequestSecurityToken>`)

	return body.String()
}

// queryStatusRequestBody renders the RequestSecurityToken element that asks for
// the state of a request.
//
// The request identifier is a wstep:RequestID element in the enrollment
// namespace, not the ws-trust one, and the service answers a ws-trust RequestID
// with a fault for an empty property value. Verified against a live CA.
func queryStatusRequestBody(requestID int) string {
	identifier := strconv.Itoa(requestID)

	var body strings.Builder

	body.WriteString(`<wst:RequestSecurityToken xmlns:wst="`)
	body.WriteString(nsWSTrust)
	body.WriteString(`" xmlns:wstep="`)
	body.WriteString(nsEnrollment)
	body.WriteString(`"><wst:TokenType>`)
	body.WriteString(tokenTypeX509v3)
	body.WriteString(`</wst:TokenType><wst:RequestType>`)
	body.WriteString(requestTypeQueryStatus)
	body.WriteString(`</wst:RequestType><wstep:RequestID>`)
	body.WriteString(identifier)
	body.WriteString(`</wstep:RequestID></wst:RequestSecurityToken>`)

	return body.String()
}

// responseFromMessage turns a RequestSecurityTokenResponseCollection into an
// [EnrollmentResponse], or reports the fault the service answered with.
//
// The requestID argument is the identifier the caller asked about, and is used
// when the answer omits it.
func responseFromMessage(message *soapMessage, requestID int) (*EnrollmentResponse, error) {
	if message.BodyName != "RequestSecurityTokenResponseCollection" ||
		message.BodyNamespace != nsWSTrust {
		return nil, fmt.Errorf(
			"%w: the enrollment service answered with %s in %q, want "+
				"RequestSecurityTokenResponseCollection in %q",
			ErrUnexpectedResponse, message.BodyName, message.BodyNamespace, nsWSTrust,
		)
	}

	response, err := parseTokenResponse(message.Body, requestID)
	if err != nil {
		return nil, err
	}

	return response, nil
}

// tokenResponseXML is the part of a RequestSecurityTokenResponse the package
// consumes.
type tokenResponseXML struct {
	TokenType      string `xml:"TokenType"`
	Disposition    string `xml:"DispositionMessage"`
	RequestID      string `xml:"RequestID"`
	ChainDocument  string `xml:"BinarySecurityToken"`
	RequestedToken struct {
		Certificate string `xml:"BinarySecurityToken"`
	} `xml:"RequestedSecurityToken"`
}

// tokenResponseCollectionXML is the collection element of an answer.
type tokenResponseCollectionXML struct {
	Responses []tokenResponseXML `xml:"RequestSecurityTokenResponse"`
}

// parseTokenResponse parses the collection of one enrollment response.
func parseTokenResponse(body []byte, requestID int) (*EnrollmentResponse, error) {
	var collection tokenResponseCollectionXML

	if err := xml.Unmarshal(body, &collection); err != nil {
		return nil, fmt.Errorf("%w: parse token response: %w", ErrUnexpectedResponse, err)
	}

	if len(collection.Responses) == 0 {
		return nil, fmt.Errorf("%w: the answer carries no RequestSecurityTokenResponse", ErrUnexpectedResponse)
	}

	// A collection describes one request; a service that answers several is
	// outside what this package models, and the first is the one that was asked
	// about.
	response := collection.Responses[0]

	parsed := &EnrollmentResponse{
		Status:             classifyDisposition(response.Disposition),
		DispositionMessage: strings.TrimSpace(response.Disposition),
		RequestID:          requestID,
	}

	if identifier := strings.TrimSpace(response.RequestID); identifier != "" {
		if value, err := strconv.Atoi(identifier); err == nil && value > 0 {
			parsed.RequestID = value
		}
	}

	if encoded := strings.TrimSpace(response.ChainDocument); encoded != "" {
		document, err := decodeBase64([]byte(encoded))
		if err != nil {
			return nil, fmt.Errorf("%w: decode the response PKCS#7 document: %w", ErrUnexpectedResponse, err)
		}

		parsed.Chain = pemDocument(document, pemTypePKCS7)
	}

	if encoded := strings.TrimSpace(response.RequestedToken.Certificate); encoded != "" {
		der, err := decodeBase64([]byte(encoded))
		if err != nil {
			return nil, fmt.Errorf("%w: decode the issued certificate: %w", ErrUnexpectedResponse, err)
		}

		certificate, err := parseIssuedCertificate(der)
		if err != nil {
			return nil, err
		}

		parsed.Certificate = pemDocument(certificate, pemTypeCertificate)
	}

	if parsed.Status == StatusIssued && len(parsed.Certificate) == 0 {
		return nil, fmt.Errorf(
			"%w: the service reported %q without returning a certificate",
			ErrUnexpectedResponse, parsed.DispositionMessage,
		)
	}

	return parsed, nil
}

// classifyDisposition maps the free-form disposition text of an answer onto a
// [Status].
//
// The protocol does not enumerate the text — it is "the literal string
// disposition message returned from the server" — so classification is by the
// leading word, which is what every Windows implementation produces. The prefix
// check matters: "Taken Under Submission" is pending although it names no
// status-looking word.
func classifyDisposition(disposition string) Status {
	normalized := strings.ToLower(strings.TrimSpace(disposition))

	switch {
	case strings.HasPrefix(normalized, "issued out of band"):
		return StatusOutOfBand
	case strings.HasPrefix(normalized, "issued"):
		return StatusIssued
	case strings.HasPrefix(normalized, "taken under submission"),
		strings.HasPrefix(normalized, "pending"),
		strings.HasPrefix(normalized, "submitted"),
		strings.HasPrefix(normalized, "under submission"):
		return StatusPending
	case strings.HasPrefix(normalized, "denied"):
		return StatusDenied
	case strings.HasPrefix(normalized, "error"), strings.HasPrefix(normalized, "failed"):
		return StatusError
	default:
		return StatusUnknown
	}
}

// classification of a fault, which has no disposition text of its own.
const (
	// faultDomain is the key the certificate authority uses to name a denial in
	// a fault reason. A policy module denies a request with a reason of the form
	// "Denied by Policy Module  0x80094800, <explanation>".
	faultDomain = "denied"
)

// enrollmentError turns a fault into the typed denial the rest of the package
// reports for a refused request, and leaves every other error alone.
//
// A caller therefore branches on a [DispositionError] identically whether the
// refusal came from the HTML pages or from the SOAP service, and
// [errors.Is] keeps working for the sentinels both wrap.
func enrollmentError(err error) error {
	fault, ok := errors.AsType[*soapFaultError](err)
	if !ok {
		return err
	}

	return faultDisposition(fault)
}

// faultDisposition maps a SOAP fault onto a [DispositionError].
//
// The protocol has no code to branch on: the certificate authority reports a
// denial and a processing failure through the same fault, and their reasons
// begin with "Denied by Policy Module" for the former. The mapping follows that
// text, which is the only stable signal in the answer.
func faultDisposition(fault *soapFaultError) *DispositionError {
	disposition := &DispositionError{
		Status:  StatusError,
		Message: strings.TrimSpace(fault.Reason),
	}

	if strings.HasPrefix(strings.ToLower(disposition.Message), faultDomain) {
		disposition.Status = StatusDenied
	}

	var detail enrollmentDetailXML

	if len(fault.Detail) > 0 {
		if err := xml.Unmarshal(fault.Detail, &detail); err == nil && detail.RequestID > 0 {
			disposition.RequestID = detail.RequestID
		}
	}

	return disposition
}

// enrollmentDetailXML is the CertificateEnrollmentWSDetail block a fault carries.
type enrollmentDetailXML struct {
	ErrorCode      int    `xml:"ErrorCode"`
	InvalidRequest bool   `xml:"InvalidRequest"`
	RequestID      int    `xml:"RequestID"`
	BinaryResponse string `xml:"BinaryResponse"`
}

// normalizeCSRDER validates a certificate signing request and returns its DER
// encoding.
//
// It is [normalizeCSR] without the re-encoding step: the SOAP protocols carry
// the request as base64 DER, so a client that submits the same request to both
// kinds of endpoint can validate it once per encoding.
func normalizeCSRDER(raw []byte) ([]byte, error) {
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

	return der, nil
}

// parseIssuedCertificate parses the DER the service returned as the issued
// certificate.
//
// The protocol describes the token as carrying the DER-encoded certificate. A
// service that concatenates the leaf and its issuers in the one token is doing
// no observable harm, so the concatenated form is accepted too and the first
// certificate is the issued one.
func parseIssuedCertificate(der []byte) ([]byte, error) {
	certificate, err := x509.ParseCertificate(der)
	if err == nil {
		return certificate.Raw, nil
	}

	// A token that carries several certificates is a concatenation of them.
	certificates, sequenceErr := x509.ParseCertificates(der)
	if sequenceErr != nil || len(certificates) == 0 {
		return nil, fmt.Errorf("%w: parse the issued certificate: %w", ErrUnexpectedResponse, err)
	}

	return certificates[0].Raw, nil
}

// pemDocument wraps a DER document in PEM armour with the given block type.
func pemDocument(der []byte, blockType string) []byte {
	if len(der) == 0 {
		return nil
	}

	block := &pem.Block{Type: blockType, Bytes: der}

	return pem.EncodeToMemory(block)
}
