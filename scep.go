package adcs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

// SCEP protocol constants of the mscep ISAPI endpoint.
const (
	// paramOperation names the SCEP operation in the query string.
	paramOperation = "operation"
	// paramMessage carries the CA identifier, which is the fixed "ca" for a
	// SCEP endpoint.
	paramMessage = "message"
	// messageCA is the only CA identifier a SCEP endpoint accepts: the message
	// parameter is always "ca", never a CA name.
	messageCA = "ca"
	// operationGetCACaps asks the CA which capabilities it supports.
	operationGetCACaps = "GetCACaps"
	// operationGetCACert asks the CA for its certificate, or for the
	// PKCS#7 chain carrying it.
	operationGetCACert = "GetCACert"
	// operationPKIOperation carries a SCEP PKI message in the request body.
	operationPKIOperation = "PKIOperation"
	// scepPKIMessageContentType is the media type of a PKIOperation body.
	scepPKIMessageContentType = "application/x-pki-message"
	// scepDefaultPath is appended to a BaseURL that names a server rather than
	// the mscep endpoint itself.
	scepDefaultPath = "/certsrv/mscep/mscep.dll"
	// scepScriptPath is appended when the caller names the mscep virtual
	// directory without its script.
	scepScriptPath = "/mscep.dll"
	// scepDirectoryPath is appended when the caller names the certsrv directory,
	// which is the parent of the mscep virtual directory on an NDES install.
	scepDirectoryPath = "/mscep/mscep.dll"
	// scepNonceBytes is the size of a SCEP sender nonce: RFC 8894 makes it a
	// random 16-byte value.
	scepNonceBytes = 16
	// scepTransactionIDBytes is the size of the random transaction identifier
	// before encoding. SCEP requires a unique PrintableString per operation.
	scepTransactionIDBytes = 16
)

// Object identifiers of the SCEP signed attributes (RFC 8894 section 3.2.1).
//
// github.com/smallstep/scep exposes the message and status types but not the
// attribute identifiers, so the client defines the ones it reads and writes.
// They all live under the id-VeriSign pki arc; the last component names the
// attribute.
var (
	oidSCEPTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
	oidSCEPMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	// oidSCEPFailInfoText is id-scep-failInfoText: a free-form UTF-8
	// explanation a CA may attach to a failure.
	oidSCEPFailInfoText = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 24, 1}
	// oidChallengePassword is the PKCS#9 challengePassword attribute the
	// enrollment authorisation shared secret travels in.
	oidChallengePassword = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}
)

// SCEPClient is a client for a Microsoft SCEP / NDES endpoint, which issues
// certificates over the Simple Certificate Enrolment Protocol (MS-SCEP).
//
// Create one with [NewSCEPClient] and reuse it. It is safe for concurrent use
// by multiple goroutines, and it shares the connection, authentication and retry
// behaviour of [Client]: SCEP endpoints are served by IIS and often authenticate
// the registration authority with NTLM, which is why [Config.Auth] applies.
type SCEPClient struct {
	// endpoint is the absolute URL of the mscep.dll ISAPI endpoint.
	endpoint string
	// core carries the HTTP client, the retry policy and the credentials.
	core
}

// SCEPOptions is the requestor-side material a SCEP enrollment needs.
//
// SCEP signs each pkiMessage with a certificate the client already holds. A
// client that has none yet uses a locally generated self-signed certificate,
// which is what [SCEPClient.Enroll] expects: it is not transmitted as a
// credential, it is the certificate the CA encrypts the issued certificate to.
type SCEPOptions struct {
	// Challenge is the shared secret the registration authority (NDES) issued
	// for this enrollment. It is placed in the challengePassword attribute of
	// the certificate signing request, which the request's self-signature covers:
	// the request is rebuilt and re-signed to carry it, so the request has to be
	// made with the same key as SelfSigned. An empty value omits the attribute,
	// which only a CA that authorises enrollment another way accepts.
	Challenge string
	// SelfSigned is the requestor certificate that signs the SCEP messages, and
	// its private key. The certificate is not required to be issued by the CA
	// it talks to; self-signed is the normal case. It must carry an RSA key,
	// because the CA encrypts the issued certificate to it and SCEP decryption
	// is RSA only.
	SelfSigned *tls.Certificate
}

// SCEPPollOptions identifies a pending SCEP request to poll for.
//
// A CA may hold an enrollment for approval instead of issuing or refusing it,
// and answers the PKCSReq with a CertRep whose status is pending. Resolving it
// later means asking again for the certificate that request was for, which is
// what [SCEPClient.Poll] does: the same transaction id, the names of the CA and
// of the requested certificate in place of the signing request, and a fresh
// nonce.
type SCEPPollOptions struct {
	// RequestID is the transaction identifier the pending response reported, as
	// [SCEPResponse.RequestID]. It is what ties the poll to the waiting request.
	RequestID string
	// Subject names the certificate that was requested. SCEP repeats it because
	// the poll carries no signing request to read it from.
	Subject pkix.Name
	// SelfSigned is the requestor certificate and key that signed the original
	// request, which must be the same material: the CA encrypts the answer to
	// it and authenticates the poll against it.
	SelfSigned *tls.Certificate
}

// SCEPResponse is the answer of a CA to a SCEP PKCSReq: the issued certificate,
// the queue state of a request awaiting approval, or the CA's explanation of a
// refusal.
//
// Unlike the web-enrollment and enrollment-service clients, a SCEP refusal is
// reported here rather than as an error: the CA's CertRep is the answer to the
// request, and its pkiStatus is part of the protocol data. An error is returned
// only when no CertRep could be obtained or understood.
type SCEPResponse struct {
	// Status is the outcome the CertRep reports: [StatusIssued] for a
	// certificate, [StatusPending] for a request the CA queued for approval,
	// and [StatusError] for a refusal.
	Status Status
	// Certificate is the issued certificate in PEM encoding. It is set only
	// when Status is [StatusIssued].
	Certificate []byte
	// Chain is a PEM-encoded PKCS#7 degenerate SignedData holding the
	// certificates the CA sent alongside the issued one. It is nil when the
	// CertRep carried only the leaf.
	Chain []byte
	// RequestID is the SCEP transaction identifier the request used, which a
	// later CertPoll for a pending request must carry.
	RequestID string
	// FailReason names the failInfo the CA reported for a refusal, with its
	// failInfoText explanation when it attached one. It is set only when
	// Status is [StatusError].
	FailReason string
}

// NewSCEPClient returns a client for the SCEP endpoint named by cfg.BaseURL.
//
// BaseURL may be either the mscep endpoint itself, for example
// "https://ca.example.com/certsrv/mscep/mscep.dll", or the server root, in
// which case the standard "/certsrv/mscep/mscep.dll" path is appended. The
// mscep virtual directory without its script (".../certsrv/mscep") and the
// certsrv directory (".../certsrv") are accepted too, because both are what a
// caller who read only the server's documentation commonly passes.
//
// Credentials, TLS trust and retry behave exactly as they do for [New]. A SCEP
// endpoint commonly authorises the registration authority with NTLM, so
// [Config.Auth] matters here even though SCEP itself carries no transport
// authentication. The configuration is validated here, but no network I/O
// happens until the first operation.
func NewSCEPClient(cfg Config) (*SCEPClient, error) {
	prepared, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	// AuthUsernamePassword authorises a SOAP message, and SCEP has no message
	// envelope to put it in: silently sending an anonymous request would make a
	// misconfigured deployment look like a rejected credential.
	if prepared.Auth == AuthUsernamePassword {
		return nil, fmt.Errorf(
			"%w: SCEP authenticates the transport, so AuthUsernamePassword is not valid for NewSCEPClient",
			ErrInvalidConfig,
		)
	}

	return &SCEPClient{endpoint: scepEndpoint(prepared.BaseURL), core: newCore(prepared)}, nil
}

// GetCACaps returns the capabilities the CA advertises, in the order it returned
// them.
//
// The call is a read, so it is retried on transient failures according to
// [Config.Retry]. The list drives the digest algorithm [SCEPClient.Enroll]
// signs with; an empty list means a SCEP implementation that predates
// GetCACaps, and the legacy defaults then apply.
func (c *SCEPClient) GetCACaps(ctx context.Context) ([]string, error) {
	body, err := c.retrieve(ctx, "get SCEP CA capabilities",
		func(ctx context.Context) (*http.Request, error) {
			return c.newAuthRequest(ctx, http.MethodGet, scepGetURL(c.endpoint, operationGetCACaps), nil)
		}, true)
	if err != nil {
		return nil, err
	}

	return parseSCEPCACaps(body), nil
}

// GetCACert returns the CA certificates a SCEP client encrypts its requests to.
//
// The protocol has two reply shapes and this method accepts both: a single
// DER-encoded certificate, and a PKCS#7 degenerate SignedData carrying the CA
// certificate and the registration authority certificates. NDES answers with
// the chain shape, whose certificates include the CA and the RA signing and
// encryption certificates.
//
// The certificates are returned in the order the CA sent them. Nothing here
// authenticates them: the chain arrives over an unauthenticated GET, so a
// caller that needs assurance must compare a certificate fingerprint with one
// obtained out of band.
func (c *SCEPClient) GetCACert(ctx context.Context) ([]*x509.Certificate, error) {
	body, err := c.retrieve(ctx, "get SCEP CA certificate",
		func(ctx context.Context) (*http.Request, error) {
			return c.newAuthRequest(ctx, http.MethodGet, scepGetURL(c.endpoint, operationGetCACert), nil)
		}, true)
	if err != nil {
		return nil, err
	}

	certificates, err := parseSCEPCACert(body)
	if err != nil {
		return nil, err
	}

	return certificates, nil
}

// Enroll submits a PKCS#10 request as a SCEP PKCSReq and reports what the CA
// decided.
//
// The request may be PEM or DER, as [Client.SubmitRequest] accepts it, and its
// self-signature is checked before anything is sent. The challenge password in
// opts is added to the request, which means rebuilding and re-signing it with
// the key of opts.SelfSigned; that is why the two must use the same key when a
// challenge is supplied.
//
// The call performs the two unauthenticated reads the protocol needs first: the
// capability list, which chooses the message digest, and the CA certificates,
// which are the recipients of the encrypted request. If the CA does not
// implement GetCACaps, the legacy SHA-1 digest is used and the enrollment
// continues, because an implementation that predates the capability query is
// still a valid SCEP CA.
//
// Enrolling is not idempotent and is never retried: a retried PKCSReq could
// issue a second certificate. A CertRep the CA produced is returned as a
// [*SCEPResponse] with no error, whatever its status; an error means no usable
// CertRep was obtained.
func (c *SCEPClient) Enroll(
	ctx context.Context,
	csr []byte,
	opts SCEPOptions,
) (*SCEPResponse, error) {
	requestDER, err := normalizeCSRDER(csr)
	if err != nil {
		return nil, err
	}

	certificate, signer, err := opts.identity()
	if err != nil {
		return nil, err
	}

	requestDER, err = addChallengePassword(requestDER, opts.Challenge, certificate, signer)
	if err != nil {
		return nil, err
	}

	request, err := x509.ParseCertificateRequest(requestDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}

	caCerts, digest, err := c.enrollmentParameters(ctx)
	if err != nil {
		return nil, err
	}

	recipients, err := selectEncryptionCertificates(caCerts)
	if err != nil {
		return nil, err
	}

	payload, transactionID, nonce, err := buildSCEPRequest(requestDER, certificate, signer, recipients, digest)
	if err != nil {
		return nil, err
	}

	message, err := c.postPKIOperation(ctx, payload)
	if err != nil {
		return nil, err
	}

	return parseSCEPCertRep(message, transactionID, nonce, request.PublicKey, certificate, signer, caCerts)
}

// Poll asks a CA for the certificate of a request it answered as pending.
//
// A pending response means the CA queued the enrollment for an approval it does
// not perform itself. Polling repeats the question for the same transaction
// until the CA issues or refuses it; nothing here decides how often to ask, so a
// caller that wants to wait drives the loop and reads [Status] on each answer.
//
// The answer is interpreted exactly as an enrollment's is: the same CertRep
// checks apply, and a still-pending answer is reported as [StatusPending] with
// no error.
func (c *SCEPClient) Poll(ctx context.Context, opts SCEPPollOptions) (*SCEPResponse, error) {
	if opts.RequestID == "" {
		return nil, fmt.Errorf(
			"%w: SCEPPollOptions.RequestID is required: it is the transaction id the pending response reported",
			ErrInvalidConfig,
		)
	}

	if opts.Subject.String() == "" {
		return nil, fmt.Errorf(
			"%w: SCEPPollOptions.Subject is required: it names the certificate the original request was for",
			ErrInvalidConfig,
		)
	}

	certificate, signer, err := SCEPOptions{SelfSigned: opts.SelfSigned}.identity()
	if err != nil {
		return nil, err
	}

	caCerts, digest, err := c.enrollmentParameters(ctx)
	if err != nil {
		return nil, err
	}

	recipients, err := selectEncryptionCertificates(caCerts)
	if err != nil {
		return nil, err
	}

	issuer, err := caIssuerName(caCerts)
	if err != nil {
		return nil, err
	}

	payload, nonce, err := buildSCEPPollRequest(
		scep.TransactionID(opts.RequestID),
		issuer,
		opts.Subject,
		certificate,
		signer,
		recipients,
		digest,
	)
	if err != nil {
		return nil, err
	}

	message, err := c.postPKIOperation(ctx, payload)
	if err != nil {
		return nil, err
	}

	return parseSCEPCertRep(
		message,
		scep.TransactionID(opts.RequestID),
		nonce,
		certificate.PublicKey,
		certificate,
		signer,
		caCerts,
	)
}

// enrollmentParameters fetches what an enrollment needs from the CA: its
// certificates and the digest algorithm its capabilities allow.
//
// GetCACaps is optional in practice: a CA that does not implement it answers
// 404, and the RFC's mandatory SHA-1 fallback keeps such a CA usable.
func (c *SCEPClient) enrollmentParameters(ctx context.Context) ([]*x509.Certificate, asn1.ObjectIdentifier, error) {
	caps, err := c.GetCACaps(ctx)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, nil, err
	}

	caCerts, err := c.GetCACert(ctx)
	if err != nil {
		return nil, nil, err
	}

	return caCerts, scepDigestAlgorithm(caps), nil
}

// identity validates the requestor material and returns the certificate that
// signs the messages, with its private key.
//
// An RSA key is required rather than merely common: the CA encrypts the issued
// certificate to this certificate's public key, and both this package's CMS
// decryption and SCEP as deployed accept only RSA for that step. Rejecting the
// key here names the real problem; letting the CA answer first would report a
// ciphertext the caller cannot open.
func (o SCEPOptions) identity() (*x509.Certificate, crypto.Signer, error) {
	if o.SelfSigned == nil || len(o.SelfSigned.Certificate) == 0 {
		return nil, nil, fmt.Errorf(
			"%w: SCEPOptions.SelfSigned is required: SCEP signs the request with the requestor's own certificate",
			ErrInvalidConfig,
		)
	}

	certificate := o.SelfSigned.Leaf
	if certificate == nil {
		parsed, err := x509.ParseCertificate(o.SelfSigned.Certificate[0])
		if err != nil {
			return nil, nil, fmt.Errorf("%w: parse SCEPOptions.SelfSigned: %w", ErrInvalidConfig, err)
		}

		certificate = parsed
	}

	if _, ok := certificate.PublicKey.(*rsa.PublicKey); !ok {
		return nil, nil, fmt.Errorf(
			"%w: SCEPOptions.SelfSigned must carry an RSA key: the CA encrypts the issued certificate to it and SCEP decryption is RSA only",
			ErrInvalidConfig,
		)
	}

	signer, ok := o.SelfSigned.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf(
			"%w: SCEPOptions.SelfSigned.PrivateKey must implement crypto.Signer",
			ErrInvalidConfig,
		)
	}

	if !publicKeysEqual(signer.Public(), certificate.PublicKey) {
		return nil, nil, fmt.Errorf(
			"%w: SCEPOptions.SelfSigned.PrivateKey does not belong to its certificate",
			ErrInvalidConfig,
		)
	}

	return certificate, signer, nil
}

// scepEndpoint derives the mscep endpoint URL from a normalized BaseURL.
//
// A BaseURL that already names the script is used as it is. Otherwise the
// caller named a server or one of its virtual directories, and the standard
// path below that level is appended: the MS NDES install puts the mscep
// directory below certsrv, so the four accepted shapes in [NewSCEPClient] are
// the ones that cover a real deployment.
func scepEndpoint(baseURL string) string {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		// normalizeConfig already parsed the URL, so an unparsable one cannot
		// reach here; returning the input keeps the failure visible.
		return baseURL
	}

	path := strings.TrimSuffix(parsed.Path, "/")

	switch lower := strings.ToLower(path); {
	case strings.HasSuffix(lower, "/mscep.dll"):
	case strings.HasSuffix(lower, "/mscep"):
		path += scepScriptPath
	case strings.HasSuffix(lower, "/certsrv"):
		path += scepDirectoryPath
	default:
		path += scepDefaultPath
	}

	parsed.Path = path

	return parsed.String()
}

// scepGetURL builds the URL of a GetCACaps or GetCACert operation.
//
// Both are authenticated by nothing at the protocol level, so the transport
// carries whatever [Config.Auth] configures.
func scepGetURL(endpoint, operation string) string {
	query := url.Values{paramOperation: {operation}, paramMessage: {messageCA}}

	return endpoint + "?" + query.Encode()
}

// scepPKIOperationURL builds the URL of a PKIOperation: the message itself is
// the request body, so only the operation travels in the query string.
func scepPKIOperationURL(endpoint string) string {
	return endpoint + "?" + url.Values{paramOperation: {operationPKIOperation}}.Encode()
}

// parseSCEPCACaps splits a GetCACaps reply into capabilities.
//
// The reply is plain text with one capability per line; a CA that omits the
// final newline is common, and so is CRLF, which is why the lines are trimmed
// rather than split on a fixed terminator.
func parseSCEPCACaps(body []byte) []string {
	capabilities := make([]string, 0, 8)

	for line := range strings.SplitSeq(string(body), "\n") {
		if capability := strings.TrimSpace(line); capability != "" {
			capabilities = append(capabilities, capability)
		}
	}

	return capabilities
}

// parseSCEPCACert decodes the two reply shapes of GetCACert.
//
// The single-certificate shape is tried first because it is the older one and
// a plain certificate is also what a proxy that rewrites the media type tends to
// emit; the PKCS#7 shape then supplies the chain NDES answers with. A body is
// not trimmed: its first byte is the DER tag, and every later byte is covered by
// the CA signature.
func parseSCEPCACert(body []byte) ([]*x509.Certificate, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: the SCEP GetCACert reply is empty", ErrUnexpectedResponse)
	}

	if certificate, err := x509.ParseCertificate(body); err == nil {
		return []*x509.Certificate{certificate}, nil
	}

	certificates, err := scep.CACerts(body)
	if err != nil {
		return nil, fmt.Errorf("%w: parse the SCEP GetCACert reply: %w", ErrUnexpectedResponse, err)
	}

	if len(certificates) == 0 {
		return nil, fmt.Errorf("%w: the SCEP GetCACert reply carries no certificate", ErrUnexpectedResponse)
	}

	return certificates, nil
}

// scepDigestAlgorithm picks the message digest the CA capabilities allow.
//
// SHA-256 is the RFC 8894 mandatory algorithm and the strongest one NDES
// advertises alongside SHA-1, so it is preferred; SHA-1 is the documented
// fallback every known CA supports, including one that never implemented
// GetCACaps. MD5 is never selected: RFC 8894 makes single DES and MD5 a MUST
// NOT, because the unauthenticated capability reply would let an on-path
// attacker downgrade to them.
func scepDigestAlgorithm(caps []string) asn1.ObjectIdentifier {
	switch {
	case scepAdvertises(caps, "SHA-256"):
		return pkcs7.OIDDigestAlgorithmSHA256
	case scepAdvertises(caps, "SHA-1"):
		return pkcs7.OIDDigestAlgorithmSHA1
	default:
		return pkcs7.OIDDigestAlgorithmSHA1
	}
}

// scepAdvertises reports whether a capability list contains capability.
func scepAdvertises(caps []string, capability string) bool {
	return slices.ContainsFunc(caps, func(candidate string) bool {
		return strings.EqualFold(candidate, capability)
	})
}

// selectEncryptionCertificates chooses the certificates a request is encrypted
// to.
//
// The CA publishes the certificates that can decrypt a SCEP request, and the
// keyUsage extension is what distinguishes the encryption certificate from the
// signing one: NDES publishes both, and encrypting to the signing certificate
// yields a request the RA cannot open. A CA that omits keyUsage states no
// restriction (RFC 5280 section 4.2.1.3), so the selector finds nothing and the
// whole set is used instead of failing the enrollment.
func selectEncryptionCertificates(caCerts []*x509.Certificate) ([]*x509.Certificate, error) {
	if len(caCerts) == 0 {
		return nil, fmt.Errorf("%w: the CA published no certificate to encrypt to", ErrUnexpectedResponse)
	}

	if recipients := scep.EnciphermentCertsSelector().SelectCerts(caCerts); len(recipients) > 0 {
		return recipients, nil
	}

	return caCerts, nil
}

// buildSCEPRequest builds the pkiMessage that carries a PKCSReq.
//
// The CMS layering is the one RFC 8894 section 3 describes: the PKCS#10 request
// is encrypted to the CA in an EnvelopedData, and that EnvelopedData is signed
// into the outer SignedData that is posted. The PKCS#10 travels as raw DER, not
// as a nested SignedData: section 3.2.2 defines the protected content as the
// messageData, and section 3.3.1 defines messageData for a PKCSReq as the PKCS#10
// request itself. The requestor certificate, by contrast, travels in the outer
// SignedData certificates field, which section 2.3 requires so that the CA can
// identify the certificate the reply must be encrypted to. That is the shape
// sscep, jscep and smallstep all send to NDES.
//
// The content encryption algorithm is the pkcs7 package default, DES-CBC. The CA
// may advertise DES3, but smallstep/pkcs7 has no 3DES content cipher; DES-CBC is
// what SCEP clients have sent to NDES for two decades and what the endpoint
// accepts, and the reply's cipher is chosen by the CA, so a 3DES reply still
// decrypts because the parser supports it.
func buildSCEPRequest(
	csrDER []byte,
	certificate *x509.Certificate,
	signer crypto.Signer,
	recipients []*x509.Certificate,
	digest asn1.ObjectIdentifier,
) ([]byte, scep.TransactionID, scep.SenderNonce, error) {
	envelope, err := pkcs7.Encrypt(csrDER, recipients)
	if err != nil {
		return nil, "", nil, fmt.Errorf("adcs: encrypt the SCEP certificate request: %w", err)
	}

	transactionID, err := newSCEPTransactionID()
	if err != nil {
		return nil, "", nil, err
	}

	nonce, err := newSCEPSenderNonce()
	if err != nil {
		return nil, "", nil, err
	}

	signed, err := pkcs7.NewSignedData(envelope)
	if err != nil {
		return nil, "", nil, fmt.Errorf("adcs: build the SCEP signed data: %w", err)
	}

	signed.SetDigestAlgorithm(digest)

	config := pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: oidSCEPTransactionID, Value: transactionID},
		{Type: oidSCEPMessageType, Value: scep.PKCSReq},
		{Type: oidSCEPSenderNonce, Value: nonce},
	}}

	if err := signed.AddSigner(certificate, signer, config); err != nil {
		return nil, "", nil, fmt.Errorf("adcs: sign the SCEP certificate request: %w", err)
	}

	payload, err := signed.Finish()
	if err != nil {
		return nil, "", nil, fmt.Errorf("adcs: encode the SCEP certificate request: %w", err)
	}

	return payload, transactionID, nonce, nil
}

// buildSCEPPollRequest assembles a GetCertInitial PKI message.
//
// A poll carries no signing request: SCEP replaces it with the names of the CA
// that will issue and of the certificate that was requested, so the message
// content is an IssuerAndSubject rather than a PKCS#10. The transaction id is
// the one the pending answer reported, which is what ties the poll to it, and
// the nonce is fresh.
func buildSCEPPollRequest(
	requestID scep.TransactionID,
	issuer pkix.Name,
	subject pkix.Name,
	certificate *x509.Certificate,
	signer crypto.Signer,
	recipients []*x509.Certificate,
	digest asn1.ObjectIdentifier,
) ([]byte, scep.SenderNonce, error) {
	issuerName, err := nameDER(issuer)
	if err != nil {
		return nil, nil, err
	}

	subjectName, err := nameDER(subject)
	if err != nil {
		return nil, nil, err
	}

	// IssuerAndSubject ::= SEQUENCE { issuer Name, subject Name }
	content := derSequence(issuerName, subjectName)

	envelope, err := pkcs7.Encrypt(content, recipients)
	if err != nil {
		return nil, nil, fmt.Errorf("adcs: encrypt the SCEP poll: %w", err)
	}

	nonce, err := newSCEPSenderNonce()
	if err != nil {
		return nil, nil, err
	}

	signed, err := pkcs7.NewSignedData(envelope)
	if err != nil {
		return nil, nil, fmt.Errorf("adcs: build the SCEP poll signed data: %w", err)
	}

	signed.SetDigestAlgorithm(digest)

	config := pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: oidSCEPTransactionID, Value: requestID},
		{Type: oidSCEPMessageType, Value: scep.CertPoll},
		{Type: oidSCEPSenderNonce, Value: nonce},
	}}

	if err := signed.AddSigner(certificate, signer, config); err != nil {
		return nil, nil, fmt.Errorf("adcs: sign the SCEP poll: %w", err)
	}

	payload, err := signed.Finish()
	if err != nil {
		return nil, nil, fmt.Errorf("adcs: encode the SCEP poll: %w", err)
	}

	return payload, nonce, nil
}

// nameDER encodes a distinguished name the way a certificate carries one, so
// that a Name built here is byte-identical to the one SCEP compares it against.
func nameDER(name pkix.Name) ([]byte, error) {
	encoded, err := asn1.Marshal(name.ToRDNSequence())
	if err != nil {
		return nil, fmt.Errorf("adcs: encode the SCEP distinguished name: %w", err)
	}

	return encoded, nil
}

// caIssuerName returns the subject of the certificate authority a SCEP
// enrollment requests from.
//
// The poll names the CA that will issue, which is the certificate carrying the
// CA basic constraint: GetCACert answers with the registration authority's
// certificates as well, and those are not the issuer.
func caIssuerName(caCerts []*x509.Certificate) (pkix.Name, error) {
	for _, certificate := range caCerts {
		if certificate.BasicConstraintsValid && certificate.IsCA {
			return certificate.Subject, nil
		}
	}

	return pkix.Name{}, fmt.Errorf(
		"%w: the CA returned no certificate authority certificate to poll against",
		ErrUnexpectedResponse,
	)
}

// postPKIOperation posts one PKI message and returns the reply body.
//
// The exchange is performed once: a PKCSReq is not idempotent, so the retry
// policy does not apply to it. A non-2xx answer becomes an [HTTPError], which
// is what a proxy or a wrong virtual directory produces; a SCEP-level refusal is
// a 200 answer carrying a CertRep and is classified later.
func (c *SCEPClient) postPKIOperation(ctx context.Context, payload []byte) ([]byte, error) {
	target := scepPKIOperationURL(c.endpoint)

	build := func(ctx context.Context) (*http.Request, error) {
		request, err := c.newAuthRequest(ctx, http.MethodPost, target, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}

		request.Header.Set("Content-Type", scepPKIMessageContentType)

		return request, nil
	}

	response, err := c.doOnce(ctx, "perform SCEP PKIOperation", build)
	if err != nil {
		return nil, err
	}

	defer func() { _ = response.Body.Close() }()

	return readResponseBody(response.Body)
}

// parseSCEPCertRep verifies a CertRep and turns it into a [*SCEPResponse].
//
// The answer is authenticated before it is trusted: its SignedData signature is
// verified, the signer must be one of the certificates the CA published, and the
// transactionID and recipientNonce must echo the request. The first two
// properties are what stops an on-path attacker from answering with a
// certificate of its own; the nonce is the protocol's proof of liveliness.
func parseSCEPCertRep(
	payload []byte,
	transactionID scep.TransactionID,
	nonce scep.SenderNonce,
	expectedKey crypto.PublicKey,
	certificate *x509.Certificate,
	signer crypto.Signer,
	caCerts []*x509.Certificate,
) (*SCEPResponse, error) {
	message, err := pkcs7.Parse(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: parse the SCEP CertRep: %w", ErrUnexpectedResponse, err)
	}

	// NDES answers a CertRep without repeating the CA certificates in it, which
	// RFC 8894 permits: the client already has them from GetCACert. Supplying
	// them is what makes the signer identifiable, and the explicit check below
	// is what makes the answer trustworthy — they are the CA's own certificates,
	// not the ones the reply chose to name.
	message.Certificates = mergeCertificates(message.Certificates, caCerts)

	if err := message.Verify(); err != nil {
		return nil, fmt.Errorf("%w: verify the SCEP CertRep signature: %w", ErrUnexpectedResponse, err)
	}

	if err := verifySCEPReplySigner(message, caCerts); err != nil {
		return nil, err
	}

	replyTransactionID, err := signedStringAttribute[scep.TransactionID](message, oidSCEPTransactionID)
	if err != nil {
		return nil, err
	}

	if replyTransactionID != transactionID {
		return nil, fmt.Errorf(
			"%w: the SCEP CertRep carries transaction id %q, want %q",
			ErrUnexpectedResponse, replyTransactionID, transactionID,
		)
	}

	messageType, err := signedStringAttribute[scep.MessageType](message, oidSCEPMessageType)
	if err != nil {
		return nil, err
	}

	if messageType != scep.CertRep {
		return nil, fmt.Errorf(
			"%w: the SCEP reply is a %s, want a CertRep",
			ErrUnexpectedResponse, messageType,
		)
	}

	recipientNonce, err := signedBytesAttribute(message, oidSCEPRecipientNonce)
	if err != nil {
		return nil, err
	}

	if !bytes.Equal(recipientNonce, nonce) {
		return nil, fmt.Errorf("%w: the SCEP CertRep does not echo the request nonce", ErrUnexpectedResponse)
	}

	status, err := signedStringAttribute[scep.PKIStatus](message, oidSCEPPKIStatus)
	if err != nil {
		return nil, err
	}

	switch status {
	case scep.SUCCESS:
		return certificateResponse(message, transactionID, expectedKey, certificate, signer)
	case scep.PENDING:
		return &SCEPResponse{Status: StatusPending, RequestID: string(transactionID)}, nil
	case scep.FAILURE:
		reason, err := scepFailureReason(message)
		if err != nil {
			return nil, err
		}

		return &SCEPResponse{
			Status:     StatusError,
			RequestID:  string(transactionID),
			FailReason: reason,
		}, nil
	default:
		return nil, fmt.Errorf(
			"%w: the SCEP CertRep reports unknown pkiStatus %q",
			ErrUnexpectedResponse, status,
		)
	}
}

// verifySCEPReplySigner reports whether a CertRep was signed by a certificate
// the CA published.
//
// The signature check alone authenticates the message against the certificate it
// names, and that certificate travels inside the message, so it authenticates
// nothing: this check is what ties the answer to the CA the client asked.
func verifySCEPReplySigner(message *pkcs7.PKCS7, caCerts []*x509.Certificate) error {
	replySigner := message.GetOnlySigner()
	if replySigner == nil {
		return fmt.Errorf("%w: the SCEP CertRep is not signed by exactly one certificate", ErrUnexpectedResponse)
	}

	if !containsCertificate(caCerts, replySigner) {
		return fmt.Errorf(
			"%w: the SCEP CertRep is signed by %q, which is not a certificate the CA published",
			ErrUnexpectedResponse, replySigner.Subject,
		)
	}

	return nil
}

// containsCertificate reports whether certificates holds certificate.
func containsCertificate(certificates []*x509.Certificate, certificate *x509.Certificate) bool {
	return slices.ContainsFunc(certificates, func(candidate *x509.Certificate) bool {
		return bytes.Equal(candidate.Raw, certificate.Raw)
	})
}

// mergeCertificates returns the certificates a CMS message carries together with
// the extra ones a caller holds, without duplicating a certificate.
func mergeCertificates(certificates, extra []*x509.Certificate) []*x509.Certificate {
	for _, candidate := range extra {
		if !containsCertificate(certificates, candidate) {
			certificates = append(certificates, candidate)
		}
	}

	return certificates
}

// certificateResponse decrypts a successful CertRep and returns the issued
// certificate.
//
// The CertRep's content is the mirror image of the request: an EnvelopedData
// encrypted to the requestor certificate, which holds a degenerate SignedData
// carrying the issued certificate. The leaf is the issued certificate and any
// further certificate is its chain, which is re-encoded rather than dropped so
// that a caller can install the full path.
func certificateResponse(
	message *pkcs7.PKCS7,
	transactionID scep.TransactionID,
	expectedKey crypto.PublicKey,
	certificate *x509.Certificate,
	signer crypto.Signer,
) (*SCEPResponse, error) {
	envelope, err := pkcs7.Parse(message.Content)
	if err != nil {
		return nil, fmt.Errorf("%w: parse the SCEP CertRep envelope: %w", ErrUnexpectedResponse, err)
	}

	plaintext, err := envelope.Decrypt(certificate, signer)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt the SCEP CertRep envelope: %w", ErrUnexpectedResponse, err)
	}

	certificates, err := scep.CACerts(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: parse the SCEP CertRep certificate: %w", ErrUnexpectedResponse, err)
	}

	if len(certificates) == 0 {
		return nil, fmt.Errorf("%w: the SCEP CertRep carries no certificate", ErrUnexpectedResponse)
	}

	// A certificate for another key cannot be used with the key that signed the
	// request, so a mismatch is a broken answer rather than an issued certificate.
	if !publicKeysEqual(certificates[0].PublicKey, expectedKey) {
		return nil, fmt.Errorf(
			"%w: the issued certificate is for a different public key than the request",
			ErrUnexpectedResponse,
		)
	}

	response := &SCEPResponse{
		Status:      StatusIssued,
		Certificate: pemDocument(certificates[0].Raw, pemTypeCertificate),
		RequestID:   string(transactionID),
	}

	if len(certificates) > 1 {
		chain, err := scep.DegenerateCertificates(certificates[1:])
		if err != nil {
			return nil, fmt.Errorf("%w: encode the SCEP certificate chain: %w", ErrUnexpectedResponse, err)
		}

		response.Chain = pemDocument(chain, pemTypePKCS7)
	}

	return response, nil
}

// scepFailureReason describes the refusal a CertRep reports.
//
// failInfo is the machine-readable reason and failInfoText the CA's own
// explanation, which is where NDES puts a policy module's message. Neither is
// interpreted beyond naming the failInfo value: the text is free-form and the
// protocol says nothing about its content.
func scepFailureReason(message *pkcs7.PKCS7) (string, error) {
	failInfo, err := signedStringAttribute[scep.FailInfo](message, oidSCEPFailInfo)
	if err != nil {
		return "", err
	}

	reason := scepFailInfoName(failInfo)

	var detail string

	if err := message.UnmarshalSignedAttribute(oidSCEPFailInfoText, &detail); err == nil && detail != "" {
		reason += ": " + detail
	}

	return reason, nil
}

// scepFailInfoName names a failInfo value.
//
// [scep.FailInfo.String] panics on an unknown value, which a CA that invented a
// reason must not be allowed to do to a client, so the switch spells the names
// out and falls back to the protocol's numeric text.
func scepFailInfoName(info scep.FailInfo) string {
	switch info {
	case scep.BadAlg:
		return "badAlg (0)"
	case scep.BadMessageCheck:
		return "badMessageCheck (1)"
	case scep.BadRequest:
		return "badRequest (2)"
	case scep.BadTime:
		return "badTime (3)"
	case scep.BadCertID:
		return "badCertID (4)"
	default:
		return string(info)
	}
}

// signedStringAttribute reads a SCEP signed attribute that the protocol encodes
// as a PrintableString, such as the transaction id, the message type or the
// pkiStatus.
func signedStringAttribute[T ~string](message *pkcs7.PKCS7, attribute asn1.ObjectIdentifier) (T, error) {
	var value T

	if err := message.UnmarshalSignedAttribute(attribute, &value); err != nil {
		return "", fmt.Errorf(
			"%w: the SCEP reply carries no %v attribute: %w",
			ErrUnexpectedResponse, attribute, err,
		)
	}

	return value, nil
}

// signedBytesAttribute reads a SCEP signed attribute the protocol encodes as an
// OCTET STRING, such as a nonce.
func signedBytesAttribute(message *pkcs7.PKCS7, attribute asn1.ObjectIdentifier) ([]byte, error) {
	var value []byte

	if err := message.UnmarshalSignedAttribute(attribute, &value); err != nil {
		return nil, fmt.Errorf(
			"%w: the SCEP reply carries no %v attribute: %w",
			ErrUnexpectedResponse, attribute, err,
		)
	}

	return value, nil
}

// addChallengePassword rebuilds a certificate signing request with the
// challengePassword attribute the enrollment authorisation needs, and re-signs
// it with the requestor key.
//
// The attribute is part of the CertificationRequestInfo, so adding it
// invalidates the request's self-signature and the request must be re-signed
// with the key it was made with. That key is the one the self-signed requestor
// certificate carries, which is why the two must match when a challenge is
// supplied; with no challenge the request is returned untouched.
func addChallengePassword(
	csrDER []byte,
	challenge string,
	certificate *x509.Certificate,
	signer crypto.Signer,
) ([]byte, error) {
	if challenge == "" {
		return csrDER, nil
	}

	request, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidCSR, err)
	}

	if !publicKeysEqual(request.PublicKey, certificate.PublicKey) {
		return nil, fmt.Errorf(
			"%w: SCEPOptions.SelfSigned does not use the key of the certificate signing request, so the challenge password cannot be added",
			ErrInvalidConfig,
		)
	}

	// CertificationRequest ::= SEQUENCE { certificationRequestInfo, algorithm, signature }
	outer, rest := readDERValue(csrDER)
	if outer.tag != tagSequence || len(rest) != 0 {
		return nil, fmt.Errorf("%w: the request is not a single SEQUENCE", ErrInvalidCSR)
	}

	info, _ := readDERValue(outer.content)
	if info.tag != tagSequence {
		return nil, fmt.Errorf("%w: the request has no request info", ErrInvalidCSR)
	}

	// Version, subject and public key are kept verbatim, so the rebuilt request
	// covers exactly the same material as the original.
	version, remaining := readDERValue(info.content)
	subject, remaining := readDERValue(remaining)
	publicKey, remaining := readDERValue(remaining)

	var existing []byte

	if len(remaining) > 0 {
		attributes, _ := readDERValue(remaining)
		if attributes.tag != tagContext0 {
			return nil, fmt.Errorf("%w: the request attributes are not tagged [0]", ErrInvalidCSR)
		}

		existing = withoutChallengePassword(attributes.content)
	}

	// Attribute ::= SEQUENCE { type, values SET OF }
	value, err := asn1.Marshal(challenge)
	if err != nil {
		return nil, fmt.Errorf("%w: encode the challenge password: %w", ErrInvalidCSR, err)
	}

	attribute := derSequence(derOID(oidChallengePassword), derSet(value))
	newInfo := derSequence(version.raw, subject.raw, publicKey.raw, derContext(0, derConcat(existing, attribute)))

	// The rebuilt request carries the challenge password as a signed attribute,
	// so the signature digest has to cover it. SHA-256 here is the PKCS#10
	// signature digest, not a password hash: no password is stored or derived
	// from it, and an RSA request key is signed with SHA-256.
	// codeql[go/weak-sensitive-data-hashing] -- signature digest over the request, not password hashing.
	digest := sha256.Sum256(newInfo)

	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("adcs: sign the rebuilt certificate request: %w", err)
	}

	// The request key equals the requestor certificate key (checked above), and
	// that key is RSA (checked by [SCEPOptions.identity]), so the rebuilt request
	// is signed with the one algorithm that can represent it.
	return derSequence(newInfo, derAlgorithm(oidSHA256WithRSA), derBitString(signature)), nil
}

// withoutChallengePassword drops any existing challengePassword attribute so
// that the rebuilt request carries exactly one.
func withoutChallengePassword(attributes []byte) []byte {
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
			!attributeType.Equal(oidChallengePassword) {
			kept = append(kept, attribute.raw...)
		}

		remaining = rest
	}

	return kept
}

// newSCEPTransactionID returns the unique transaction identifier of one
// enrollment.
//
// The value is random rather than derived from the key: RFC 8894 only requires
// uniqueness, and two enrollments for the same key with a derived identifier
// would collide, which breaks polling a pending request.
func newSCEPTransactionID() (scep.TransactionID, error) {
	random := make([]byte, scepTransactionIDBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("adcs: generate the SCEP transaction id: %w", err)
	}

	// base64 of random bytes uses only PrintableString characters, which is the
	// type RFC 8894 requires for transactionID.
	return scep.TransactionID(base64.StdEncoding.EncodeToString(random)), nil
}

// newSCEPSenderNonce returns a fresh SCEP sender nonce.
func newSCEPSenderNonce() (scep.SenderNonce, error) {
	nonce := make([]byte, scepNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("adcs: generate the SCEP sender nonce: %w", err)
	}

	return nonce, nil
}
