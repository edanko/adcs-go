package adcs

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"math"
	"strings"
	"time"
)

// PolicyClient is a client for the Certificate Enrollment Policy (CEP) web
// service, which publishes the certificate templates an enrollee may request and
// the enrollment service endpoints that issue them (MS-XCEP).
//
// Create one with [NewPolicyClient] and reuse it. It is safe for concurrent use
// by multiple goroutines, and it shares the connection, authentication and retry
// behaviour of [Client]: it is the same account and the same NTLM handshake.
type PolicyClient struct {
	// endpoint is the absolute URL of the service.svc/CEP endpoint.
	endpoint string
	// core carries the HTTP client, the retry policy and the credentials.
	core
}

// PolicyResponse is the answer of a policy service to a [PolicyClient.GetPolicies]
// call.
type PolicyResponse struct {
	// PolicyID identifies the policy collection. Two servers that are
	// configured to publish the same collection report the same value.
	PolicyID string
	// FriendlyName is the human-readable name of the collection, when the
	// administrator gave it one.
	FriendlyName string
	// NextUpdate is the interval after which the service recommends asking
	// again. It is zero when the service did not recommend one.
	NextUpdate time.Duration
	// NotChanged reports that the collection is unchanged since the lastUpdate
	// time the caller supplied, which makes the other fields empty.
	// [PolicyClient.GetPoliciesSince] is the call that asks about a previous
	// copy; a service may also answer [PolicyClient.GetPolicies] that way.
	NotChanged bool
	// Policies are the certificate enrollment policies, one per published
	// certificate template.
	Policies []EnrollmentPolicy
	// Authorities are the issuing certificate authorities the policies refer
	// to. Each one carries the enrollment service endpoints that issue for it.
	Authorities []CertificateAuthority
}

// FindPolicy returns the enrollment policy published under name.
//
// The comparison ignores case, as certificate template names do on the
// certificate authority. The returned policy carries the name as the policy
// service spelled it, which is what [EnrollmentClient.SubmitRequest] and
// [EnrollmentClient.Renew] accept. It reports false when the response carries
// no such policy, including when the response is nil or the collection is
// reported unchanged.
func (r *PolicyResponse) FindPolicy(name string) (EnrollmentPolicy, bool) {
	if r == nil {
		return EnrollmentPolicy{}, false
	}

	for _, policy := range r.Policies {
		if strings.EqualFold(policy.Name, name) {
			return policy, true
		}
	}

	return EnrollmentPolicy{}, false
}

// EnrollmentPolicy is one certificate enrollment policy: what a client needs to
// know to build a request for the certificate template it names.
type EnrollmentPolicy struct {
	// Name is the common name of the policy, which is the short name of the
	// certificate template: the template argument of
	// [EnrollmentClient.SubmitRequest].
	Name string
	// OID is the object identifier of the certificate template, resolved
	// through the OID table of the answer. It is empty when the answer carried
	// no table entry for it.
	OID string
	// Schema is the template schema version the policy describes.
	Schema int
	// RevisionMajor and RevisionMinor version the policy itself.
	RevisionMajor int
	RevisionMinor int
	// Validity is the recommended validity period of an issued certificate.
	Validity time.Duration
	// Renewal is the period before expiry at which the service recommends
	// renewal.
	Renewal time.Duration
	// Enroll reports whether the authenticated caller may request this
	// template.
	Enroll bool
	// AutoEnroll reports whether the authenticated caller may enroll without
	// user interaction.
	AutoEnroll bool
	// MinKeyLength is the smallest key length, in bits, the policy accepts.
	MinKeyLength int
	// KeySpec is the provider default key specification the policy recommends,
	// with the meaning of the template's pKIDefaultKeySpec attribute: 1 selects
	// a key exchange key and 2 a signature key.
	KeySpec int
	// KeyUsageProperty is the key usage the policy recommends, with the meaning
	// of the template's pKIKeyUsage attribute. It is zero when the policy does
	// not name one.
	KeyUsageProperty uint32
	// PrivateKeyFlags holds the private key flags of the template.
	PrivateKeyFlags PrivateKeyFlags
	// SubjectNameFlags holds the subject name flags of the template. They are
	// the msPKI-Certificate-Name-Flag bits, the same values [SubjectFlags]
	// describes for a web-enrollment template.
	SubjectNameFlags SubjectFlags
	// EnrollmentFlags holds the enrollment flags of the template.
	EnrollmentFlags EnrollmentFlags
	// GeneralFlags holds the general flags of the template. [GeneralFlagMachine]
	// and [GeneralFlagCA] are the ones this package names.
	GeneralFlags uint32
	// CryptoProviders lists the cryptographic providers the policy accepts, in
	// order. It is nil when the policy names none.
	CryptoProviders []string
	// Extensions are the X.509 extensions the policy prescribes.
	Extensions []PolicyExtension
	// Authorities are the issuing certificate authorities that publish this
	// policy, resolved from the answer.
	Authorities []CertificateAuthority
}

// General flags of an enrollment policy.
const (
	// GeneralFlagMachine marks a policy for an end entity that represents a
	// machine.
	GeneralFlagMachine uint32 = 0x00000040
	// GeneralFlagCA marks a policy that requests a CA certificate.
	GeneralFlagCA uint32 = 0x00000080
	// GeneralFlagCrossCA marks a policy that requests a cross-certification.
	GeneralFlagCrossCA uint32 = 0x00000800
)

// PolicyExtension is one X.509 extension a certificate enrollment policy
// prescribes.
type PolicyExtension struct {
	// OID is the object identifier of the extension, resolved through the OID
	// table of the answer.
	OID string
	// Critical reports whether the extension is critical.
	Critical bool
	// Value is the DER-encoded extension value.
	Value []byte
}

// CertificateAuthority is an issuing certification authority a policy names,
// together with the enrollment service endpoints that issue for it.
type CertificateAuthority struct {
	// ReferenceID is the identifier the policies use to refer to this
	// authority.
	ReferenceID int
	// Certificate is the signing certificate of the authority. It is nil when
	// the answer carried none, which happens when the policy collection is
	// unchanged.
	Certificate *x509.Certificate
	// EnrollPermission reports whether the authenticated caller may submit
	// enrollment requests to this authority.
	EnrollPermission bool
	// URIs are the enrollment service endpoints for this authority, highest
	// priority first.
	URIs []CertificateAuthorityURI
}

// CertificateAuthorityURI is one enrollment endpoint of a certificate
// authority.
type CertificateAuthorityURI struct {
	// URL is the absolute URL of the enrollment service endpoint, which is what
	// [NewEnrollmentClient] accepts as its BaseURL.
	URL string
	// ClientAuthentication names the authentication the endpoint accepts.
	ClientAuthentication ClientAuthentication
	// Priority orders the endpoints: the lower the value, the higher the
	// preference.
	Priority int
	// RenewalOnly reports that the endpoint accepts renewal requests only.
	RenewalOnly bool
}

// ClientAuthentication names the authentication a certificate authority URI
// accepts. It is a bitmask of the values the protocol defines.
type ClientAuthentication uint32

// Authentication types a certificate authority URI may accept.
const (
	// ClientAuthenticationAnonymous marks an endpoint that accepts anonymous
	// requests.
	ClientAuthenticationAnonymous ClientAuthentication = 1
	// ClientAuthenticationKerberos marks an endpoint that authenticates with
	// transport Kerberos authentication. An IIS endpoint in this mode also
	// accepts NTLM, which is what [AuthAuto] and [AuthNTLM] negotiate.
	ClientAuthenticationKerberos ClientAuthentication = 2
	// ClientAuthenticationUsernamePassword marks an endpoint that authenticates
	// with a WS-Security username and password token.
	ClientAuthenticationUsernamePassword ClientAuthentication = 4
	// ClientAuthenticationCertificate marks an endpoint that authenticates with
	// an X.509 client certificate.
	ClientAuthenticationCertificate ClientAuthentication = 8
)

// String returns the names of the authentication types that are set.
func (a ClientAuthentication) String() string {
	names := make([]string, 0, 4)

	for _, candidate := range []struct {
		flag ClientAuthentication
		name string
	}{
		{ClientAuthenticationAnonymous, "Anonymous"},
		{ClientAuthenticationKerberos, "Kerberos"},
		{ClientAuthenticationUsernamePassword, "UsernamePassword"},
		{ClientAuthenticationCertificate, "Certificate"},
	} {
		if a&candidate.flag != 0 {
			names = append(names, candidate.name)
		}
	}

	if len(names) == 0 {
		return "None"
	}

	return strings.Join(names, "|")
}

// SelectEndpoint returns the enrollment service endpoint of p that a client
// configured with cfg should use for a new enrollment.
//
// The endpoint is chosen among the authorities of p that grant enrollment
// permission. An endpoint marked renewal-only is skipped: it accepts renewal
// requests only. Of the remaining endpoints, the selector takes the one
// accepting the authentication cfg can present; the lower Priority wins, and
// the first endpoint in listing order wins a tie.
//
// The authentication matching follows how the client authenticates:
//
//   - AuthAuto, AuthBasic, AuthNTLM and AuthDigest are transport modes. They
//     reach an endpoint advertising Anonymous, and also one advertising
//     Kerberos when cfg carries a username and password, because an IIS
//     transport-Kerberos endpoint accepts NTLM. Basic and Digest have no bit of
//     their own: they are IIS options on an endpoint whose advertised transport
//     the client reaches.
//   - AuthKerberos reaches an endpoint advertising Kerberos only.
//   - AuthUsernamePassword reaches an endpoint advertising UsernamePassword
//     only.
//   - A client certificate supplied through Config.ClientCertificate or
//     Config.TLSConfig reaches an endpoint advertising Certificate, with any
//     mode above. A certificate that only a custom Config.HTTPClient or
//     Config.Transport presents is not visible here.
//
// It returns [ErrNoEndpoint] when the account may not enroll against the
// policy's template (p.Enroll is false), when no authority grants enrollment
// permission, or when no endpoint accepts the request and the client's
// authentication. Use [EnrollmentPolicy.SelectRenewalEndpoint] for a key-based
// renewal, which prefers the renewal-only endpoint.
func (p EnrollmentPolicy) SelectEndpoint(cfg Config) (CertificateAuthorityURI, error) {
	return p.selectEndpoint(cfg, false)
}

// SelectRenewalEndpoint returns the enrollment service endpoint of p that a
// client configured with cfg should use for a key-based renewal.
//
// It applies the same permission, authentication and priority rules as
// [EnrollmentPolicy.SelectEndpoint], with two differences: an endpoint marked
// renewal-only is eligible, and it is preferred over an ordinary endpoint,
// because it is the one installed for renewal. An ordinary endpoint is still
// used when no renewal-only endpoint matches the client's authentication.
func (p EnrollmentPolicy) SelectRenewalEndpoint(cfg Config) (CertificateAuthorityURI, error) {
	return p.selectEndpoint(cfg, true)
}

// selectEndpoint implements SelectEndpoint and SelectRenewalEndpoint.
func (p EnrollmentPolicy) selectEndpoint(cfg Config, renewal bool) (CertificateAuthorityURI, error) {
	if !p.Enroll {
		return CertificateAuthorityURI{}, fmt.Errorf(
			"%w: policy %q is not open to enrollment by this account",
			ErrNoEndpoint, p.Name,
		)
	}

	acceptable := clientAuthenticationFor(cfg)

	var (
		best  CertificateAuthorityURI
		found bool
	)

	for _, authority := range p.Authorities {
		if !authority.EnrollPermission {
			continue
		}

		for _, uri := range authority.URIs {
			if !endpointAcceptable(uri, acceptable, renewal) {
				continue
			}

			if !found || endpointPreferred(uri, best, renewal) {
				best = uri
				found = true
			}
		}
	}

	if !found {
		request := "a new enrollment"
		if renewal {
			request = "a renewal"
		}

		return CertificateAuthorityURI{}, fmt.Errorf(
			"%w: policy %q has no endpoint for %s that accepts the client's authentication (%s)",
			ErrNoEndpoint, p.Name, request, acceptable,
		)
	}

	return best, nil
}

// endpointAcceptable reports whether uri can serve a request of the given kind
// for a client that can present the acceptable authentication.
func endpointAcceptable(
	uri CertificateAuthorityURI,
	acceptable ClientAuthentication,
	renewal bool,
) bool {
	if uri.RenewalOnly && !renewal {
		return false
	}

	return uri.ClientAuthentication&acceptable != 0
}

// endpointPreferred reports whether candidate is a better choice than current.
// A renewal-only endpoint is preferred for a renewal; then the lower priority
// wins, and listing order keeps current on a tie.
func endpointPreferred(candidate, current CertificateAuthorityURI, renewal bool) bool {
	if renewal && candidate.RenewalOnly != current.RenewalOnly {
		return candidate.RenewalOnly
	}

	return candidate.Priority < current.Priority
}

// clientAuthenticationFor returns the endpoint authentication a client built
// from cfg can present.
func clientAuthenticationFor(cfg Config) ClientAuthentication {
	var mask ClientAuthentication

	switch cfg.Auth {
	case AuthAuto, AuthBasic, AuthNTLM, AuthDigest:
		mask |= ClientAuthenticationAnonymous
		if cfg.Username != "" && cfg.Password != "" {
			mask |= ClientAuthenticationKerberos
		}
	case AuthKerberos:
		mask |= ClientAuthenticationKerberos
	case AuthUsernamePassword:
		mask |= ClientAuthenticationUsernamePassword
	default:
		// An unknown mode reaches nothing; the constructors reject cfg.
	}

	if presentsClientCertificate(cfg) {
		mask |= ClientAuthenticationCertificate
	}

	return mask
}

// presentsClientCertificate reports whether cfg supplies a client certificate
// to the TLS handshake through either of the fields the package reads.
func presentsClientCertificate(cfg Config) bool {
	if cfg.ClientCertificate != nil {
		return true
	}

	if cfg.TLSConfig == nil {
		return false
	}

	return len(cfg.TLSConfig.Certificates) > 0 || cfg.TLSConfig.GetClientCertificate != nil
}

// NewPolicyClient returns a client for the CEP endpoint named by cfg.BaseURL,
// for example
// "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP".
//
// The endpoint is the service itself, not the virtual directory: CEP deployments
// name their virtual directories after the authentication they use, so there is
// no fixed path to append. [PolicyResponse.Authorities] then carries the
// enrollment service endpoints, which is how a caller discovers the CES URL to
// hand to [NewEnrollmentClient].
//
// Credentials, TLS trust and retry behave exactly as they do for [New]. A policy
// service is normally configured to answer authenticated callers only, so a
// configuration with no credentials usually fails with [ErrUnauthorized] on the
// first call rather than here: [Config.Auth] already rejects an explicit mode
// without credentials.
func NewPolicyClient(cfg Config) (*PolicyClient, error) {
	prepared, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	return &PolicyClient{endpoint: prepared.BaseURL, core: newCore(prepared)}, nil
}

// GetPolicies returns the certificate enrollment policies the service publishes.
//
// The call is a read, so it is retried on transient failures according to
// [Config.Retry].
func (c *PolicyClient) GetPolicies(ctx context.Context) (*PolicyResponse, error) {
	return c.getPolicies(ctx, time.Time{})
}

// GetPoliciesSince returns the policies, telling the service that the caller
// already holds the collection as of lastUpdate.
//
// When nothing changed the response has NotChanged set and no policies, so a
// caller that caches the collection can skip the work. A zero lastUpdate asks
// for the whole collection, exactly like [PolicyClient.GetPolicies].
func (c *PolicyClient) GetPoliciesSince(ctx context.Context, lastUpdate time.Time) (*PolicyResponse, error) {
	return c.getPolicies(ctx, lastUpdate)
}

// getPolicies performs the request for a full or an incremental answer.
func (c *PolicyClient) getPolicies(ctx context.Context, lastUpdate time.Time) (*PolicyResponse, error) {
	message, err := c.postSOAP(ctx, "get enrollment policies", c.endpoint, actionGetPolicies, getPoliciesBody(lastUpdate), true)
	if err != nil {
		return nil, err
	}

	if message.BodyName != "GetPoliciesResponse" || message.BodyNamespace != nsPolicy {
		return nil, fmt.Errorf(
			"%w: the policy service answered with %s in %q, want GetPoliciesResponse in %q",
			ErrUnexpectedResponse, message.BodyName, message.BodyNamespace, nsPolicy,
		)
	}

	return parsePolicyResponse(message.Body)
}

// getPoliciesBody renders the GetPolicies request element.
//
// The client element is required and is always present, with the two values the
// protocol lets a caller omit marked as nil. The request filter is likewise
// nil, which asks for every policy the caller may enroll.
func getPoliciesBody(lastUpdate time.Time) string {
	var body strings.Builder

	body.WriteString(`<GetPolicies xmlns="`)
	body.WriteString(nsPolicy)
	body.WriteString(`" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><client>`)

	if lastUpdate.IsZero() {
		body.WriteString(`<lastUpdate xsi:nil="true"/>`)
	} else {
		body.WriteString(`<lastUpdate>`)
		body.WriteString(lastUpdate.UTC().Format(time.RFC3339))
		body.WriteString(`</lastUpdate>`)
	}

	body.WriteString(`<preferredLanguage>en-US</preferredLanguage></client>`)
	body.WriteString(`<requestFilter xsi:nil="true"/></GetPolicies>`)

	return body.String()
}

// protocol structures of a GetPoliciesResponse, mirroring MS-XCEP section 3.1.4.
//
// They are decoded with local-name matching: every element of an answer shares
// the one policy namespace, so matching the local name is unambiguous and keeps
// the unexported types readable.
type policyResponseXML struct {
	Response struct {
		PolicyID           string `xml:"policyID"`
		FriendlyName       string `xml:"policyFriendlyName"`
		NextUpdateHours    *int   `xml:"nextUpdateHours"`
		PoliciesNotChanged *bool  `xml:"policiesNotChanged"`
		Policies           struct {
			Policy []policyXML `xml:"policy"`
		} `xml:"policies"`
	} `xml:"response"`
	Authorities struct {
		CA []authorityXML `xml:"cA"`
	} `xml:"cAs"`
	OIDs struct {
		OID []oidXML `xml:"oID"`
	} `xml:"oIDs"`
}

// policyXML is one CertificateEnrollmentPolicy element.
type policyXML struct {
	OIDReference int `xml:"policyOIDReference"`
	Authorities  struct {
		Reference []int `xml:"cAReference"`
	} `xml:"cAs"`
	Attributes policyAttributesXML `xml:"attributes"`
}

// policyAttributesXML is the Attributes element of a policy.
type policyAttributesXML struct {
	CommonName          string `xml:"commonName"`
	Schema              int    `xml:"policySchema"`
	CertificateValidity struct {
		ValidityPeriodSeconds uint64 `xml:"validityPeriodSeconds"`
		RenewalPeriodSeconds  uint64 `xml:"renewalPeriodSeconds"`
	} `xml:"certificateValidity"`
	Permission struct {
		Enroll     bool `xml:"enroll"`
		AutoEnroll bool `xml:"autoEnroll"`
	} `xml:"permission"`
	PrivateKeyAttributes struct {
		MinimalKeyLength int     `xml:"minimalKeyLength"`
		KeySpec          *int    `xml:"keySpec"`
		KeyUsageProperty *uint32 `xml:"keyUsageProperty"`
		CryptoProviders  struct {
			Provider []string `xml:"provider"`
		} `xml:"cryptoProviders"`
	} `xml:"privateKeyAttributes"`
	Revision struct {
		MajorRevision uint32  `xml:"majorRevision"`
		MinorRevision *uint32 `xml:"minorRevision"`
	} `xml:"revision"`
	PrivateKeyFlags  *uint32 `xml:"privateKeyFlags"`
	SubjectNameFlags *uint32 `xml:"subjectNameFlags"`
	EnrollmentFlags  *uint32 `xml:"enrollmentFlags"`
	GeneralFlags     *uint32 `xml:"generalFlags"`
	Extensions       struct {
		Extension []extensionXML `xml:"extension"`
	} `xml:"extensions"`
}

// extensionXML is one Extension element.
type extensionXML struct {
	OIDReference int    `xml:"oIDReference"`
	Critical     *bool  `xml:"critical"`
	Value        string `xml:"value"`
}

// oidXML is one OID element of the answer's OID table.
type oidXML struct {
	Value       string `xml:"value"`
	Group       uint32 `xml:"group"`
	ReferenceID int    `xml:"oIDReferenceID"`
	DefaultName string `xml:"defaultName"`
}

// authorityXML is one CA element of the answer.
type authorityXML struct {
	URIs             []authorityURIXML `xml:"uris>cAURI"`
	Certificate      string            `xml:"certificate"`
	EnrollPermission bool              `xml:"enrollPermission"`
	ReferenceID      int               `xml:"cAReferenceID"`
}

// authorityURIXML is one CAURI element.
type authorityURIXML struct {
	ClientAuthentication uint32 `xml:"clientAuthentication"`
	URI                  string `xml:"uri"`
	Priority             int    `xml:"priority"`
	RenewalOnly          bool   `xml:"renewalOnly"`
}

// parsePolicyResponse turns a GetPoliciesResponse body into a [PolicyResponse],
// resolving the OID and certificate authority references the policies carry.
func parsePolicyResponse(body []byte) (*PolicyResponse, error) {
	var decoded policyResponseXML

	if err := xml.Unmarshal(body, &decoded); err != nil {
		return nil, fmt.Errorf("%w: parse GetPoliciesResponse: %w", ErrUnexpectedResponse, err)
	}

	oids := make(map[int]oidXML, len(decoded.OIDs.OID))
	for _, oid := range decoded.OIDs.OID {
		oids[oid.ReferenceID] = oid
	}

	authorities, err := parseAuthorities(decoded.Authorities.CA)
	if err != nil {
		return nil, err
	}

	byReference := make(map[int]CertificateAuthority, len(authorities))
	for _, authority := range authorities {
		byReference[authority.ReferenceID] = authority
	}

	response := &PolicyResponse{
		PolicyID:     decoded.Response.PolicyID,
		FriendlyName: decoded.Response.FriendlyName,
		NotChanged:   decoded.Response.PoliciesNotChanged != nil && *decoded.Response.PoliciesNotChanged,
		Authorities:  authorities,
	}

	if hours := decoded.Response.NextUpdateHours; hours != nil && *hours > 0 {
		response.NextUpdate = time.Duration(*hours) * time.Hour
	}

	for _, policy := range decoded.Response.Policies.Policy {
		response.Policies = append(response.Policies, parsePolicy(policy, oids, byReference))
	}

	return response, nil
}

// parseAuthorities parses the CA collection of an answer, decoding each CA
// certificate.
func parseAuthorities(encoded []authorityXML) ([]CertificateAuthority, error) {
	authorities := make([]CertificateAuthority, 0, len(encoded))

	for _, authority := range encoded {
		parsed := CertificateAuthority{
			ReferenceID:      authority.ReferenceID,
			EnrollPermission: authority.EnrollPermission,
			URIs:             make([]CertificateAuthorityURI, 0, len(authority.URIs)),
		}

		if certificate := strings.TrimSpace(authority.Certificate); certificate != "" {
			der, err := base64.StdEncoding.DecodeString(certificate)
			if err != nil {
				return nil, fmt.Errorf("%w: decode the CA certificate: %w", ErrUnexpectedResponse, err)
			}

			parsedCertificate, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("%w: parse the CA certificate: %w", ErrUnexpectedResponse, err)
			}

			parsed.Certificate = parsedCertificate
		}

		for _, uri := range authority.URIs {
			parsed.URIs = append(parsed.URIs, CertificateAuthorityURI{
				URL:                  uri.URI,
				ClientAuthentication: ClientAuthentication(uri.ClientAuthentication),
				Priority:             uri.Priority,
				RenewalOnly:          uri.RenewalOnly,
			})
		}

		authorities = append(authorities, parsed)
	}

	return authorities, nil
}

// parsePolicy resolves one policy against the answer's OID table and CA
// collection.
func parsePolicy(
	policy policyXML,
	oids map[int]oidXML,
	authorities map[int]CertificateAuthority,
) EnrollmentPolicy {
	attributes := policy.Attributes

	parsed := EnrollmentPolicy{
		Name:             attributes.CommonName,
		Schema:           attributes.Schema,
		RevisionMajor:    int(attributes.Revision.MajorRevision),
		Validity:         secondsToDuration(attributes.CertificateValidity.ValidityPeriodSeconds),
		Renewal:          secondsToDuration(attributes.CertificateValidity.RenewalPeriodSeconds),
		Enroll:           attributes.Permission.Enroll,
		AutoEnroll:       attributes.Permission.AutoEnroll,
		MinKeyLength:     attributes.PrivateKeyAttributes.MinimalKeyLength,
		GeneralFlags:     dereference(attributes.GeneralFlags),
		PrivateKeyFlags:  PrivateKeyFlags(dereference(attributes.PrivateKeyFlags)),
		SubjectNameFlags: SubjectFlags(dereference(attributes.SubjectNameFlags)),
		EnrollmentFlags:  EnrollmentFlags(dereference(attributes.EnrollmentFlags)),
	}

	if oid, ok := oids[policy.OIDReference]; ok {
		parsed.OID = oid.Value
	}

	if minor := attributes.Revision.MinorRevision; minor != nil {
		parsed.RevisionMinor = int(*minor)
	}

	if spec := attributes.PrivateKeyAttributes.KeySpec; spec != nil {
		parsed.KeySpec = *spec
	}

	if usage := attributes.PrivateKeyAttributes.KeyUsageProperty; usage != nil {
		parsed.KeyUsageProperty = *usage
	}

	parsed.CryptoProviders = append(parsed.CryptoProviders, attributes.PrivateKeyAttributes.CryptoProviders.Provider...)

	for _, extension := range attributes.Extensions.Extension {
		parsed.Extensions = append(parsed.Extensions, PolicyExtension{
			OID:      oidValue(oids, extension.OIDReference),
			Critical: extension.Critical != nil && *extension.Critical,
			Value:    decodeExtensionValue(extension.Value),
		})
	}

	for _, reference := range policy.Authorities.Reference {
		if authority, ok := authorities[reference]; ok {
			parsed.Authorities = append(parsed.Authorities, authority)
		}
	}

	return parsed
}

// oidValue resolves an OID reference, returning an empty string when the answer
// carried no entry for it.
func oidValue(oids map[int]oidXML, reference int) string {
	if oid, ok := oids[reference]; ok {
		return oid.Value
	}

	return ""
}

// secondsToDuration converts a protocol second count into a duration, clamping
// at the largest representable value so that a hostile or broken server cannot
// overflow the conversion.
func secondsToDuration(seconds uint64) time.Duration {
	const maxSeconds = uint64(math.MaxInt64 / int64(time.Second))

	return time.Duration(min(seconds, maxSeconds)) * time.Second
}

// decodeExtensionValue decodes the base64 value of an extension, returning nil
// for an absent or malformed one: the OID and the criticality are still
// meaningful to a caller that only inspects the extension.
func decodeExtensionValue(encoded string) []byte {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil
	}

	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil
	}

	return decoded
}

// dereference returns the value behind a nillable protocol field, or zero.
func dereference(value *uint32) uint32 {
	if value == nil {
		return 0
	}

	return *value
}
