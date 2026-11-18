package adcs

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Template is a certificate template offered by the enrollment server, as
// described by the option value of the template selection list.
//
// The server encodes a template as fourteen semicolon-separated fields. Fields
// 9 to 12 are the certificate type extension, which is empty for templates that
// carry no such extension.
type Template struct {
	// Kind reports whether the template is published in Active Directory or
	// defined only in the certificate authority's local store.
	Kind TemplateKind
	// Name is the real name of the template, the value to pass to
	// [Client.SubmitRequest] as the template argument.
	Name string
	// DisplayName is the human-readable name the server shows in the template
	// list.
	DisplayName string
	// KeySpec is the key algorithm the template requires.
	KeySpec KeySpec
	// KeyFlags holds the key usage flags the template requires.
	KeyFlags KeyFlags
	// EnrollmentFlags holds the enrollment flags of the template.
	EnrollmentFlags EnrollmentFlags
	// PrivateKeyFlags holds the private key flags of the template.
	PrivateKeyFlags PrivateKeyFlags
	// SubjectFlags reports whether the template requires a subject in the
	// request.
	SubjectFlags SubjectFlags
	// RASignatures is the number of registration authority signatures the
	// template requires before a certificate is issued.
	RASignatures int
	// CryptoProviders lists the cryptographic service providers the template
	// accepts, in the order the server reported them. It is nil when the
	// template names none.
	CryptoProviders []string
	// OID is the object identifier of the certificate type extension, or empty
	// when the template carries no extension.
	OID string
	// MajorVersion is the major version of the certificate type extension.
	MajorVersion int
	// MinorVersion is the minor version of the certificate type extension. The
	// protocol also carries a flag saying whether the minor version is present;
	// it is not exposed separately because a zero minor version is equivalent
	// to its absence.
	MinorVersion int
	// Raw is the option value the template was parsed from.
	Raw string
}

// TemplateKind reports where a certificate template is defined.
type TemplateKind int

// Template kinds reported by the enrollment server.
const (
	// TemplateEnterprise is a template published in Active Directory.
	TemplateEnterprise TemplateKind = iota
	// TemplateOffline is a template defined in the certificate authority's
	// local store, outside Active Directory.
	TemplateOffline
)

// KeySpec is the key algorithm a certificate template requires. The values are
// the ones the enrollment protocol uses.
type KeySpec int

// Key specifications reported by the enrollment server.
const (
	// KeySpecRSA is an RSA key.
	KeySpecRSA KeySpec = iota + 1
	// KeySpecDH is a Diffie-Hellman key.
	KeySpecDH
	// KeySpecDSA is a DSA key.
	KeySpecDSA
	// KeySpecECDH is an elliptic-curve Diffie-Hellman key.
	KeySpecECDH
	// KeySpecECDSA is an elliptic-curve digital signature key.
	KeySpecECDSA
)

// String returns the name of the key specification.
func (k KeySpec) String() string {
	switch k {
	case KeySpecRSA:
		return "RSA"
	case KeySpecDH:
		return "DH"
	case KeySpecDSA:
		return "DSA"
	case KeySpecECDH:
		return "ECDH"
	case KeySpecECDSA:
		return "ECDSA"
	default:
		return "Unknown"
	}
}

// KeyFlags holds the key usage flags of a certificate template: whether the key
// may sign or may encrypt.
type KeyFlags uint32

// Key usage flags reported by the enrollment server.
const (
	// KeyFlagSignature marks a key that is used for signing.
	KeyFlagSignature KeyFlags = 1 << 0
	// KeyFlagExchange marks a key that is used for key exchange.
	KeyFlagExchange KeyFlags = 1 << 1
)

// String returns the names of the flags that are set, joined with "|".
func (f KeyFlags) String() string {
	return flagNames(uint32(f), []flagName{
		{uint32(KeyFlagSignature), "Signature"},
		{uint32(KeyFlagExchange), "Exchange"},
	})
}

// EnrollmentFlags holds the enrollment flags of a certificate template.
type EnrollmentFlags uint32

// Enrollment flags reported by the enrollment server. The values are the
// msPKI-Enrollment-Flag bits of the certificate template.
const (
	// EnrollmentFlagIncludeSymmetricAlgorithms marks a template that asks for a
	// symmetric algorithm alongside the public key.
	EnrollmentFlagIncludeSymmetricAlgorithms EnrollmentFlags = 1 << 0
	// EnrollmentFlagPendAllRequests marks a template whose requests always wait
	// for an approval decision.
	EnrollmentFlagPendAllRequests EnrollmentFlags = 1 << 1
	// EnrollmentFlagPublishToKRAContainer marks a template whose certificates
	// are archived in the key recovery agent container.
	EnrollmentFlagPublishToKRAContainer EnrollmentFlags = 1 << 2
	// EnrollmentFlagPublishToDS marks a template whose certificates are
	// published to Active Directory.
	EnrollmentFlagPublishToDS EnrollmentFlags = 1 << 3
	// EnrollmentFlagAutoEnrollmentCheckUserDSCertificate marks a template that
	// checks for an existing user certificate before enrolling.
	EnrollmentFlagAutoEnrollmentCheckUserDSCertificate EnrollmentFlags = 1 << 4
	// EnrollmentFlagAutoEnrollment marks a template that may be enrolled
	// without user interaction.
	EnrollmentFlagAutoEnrollment EnrollmentFlags = 1 << 5
)

// String returns the names of the flags that are set, joined with "|".
func (f EnrollmentFlags) String() string {
	return flagNames(uint32(f), []flagName{
		{uint32(EnrollmentFlagIncludeSymmetricAlgorithms), "IncludeSymmetricAlgorithms"},
		{uint32(EnrollmentFlagPendAllRequests), "PendAllRequests"},
		{uint32(EnrollmentFlagPublishToKRAContainer), "PublishToKRAContainer"},
		{uint32(EnrollmentFlagPublishToDS), "PublishToDS"},
		{uint32(EnrollmentFlagAutoEnrollmentCheckUserDSCertificate), "AutoEnrollmentCheckUserDSCertificate"},
		{uint32(EnrollmentFlagAutoEnrollment), "AutoEnrollment"},
	})
}

// PrivateKeyFlags holds the private key flags of a certificate template: how the
// key may be exported or protected.
type PrivateKeyFlags uint32

// Private key flags reported by the enrollment server.
const (
	// PrivateKeyFlagExportable marks a template whose private key may be
	// exported.
	PrivateKeyFlagExportable PrivateKeyFlags = 1 << 4
	// PrivateKeyFlagStrongKeyProtect marks a template whose private key must be
	// protected by strong key protection.
	PrivateKeyFlagStrongKeyProtect PrivateKeyFlags = 1 << 26
	// PrivateKeyFlagAllowPlainExport marks a template whose private key may be
	// exported without protection.
	PrivateKeyFlagAllowPlainExport PrivateKeyFlags = 1 << 27
)

// String returns the names of the flags that are set, joined with "|".
func (f PrivateKeyFlags) String() string {
	return flagNames(uint32(f), []flagName{
		{uint32(PrivateKeyFlagExportable), "Exportable"},
		{uint32(PrivateKeyFlagStrongKeyProtect), "StrongKeyProtect"},
		{uint32(PrivateKeyFlagAllowPlainExport), "AllowPlainExport"},
	})
}

// SubjectFlags holds the subject-name requirements of a certificate template.
//
// The values are the msPKI-Certificate-Name-Flag bits of the template. They are
// a 32-bit bitmask, not an enumeration: a template that builds most of its
// subject from the directory sets several high bits at once, so the server's
// decimal encoding of them is negative.
type SubjectFlags uint32

// Subject name flags reported by the enrollment server.
const (
	// SubjectFlagEnrolleeSuppliesSubject marks a template whose request supplies
	// the subject distinguished name.
	SubjectFlagEnrolleeSuppliesSubject SubjectFlags = 1 << 0
	// SubjectFlagEnrolleeSuppliesSubjectAltName marks a template whose request
	// supplies the subject alternative name.
	SubjectFlagEnrolleeSuppliesSubjectAltName SubjectFlags = 1 << 16
	// SubjectFlagAltRequireDomainDNS marks a template whose subject alternative
	// name must carry the domain DNS name.
	SubjectFlagAltRequireDomainDNS SubjectFlags = 1 << 22
	// SubjectFlagAltRequireSPN marks a template whose subject alternative name
	// must carry a service principal name.
	SubjectFlagAltRequireSPN SubjectFlags = 1 << 23
	// SubjectFlagAltRequireDirectoryGUID marks a template whose subject
	// alternative name must carry the directory GUID.
	SubjectFlagAltRequireDirectoryGUID SubjectFlags = 1 << 24
	// SubjectFlagAltRequireUPN marks a template whose subject alternative name
	// must carry a user principal name.
	SubjectFlagAltRequireUPN SubjectFlags = 1 << 25
	// SubjectFlagAltRequireEmail marks a template whose subject alternative name
	// must carry an email address.
	SubjectFlagAltRequireEmail SubjectFlags = 1 << 26
	// SubjectFlagAltRequireDNS marks a template whose subject alternative name
	// must carry a DNS name.
	SubjectFlagAltRequireDNS SubjectFlags = 1 << 27
	// SubjectFlagRequireDNSAsCN marks a template whose common name is the DNS
	// name of the request.
	SubjectFlagRequireDNSAsCN SubjectFlags = 1 << 28
	// SubjectFlagRequireEmail marks a template whose subject must carry the
	// email address of the request.
	SubjectFlagRequireEmail SubjectFlags = 1 << 29
	// SubjectFlagRequireCommonName marks a template whose subject must carry a
	// common name.
	SubjectFlagRequireCommonName SubjectFlags = 1 << 30
	// SubjectFlagRequireDirectoryPath marks a template whose subject must be
	// copied from the directory.
	SubjectFlagRequireDirectoryPath SubjectFlags = 1 << 31
)

// String returns the names of the flags that are set, joined with "|".
func (f SubjectFlags) String() string {
	return flagNames(uint32(f), []flagName{
		{uint32(SubjectFlagEnrolleeSuppliesSubject), "EnrolleeSuppliesSubject"},
		{uint32(SubjectFlagEnrolleeSuppliesSubjectAltName), "EnrolleeSuppliesSubjectAltName"},
		{uint32(SubjectFlagAltRequireDomainDNS), "AltRequireDomainDNS"},
		{uint32(SubjectFlagAltRequireSPN), "AltRequireSPN"},
		{uint32(SubjectFlagAltRequireDirectoryGUID), "AltRequireDirectoryGUID"},
		{uint32(SubjectFlagAltRequireUPN), "AltRequireUPN"},
		{uint32(SubjectFlagAltRequireEmail), "AltRequireEmail"},
		{uint32(SubjectFlagAltRequireDNS), "AltRequireDNS"},
		{uint32(SubjectFlagRequireDNSAsCN), "RequireDNSAsCN"},
		{uint32(SubjectFlagRequireEmail), "RequireEmail"},
		{uint32(SubjectFlagRequireCommonName), "RequireCommonName"},
		{uint32(SubjectFlagRequireDirectoryPath), "RequireDirectoryPath"},
	})
}

// flagName pairs a bit with the name shown when it is set.
type flagName struct {
	bit  uint32
	name string
}

// flagNames renders the flags of value that match one of known, joined with
// "|". It returns "None" when no known flag is set.
func flagNames(value uint32, known []flagName) string {
	var (
		names    []string
		consumed uint32
	)

	for _, flag := range known {
		if value&flag.bit != 0 {
			names = append(names, flag.name)
			consumed |= flag.bit
		}
	}

	// The template flags are defined by the CA, not by this package, so a bit
	// this package does not name is reported rather than hidden.
	if unknown := value &^ consumed; unknown != 0 {
		names = append(names, fmt.Sprintf("Unknown(0x%08X)", unknown))
	}

	if len(names) == 0 {
		return "None"
	}

	return strings.Join(names, "|")
}

// Field indices of a template option value, in protocol order.
const (
	templateFieldKind             = 0
	templateFieldName             = 1
	templateFieldKeySpec          = 2
	templateFieldKeyFlags         = 3
	templateFieldEnrollmentFlags  = 4
	templateFieldPrivateKeyFlags  = 5
	templateFieldSubjectFlags     = 6
	templateFieldRASignatures     = 7
	templateFieldCryptoProviders  = 8
	templateFieldOID              = 9
	templateFieldMajorVersion     = 10
	templateFieldMinorVersionFlag = 11
	templateFieldMinorVersion     = 12
	templateFieldDisplayName      = 13
	// templateFieldCount is the number of semicolon-separated fields.
	templateFieldCount = 14
)

// ParseTemplateValue parses the option value of a certificate template, as the
// template selection page of the enrollment server encodes it.
//
// The value has fourteen semicolon-separated fields. Only the first thirteen are
// bounded by semicolons in the protocol, so a display name that itself contains
// a semicolon stays intact; a value with fewer fields is rejected.
//
// A malformed numeric field is reported as an error rather than silently
// replaced by zero, so a caller never acts on a template the server described
// differently than the client understood it.
func ParseTemplateValue(raw string) (Template, error) {
	fields := strings.SplitN(raw, ";", templateFieldCount)
	if len(fields) != templateFieldCount {
		return Template{}, fmt.Errorf(
			"adcs: template value %q has %d fields, want %d",
			raw, len(fields), templateFieldCount,
		)
	}

	kind, err := parseTemplateKind(fields[templateFieldKind])
	if err != nil {
		return Template{}, err
	}

	template := Template{
		Kind:        kind,
		Name:        fields[templateFieldName],
		DisplayName: fields[templateFieldDisplayName],
		Raw:         raw,
	}

	keySpec, err := parseTemplateInt(fields[templateFieldKeySpec], "key specification")
	if err != nil {
		return Template{}, err
	}

	keyFlags, err := parseTemplateFlags(fields[templateFieldKeyFlags], "key flags")
	if err != nil {
		return Template{}, err
	}

	enrollmentFlags, err := parseTemplateFlags(fields[templateFieldEnrollmentFlags], "enrollment flags")
	if err != nil {
		return Template{}, err
	}

	privateKeyFlags, err := parseTemplateFlags(fields[templateFieldPrivateKeyFlags], "private key flags")
	if err != nil {
		return Template{}, err
	}

	subjectFlags, err := parseTemplateFlags(fields[templateFieldSubjectFlags], "subject flags")
	if err != nil {
		return Template{}, err
	}

	raSignatures, err := parseTemplateInt(fields[templateFieldRASignatures], "registration authority signatures")
	if err != nil {
		return Template{}, err
	}

	major, err := parseTemplateInt(fields[templateFieldMajorVersion], "certificate type extension major version")
	if err != nil {
		return Template{}, err
	}

	minor, err := parseTemplateInt(fields[templateFieldMinorVersion], "certificate type extension minor version")
	if err != nil {
		return Template{}, err
	}

	template.KeySpec = KeySpec(keySpec)
	template.KeyFlags = KeyFlags(keyFlags)
	template.EnrollmentFlags = EnrollmentFlags(enrollmentFlags)
	template.PrivateKeyFlags = PrivateKeyFlags(privateKeyFlags)
	template.SubjectFlags = SubjectFlags(subjectFlags)
	template.RASignatures = raSignatures
	template.OID = fields[templateFieldOID]
	template.MajorVersion = major
	template.MinorVersion = minor

	if providers := fields[templateFieldCryptoProviders]; providers != "" {
		template.CryptoProviders = strings.Split(providers, "?")
	}

	return template, nil
}

// parseTemplateKind maps the template kind letter onto a [TemplateKind].
func parseTemplateKind(field string) (TemplateKind, error) {
	switch strings.ToUpper(strings.TrimSpace(field)) {
	case "E":
		return TemplateEnterprise, nil
	case "O":
		return TemplateOffline, nil
	default:
		return TemplateEnterprise, fmt.Errorf("adcs: template kind %q is neither %q nor %q", field, "E", "O")
	}
}

// parseTemplateInt parses one signed numeric template field, treating an empty
// field as zero because the server omits the certificate type extension versions
// when the template has no extension.
func parseTemplateInt(field, what string) (int, error) {
	trimmed := strings.TrimSpace(field)
	if trimmed == "" {
		return 0, nil
	}

	value, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("adcs: template %s %q: %w", what, field, err)
	}

	if value < 0 {
		return 0, fmt.Errorf("adcs: template %s %q must not be negative", what, field)
	}

	return value, nil
}

// parseTemplateFlags parses one flag field of a template value.
//
// It parses at 32-bit width so that a server value outside the flag range is
// reported as a malformed template instead of being truncated into different
// flags.
func parseTemplateFlags(field, what string) (uint32, error) {
	trimmed := strings.TrimSpace(field)
	if trimmed == "" {
		return 0, nil
	}

	// The server serialises these bitmasks as signed decimal, so a template with
	// a high bit set arrives negative: the built-in User template reports its
	// subject name flags as -1509949440, which is 0xA6000000. The value is
	// therefore parsed as signed and its bits kept, not rejected.
	value, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("adcs: template %s %q: %w", what, field, err)
	}

	if value < math.MinInt32 || value > math.MaxUint32 {
		return 0, fmt.Errorf("adcs: template %s %q is outside the 32-bit range", what, field)
	}

	return uint32(value), nil
}
