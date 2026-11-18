package adcs

import (
	"strings"
	"testing"
)

// Template option values used by the parser tests and by the fake server. They
// follow the fourteen-field encoding of the enrollment protocol.
const (
	testTemplateEnterprise = "E;WebServer;1;1;0;16;0;0;" +
		"Microsoft Software Key Storage Provider;1.3.6.1.4.1.311.21.7;1;0;0;Web Server"
	testTemplateOffline = "O;OfflineRouter;2;2;32;0;1;1;" +
		"Microsoft RSA SChannel Cryptographic Provider?Microsoft DH SChannel Cryptographic Provider;" +
		";0;0;0;Offline Router"
	testTemplateMinimal = "E;MachineEnrollment;1;3;33;16;1;2;;;0;0;0;Machine Enrollment"
)

func TestParseTemplateValue(t *testing.T) {
	t.Parallel()

	t.Run("enterprise", func(t *testing.T) {
		t.Parallel()

		template, err := ParseTemplateValue(testTemplateEnterprise)
		if err != nil {
			t.Fatalf("ParseTemplateValue() = %v, want no error", err)
		}

		if template.Kind != TemplateEnterprise {
			t.Errorf("Kind = %v, want %v", template.Kind, TemplateEnterprise)
		}

		if template.Name != "WebServer" {
			t.Errorf("Name = %q, want %q", template.Name, "WebServer")
		}

		if template.DisplayName != "Web Server" {
			t.Errorf("DisplayName = %q, want %q", template.DisplayName, "Web Server")
		}

		if template.KeySpec != KeySpecRSA {
			t.Errorf("KeySpec = %v, want %v", template.KeySpec, KeySpecRSA)
		}

		if template.KeyFlags != KeyFlagSignature {
			t.Errorf("KeyFlags = %v, want %v", template.KeyFlags, KeyFlagSignature)
		}

		if template.PrivateKeyFlags != PrivateKeyFlagExportable {
			t.Errorf("PrivateKeyFlags = %v, want %v", template.PrivateKeyFlags, PrivateKeyFlagExportable)
		}

		if template.SubjectFlags != 0 {
			t.Errorf("SubjectFlags = %v, want no flags", template.SubjectFlags)
		}

		if template.OID != "1.3.6.1.4.1.311.21.7" {
			t.Errorf("OID = %q, want the certificate type extension OID", template.OID)
		}

		if template.MajorVersion != 1 || template.MinorVersion != 0 {
			t.Errorf("extension version = %d.%d, want 1.0", template.MajorVersion, template.MinorVersion)
		}

		if len(template.CryptoProviders) != 1 {
			t.Errorf("CryptoProviders = %v, want one provider", template.CryptoProviders)
		}

		if template.Raw != testTemplateEnterprise {
			t.Errorf("Raw = %q, want the parsed value", template.Raw)
		}
	})

	t.Run("offline with several providers", func(t *testing.T) {
		t.Parallel()

		template, err := ParseTemplateValue(testTemplateOffline)
		if err != nil {
			t.Fatalf("ParseTemplateValue() = %v, want no error", err)
		}

		if template.Kind != TemplateOffline {
			t.Errorf("Kind = %v, want %v", template.Kind, TemplateOffline)
		}

		if template.KeySpec != KeySpecDH {
			t.Errorf("KeySpec = %v, want %v", template.KeySpec, KeySpecDH)
		}

		if template.EnrollmentFlags != EnrollmentFlagAutoEnrollment {
			t.Errorf("EnrollmentFlags = %v, want %v", template.EnrollmentFlags, EnrollmentFlagAutoEnrollment)
		}

		if template.SubjectFlags != SubjectFlagEnrolleeSuppliesSubject {
			t.Errorf("SubjectFlags = %v, want %v", template.SubjectFlags, SubjectFlagEnrolleeSuppliesSubject)
		}

		if template.RASignatures != 1 {
			t.Errorf("RASignatures = %d, want 1", template.RASignatures)
		}

		want := []string{
			"Microsoft RSA SChannel Cryptographic Provider",
			"Microsoft DH SChannel Cryptographic Provider",
		}

		if len(template.CryptoProviders) != len(want) {
			t.Fatalf("CryptoProviders = %v, want %v", template.CryptoProviders, want)
		}

		for index, provider := range want {
			if template.CryptoProviders[index] != provider {
				t.Errorf("CryptoProviders[%d] = %q, want %q", index, template.CryptoProviders[index], provider)
			}
		}

		if template.OID != "" {
			t.Errorf("OID = %q, want empty", template.OID)
		}
	})

	t.Run("combined flags", func(t *testing.T) {
		t.Parallel()

		template, err := ParseTemplateValue(testTemplateMinimal)
		if err != nil {
			t.Fatalf("ParseTemplateValue() = %v, want no error", err)
		}

		if template.KeyFlags != KeyFlagSignature|KeyFlagExchange {
			t.Errorf("KeyFlags = %v, want both key usage flags", template.KeyFlags)
		}

		if template.EnrollmentFlags != EnrollmentFlagIncludeSymmetricAlgorithms|EnrollmentFlagAutoEnrollment {
			t.Errorf("EnrollmentFlags = %v, want both enrollment flags", template.EnrollmentFlags)
		}

		if template.CryptoProviders != nil {
			t.Errorf("CryptoProviders = %v, want nil", template.CryptoProviders)
		}
	})

	t.Run("display name containing a separator", func(t *testing.T) {
		t.Parallel()

		template, err := ParseTemplateValue("E;T;1;1;0;0;0;0;;;;0;0;Display;with;semicolon")
		if err != nil {
			t.Fatalf("ParseTemplateValue() = %v, want no error", err)
		}

		if template.DisplayName != "Display;with;semicolon" {
			t.Errorf("DisplayName = %q, want the remainder of the value", template.DisplayName)
		}
	})

	t.Run("invalid values", func(t *testing.T) {
		t.Parallel()

		tests := map[string]string{
			"empty":              "",
			"too few fields":     "E;WebServer;1;1",
			"unknown kind":       "Z;WebServer;1;1;0;0;0;0;;;0;0;0;Web Server",
			"non-numeric key":    "E;WebServer;rsa;1;0;0;0;0;;;0;0;0;Web Server",
			"key flag overflow":  "E;WebServer;1;1;0;4294967296;0;0;;;0;0;0;Web Server",
			"enrollment garbage": "E;WebServer;1;1;many;0;0;0;;;0;0;0;Web Server",
			"negative key spec":  "E;WebServer;-1;1;0;0;0;0;;;0;0;0;Web Server",
		}

		for name, value := range tests {
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				if _, err := ParseTemplateValue(value); err == nil {
					t.Fatalf("ParseTemplateValue(%q) = nil error, want an error", value)
				}
			})
		}
	})
}

func TestKeySpecString(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		spec KeySpec
		want string
	}{
		"rsa":        {spec: KeySpecRSA, want: "RSA"},
		"dh":         {spec: KeySpecDH, want: "DH"},
		"dsa":        {spec: KeySpecDSA, want: "DSA"},
		"ecdh":       {spec: KeySpecECDH, want: "ECDH"},
		"ecdsa":      {spec: KeySpecECDSA, want: "ECDSA"},
		"zero":       {spec: 0, want: "Unknown"},
		"unassigned": {spec: KeySpec(9), want: "Unknown"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := test.spec.String(); got != test.want {
				t.Errorf("KeySpec(%d).String() = %q, want %q", int(test.spec), got, test.want)
			}
		})
	}
}

func TestFlagStrings(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		got  string
		want string
	}{
		"no key flag":           {got: KeyFlags(0).String(), want: "None"},
		"signature":             {got: KeyFlagSignature.String(), want: "Signature"},
		"exchange":              {got: KeyFlagExchange.String(), want: "Exchange"},
		"both key flags":        {got: (KeyFlagSignature | KeyFlagExchange).String(), want: "Signature|Exchange"},
		"unknown key flag":      {got: KeyFlags(1 << 30).String(), want: "Unknown(0x40000000)"},
		"symmetric algorithms":  {got: EnrollmentFlagIncludeSymmetricAlgorithms.String(), want: "IncludeSymmetricAlgorithms"},
		"pend all":              {got: EnrollmentFlagPendAllRequests.String(), want: "PendAllRequests"},
		"auto enrollment":       {got: EnrollmentFlagAutoEnrollment.String(), want: "AutoEnrollment"},
		"no enrollment flag":    {got: EnrollmentFlags(0).String(), want: "None"},
		"exportable":            {got: PrivateKeyFlagExportable.String(), want: "Exportable"},
		"strong protect":        {got: PrivateKeyFlagStrongKeyProtect.String(), want: "StrongKeyProtect"},
		"plain export":          {got: PrivateKeyFlagAllowPlainExport.String(), want: "AllowPlainExport"},
		"no private key flag":   {got: PrivateKeyFlags(0).String(), want: "None"},
		"all private key flags": {got: PrivateKeyFlags(1<<4 | 1<<26 | 1<<27).String(), want: "Exportable|StrongKeyProtect|AllowPlainExport"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if test.got != test.want {
				t.Errorf("String() = %q, want %q", test.got, test.want)
			}
		})
	}
}

func TestSubjectFlagsString(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flags SubjectFlags
		want  string
	}{
		"none":                      {flags: 0, want: "None"},
		"enrollee supplies subject": {flags: SubjectFlagEnrolleeSuppliesSubject, want: "EnrolleeSuppliesSubject"},
		// The built-in User template of a real IIS deployment reports these:
		// -1509949440 as a signed decimal, which is 0xA6000000.
		"real user template": {
			flags: SubjectFlags(0xA6000000),
			want:  "AltRequireUPN|AltRequireEmail|RequireEmail|RequireDirectoryPath",
		},
		"unnamed bit": {flags: SubjectFlags(1 << 3), want: "Unknown(0x00000008)"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := test.flags.String(); got != test.want {
				t.Errorf("SubjectFlags(%d).String() = %q, want %q", int(test.flags), got, test.want)
			}
		})
	}
}

func FuzzParseTemplateValue(f *testing.F) {
	f.Add(testTemplateEnterprise)
	f.Add(testTemplateOffline)
	f.Add(testTemplateMinimal)
	f.Add("")
	f.Add("E;T;1;1;0;0;0;0;;;;0;0;Display;with;semicolon")
	f.Add(";;;;;;;;;;;;;")
	f.Add("O;a;99999999999999999999;1;0;0;0;0;;;0;0;0;b")

	f.Fuzz(func(t *testing.T, raw string) {
		template, err := ParseTemplateValue(raw)
		if err != nil {
			return
		}

		if template.Raw != raw {
			t.Fatalf("Raw = %q, want %q", template.Raw, raw)
		}

		if template.Kind != TemplateEnterprise && template.Kind != TemplateOffline {
			t.Fatalf("Kind = %v, want a known template kind", template.Kind)
		}

		if !strings.Contains(raw, ";") {
			t.Fatalf("accepted %q without a separator", raw)
		}
	})
}

// TestParseTemplateValueRealDeployment pins the encoding observed on a real IIS
// 10.0 / ADCS deployment. Its built-in templates serialise the subject name
// flags bitmask as signed decimal, so the field arrives negative; rejecting
// that as invalid made the client unable to list a stock CA's templates.
func TestParseTemplateValueRealDeployment(t *testing.T) {
	t.Parallel()

	const userTemplate = "E;User;1;1;41;16;-1509949440;0;" +
		"Microsoft Enhanced Cryptographic Provider v1.0?Microsoft Base Cryptographic Provider v1.0;" +
		";;;;User"

	template, err := ParseTemplateValue(userTemplate)
	if err != nil {
		t.Fatalf("ParseTemplateValue() error = %v, want no error", err)
	}

	if template.Name != "User" {
		t.Errorf("Name = %q, want %q", template.Name, "User")
	}

	if template.DisplayName != "User" {
		t.Errorf("DisplayName = %q, want %q", template.DisplayName, "User")
	}

	if template.SubjectFlags != SubjectFlags(0xA6000000) {
		t.Errorf("SubjectFlags = %#x, want %#x", uint32(template.SubjectFlags), uint32(0xA6000000))
	}

	wantSubject := "AltRequireUPN|AltRequireEmail|RequireEmail|RequireDirectoryPath"
	if got := template.SubjectFlags.String(); got != wantSubject {
		t.Errorf("SubjectFlags.String() = %q, want %q", got, wantSubject)
	}

	if template.PrivateKeyFlags != PrivateKeyFlagExportable {
		t.Errorf("PrivateKeyFlags = %v, want %v", template.PrivateKeyFlags, PrivateKeyFlagExportable)
	}

	wantEnrollment := EnrollmentFlagIncludeSymmetricAlgorithms |
		EnrollmentFlagPublishToDS |
		EnrollmentFlagAutoEnrollment
	if template.EnrollmentFlags != wantEnrollment {
		t.Errorf("EnrollmentFlags = %v, want %v", template.EnrollmentFlags, wantEnrollment)
	}

	if len(template.CryptoProviders) != 2 {
		t.Errorf("CryptoProviders = %v, want two providers", template.CryptoProviders)
	}
}
