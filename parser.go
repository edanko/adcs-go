package adcs

import (
	"errors"
	"html"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

type KeySpec int
type KeyFlags int
type EnrollmentFlags int
type PrivateKeyFlags int
type SubjectFlags int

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

func (k KeyFlags) String() string {
	var flags []string
	if k&1 != 0 {
		flags = append(flags, "Signature")
	}
	if k&2 != 0 {
		flags = append(flags, "Exchange")
	}
	if k&134217728 != 0 {
		flags = append(flags, "AllowPlainExport")
	}
	if len(flags) == 0 {
		return "None"
	}
	return strings.Join(flags, " | ")
}

func (e EnrollmentFlags) String() string {
	var flags []string
	if e&1 != 0 {
		flags = append(flags, "TemplateOnly")
	}
	if e&32 != 0 {
		flags = append(flags, "MachineType")
	}
	if len(flags) == 0 {
		return "None"
	}
	return strings.Join(flags, " | ")
}

func (p PrivateKeyFlags) String() string {
	var flags []string
	if p&16 != 0 {
		flags = append(flags, "Exportable")
	}
	if p&67108864 != 0 {
		flags = append(flags, "StrongKeyProtect")
	}
	if p&134217728 != 0 {
		flags = append(flags, "AllowPlainExport")
	}
	if len(flags) == 0 {
		return "None"
	}
	return strings.Join(flags, " | ")
}

func (s SubjectFlags) String() string {
	switch s {
	case SubjectFlagDefault:
		return "Optional"
	case SubjectFlagRequired:
		return "Required"
	default:
		return "Unknown"
	}
}

type Parser struct {
	html []byte
}

func NewParser(html []byte) *Parser {
	return &Parser{html: html}
}

func (p *Parser) ParseResponseStatus() (int, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return FAIL, err
	}

	titleText := doc.Find("P#locPageTitle").First().Text()
	bodyText := doc.Find("Body").First().Text()

	if strings.Contains(titleText, "Certificate Issued") || strings.Contains(bodyText, "The certificate you requested was issued to you") {
		return SUCCESS, nil
	}

	if strings.Contains(titleText, "Certificate Pending") || strings.Contains(bodyText, "Your certificate request has been received") {
		return PENDING, nil
	}

	if strings.Contains(titleText, "Certificate Request Denied") || strings.Contains(bodyText, "Your certificate request was denied") {
		return DENIED, nil
	}

	if strings.Contains(bodyText, "Unauthorized: Access is denied due to invalid credentials") {
		return UNAUTHORIZED, nil
	}

	return FAIL, nil
}

func (p *Parser) ParseRequestID() (int, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return -1, err
	}

	status, _ := p.ParseResponseStatus()

	if status == SUCCESS {
		var requestID int
		doc.Find("a").Each(func(i int, s *goquery.Selection) {
			href, exists := s.Attr("href")
			if exists && strings.Contains(href, "certnew.cer?ReqID=") {
				decodedHref := html.UnescapeString(href)
				re := regexp.MustCompile(`ReqID=(\d+)`)
				match := re.FindStringSubmatch(decodedHref)
				if len(match) == 2 {
					val, err := strconv.Atoi(match[1])
					if err == nil {
						requestID = val
					}
				}
			}
		})
		if requestID > 0 {
			return requestID, nil
		}
	}

	if status == PENDING {
		re := regexp.MustCompile(`Your Request Id is (\d+)`)
		match := re.FindStringSubmatch(string(p.html))
		if len(match) == 2 {
			val, err := strconv.Atoi(match[1])
			if err == nil {
				return val, nil
			}
		}
	}

	return -1, errors.New("request ID not found")
}

func (p *Parser) ParseDispositionMessage() (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return "", err
	}

	resultText := doc.Find("P#locInfoReqIDandReason").First().Text()
	if resultText != "" {
		re := regexp.MustCompile(`The disposition message is "(.*?)"`)
		match := re.FindStringSubmatch(resultText)
		if len(match) == 2 {
			return match[1], nil
		}
	}

	return "", errors.New("disposition message not found")
}

func (p *Parser) ParseErrorDetails() (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return "", err
	}

	var errorDetails strings.Builder

	doc.Find("DL DT, DL DD").Each(func(i int, s *goquery.Selection) {
		text := strings.TrimSpace(s.Text())
		if text != "" {
			errorDetails.WriteString(text)
			errorDetails.WriteString("\n")
		}
	})

	result := errorDetails.String()
	if result != "" {
		return result, nil
	}

	return "", errors.New("error details not found")
}

type TemplateInfo struct {
	RealName        string
	DisplayName     string
	KeySpec         KeySpec
	KeyFlags        KeyFlags
	EnrollmentFlags EnrollmentFlags
	PrivateKeyFlags PrivateKeyFlags
	SubjectFlags    SubjectFlags
	RASignature     string
}

// Template data field indices for parsing semicolon-delimited template strings
const (
	TemplateFieldType            = 0  // E or O (Enterprise or Organization)
	TemplateFieldRealName        = 1  // Template name
	TemplateFieldKeySpec         = 2  // Key specification
	TemplateFieldKeyFlags        = 3  // Key flags
	TemplateFieldEnrollmentFlags = 4  // Enrollment flags
	TemplateFieldPrivateKeyFlags = 5  // Private key flags
	TemplateFieldSubjectFlags    = 6  // Subject flags
	TemplateFieldReserved        = 7  // Reserved field
	TemplateFieldCryptoProviders = 8  // Cryptographic providers
	TemplateFieldRASignature     = 9  // RA signature (OID or flags)
	TemplateFieldField10         = 10 // Additional field
	TemplateFieldField11         = 11 // Additional field
	TemplateFieldField12         = 12 // Additional field
	TemplateFieldDisplayName     = 13 // Display name
)

// KeySpec values
const (
	KeySpecRSA KeySpec = iota + 1
	KeySpecDH
	KeySpecDSA
	KeySpecECDH
	KeySpecECDSA
)

// EnrollmentFlags bit values
const (
	EnrollmentFlagTemplateOnly = 1  // 0x00000001
	EnrollmentFlagMachineType  = 32 // 0x00000020
	EnrollmentFlagAddEmail     = 33 // 0x00000021
	EnrollmentFlagAddDNS       = 41 // 0x00000029
)

// PrivateKeyFlags bit values
const (
	PrivateKeyFlagExportable       = 16        // 0x00000010
	PrivateKeyFlagStrongKeyProtect = 67108864  // 0x04000000 (2^26)
	PrivateKeyFlagAllowPlainExport = 134217728 // 0x08000000 (2^27)
)

// SubjectFlags values
const (
	SubjectFlagDefault  = 0
	SubjectFlagRequired = 1
)

func (p *Parser) ParseTemplates() ([]string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return nil, err
	}

	var templates []string

	doc.Find("select#lbCertTemplateID option").Each(func(i int, s *goquery.Selection) {
		value, exists := s.Attr("value")
		if exists && value != "X" {
			templates = append(templates, value)
		}
	})

	if len(templates) == 0 {
		return nil, errors.New("no templates found")
	}

	return templates, nil
}

func (p *Parser) ParseTemplateInfo(data string) (*TemplateInfo, error) {
	fields := strings.Split(data, ";")
	if len(fields) < TemplateFieldDisplayName+1 {
		return nil, errors.New("invalid template data format")
	}

	keySpec, _ := strconv.Atoi(fields[TemplateFieldKeySpec])
	enrollmentFlags, _ := strconv.Atoi(fields[TemplateFieldEnrollmentFlags])
	privateKeyFlags, _ := strconv.Atoi(fields[TemplateFieldPrivateKeyFlags])
	subjectFlags, _ := strconv.Atoi(fields[TemplateFieldSubjectFlags])
	keyFlags, _ := strconv.Atoi(fields[TemplateFieldKeyFlags])

	info := &TemplateInfo{
		RealName:        fields[TemplateFieldRealName],
		DisplayName:     fields[TemplateFieldDisplayName],
		KeySpec:         KeySpec(keySpec),
		KeyFlags:        KeyFlags(keyFlags),
		EnrollmentFlags: EnrollmentFlags(enrollmentFlags),
		PrivateKeyFlags: PrivateKeyFlags(privateKeyFlags),
		SubjectFlags:    SubjectFlags(subjectFlags),
		RASignature:     fields[TemplateFieldRASignature],
	}

	return info, nil
}
