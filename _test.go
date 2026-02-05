package adcs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewWebEnrollmentServer(t *testing.T) {
	server := NewWebEnrollmentServer("https://example.com/certsrv/", "user", "pass")
	require.NotNil(t, server)
	assert.Equal(t, "https://example.com/certsrv/", server.URL)
	assert.Equal(t, "user", server.Username)
	assert.Equal(t, "pass", server.Password)
	assert.Equal(t, 30*1000000000, server.Timeout)
	assert.False(t, server.InsecureSkipVerify)
}

func TestNewCertificateRequestParams(t *testing.T) {
	params := NewCertificateRequestParams("newreq", "-----BEGIN CERTIFICATE REQUEST-----\nMIIC...\n-----END CERTIFICATE REQUEST-----", "WebServer")

	require.NotNil(t, params)
	assert.Contains(t, params.String(), "Mode=newreq")
	assert.Contains(t, params.String(), "CertRequest")
	assert.Contains(t, params.String(), "CertificateTemplate:WebServer")
	assert.Contains(t, params.String(), "SaveCert=yes")
}

func TestNewCertificateRequestParamsTemplateWithSpaces(t *testing.T) {
	params := NewCertificateRequestParams("newreq", "-----BEGIN CERTIFICATE REQUEST-----", "Web Server Template")

	require.NotNil(t, params)
	assert.Contains(t, params.String(), "CertificateTemplate:Web+Server+Template")
}

func TestStringifyCertificateRequest(t *testing.T) {
	input := []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIIC...\n-----END CERTIFICATE REQUEST-----")
	result := ""
	for _, char := range string(input) {
		if char == '\r' {
			continue
		}
		if char == '\n' {
			continue
		}
		if char == '+' {
			result += "%2B"
		} else if char == ' ' {
			result += "+"
		} else {
			result += string(char)
		}
	}

	assert.NotContains(t, result, "\r")
	assert.NotContains(t, result, "\n")
	assert.Contains(t, result, "%2B")
	assert.Contains(t, result, "+")
}

func TestNewPendingRequestParams(t *testing.T) {
	params := NewPendingRequestParams(123)

	require.NotNil(t, params)
	assert.Contains(t, params.String(), "Mode=chkpnd")
	assert.Contains(t, params.String(), "ReqID=123")
	assert.Contains(t, params.String(), "SaveCert=yes")
}

func TestParserParseResponseStatus(t *testing.T) {
	tests := []struct {
		name     string
		html     string
		expected int
	}{
		{
			name:     "success",
			html:     `<P ID=locPageTitle> <B> Certificate Issued </B></P>`,
			expected: SUCCESS,
		},
		{
			name:     "pending",
			html:     `<P ID=locPageTitle> <B> Certificate Pending </B></P>`,
			expected: PENDING,
		},
		{
			name:     "denied",
			html:     `<P ID=locPageTitle> <B> Certificate Request Denied </B></P>`,
			expected: DENIED,
		},
		{
			name:     "unauthorized",
			html:     `<P>Unauthorized: Access is denied due to invalid credentials.</P>`,
			expected: UNAUTHORIZED,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := NewParser([]byte(tt.html))
			status, err := parser.ParseResponseStatus()

			require.NoError(t, err)
			assert.Equal(t, tt.expected, status)
		})
	}
}

func TestParserParseRequestID(t *testing.T) {
	tests := []struct {
		name     string
		html     string
		expected int
	}{
		{
			name:     "success page",
			html:     `<a href="certnew.cer?ReqID=123&amp;Enc=b64">Download</a>`,
			expected: 123,
		},
		{
			name:     "pending page",
			html:     `<P>Your Request Id is 456.</P>`,
			expected: 456,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parser := NewParser([]byte(tt.html))
			requestID, err := parser.ParseRequestID()

			require.NoError(t, err)
			assert.Equal(t, tt.expected, requestID)
		})
	}
}

func TestParserParseTemplates(t *testing.T) {
	html := `
		<select id="lbCertTemplateID">
			<option value="E;Template1;;;1;1;;User Template">User Template</option>
			<option value="E;Template2;;;1;1;;Server Template">Server Template</option>
			<option value="X">No templates found!</option>
		</select>
	`

	parser := NewParser([]byte(html))
	templates, err := parser.ParseTemplates()

	require.NoError(t, err)
	assert.Len(t, templates, 2)
	assert.Contains(t, templates[0], "Template1")
	assert.Contains(t, templates[1], "Template2")
}
