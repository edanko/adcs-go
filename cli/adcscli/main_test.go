package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/edanko/adcs-go"
)

// Placeholders only: no real hosts, accounts or passwords appear in tests.
const (
	testURL      = "https://ca.example.com/certsrv/"
	testUser     = `EXAMPLE\svc-adcs`
	testPassword = "changeme"
)

const (
	testCSRPEM  = "-----BEGIN CERTIFICATE REQUEST-----\nZmFrZS1jc3I=\n-----END CERTIFICATE REQUEST-----\n"
	testCertPEM = "-----BEGIN CERTIFICATE-----\nZmFrZS1jZXJ0\n-----END CERTIFICATE-----\n"
)

// errNotImplemented is returned by a fake method a test did not script, so an
// unexpected call fails with a clear message instead of a nil dereference.
var errNotImplemented = errors.New("fakeClient: method not scripted for this test")

// fakeClient is a scriptable enrollmentClient.
type fakeClient struct {
	config adcs.Config
	newErr error

	submit       func(ctx context.Context, csr []byte, template string) (*adcs.Response, error)
	checkPending func(ctx context.Context, requestID int) (*adcs.Response, error)
	cert         func(ctx context.Context, requestID int) ([]byte, error)
	caCert       func(ctx context.Context) ([]byte, error)
	chain        func(ctx context.Context, requestID int) ([]byte, error)
	crl          func(ctx context.Context) ([]byte, error)
	deltaCRL     func(ctx context.Context) ([]byte, error)
	templates    func(ctx context.Context) ([]adcs.Template, error)
}

func (f *fakeClient) SubmitRequest(ctx context.Context, csr []byte, template string) (*adcs.Response, error) {
	if f.submit == nil {
		return nil, errNotImplemented
	}
	return f.submit(ctx, csr, template)
}

func (f *fakeClient) CheckPendingRequest(ctx context.Context, requestID int) (*adcs.Response, error) {
	if f.checkPending == nil {
		return nil, errNotImplemented
	}
	return f.checkPending(ctx, requestID)
}

func (f *fakeClient) GetCertificate(ctx context.Context, requestID int) ([]byte, error) {
	if f.cert == nil {
		return nil, errNotImplemented
	}
	return f.cert(ctx, requestID)
}

func (f *fakeClient) GetCACertificate(ctx context.Context) ([]byte, error) {
	if f.caCert == nil {
		return nil, errNotImplemented
	}
	return f.caCert(ctx)
}

func (f *fakeClient) GetCertificateChain(ctx context.Context, requestID int) ([]byte, error) {
	if f.chain == nil {
		return nil, errNotImplemented
	}
	return f.chain(ctx, requestID)
}

func (f *fakeClient) GetCRL(ctx context.Context) ([]byte, error) {
	if f.crl == nil {
		return nil, errNotImplemented
	}
	return f.crl(ctx)
}

func (f *fakeClient) GetDeltaCRL(ctx context.Context) ([]byte, error) {
	if f.deltaCRL == nil {
		return nil, errNotImplemented
	}
	return f.deltaCRL(ctx)
}

func (f *fakeClient) ListTemplates(ctx context.Context) ([]adcs.Template, error) {
	if f.templates == nil {
		return nil, errNotImplemented
	}
	return f.templates(ctx)
}

// factory returns a client constructor that records the configuration it was
// given, so tests can assert how flags mapped onto adcs.Config.
func (f *fakeClient) factory() func(adcs.Config) (enrollmentClient, error) {
	return func(cfg adcs.Config) (enrollmentClient, error) {
		f.config = cfg
		if f.newErr != nil {
			return nil, f.newErr
		}
		return f, nil
	}
}

// newTestApp wires an app to in-memory streams, a fixed environment and the
// given client constructor. A nil constructor fails if a client is built at all,
// which proves the command rejected its input before touching the network.
func newTestApp(
	env map[string]string,
	stdin string,
	factory func(adcs.Config) (enrollmentClient, error),
) (*app, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	if factory == nil {
		factory = func(adcs.Config) (enrollmentClient, error) {
			return nil, errors.New("test: a client must not be constructed")
		}
	}
	return &app{
		stdout:    &stdout,
		stderr:    &stderr,
		stdin:     bufio.NewReader(strings.NewReader(stdin)),
		getenv:    func(key string) string { return env[key] },
		newClient: factory,
	}, &stdout, &stderr
}

// globalArgs is the flag prefix every command needs to reach the client.
var globalArgs = []string{
	"-url", testURL,
	"-username", testUser,
	"-password", testPassword,
}

// withGlobal returns args prefixed with the global flags every command needs.
func withGlobal(args ...string) []string {
	return append(append([]string{}, globalArgs...), args...)
}

// checkContains reports every wanted substring missing from got.
func checkContains(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output %q does not contain %q", got, want)
		}
	}
}

func TestVersionCommand(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{"command", []string{"version"}},
		{"short flag", []string{"-v"}},
		{"long flag", []string{"-version"}},
		// -v must win over the command: no client is constructed here.
		{"flag wins over command", []string{"-v", "new", "-template", "WebServer"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newTestApp(nil, "", nil)
			if code := cmd.run(t.Context(), tt.args); code != exitOK {
				t.Fatalf("run(%v) = %d, want %d (stderr: %s)", tt.args, code, exitOK, stderr.String())
			}
			checkContains(t, stdout.String(), programName+" ", "library ", runtime.Version())
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

func TestVersionLine(t *testing.T) {
	t.Parallel()
	line := versionLine()
	checkContains(t, line, programName, "library", runtime.GOOS, runtime.GOARCH)
	if strings.Contains(line, "(devel)") {
		t.Errorf("versionLine() = %q, want a cleaned version", line)
	}
}

func TestRunUsageErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		stdin      string
		wantCode   int
		wantStderr []string
	}{
		{
			name:       "no command",
			wantCode:   exitError,
			wantStderr: []string{"no command given", "Usage:"},
		},
		{
			name:       "unknown command",
			args:       []string{"bogus"},
			wantCode:   exitError,
			wantStderr: []string{`unknown command "bogus"`},
		},
		{
			name:       "undefined global flag",
			args:       []string{"-bogus"},
			wantCode:   exitError,
			wantStderr: []string{"flag provided but not defined"},
		},
		{
			name:       "global flag after command",
			args:       []string{"new", "-url", testURL},
			wantCode:   exitError,
			wantStderr: []string{"-url is a global flag", "must precede the command"},
		},
		{
			name:       "new without CSR",
			args:       []string{"new", "-template", "WebServer"},
			wantCode:   exitError,
			wantStderr: []string{"certificate signing request is required"},
		},
		{
			name:       "new with both CSR sources",
			args:       []string{"new", "-template", "WebServer", "-csr", "device.csr", "-stdin"},
			wantCode:   exitError,
			wantStderr: []string{"-csr and -stdin are mutually exclusive"},
		},
		{
			name:       "new without template",
			args:       []string{"new", "-csr", "device.csr"},
			wantCode:   exitError,
			wantStderr: []string{"-template is required"},
		},
		{
			name:       "new positional argument",
			args:       []string{"new", "-template", "WebServer", "-csr", "device.csr", "extra"},
			wantCode:   exitError,
			wantStderr: []string{"new takes no positional arguments"},
		},
		{
			name:       "pending without requestid",
			args:       []string{"pending"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "pending with zero requestid",
			args:       []string{"pending", "-requestid", "0"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "chain without requestid",
			args:       []string{"chain"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "ca-cert positional argument",
			args:       []string{"ca-cert", "extra"},
			wantCode:   exitError,
			wantStderr: []string{"ca-cert takes no positional arguments"},
		},
		{
			name:       "version positional argument",
			args:       []string{"version", "extra"},
			wantCode:   exitError,
			wantStderr: []string{"version takes no arguments"},
		},
		{
			name:       "insecure with root-ca",
			args:       []string{"-url", testURL, "-insecure", "-root-ca", "ca.pem", "ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"-insecure and -root-ca are mutually exclusive"},
		},
		{
			name:       "missing url",
			args:       []string{"ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"missing -url"},
		},
		{
			name:       "negative retry attempts",
			args:       []string{"-url", testURL, "-retry-attempts", "-1", "ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"-retry-attempts must not be negative"},
		},
		{
			name:       "username without password",
			args:       []string{"-url", testURL, "-username", testUser, "ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"a password is required with a username"},
		},
		{
			name:       "password without username",
			args:       []string{"-url", testURL, "-password", testPassword, "ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"a username is required with a password"},
		},
		{
			name:       "conflicting password sources",
			args:       []string{"-url", testURL, "-username", testUser, "-password-stdin", "ca-cert"},
			env:        map[string]string{envPassword: testPassword},
			stdin:      testPassword + "\n",
			wantCode:   exitError,
			wantStderr: []string{"conflicting password sources", "-password-stdin", envPassword},
		},
		{
			name: "invalid auth mode",
			args: []string{
				"-url", testURL, "-username", testUser, "-password", testPassword,
				"-auth", "kerberos", "ca-cert",
			},
			wantCode:   exitError,
			wantStderr: []string{`invalid -auth "kerberos"`, "auto, basic or ntlm"},
		},
		{
			name:       "explicit auth mode without credentials",
			args:       []string{"-url", testURL, "-auth", "ntlm", "ca-cert"},
			wantCode:   exitError,
			wantStderr: []string{"-auth ntlm requires -username and a password"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newTestApp(tt.env, tt.stdin, nil)
			if code := cmd.run(t.Context(), tt.args); code != tt.wantCode {
				t.Fatalf(
					"run(%v) = %d, want %d (stderr: %s)",
					tt.args,
					code,
					tt.wantCode,
					stderr.String(),
				)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on a usage error", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr...)
		})
	}
}

func TestParseGlobal(t *testing.T) {
	t.Parallel()

	cmd, _, _ := newTestApp(nil, "", nil)
	opts, rest, err := cmd.parseGlobal([]string{
		"--url=" + testURL,
		"-timeout", "5s",
		"-retry-attempts", "2",
		"new", "-template", "WebServer",
	})
	if err != nil {
		t.Fatalf("parseGlobal() error = %v", err)
	}
	if opts.url != testURL {
		t.Errorf("url = %q, want %q", opts.url, testURL)
	}
	if opts.retryAttempts != 2 {
		t.Errorf("retryAttempts = %d, want 2", opts.retryAttempts)
	}
	wantRest := []string{"new", "-template", "WebServer"}
	if strings.Join(rest, " ") != strings.Join(wantRest, " ") {
		t.Errorf("rest = %v, want %v", rest, wantRest)
	}
}

func TestHelp(t *testing.T) {
	t.Parallel()

	t.Run("global", func(t *testing.T) {
		t.Parallel()
		cmd, stdout, stderr := newTestApp(nil, "", nil)
		if code := cmd.run(t.Context(), []string{"-h"}); code != exitOK {
			t.Fatalf("run(-h) = %d, want %d", code, exitOK)
		}
		checkContains(
			t,
			stdout.String(),
			"Usage:",
			"Global flags",
			"Credentials",
			"Commands:",
			"Exit codes:",
			"0  success",
			"1  usage error",
			"2  the certificate request is still pending",
			"3  the certificate request was denied",
			"4  the certificate was issued out of band",
			envPassword,
			envPasswordFile,
			"ca.example.com",
			`EXAMPLE\svc-adcs`,
		)
		if stderr.Len() != 0 {
			t.Errorf("stderr = %q, want empty", stderr.String())
		}
	})

	for _, command := range commandOrder {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newTestApp(nil, "", nil)
			if code := cmd.run(t.Context(), []string{command, "-h"}); code != exitOK {
				t.Fatalf("run(%s -h) = %d, want %d (stderr: %s)", command, code, exitOK, stderr.String())
			}
			checkContains(t, stdout.String(), "Usage:", "Global flags")
			if command != "version" {
				checkContains(t, stdout.String(), "Flags:")
			}
		})
	}

	t.Run("double dash help", func(t *testing.T) {
		t.Parallel()
		cmd, stdout, _ := newTestApp(nil, "", nil)
		if code := cmd.run(t.Context(), []string{"--help"}); code != exitOK {
			t.Fatalf("run(--help) = %d, want %d", code, exitOK)
		}
		checkContains(t, stdout.String(), "Usage:")
	})
}

func TestNewIssuedToStdout(t *testing.T) {
	t.Parallel()

	var (
		gotCSR      []byte
		gotTemplate string
	)
	fake := &fakeClient{
		submit: func(_ context.Context, csr []byte, template string) (*adcs.Response, error) {
			gotCSR = bytes.Clone(csr)
			gotTemplate = template
			return &adcs.Response{
				Status:      adcs.StatusIssued,
				RequestID:   7,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newTestApp(nil, testCSRPEM, fake.factory())
	code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin"))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if string(gotCSR) != testCSRPEM {
		t.Errorf("submitted CSR = %q, want %q", gotCSR, testCSRPEM)
	}
	if gotTemplate != "WebServer" {
		t.Errorf("template = %q, want %q", gotTemplate, "WebServer")
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want the certificate bytes %q", stdout.String(), testCertPEM)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestNewPasswordStdinAndCSRShareStdin(t *testing.T) {
	t.Parallel()

	var gotCSR []byte
	fake := &fakeClient{
		submit: func(_ context.Context, csr []byte, _ string) (*adcs.Response, error) {
			gotCSR = bytes.Clone(csr)
			return &adcs.Response{
				Status:      adcs.StatusIssued,
				RequestID:   1,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	// The password is the first line; the CSR is everything after it.
	stdin := testPassword + "\n" + testCSRPEM
	cmd, stdout, stderr := newTestApp(nil, stdin, fake.factory())
	code := cmd.run(t.Context(), []string{
		"-url", testURL,
		"-username", testUser,
		"-password-stdin",
		"new", "-template", "WebServer", "-stdin",
	})
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if fake.config.Password != testPassword {
		t.Errorf("config.Password = %q, want %q", fake.config.Password, testPassword)
	}
	if string(gotCSR) != testCSRPEM {
		t.Errorf("submitted CSR = %q, want %q (password line must not leak into the CSR)", gotCSR, testCSRPEM)
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
	}
}

func TestNewFromFileToFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	csrPath := filepath.Join(dir, "device.csr")
	if err := os.WriteFile(csrPath, []byte(testCSRPEM), 0o600); err != nil {
		t.Fatalf("writing CSR fixture: %v", err)
	}
	outPath := filepath.Join(dir, "device.pem")

	fake := &fakeClient{
		submit: func(context.Context, []byte, string) (*adcs.Response, error) {
			return &adcs.Response{
				Status:      adcs.StatusIssued,
				RequestID:   3,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-csr", csrPath, "-out", outPath))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty when -out is used", stdout.String())
	}
	written, err := os.ReadFile(outPath) //nolint:gosec // G304: the test reads back the file it just wrote.
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}
	if string(written) != testCertPEM {
		t.Errorf("output file = %q, want %q", written, testCertPEM)
	}
}

func TestNewEmptyCSR(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{}
	cmd, _, stderr := newTestApp(nil, " \n", fake.factory())
	code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin"))
	if code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "certificate signing request is empty")
}

func TestNewResponseStatusCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		response   *adcs.Response
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "issued",
			response:   &adcs.Response{Status: adcs.StatusIssued, RequestID: 1, Certificate: []byte(testCertPEM)},
			wantCode:   exitOK,
			wantStdout: testCertPEM,
		},
		{
			name:       "pending",
			response:   &adcs.Response{Status: adcs.StatusPending, RequestID: 2},
			wantCode:   exitPending,
			wantStderr: "still pending",
		},
		{
			name: "denied",
			response: &adcs.Response{
				Status:             adcs.StatusDenied,
				RequestID:          3,
				DispositionMessage: "denied by policy",
			},
			wantCode:   exitDenied,
			wantStderr: "denied by policy",
		},
		{
			name:       "out of band",
			response:   &adcs.Response{Status: adcs.StatusOutOfBand, RequestID: 4},
			wantCode:   exitOutOfBand,
			wantStderr: "out of band",
		},
		{
			name:       "server error with details",
			response:   &adcs.Response{Status: adcs.StatusError, RequestID: 5, Details: "Template: not found"},
			wantCode:   exitError,
			wantStderr: "Template: not found",
		},
		{
			name:       "unknown status",
			response:   &adcs.Response{Status: adcs.StatusUnknown, RequestID: 6},
			wantCode:   exitError,
			wantStderr: "request 6",
		},
		{
			name:       "unauthorized status",
			response:   &adcs.Response{Status: adcs.StatusUnauthorized, RequestID: 7},
			wantCode:   exitError,
			wantStderr: "request 7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			response := tt.response
			fake := &fakeClient{
				submit: func(context.Context, []byte, string) (*adcs.Response, error) {
					return response, nil
				},
			}
			cmd, stdout, stderr := newTestApp(nil, testCSRPEM, fake.factory())
			code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin"))
			if code != tt.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if stdout.String() != tt.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantStderr != "" {
				checkContains(t, stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestNewFetchesCertificateWhenResponseLacksIt(t *testing.T) {
	t.Parallel()

	var gotRequestID int
	fake := &fakeClient{
		submit: func(context.Context, []byte, string) (*adcs.Response, error) {
			return &adcs.Response{Status: adcs.StatusIssued, RequestID: 9}, nil
		},
		cert: func(_ context.Context, requestID int) ([]byte, error) {
			gotRequestID = requestID
			return []byte(testCertPEM), nil
		},
	}

	cmd, stdout, stderr := newTestApp(nil, testCSRPEM, fake.factory())
	if code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin")); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if gotRequestID != 9 {
		t.Errorf("GetCertificate requestID = %d, want 9", gotRequestID)
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
	}
}

func TestNewIssuedWithoutCertificate(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{
		submit: func(context.Context, []byte, string) (*adcs.Response, error) {
			return &adcs.Response{Status: adcs.StatusIssued, RequestID: 0}, nil
		},
	}
	cmd, stdout, stderr := newTestApp(nil, testCSRPEM, fake.factory())
	if code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin")); code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
	checkContains(t, stderr.String(), "returned no certificate")
}

// TestNewErrorExitCodes covers errors returned instead of a response. The
// legacy CLI answered every hard error with the pending exit code; these cases
// pin the fixed mapping.
func TestNewErrorExitCodes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantStderr string
	}{
		{
			name:       "denied disposition",
			err:        &adcs.DispositionError{Status: adcs.StatusDenied, RequestID: 4, Message: "no key archiving"},
			wantCode:   exitDenied,
			wantStderr: "no key archiving",
		},
		{
			name:       "pending disposition",
			err:        &adcs.DispositionError{Status: adcs.StatusPending, RequestID: 5},
			wantCode:   exitPending,
			wantStderr: "adcscli:",
		},
		{
			name:       "out of band disposition",
			err:        &adcs.DispositionError{Status: adcs.StatusOutOfBand, RequestID: 6},
			wantCode:   exitOutOfBand,
			wantStderr: "adcscli:",
		},
		{
			name:       "wrapped denied sentinel",
			err:        fmt.Errorf("submitting: %w", adcs.ErrRequestDenied),
			wantCode:   exitDenied,
			wantStderr: "submitting",
		},
		{
			name:       "unauthorized",
			err:        fmt.Errorf("submitting: %w", adcs.ErrUnauthorized),
			wantCode:   exitError,
			wantStderr: "unauthorized",
		},
		{
			name:       "invalid CSR",
			err:        fmt.Errorf("submitting: %w", adcs.ErrInvalidCSR),
			wantCode:   exitError,
			wantStderr: "invalid certificate signing request",
		},
		{
			name:       "not found",
			err:        fmt.Errorf("submitting: %w", adcs.ErrNotFound),
			wantCode:   exitError,
			wantStderr: "not found",
		},
		{
			name:       "http error with body",
			err:        &adcs.HTTPError{StatusCode: 500, Status: "500 Internal Server Error", Body: "server exploded"},
			wantCode:   exitError,
			wantStderr: "server exploded",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			submitErr := tt.err
			fake := &fakeClient{
				submit: func(context.Context, []byte, string) (*adcs.Response, error) {
					return nil, submitErr
				},
			}
			cmd, stdout, stderr := newTestApp(nil, testCSRPEM, fake.factory())
			code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin"))
			if code != tt.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on error", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr)
		})
	}
}

func TestNewNilResponse(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{
		submit: func(context.Context, []byte, string) (*adcs.Response, error) {
			return nil, nil
		},
	}
	cmd, _, stderr := newTestApp(nil, testCSRPEM, fake.factory())
	if code := cmd.run(t.Context(), withGlobal("new", "-template", "WebServer", "-stdin")); code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "no response")
}

func TestPending(t *testing.T) {
	t.Parallel()

	t.Run("issued", func(t *testing.T) {
		t.Parallel()
		var gotRequestID int
		fake := &fakeClient{
			checkPending: func(_ context.Context, requestID int) (*adcs.Response, error) {
				gotRequestID = requestID
				return &adcs.Response{
					Status:      adcs.StatusIssued,
					RequestID:   requestID,
					Certificate: []byte(testCertPEM),
				}, nil
			},
		}
		cmd, stdout, stderr := newTestApp(nil, "", fake.factory())
		if code := cmd.run(t.Context(), withGlobal("pending", "-requestid", "42")); code != exitOK {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
		}
		if gotRequestID != 42 {
			t.Errorf("CheckPendingRequest requestID = %d, want 42", gotRequestID)
		}
		if stdout.String() != testCertPEM {
			t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
		}
	})

	t.Run("still pending", func(t *testing.T) {
		t.Parallel()
		fake := &fakeClient{
			checkPending: func(_ context.Context, requestID int) (*adcs.Response, error) {
				return &adcs.Response{Status: adcs.StatusPending, RequestID: requestID}, nil
			},
		}
		cmd, stdout, stderr := newTestApp(nil, "", fake.factory())
		if code := cmd.run(t.Context(), withGlobal("pending", "-requestid", "42")); code != exitPending {
			t.Fatalf("run() = %d, want %d", code, exitPending)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
		checkContains(t, stderr.String(), "still pending", "42")
	})

	t.Run("denied", func(t *testing.T) {
		t.Parallel()
		fake := &fakeClient{
			checkPending: func(context.Context, int) (*adcs.Response, error) {
				return nil, &adcs.DispositionError{Status: adcs.StatusDenied, RequestID: 42}
			},
		}
		cmd, _, stderr := newTestApp(nil, "", fake.factory())
		if code := cmd.run(t.Context(), withGlobal("pending", "-requestid", "42")); code != exitDenied {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitDenied, stderr.String())
		}
		checkContains(t, stderr.String(), "checking request 42")
	})
}

func TestTemplates(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{
		templates: func(context.Context) ([]adcs.Template, error) {
			return []adcs.Template{
				{
					Kind:            adcs.TemplateEnterprise,
					Name:            "WebServer",
					DisplayName:     "Web Server",
					KeySpec:         adcs.KeySpecRSA,
					KeyFlags:        adcs.KeyFlagSignature,
					EnrollmentFlags: adcs.EnrollmentFlagAutoEnrollment,
					PrivateKeyFlags: adcs.PrivateKeyFlagExportable,
					SubjectFlags:    adcs.SubjectFlagEnrolleeSuppliesSubject,
					RASignatures:    0,
					CryptoProviders: []string{"Microsoft RSA", "Microsoft Software"},
					OID:             "1.3.6.1.4.1.311.21.8.1",
					MajorVersion:    1,
					MinorVersion:    2,
				},
				{
					Kind:        adcs.TemplateOffline,
					Name:        "OfflineRequest",
					DisplayName: "Offline Request",
				},
			}, nil
		},
	}

	cmd, stdout, stderr := newTestApp(nil, "", fake.factory())
	if code := cmd.run(t.Context(), withGlobal("templates")); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	checkContains(
		t,
		stdout.String(),
		"NAME",
		"KIND",
		"WebServer",
		"Enterprise",
		"OfflineRequest",
		"Offline",
		"1.2",
		"1.3.6.1.4.1.311.21.8.1",
	)
}

func TestTemplatesToFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	outPath := filepath.Join(dir, "templates.txt")
	fake := &fakeClient{
		templates: func(context.Context) ([]adcs.Template, error) {
			return []adcs.Template{{Kind: adcs.TemplateEnterprise, Name: "WebServer"}}, nil
		},
	}

	cmd, stdout, stderr := newTestApp(nil, "", fake.factory())
	if code := cmd.run(t.Context(), withGlobal("templates", "-out", outPath)); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty when -out is used", stdout.String())
	}
	written, err := os.ReadFile(outPath) //nolint:gosec // G304: the test reads back the file it just wrote.
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}
	checkContains(t, string(written), "WebServer")
}

func TestFetchCommands(t *testing.T) {
	t.Parallel()

	const (
		caPEM    = "-----BEGIN CERTIFICATE-----\nY2E=\n-----END CERTIFICATE-----\n"
		chainPEM = "-----BEGIN PKCS7-----\nY2hhaW4=\n-----END PKCS7-----\n"
		crlPEM   = "-----BEGIN X509 CRL-----\nY3Js\n-----END X509 CRL-----\n"
		deltaPEM = "-----BEGIN X509 CRL-----\nZGVsdGE=\n-----END X509 CRL-----\n"
	)

	tests := []struct {
		name    string
		command string
		args    []string
		fake    *fakeClient
		want    string
	}{
		{
			name:    "ca-cert",
			command: "ca-cert",
			fake: &fakeClient{caCert: func(context.Context) ([]byte, error) {
				return []byte(caPEM), nil
			}},
			want: caPEM,
		},
		{
			name:    "chain",
			command: "chain",
			args:    []string{"-requestid", "42"},
			fake: &fakeClient{chain: func(_ context.Context, requestID int) ([]byte, error) {
				if requestID != 42 {
					return nil, fmt.Errorf("requestID = %d, want 42", requestID)
				}
				return []byte(chainPEM), nil
			}},
			want: chainPEM,
		},
		{
			name:    "crl",
			command: "crl",
			fake: &fakeClient{crl: func(context.Context) ([]byte, error) {
				return []byte(crlPEM), nil
			}},
			want: crlPEM,
		},
		{
			name:    "delta-crl",
			command: "delta-crl",
			fake: &fakeClient{deltaCRL: func(context.Context) ([]byte, error) {
				return []byte(deltaPEM), nil
			}},
			want: deltaPEM,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newTestApp(nil, "", tt.fake.factory())
			if code := cmd.run(t.Context(), withGlobal(append([]string{tt.command}, tt.args...)...)); code != exitOK {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
			}
			if stdout.String() != tt.want {
				t.Errorf("stdout = %q, want %q", stdout.String(), tt.want)
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
		})
	}
}

func TestFetchCommandErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		command    string
		fake       *fakeClient
		wantCode   int
		wantStderr string
	}{
		{
			name:       "not found",
			command:    "ca-cert",
			fake:       &fakeClient{caCert: func(context.Context) ([]byte, error) { return nil, adcs.ErrNotFound }},
			wantCode:   exitError,
			wantStderr: "ca-cert",
		},
		{
			name:       "unauthorized",
			command:    "crl",
			fake:       &fakeClient{crl: func(context.Context) ([]byte, error) { return nil, adcs.ErrUnauthorized }},
			wantCode:   exitError,
			wantStderr: "unauthorized",
		},
		{
			name:    "http error body is shown",
			command: "crl",
			fake: &fakeClient{crl: func(context.Context) ([]byte, error) {
				return nil, &adcs.HTTPError{StatusCode: 503, Status: "503 Service Unavailable", Body: "out of order"}
			}},
			wantCode:   exitError,
			wantStderr: "out of order",
		},
		{
			name:       "empty body",
			command:    "delta-crl",
			fake:       &fakeClient{deltaCRL: func(context.Context) ([]byte, error) { return nil, nil }},
			wantCode:   exitError,
			wantStderr: "no data",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newTestApp(nil, "", tt.fake.factory())
			if code := cmd.run(t.Context(), withGlobal(tt.command)); code != tt.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on error", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr)
		})
	}
}

func TestCACertToFile(t *testing.T) {
	t.Parallel()

	const caPEM = "-----BEGIN CERTIFICATE-----\nY2E=\n-----END CERTIFICATE-----\n"
	dir := t.TempDir()
	outPath := filepath.Join(dir, "ca.pem")

	fake := &fakeClient{caCert: func(context.Context) ([]byte, error) { return []byte(caPEM), nil }}
	cmd, _, stderr := newTestApp(nil, "", fake.factory())
	if code := cmd.run(t.Context(), withGlobal("ca-cert", "-out", outPath)); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	written, err := os.ReadFile(outPath) //nolint:gosec // G304: the test reads back the file it just wrote.
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}
	if string(written) != caPEM {
		t.Errorf("output file = %q, want %q", written, caPEM)
	}
}

func TestClientConstructionError(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{newErr: errors.New("boom")}
	cmd, _, stderr := newTestApp(nil, "", fake.factory())
	if code := cmd.run(t.Context(), withGlobal("ca-cert")); code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "creating client", "boom")
}

func TestConfigMapping(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rootCAPath := filepath.Join(dir, "root.pem")
	const rootPEM = "-----BEGIN CERTIFICATE-----\ncm9vdA==\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(rootCAPath, []byte(rootPEM), 0o600); err != nil {
		t.Fatalf("writing root CA fixture: %v", err)
	}

	fake := &fakeClient{caCert: func(context.Context) ([]byte, error) { return []byte("x"), nil }}
	cmd, _, stderr := newTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), []string{
		"-url", testURL,
		"-username", testUser,
		"-password", testPassword,
		"-timeout", "5s",
		"-retry-attempts", "2",
		"-user-agent", "adcscli-test/1",
		"-auth", "NTLM",
		"-root-ca", rootCAPath,
		"ca-cert",
	})
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}

	cfg := fake.config
	switch {
	case cfg.BaseURL != testURL:
		t.Errorf("BaseURL = %q, want %q", cfg.BaseURL, testURL)
	case cfg.Username != testUser:
		t.Errorf("Username = %q, want %q", cfg.Username, testUser)
	case cfg.Password != testPassword:
		t.Errorf("Password = %q, want %q", cfg.Password, testPassword)
	case cfg.Timeout != 5e9:
		t.Errorf("Timeout = %v, want 5s", cfg.Timeout)
	case cfg.Auth != adcs.AuthNTLM:
		t.Errorf("Auth = %d, want %d (NTLM)", cfg.Auth, adcs.AuthNTLM)
	case cfg.Retry.MaxAttempts != 2:
		t.Errorf("Retry.MaxAttempts = %d, want 2", cfg.Retry.MaxAttempts)
	case cfg.UserAgent != "adcscli-test/1":
		t.Errorf("UserAgent = %q, want %q", cfg.UserAgent, "adcscli-test/1")
	case string(cfg.RootCAPEM) != rootPEM:
		t.Errorf("RootCAPEM = %q, want %q", cfg.RootCAPEM, rootPEM)
	case cfg.TLSSkipVerify:
		t.Error("TLSSkipVerify = true, want false")
	}
}

func TestConfigEnvFallbacks(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		envURL:      testURL,
		envUsername: testUser,
		envPassword: testPassword,
	}
	fake := &fakeClient{caCert: func(context.Context) ([]byte, error) { return []byte("x"), nil }}
	cmd, _, stderr := newTestApp(env, "", fake.factory())
	if code := cmd.run(t.Context(), []string{"ca-cert"}); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if fake.config.BaseURL != testURL || fake.config.Username != testUser || fake.config.Password != testPassword {
		t.Errorf("config = %+v, want the environment values", fake.config)
	}
	if fake.config.Auth != adcs.AuthAuto {
		t.Errorf("Auth = %d, want the default %d (auto)", fake.config.Auth, adcs.AuthAuto)
	}
}

func TestConfigPasswordFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "password")
	if err := os.WriteFile(path, []byte(testPassword+"\n"), 0o600); err != nil {
		t.Fatalf("writing password fixture: %v", err)
	}

	env := map[string]string{
		envURL:          testURL,
		envUsername:     testUser,
		envPasswordFile: path,
	}
	fake := &fakeClient{caCert: func(context.Context) ([]byte, error) { return []byte("x"), nil }}
	cmd, _, stderr := newTestApp(env, "", fake.factory())
	if code := cmd.run(t.Context(), []string{"ca-cert"}); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if fake.config.Password != testPassword {
		t.Errorf("Password = %q, want %q", fake.config.Password, testPassword)
	}
}

func TestParseAuthMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		value   string
		want    adcs.AuthMode
		wantErr bool
	}{
		{name: "auto", value: "auto", want: adcs.AuthAuto},
		{name: "basic", value: "basic", want: adcs.AuthBasic},
		{name: "ntlm", value: "ntlm", want: adcs.AuthNTLM},
		{name: "upper case", value: "NTLM", want: adcs.AuthNTLM},
		{name: "mixed case", value: "Basic", want: adcs.AuthBasic},
		{name: "surrounding space", value: " auto ", want: adcs.AuthAuto},
		{name: "unknown", value: "kerberos", wantErr: true},
		{name: "empty", value: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseAuthMode(tt.value)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseAuthMode(%q) error = nil, want an error", tt.value)
				}
				checkContains(t, err.Error(), "auto, basic or ntlm")
				return
			}
			if err != nil {
				t.Fatalf("parseAuthMode(%q) error = %v", tt.value, err)
			}
			if got != tt.want {
				t.Errorf("parseAuthMode(%q) = %d, want %d", tt.value, got, tt.want)
			}
		})
	}
}

func TestValidateCSRSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		path      string
		fromStdin bool
		wantErr   bool
	}{
		{name: "file", path: "device.csr"},
		{name: "stdin flag", fromStdin: true},
		{name: "stdin path", path: "-"},
		{name: "nothing", wantErr: true},
		{name: "both", path: "device.csr", fromStdin: true, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateCSRSource(tt.path, tt.fromStdin)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateCSRSource(%q, %t) error = %v, wantErr %t", tt.path, tt.fromStdin, err, tt.wantErr)
			}
		})
	}
}

func TestPasswordResolution(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	passwordPath := filepath.Join(dir, "password")
	if err := os.WriteFile(passwordPath, []byte(testPassword+"\r\n"), 0o600); err != nil {
		t.Fatalf("writing password fixture: %v", err)
	}
	emptyPath := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatalf("writing empty password fixture: %v", err)
	}

	tests := []struct {
		name    string
		opts    globalOptions
		env     map[string]string
		stdin   string
		want    string
		wantErr string
	}{
		{
			name: "flag",
			opts: globalOptions{password: testPassword},
			want: testPassword,
		},
		{
			name: "environment",
			env:  map[string]string{envPassword: testPassword},
			want: testPassword,
		},
		{
			name: "password file",
			env:  map[string]string{envPasswordFile: passwordPath},
			want: testPassword,
		},
		{
			name: "password file with trailing newline",
			env:  map[string]string{envPasswordFile: passwordPath},
			want: testPassword,
		},
		{
			name:  "stdin",
			opts:  globalOptions{passwordStdin: true},
			stdin: testPassword + "\nrest of input",
			want:  testPassword,
		},
		{
			name: "no source",
			opts: globalOptions{},
		},
		{
			name:    "empty stdin",
			opts:    globalOptions{passwordStdin: true},
			stdin:   "\n",
			wantErr: "empty password on stdin",
		},
		{
			name:    "no stdin",
			opts:    globalOptions{passwordStdin: true},
			wantErr: "no password on stdin",
		},
		{
			name:    "empty password file",
			env:     map[string]string{envPasswordFile: emptyPath},
			wantErr: "empty password",
		},
		{
			name:    "missing password file",
			env:     map[string]string{envPasswordFile: filepath.Join(dir, "absent")},
			wantErr: "reading " + envPasswordFile,
		},
		{
			name:    "flag and stdin conflict",
			opts:    globalOptions{password: testPassword, passwordStdin: true},
			stdin:   testPassword + "\n",
			wantErr: "conflicting password sources",
		},
		{
			name:    "environment and file conflict",
			env:     map[string]string{envPassword: testPassword, envPasswordFile: passwordPath},
			wantErr: "conflicting password sources",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, _, _ := newTestApp(tt.env, tt.stdin, nil)
			got, err := cmd.password(tt.opts)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("password() error = nil, want containing %q", tt.wantErr)
				}
				checkContains(t, err.Error(), tt.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("password() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("password() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWriteOutput(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{name: "stdout default", path: ""},
		{name: "stdout dash", path: "-"},
		{name: "file", path: filepath.Join(dir, "out.pem")},
		{name: "missing directory", path: filepath.Join(dir, "missing", "out.pem"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, _ := newTestApp(nil, "", nil)
			err := cmd.writeOutput(tt.path, []byte("payload"))
			if (err != nil) != tt.wantErr {
				t.Fatalf("writeOutput(%q) error = %v, wantErr %t", tt.path, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if tt.path == "" || tt.path == "-" {
				if stdout.String() != "payload" {
					t.Errorf("stdout = %q, want %q", stdout.String(), "payload")
				}
				return
			}
			written, readErr := os.ReadFile(tt.path)
			if readErr != nil {
				t.Fatalf("reading output file: %v", readErr)
			}
			if string(written) != "payload" {
				t.Errorf("output file = %q, want %q", written, "payload")
			}
		})
	}
}

func TestWriteTemplateTable(t *testing.T) {
	t.Parallel()

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		if err := writeTemplateTable(&buf, nil); err != nil {
			t.Fatalf("writeTemplateTable() error = %v", err)
		}
		checkContains(t, buf.String(), "NAME", "DISPLAY NAME")
	})

	t.Run("details", func(t *testing.T) {
		t.Parallel()
		templates := []adcs.Template{
			{
				Kind:            adcs.TemplateEnterprise,
				Name:            "WebServer",
				DisplayName:     "Web Server",
				KeySpec:         adcs.KeySpecRSA,
				RASignatures:    2,
				CryptoProviders: []string{"Microsoft RSA"},
				OID:             "1.3.6.1.4.1.311.21.8.1",
				MajorVersion:    1,
				MinorVersion:    1,
			},
		}
		var buf bytes.Buffer
		if err := writeTemplateTable(&buf, templates); err != nil {
			t.Fatalf("writeTemplateTable() error = %v", err)
		}
		checkContains(t, buf.String(), "WebServer", "Enterprise", "1.1", "Microsoft RSA")
	})
}

func TestTemplateVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		template adcs.Template
		want     string
	}{
		{name: "zero", template: adcs.Template{}, want: "-"},
		{name: "values", template: adcs.Template{MajorVersion: 2, MinorVersion: 3}, want: "2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := templateVersion(tt.template); got != tt.want {
				t.Errorf("templateVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want int
	}{
		{name: "nil", want: exitOK},
		{name: "invalid config", err: adcs.ErrInvalidConfig, want: exitError},
		{name: "invalid CSR", err: fmt.Errorf("wrapped: %w", adcs.ErrInvalidCSR), want: exitError},
		{name: "unauthorized", err: adcs.ErrUnauthorized, want: exitError},
		{name: "not found", err: adcs.ErrNotFound, want: exitError},
		{name: "unexpected response", err: adcs.ErrUnexpectedResponse, want: exitError},
		{name: "denied sentinel", err: adcs.ErrRequestDenied, want: exitDenied},
		{name: "wrapped denied sentinel", err: fmt.Errorf("x: %w", adcs.ErrRequestDenied), want: exitDenied},
		{
			name: "denied disposition",
			err:  &adcs.DispositionError{Status: adcs.StatusDenied},
			want: exitDenied,
		},
		{
			name: "pending disposition",
			err:  &adcs.DispositionError{Status: adcs.StatusPending},
			want: exitPending,
		},
		{
			name: "out of band disposition",
			err:  &adcs.DispositionError{Status: adcs.StatusOutOfBand},
			want: exitOutOfBand,
		},
		{
			name: "issued disposition",
			err:  &adcs.DispositionError{Status: adcs.StatusIssued},
			want: exitOK,
		},
		{
			name: "wrapped disposition",
			err:  fmt.Errorf("checking: %w", &adcs.DispositionError{Status: adcs.StatusDenied}),
			want: exitDenied,
		},
		{
			name: "http error",
			err:  &adcs.HTTPError{StatusCode: 500},
			want: exitError,
		},
		{name: "context canceled", err: context.Canceled, want: exitError},
		{name: "plain error", err: errors.New("boom"), want: exitError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := exitCode(tt.err); got != tt.want {
				t.Errorf("exitCode(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestExitCodeForStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		status adcs.Status
		want   int
	}{
		{adcs.StatusIssued, exitOK},
		{adcs.StatusPending, exitPending},
		{adcs.StatusDenied, exitDenied},
		{adcs.StatusOutOfBand, exitOutOfBand},
		{adcs.StatusUnknown, exitError},
		{adcs.StatusIncomplete, exitError},
		{adcs.StatusError, exitError},
		{adcs.StatusUnauthorized, exitError},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("status %d", tt.status), func(t *testing.T) {
			t.Parallel()
			if got := exitCodeForStatus(tt.status); got != tt.want {
				t.Errorf("exitCodeForStatus(%d) = %d, want %d", tt.status, got, tt.want)
			}
		})
	}
}

func TestFail(t *testing.T) {
	t.Parallel()

	t.Run("interrupted", func(t *testing.T) {
		t.Parallel()
		cmd, _, stderr := newTestApp(nil, "", nil)
		if code := cmd.fail(context.Canceled); code != exitError {
			t.Errorf("fail(context.Canceled) = %d, want %d", code, exitError)
		}
		checkContains(t, stderr.String(), "interrupted")
	})

	t.Run("http body appended", func(t *testing.T) {
		t.Parallel()
		cmd, _, stderr := newTestApp(nil, "", nil)
		err := &adcs.HTTPError{StatusCode: 503, Status: "503 Service Unavailable", Body: "try later"}
		if code := cmd.fail(err); code != exitError {
			t.Errorf("fail() = %d, want %d", code, exitError)
		}
		checkContains(t, stderr.String(), "try later")
	})
}

func TestMisplacedGlobalFlag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "after command", args: []string{"new", "-url", testURL}, want: "url"},
		{name: "with value", args: []string{"new", "-username=" + testUser}, want: "username"},
		{name: "command flags only", args: []string{"new", "-template", "WebServer"}},
		{name: "positional", args: []string{"device.csr"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := misplacedGlobalFlag(tt.args); got != tt.want {
				t.Errorf("misplacedGlobalFlag(%v) = %q, want %q", tt.args, got, tt.want)
			}
		})
	}
}

// TestNoPanicOnAnyFlagCombination guards the promise that help and validation
// never crash, including for unknown commands and repeated flags.
func TestNoPanicOnAnyFlagCombination(t *testing.T) {
	t.Parallel()

	combinations := [][]string{
		nil,
		{"-h"},
		{"--help"},
		{"-v"},
		{"-v", "-v"},
		{"new"},
		{"new", "-h"},
		{"new", "-stdin", "-h"},
		{"new", "-csr", "-"},
		{"pending", "-requestid"},
		{"templates", "-out"},
		{"chain", "-requestid", "-1"},
		{"ca-cert", "-unknown"},
		{"crl", "--"},
		{"delta-crl", "-out="},
		{"version", "-h"},
		{"version", "-unknown"},
	}
	for _, args := range combinations {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			cmd, _, _ := newTestApp(nil, "", nil)
			// Only the exit code matters: any panic fails the test.
			if code := cmd.run(t.Context(), args); code < exitOK || code > exitOutOfBand {
				t.Errorf("run(%v) = %d, want a documented exit code", args, code)
			}
		})
	}
}
