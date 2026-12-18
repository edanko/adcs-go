package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/edanko/adcs-go"
)

// Placeholders only: no real hosts, accounts or passwords appear in tests.
const (
	testURL      = "https://ca.example.com/certsrv/"
	testCEPURL   = "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
	testCESURL   = "https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"
	testSCEPURL  = "https://ca.example.com/certsrv/mscep/mscep.dll"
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

// fakePolicyClient is a scriptable policyClient.
type fakePolicyClient struct {
	config adcs.Config
	newErr error

	get func(ctx context.Context) (*adcs.PolicyResponse, error)
}

func (f *fakePolicyClient) GetPolicies(ctx context.Context) (*adcs.PolicyResponse, error) {
	if f.get == nil {
		return nil, errNotImplemented
	}
	return f.get(ctx)
}

// factory returns a policy-client constructor recording the configuration.
func (f *fakePolicyClient) factory() func(adcs.Config) (policyClient, error) {
	return func(cfg adcs.Config) (policyClient, error) {
		f.config = cfg
		if f.newErr != nil {
			return nil, f.newErr
		}
		return f, nil
	}
}

// fakeCESClient is a scriptable cesClient.
type fakeCESClient struct {
	config adcs.Config
	newErr error

	submit func(ctx context.Context, csr []byte, template string) (*adcs.EnrollmentResponse, error)
	renew  func(
		ctx context.Context,
		csr []byte,
		template string,
		renewal adcs.Renewal,
	) (*adcs.EnrollmentResponse, error)
	check func(ctx context.Context, requestID int) (*adcs.EnrollmentResponse, error)
}

func (f *fakeCESClient) SubmitRequest(
	ctx context.Context,
	csr []byte,
	template string,
) (*adcs.EnrollmentResponse, error) {
	if f.submit == nil {
		return nil, errNotImplemented
	}
	return f.submit(ctx, csr, template)
}

func (f *fakeCESClient) Renew(
	ctx context.Context,
	csr []byte,
	template string,
	renewal adcs.Renewal,
) (*adcs.EnrollmentResponse, error) {
	if f.renew == nil {
		return nil, errNotImplemented
	}
	return f.renew(ctx, csr, template, renewal)
}

func (f *fakeCESClient) CheckRequest(
	ctx context.Context,
	requestID int,
) (*adcs.EnrollmentResponse, error) {
	if f.check == nil {
		return nil, errNotImplemented
	}
	return f.check(ctx, requestID)
}

// factory returns a CES-client constructor recording the configuration.
func (f *fakeCESClient) factory() func(adcs.Config) (cesClient, error) {
	return func(cfg adcs.Config) (cesClient, error) {
		f.config = cfg
		if f.newErr != nil {
			return nil, f.newErr
		}
		return f, nil
	}
}

// fakeSCEPClient is a scriptable scepClient.
type fakeSCEPClient struct {
	config adcs.Config
	newErr error

	enroll func(ctx context.Context, csr []byte, opts adcs.SCEPOptions) (*adcs.SCEPResponse, error)
	poll   func(ctx context.Context, opts adcs.SCEPPollOptions) (*adcs.SCEPResponse, error)
}

func (f *fakeSCEPClient) Enroll(
	ctx context.Context,
	csr []byte,
	opts adcs.SCEPOptions,
) (*adcs.SCEPResponse, error) {
	if f.enroll == nil {
		return nil, errNotImplemented
	}
	return f.enroll(ctx, csr, opts)
}

func (f *fakeSCEPClient) Poll(
	ctx context.Context,
	opts adcs.SCEPPollOptions,
) (*adcs.SCEPResponse, error) {
	if f.poll == nil {
		return nil, errNotImplemented
	}
	return f.poll(ctx, opts)
}

// factory returns a SCEP-client constructor recording the configuration.
func (f *fakeSCEPClient) factory() func(adcs.Config) (scepClient, error) {
	return func(cfg adcs.Config) (scepClient, error) {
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
		newSCEPClient: func(adcs.Config) (scepClient, error) {
			return nil, errors.New("test: a SCEP client must not be constructed")
		},
	}, &stdout, &stderr
}

// newSOAPTestApp wires an app whose policy and CES clients are the given
// constructors. A nil constructor fails if a client is built, which proves the
// command rejected its input before constructing one; the web-enrollment
// constructor always fails, because no SOAP command may use it.
func newSOAPTestApp(
	env map[string]string,
	stdin string,
	policy func(adcs.Config) (policyClient, error),
	ces func(adcs.Config) (cesClient, error),
) (*app, *bytes.Buffer, *bytes.Buffer) {
	cmd, stdout, stderr := newTestApp(env, stdin, nil)
	if policy == nil {
		policy = func(adcs.Config) (policyClient, error) {
			return nil, errors.New("test: a policy client must not be constructed")
		}
	}
	if ces == nil {
		ces = func(adcs.Config) (cesClient, error) {
			return nil, errors.New("test: a CES client must not be constructed")
		}
	}
	cmd.newPolicyClient = policy
	cmd.newCESClient = ces
	return cmd, stdout, stderr
}

// newSCEPTestApp wires an app whose SCEP client is the given constructor. A nil
// constructor fails if a client is built, which proves the command rejected its
// input before constructing one.
func newSCEPTestApp(
	env map[string]string,
	stdin string,
	scep func(adcs.Config) (scepClient, error),
) (*app, *bytes.Buffer, *bytes.Buffer) {
	cmd, stdout, stderr := newTestApp(env, stdin, nil)
	if scep == nil {
		scep = func(adcs.Config) (scepClient, error) {
			return nil, errors.New("test: a SCEP client must not be constructed")
		}
	}
	cmd.newSCEPClient = scep
	return cmd, stdout, stderr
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

// soapGlobalArgs is the flag prefix the CEP and CES commands need. They name
// their own endpoints instead of -url, which is the web-enrollment base URL.
var soapGlobalArgs = []string{
	"-cep-url", testCEPURL,
	"-ces-url", testCESURL,
	"-username", testUser,
	"-password", testPassword,
}

// withSOAPGlobal returns args prefixed with the SOAP commands' global flags.
func withSOAPGlobal(args ...string) []string {
	return append(append([]string{}, soapGlobalArgs...), args...)
}

// scepGlobalArgs is the flag prefix the SCEP commands need.
var scepGlobalArgs = []string{"-scep-url", testSCEPURL}

// withSCEPGlobal returns args prefixed with the SCEP commands' global flags.
func withSCEPGlobal(args ...string) []string {
	return append(append([]string{}, scepGlobalArgs...), args...)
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
			name:       "policies positional argument",
			args:       []string{"policies", "extra"},
			wantCode:   exitError,
			wantStderr: []string{"policies takes no positional arguments"},
		},
		{
			name:       "policies malformed flag",
			args:       []string{"policies", "-bogus"},
			wantCode:   exitError,
			wantStderr: []string{"invalid flags for policies"},
		},
		{
			name:       "policies without cep url",
			args:       []string{"-username", testUser, "-password", testPassword, "policies"},
			wantCode:   exitError,
			wantStderr: []string{"missing -cep-url (or " + envCEPURL + ")"},
		},
		{
			name:       "enroll without CSR",
			args:       []string{"enroll", "-template", "WebServer"},
			wantCode:   exitError,
			wantStderr: []string{"certificate signing request is required"},
		},
		{
			name:       "enroll with both CSR sources",
			args:       []string{"enroll", "-template", "WebServer", "-csr", "device.csr", "-stdin"},
			wantCode:   exitError,
			wantStderr: []string{"-csr and -stdin are mutually exclusive"},
		},
		{
			name:       "enroll without template",
			args:       []string{"enroll", "-csr", "device.csr"},
			wantCode:   exitError,
			wantStderr: []string{"-template is required"},
		},
		{
			name:       "enroll positional argument",
			args:       []string{"enroll", "-template", "WebServer", "-csr", "device.csr", "extra"},
			wantCode:   exitError,
			wantStderr: []string{"enroll takes no positional arguments"},
		},
		{
			name:       "enroll malformed flag",
			args:       []string{"enroll", "-bogus"},
			wantCode:   exitError,
			wantStderr: []string{"invalid flags for enroll"},
		},
		{
			name:       "enroll without ces url",
			args:       []string{"-username", testUser, "-password", testPassword, "enroll", "-template", "WebServer", "-csr", "device.csr"},
			wantCode:   exitError,
			wantStderr: []string{"missing -ces-url (or " + envCESURL + ")"},
		},
		{
			name:       "query without requestid",
			args:       []string{"query"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "query with zero requestid",
			args:       []string{"query", "-requestid", "0"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "query with negative requestid",
			args:       []string{"query", "-requestid", "-1"},
			wantCode:   exitError,
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "query without ces url",
			args:       []string{"-username", testUser, "-password", testPassword, "query", "-requestid", "42"},
			wantCode:   exitError,
			wantStderr: []string{"missing -ces-url (or " + envCESURL + ")"},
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
				"-auth", "spnego-two", "ca-cert",
			},
			wantCode:   exitError,
			wantStderr: []string{`invalid -auth "spnego-two"`, "auto, basic, ntlm, username, digest or kerberos"},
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
			envCEPURL,
			envCESURL,
			envSCEPURL,
			"ca.example.com",
			`EXAMPLE\svc-adcs`,
			// The SOAP commands must be advertised next to the web-enrollment
			// ones, because which flag names their endpoint is the first thing a
			// reader looks for.
			"policies",
			"enroll",
			"query",
			"scep-enroll",
			"scep-poll",
			"-cep-url",
			"-ces-url",
			"-scep-url",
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

// TestPolicies covers the policies command end to end: the table it prints and
// the configuration it builds.
func TestPolicies(t *testing.T) {
	t.Parallel()

	const cesURI = "https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"

	fake := &fakePolicyClient{
		get: func(context.Context) (*adcs.PolicyResponse, error) {
			return &adcs.PolicyResponse{
				Policies: []adcs.EnrollmentPolicy{
					{
						Name:             "WebServer",
						OID:              "1.3.6.1.4.1.311.21.8.1",
						Schema:           2,
						Enroll:           true,
						AutoEnroll:       false,
						KeySpec:          1,
						MinKeyLength:     2048,
						Validity:         8760 * time.Hour,
						SubjectNameFlags: adcs.SubjectFlagEnrolleeSuppliesSubject,
						EnrollmentFlags:  adcs.EnrollmentFlagAutoEnrollment,
						PrivateKeyFlags:  adcs.PrivateKeyFlagExportable,
						GeneralFlags:     adcs.GeneralFlagMachine,
						Authorities: []adcs.CertificateAuthority{{
							URIs: []adcs.CertificateAuthorityURI{{
								URL: cesURI,
								ClientAuthentication: adcs.ClientAuthenticationKerberos |
									adcs.ClientAuthenticationUsernamePassword,
							}},
						}},
					},
					{Name: "Empty"},
				},
			}, nil
		},
	}

	cmd, stdout, stderr := newSOAPTestApp(nil, "", fake.factory(), nil)
	if code := cmd.run(t.Context(), withSOAPGlobal("policies")); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	if fake.config.BaseURL != testCEPURL {
		t.Errorf("config.BaseURL = %q, want the CEP endpoint %q", fake.config.BaseURL, testCEPURL)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("output has %d lines, want one header and two rows:\n%s", len(lines), stdout.String())
	}

	wantHeader := []string{
		"NAME", "OID", "SCHEMA", "ENROLL", "AUTO-ENROLL", "KEY SPEC", "MIN KEY",
		"VALIDITY", "RENEWAL", "SUBJECT FLAGS", "ENROLLMENT FLAGS", "PRIVATE KEY FLAGS",
		"GENERAL FLAGS", "AUTH", "CES URI",
	}
	// The header cells contain spaces, so columns cannot be split with
	// strings.Fields; checking the labels in order pins the column order instead.
	position := -1
	for _, label := range wantHeader {
		index := strings.Index(lines[0], label)
		if index <= position {
			t.Errorf("header = %q, want %q in this order", lines[0], wantHeader)
			break
		}
		position = index
	}

	wantRow := []string{
		"WebServer",
		"1.3.6.1.4.1.311.21.8.1",
		"2",
		"true",
		"false",
		"1",
		"2048",
		"8760h0m0s",
		"0s",
		"EnrolleeSuppliesSubject",
		"AutoEnrollment",
		"Exportable",
		"0x00000040",
		"Kerberos|UsernamePassword",
		cesURI,
	}
	if got := strings.Fields(lines[1]); !slices.Equal(got, wantRow) {
		t.Errorf("row = %v, want %v", got, wantRow)
	}

	wantEmptyRow := []string{
		"Empty", "-", "0", "false", "false", "0", "0", "0s", "0s",
		"None", "None", "None", "0x00000000", "-", "-",
	}
	if got := strings.Fields(lines[2]); !slices.Equal(got, wantEmptyRow) {
		t.Errorf("empty row = %v, want %v", got, wantEmptyRow)
	}
}

func TestPoliciesToFile(t *testing.T) {
	t.Parallel()

	outPath := filepath.Join(t.TempDir(), "policies.txt")
	fake := &fakePolicyClient{
		get: func(context.Context) (*adcs.PolicyResponse, error) {
			return &adcs.PolicyResponse{
				Policies: []adcs.EnrollmentPolicy{{Name: "WebServer", Enroll: true}},
			}, nil
		},
	}

	cmd, stdout, stderr := newSOAPTestApp(nil, "", fake.factory(), nil)
	if code := cmd.run(t.Context(), withSOAPGlobal("policies", "-out", outPath)); code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty when -out is used", stdout.String())
	}
	written, err := os.ReadFile(outPath) //nolint:gosec // G304: the test reads back the file it just wrote.
	if err != nil {
		t.Fatalf("reading output file: %v", err)
	}
	checkContains(t, string(written), "NAME", "CES URI", "WebServer", "true")
}

func TestPoliciesMissingEndpoint(t *testing.T) {
	t.Parallel()

	cmd, stdout, stderr := newSOAPTestApp(nil, "", nil, nil)
	code := cmd.run(t.Context(), []string{"-username", testUser, "-password", testPassword, "policies"})
	if code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty on a usage error", stdout.String())
	}
	checkContains(t, stderr.String(), "missing -cep-url (or "+envCEPURL+")")
}

func TestSOAPEndpointEnvFallbacks(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		envCEPURL:   testCEPURL,
		envCESURL:   testCESURL,
		envUsername: testUser,
		envPassword: testPassword,
	}

	t.Run("policies", func(t *testing.T) {
		t.Parallel()
		policy := &fakePolicyClient{
			get: func(context.Context) (*adcs.PolicyResponse, error) {
				return &adcs.PolicyResponse{}, nil
			},
		}
		cmd, _, stderr := newSOAPTestApp(env, "", policy.factory(), nil)
		if code := cmd.run(t.Context(), []string{"policies"}); code != exitOK {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
		}
		if policy.config.BaseURL != testCEPURL {
			t.Errorf("config.BaseURL = %q, want %s", policy.config.BaseURL, envCEPURL)
		}
	})

	t.Run("query", func(t *testing.T) {
		t.Parallel()
		ces := &fakeCESClient{
			check: func(_ context.Context, requestID int) (*adcs.EnrollmentResponse, error) {
				return &adcs.EnrollmentResponse{
					Status:      adcs.StatusIssued,
					RequestID:   requestID,
					Certificate: []byte(testCertPEM),
				}, nil
			},
		}
		cmd, _, stderr := newSOAPTestApp(env, "", nil, ces.factory())
		if code := cmd.run(t.Context(), []string{"query", "-requestid", "42"}); code != exitOK {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
		}
		if ces.config.BaseURL != testCESURL {
			t.Errorf("config.BaseURL = %q, want %s", ces.config.BaseURL, envCESURL)
		}
	})
}

func TestPoliciesErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		fake       *fakePolicyClient
		wantStderr []string
	}{
		{
			name: "library error",
			fake: &fakePolicyClient{get: func(context.Context) (*adcs.PolicyResponse, error) {
				return nil, errors.New("policy service unreachable")
			}},
			wantStderr: []string{"listing certificate enrollment policies", "policy service unreachable"},
		},
		{
			name: "no response",
			fake: &fakePolicyClient{get: func(context.Context) (*adcs.PolicyResponse, error) {
				return nil, nil
			}},
			wantStderr: []string{"the library returned no response"},
		},
		{
			name:       "constructor error",
			fake:       &fakePolicyClient{newErr: errors.New("boom")},
			wantStderr: []string{"creating policy client", "boom"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newSOAPTestApp(nil, "", tt.fake.factory(), nil)
			if code := cmd.run(t.Context(), withSOAPGlobal("policies")); code != exitError {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitError, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on error", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr...)
		})
	}
}

// TestPolicyTable exercises the row rendering directly, including the cases the
// command-level test cannot easily produce: several authorities and URIs, and a
// policy whose cells are all empty.
func TestPolicyTable(t *testing.T) {
	t.Parallel()

	const (
		firstURI  = "https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"
		secondURI = "https://ca.example.com/ca-ca_CES_UsernamePassword/service.svc/CES"
	)

	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{})
		want := policyRow{
			name:            "-",
			oid:             "-",
			schema:          "0",
			enroll:          "false",
			autoEnroll:      "false",
			keySpec:         "0",
			minKeyLength:    "0",
			validity:        "0s",
			renewal:         "0s",
			subjectFlags:    "None",
			enrollmentFlags: "None",
			privateKeyFlags: "None",
			generalFlags:    "0x00000000",
			auth:            "-",
			cesURI:          "-",
		}
		if row != want {
			t.Errorf("newPolicyRow() = %+v, want %+v", row, want)
		}
	})

	t.Run("several URIs", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Name: "WebServer",
			Authorities: []adcs.CertificateAuthority{{
				URIs: []adcs.CertificateAuthorityURI{
					{URL: firstURI, ClientAuthentication: adcs.ClientAuthenticationKerberos},
					{URL: secondURI, ClientAuthentication: adcs.ClientAuthenticationUsernamePassword},
				},
			}},
		})
		if row.auth != "Kerberos,UsernamePassword" {
			t.Errorf("auth = %q, want one name per URI joined with a comma", row.auth)
		}
		if row.cesURI != firstURI {
			t.Errorf("cesURI = %q, want the first URI %q", row.cesURI, firstURI)
		}
	})

	t.Run("renewal-only endpoint skipped", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Authorities: []adcs.CertificateAuthority{{
				URIs: []adcs.CertificateAuthorityURI{
					{
						URL:                  "https://ca.example.com/ca-ca_CES_KeyBasedRenewal/service.svc/CES",
						ClientAuthentication: adcs.ClientAuthenticationCertificate,
						Priority:             1,
						RenewalOnly:          true,
					},
					{
						URL:                  firstURI,
						ClientAuthentication: adcs.ClientAuthenticationKerberos,
						Priority:             1,
					},
				},
			}},
		})
		if row.auth != "Certificate (renewal only),Kerberos" {
			t.Errorf("auth = %q, want the renewal-only endpoint marked", row.auth)
		}
		if row.cesURI != firstURI {
			t.Errorf("cesURI = %q, want the enrollment endpoint %q", row.cesURI, firstURI)
		}
	})

	t.Run("lowest priority enrollment endpoint wins", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Authorities: []adcs.CertificateAuthority{{
				URIs: []adcs.CertificateAuthorityURI{
					{
						URL:                  secondURI,
						ClientAuthentication: adcs.ClientAuthenticationUsernamePassword,
						Priority:             2,
					},
					{
						URL:                  firstURI,
						ClientAuthentication: adcs.ClientAuthenticationKerberos,
						Priority:             1,
					},
				},
			}},
		})
		if row.cesURI != firstURI {
			t.Errorf("cesURI = %q, want the higher-priority endpoint %q", row.cesURI, firstURI)
		}
	})

	t.Run("only renewal-only endpoints", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Authorities: []adcs.CertificateAuthority{{
				URIs: []adcs.CertificateAuthorityURI{{
					URL:                  firstURI,
					ClientAuthentication: adcs.ClientAuthenticationCertificate,
					RenewalOnly:          true,
				}},
			}},
		})
		if row.auth != "Certificate (renewal only)" {
			t.Errorf("auth = %q, want the renewal-only endpoint marked", row.auth)
		}
		if row.cesURI != "-" {
			t.Errorf("cesURI = %q, want - when no endpoint accepts a new enrollment", row.cesURI)
		}
	})

	t.Run("several authorities", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Authorities: []adcs.CertificateAuthority{
				{URIs: []adcs.CertificateAuthorityURI{{
					URL:                  firstURI,
					ClientAuthentication: adcs.ClientAuthenticationKerberos,
				}}},
				{URIs: []adcs.CertificateAuthorityURI{{
					URL:                  secondURI,
					ClientAuthentication: adcs.ClientAuthenticationAnonymous,
				}}},
			},
		})
		if row.auth != "Kerberos" || row.cesURI != firstURI {
			t.Errorf("auth, cesURI = %q, %q, want the first authority's endpoint only", row.auth, row.cesURI)
		}
	})

	t.Run("authority without URI", func(t *testing.T) {
		t.Parallel()
		row := newPolicyRow(adcs.EnrollmentPolicy{
			Authorities: []adcs.CertificateAuthority{{}},
		})
		if row.auth != "-" || row.cesURI != "-" {
			t.Errorf("auth, cesURI = %q, %q, want both empty cells rendered as -", row.auth, row.cesURI)
		}
	})

	t.Run("table header", func(t *testing.T) {
		t.Parallel()
		var buf bytes.Buffer
		if err := writePolicyTable(&buf, nil); err != nil {
			t.Fatalf("writePolicyTable() error = %v", err)
		}
		checkContains(t, buf.String(), "NAME", "CES URI")
	})
}

func TestEnrollIssued(t *testing.T) {
	t.Parallel()

	var (
		gotCSR      []byte
		gotTemplate string
	)
	fake := &fakeCESClient{
		submit: func(_ context.Context, csr []byte, template string) (*adcs.EnrollmentResponse, error) {
			gotCSR = bytes.Clone(csr)
			gotTemplate = template
			return &adcs.EnrollmentResponse{
				Status:      adcs.StatusIssued,
				RequestID:   7,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newSOAPTestApp(nil, testCSRPEM, nil, fake.factory())
	code := cmd.run(t.Context(), withSOAPGlobal("enroll", "-template", "WebServer", "-stdin"))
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
	if fake.config.BaseURL != testCESURL {
		t.Errorf("config.BaseURL = %q, want the CES endpoint %q", fake.config.BaseURL, testCESURL)
	}
}

func TestEnrollPasswordStdinAndCSRShareStdin(t *testing.T) {
	t.Parallel()

	var gotCSR []byte
	fake := &fakeCESClient{
		submit: func(_ context.Context, csr []byte, _ string) (*adcs.EnrollmentResponse, error) {
			gotCSR = bytes.Clone(csr)
			return &adcs.EnrollmentResponse{
				Status:      adcs.StatusIssued,
				RequestID:   1,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	// The password is the first line; the CSR is everything after it.
	stdin := testPassword + "\n" + testCSRPEM
	cmd, stdout, stderr := newSOAPTestApp(nil, stdin, nil, fake.factory())
	code := cmd.run(t.Context(), []string{
		"-ces-url", testCESURL,
		"-username", testUser,
		"-password-stdin",
		"enroll", "-template", "WebServer", "-stdin",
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

func TestEnrollFromFileToFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	csrPath := filepath.Join(dir, "device.csr")
	if err := os.WriteFile(csrPath, []byte(testCSRPEM), 0o600); err != nil {
		t.Fatalf("writing CSR fixture: %v", err)
	}
	outPath := filepath.Join(dir, "device.pem")

	fake := &fakeCESClient{
		submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
			return &adcs.EnrollmentResponse{
				Status:      adcs.StatusIssued,
				RequestID:   3,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newSOAPTestApp(nil, "", nil, fake.factory())
	code := cmd.run(t.Context(), withSOAPGlobal("enroll", "-template", "WebServer", "-csr", csrPath, "-out", outPath))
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

func TestEnrollIssuedWithoutCertificate(t *testing.T) {
	t.Parallel()

	fake := &fakeCESClient{
		submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
			return &adcs.EnrollmentResponse{Status: adcs.StatusIssued, RequestID: 9}, nil
		},
	}
	cmd, stdout, stderr := newSOAPTestApp(nil, testCSRPEM, nil, fake.factory())
	if code := cmd.run(t.Context(), withSOAPGlobal("enroll", "-template", "WebServer", "-stdin")); code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want empty", stdout.String())
	}
	checkContains(t, stderr.String(), "returned no certificate")
}

func TestEnrollDispositions(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		response   *adcs.EnrollmentResponse
		wantCode   int
		wantStderr []string
	}{
		{
			name: "pending",
			response: &adcs.EnrollmentResponse{
				Status:             adcs.StatusPending,
				RequestID:          42,
				DispositionMessage: "Taken Under Submission",
			},
			wantCode:   exitPending,
			wantStderr: []string{"request 42 is still pending", "adcscli query -requestid 42", "server disposition: Taken Under Submission"},
		},
		{
			name:       "pending without request id",
			response:   &adcs.EnrollmentResponse{Status: adcs.StatusPending},
			wantCode:   exitPending,
			wantStderr: []string{"the certificate request is still pending"},
		},
		{
			name: "denied",
			response: &adcs.EnrollmentResponse{
				Status:             adcs.StatusDenied,
				RequestID:          43,
				DispositionMessage: "Denied by Policy Module",
			},
			wantCode:   exitDenied,
			wantStderr: []string{"request 43 was denied by the CA", "Denied by Policy Module"},
		},
		{
			name:       "denied without request id",
			response:   &adcs.EnrollmentResponse{Status: adcs.StatusDenied},
			wantCode:   exitDenied,
			wantStderr: []string{"the certificate request was denied by the CA"},
		},
		{
			name:       "out of band",
			response:   &adcs.EnrollmentResponse{Status: adcs.StatusOutOfBand, RequestID: 44},
			wantCode:   exitOutOfBand,
			wantStderr: []string{"out of band"},
		},
		{
			name: "error",
			response: &adcs.EnrollmentResponse{
				Status:             adcs.StatusError,
				RequestID:          45,
				DispositionMessage: "server exploded",
			},
			wantCode:   exitError,
			wantStderr: []string{"status error", "server exploded"},
		},
		{
			name:       "unknown",
			response:   &adcs.EnrollmentResponse{Status: adcs.StatusUnknown, RequestID: 46},
			wantCode:   exitError,
			wantStderr: []string{"request 46"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			response := tt.response
			fake := &fakeCESClient{
				submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
					return response, nil
				},
			}
			cmd, stdout, stderr := newSOAPTestApp(nil, testCSRPEM, nil, fake.factory())
			if code := cmd.run(t.Context(), withSOAPGlobal("enroll", "-template", "WebServer", "-stdin")); code != tt.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr...)
		})
	}
}

func TestEnrollErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		fake       *fakeCESClient
		wantCode   int
		wantStderr []string
	}{
		{
			name: "denied disposition",
			fake: &fakeCESClient{submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
				return nil, &adcs.DispositionError{
					Status:    adcs.StatusDenied,
					RequestID: 4,
					Message:   "no key archiving",
				}
			}},
			wantCode:   exitDenied,
			wantStderr: []string{"no key archiving"},
		},
		{
			name: "pending disposition",
			fake: &fakeCESClient{submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
				return nil, &adcs.DispositionError{Status: adcs.StatusPending, RequestID: 5}
			}},
			wantCode:   exitPending,
			wantStderr: []string{"adcscli:"},
		},
		{
			name: "out of band disposition",
			fake: &fakeCESClient{submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
				return nil, &adcs.DispositionError{Status: adcs.StatusOutOfBand, RequestID: 6}
			}},
			wantCode:   exitOutOfBand,
			wantStderr: []string{"adcscli:"},
		},
		{
			name: "http error",
			fake: &fakeCESClient{submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
				return nil, &adcs.HTTPError{StatusCode: 500, Status: "500 Internal Server Error", Body: "server exploded"}
			}},
			wantCode:   exitError,
			wantStderr: []string{"server exploded"},
		},
		{
			name: "no response",
			fake: &fakeCESClient{submit: func(context.Context, []byte, string) (*adcs.EnrollmentResponse, error) {
				return nil, nil
			}},
			wantCode:   exitError,
			wantStderr: []string{"no response"},
		},
		{
			name:       "constructor error",
			fake:       &fakeCESClient{newErr: errors.New("boom")},
			wantCode:   exitError,
			wantStderr: []string{"creating enrollment client", "boom"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd, stdout, stderr := newSOAPTestApp(nil, testCSRPEM, nil, tt.fake.factory())
			if code := cmd.run(t.Context(), withSOAPGlobal("enroll", "-template", "WebServer", "-stdin")); code != tt.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty on error", stdout.String())
			}
			checkContains(t, stderr.String(), tt.wantStderr...)
		})
	}
}

func TestQuery(t *testing.T) {
	t.Parallel()

	t.Run("issued", func(t *testing.T) {
		t.Parallel()
		var gotRequestID int
		fake := &fakeCESClient{
			check: func(_ context.Context, requestID int) (*adcs.EnrollmentResponse, error) {
				gotRequestID = requestID
				return &adcs.EnrollmentResponse{
					Status:      adcs.StatusIssued,
					RequestID:   requestID,
					Certificate: []byte(testCertPEM),
				}, nil
			},
		}
		cmd, stdout, stderr := newSOAPTestApp(nil, "", nil, fake.factory())
		if code := cmd.run(t.Context(), withSOAPGlobal("query", "-requestid", "42")); code != exitOK {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
		}
		if gotRequestID != 42 {
			t.Errorf("CheckRequest requestID = %d, want 42", gotRequestID)
		}
		if stdout.String() != testCertPEM {
			t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
		}
		if fake.config.BaseURL != testCESURL {
			t.Errorf("config.BaseURL = %q, want the CES endpoint %q", fake.config.BaseURL, testCESURL)
		}
	})

	t.Run("still pending", func(t *testing.T) {
		t.Parallel()
		fake := &fakeCESClient{
			check: func(_ context.Context, requestID int) (*adcs.EnrollmentResponse, error) {
				return &adcs.EnrollmentResponse{Status: adcs.StatusPending, RequestID: requestID}, nil
			},
		}
		cmd, stdout, stderr := newSOAPTestApp(nil, "", nil, fake.factory())
		if code := cmd.run(t.Context(), withSOAPGlobal("query", "-requestid", "42")); code != exitPending {
			t.Fatalf("run() = %d, want %d", code, exitPending)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout = %q, want empty", stdout.String())
		}
		checkContains(t, stderr.String(), "still pending", "42", "adcscli query -requestid 42")
	})

	t.Run("denied disposition", func(t *testing.T) {
		t.Parallel()
		fake := &fakeCESClient{
			check: func(context.Context, int) (*adcs.EnrollmentResponse, error) {
				return nil, &adcs.DispositionError{Status: adcs.StatusDenied, RequestID: 42}
			},
		}
		cmd, _, stderr := newSOAPTestApp(nil, "", nil, fake.factory())
		if code := cmd.run(t.Context(), withSOAPGlobal("query", "-requestid", "42")); code != exitDenied {
			t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitDenied, stderr.String())
		}
		checkContains(t, stderr.String(), "checking request 42")
	})

	t.Run("out of band", func(t *testing.T) {
		t.Parallel()
		fake := &fakeCESClient{
			check: func(context.Context, int) (*adcs.EnrollmentResponse, error) {
				return &adcs.EnrollmentResponse{Status: adcs.StatusOutOfBand, RequestID: 42}, nil
			},
		}
		cmd, _, stderr := newSOAPTestApp(nil, "", nil, fake.factory())
		if code := cmd.run(t.Context(), withSOAPGlobal("query", "-requestid", "42")); code != exitOutOfBand {
			t.Fatalf("run() = %d, want %d", code, exitOutOfBand)
		}
		checkContains(t, stderr.String(), "out of band")
	})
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
		{name: "username token", value: "username", want: adcs.AuthUsernamePassword},
		{name: "username token alias", value: "USERNAME-PASSWORD", want: adcs.AuthUsernamePassword},
		{name: "digest", value: "digest", want: adcs.AuthDigest},
		{name: "kerberos", value: "kerberos", want: adcs.AuthKerberos},
		{name: "spnego alias", value: "SPNEGO", want: adcs.AuthKerberos},
		{name: "unknown", value: "spnego-two", wantErr: true},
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
				checkContains(t, err.Error(), "auto, basic, ntlm, username, digest or kerberos")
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
		{name: "cep after command", args: []string{"policies", "-cep-url", testCEPURL}, want: "cep-url"},
		{name: "ces after command", args: []string{"query", "-ces-url", testCESURL}, want: "ces-url"},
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
		{"policies"},
		{"policies", "-h"},
		{"policies", "-out"},
		{"enroll"},
		{"enroll", "-h"},
		{"enroll", "-stdin"},
		{"enroll", "-csr", "-"},
		{"query"},
		{"query", "-h"},
		{"query", "-requestid"},
		{"scep-enroll"},
		{"scep-enroll", "-h"},
		{"scep-enroll", "-csr", "-"},
		{"scep-enroll", "-stdin", "-challenge-stdin"},
		{"scep-poll"},
		{"scep-poll", "-h"},
		{"scep-poll", "-requestid"},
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

// writeTestFile writes data to path and returns the path.
func writeTestFile(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

// tempFile writes data to a fresh file in a temporary directory and returns the
// path.
func tempFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	return writeTestFile(t, filepath.Join(t.TempDir(), name), data)
}

// writeRequestorFiles writes a self-signed certificate and its private key as
// PEM files, for the SCEP commands' -requestor-cert and -requestor-key.
func writeRequestorFiles(t *testing.T) (certPath, keyPath string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate the requestor key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "scep-requestor"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the requestor certificate: %v", err)
	}

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("encode the requestor key: %v", err)
	}

	dir := t.TempDir()
	certPath = writeTestFile(t, filepath.Join(dir, "requestor.pem"), pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	}))
	keyPath = writeTestFile(t, filepath.Join(dir, "requestor.key"), pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: keyDER,
	}))

	return certPath, keyPath
}

// tempCSR writes a certificate signing request as PEM and returns its path.
func tempCSR(t *testing.T, commonName string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate the CSR key: %v", err)
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName},
	}, key)
	if err != nil {
		t.Fatalf("create the CSR: %v", err)
	}

	return tempFile(t, "device.csr", pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: der,
	}))
}

func TestSCEPEnrollIssued(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	var (
		gotCSR  []byte
		gotOpts adcs.SCEPOptions
	)
	fake := &fakeSCEPClient{
		enroll: func(_ context.Context, csr []byte, opts adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
			gotCSR = bytes.Clone(csr)
			gotOpts = opts
			return &adcs.SCEPResponse{
				Status:      adcs.StatusIssued,
				RequestID:   "txn-1",
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newSCEPTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
		"-challenge", "changeme",
	))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if string(gotCSR) != testCSRPEM {
		t.Errorf("submitted CSR = %q, want %q", gotCSR, testCSRPEM)
	}
	if gotOpts.Challenge != "changeme" {
		t.Errorf("challenge = %q, want %q", gotOpts.Challenge, "changeme")
	}
	if gotOpts.SelfSigned == nil {
		t.Error("SelfSigned is nil, want the requestor certificate")
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want the certificate bytes %q", stdout.String(), testCertPEM)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	if fake.config.BaseURL != testSCEPURL {
		t.Errorf("config.BaseURL = %q, want the SCEP endpoint %q", fake.config.BaseURL, testSCEPURL)
	}
}

func TestSCEPEnrollChallengeStdinAndCSRShareStdin(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)

	var (
		gotCSR       []byte
		gotChallenge string
	)
	fake := &fakeSCEPClient{
		enroll: func(_ context.Context, csr []byte, opts adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
			gotCSR = bytes.Clone(csr)
			gotChallenge = opts.Challenge
			return &adcs.SCEPResponse{
				Status:      adcs.StatusIssued,
				RequestID:   "txn-1",
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	// The challenge is the first line; the CSR is everything after it.
	stdin := "changeme\n" + testCSRPEM
	cmd, stdout, stderr := newSCEPTestApp(nil, stdin, fake.factory())
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-enroll",
		"-stdin",
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
		"-challenge-stdin",
	))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if gotChallenge != "changeme" {
		t.Errorf("challenge = %q, want %q", gotChallenge, "changeme")
	}
	if string(gotCSR) != testCSRPEM {
		t.Errorf("submitted CSR = %q, want %q (challenge line must not leak into the CSR)", gotCSR, testCSRPEM)
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
	}
}

func TestSCEPEnrollChallengeFromEnv(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	var gotChallenge string
	fake := &fakeSCEPClient{
		enroll: func(_ context.Context, _ []byte, opts adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
			gotChallenge = opts.Challenge
			return &adcs.SCEPResponse{
				Status:      adcs.StatusIssued,
				RequestID:   "txn-1",
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newSCEPTestApp(
		map[string]string{envSCEPChallenge: "from-env"},
		"",
		fake.factory(),
	)
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
	))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if gotChallenge != "from-env" {
		t.Errorf("challenge = %q, want %q", gotChallenge, "from-env")
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
	}
}

func TestSCEPEnrollDispositions(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	tests := []struct {
		name       string
		response   *adcs.SCEPResponse
		wantCode   int
		wantStdout string
		wantStderr []string
	}{
		{
			name:       "issued",
			response:   &adcs.SCEPResponse{Status: adcs.StatusIssued, RequestID: "txn-1", Certificate: []byte(testCertPEM)},
			wantCode:   exitOK,
			wantStdout: testCertPEM,
		},
		{
			name:       "issued without a certificate",
			response:   &adcs.SCEPResponse{Status: adcs.StatusIssued, RequestID: "txn-1"},
			wantCode:   exitError,
			wantStderr: []string{"was issued but the server returned no certificate"},
		},
		{
			name:       "pending",
			response:   &adcs.SCEPResponse{Status: adcs.StatusPending, RequestID: "txn-pending"},
			wantCode:   exitPending,
			wantStderr: []string{"still pending", "scep-poll", "txn-pending"},
		},
		{
			name:       "refused",
			response:   &adcs.SCEPResponse{Status: adcs.StatusError, RequestID: "txn-1", FailReason: "badRequest (2)"},
			wantCode:   exitDenied,
			wantStderr: []string{"refused", "badRequest (2)"},
		},
		{
			name:       "unexpected status",
			response:   &adcs.SCEPResponse{Status: adcs.StatusUnknown},
			wantCode:   exitError,
			wantStderr: []string{"reported status unknown"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeSCEPClient{
				enroll: func(context.Context, []byte, adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
					return test.response, nil
				},
			}
			cmd, stdout, stderr := newSCEPTestApp(nil, "", fake.factory())
			code := cmd.run(t.Context(), withSCEPGlobal(
				"scep-enroll",
				"-csr", csrPath,
				"-requestor-cert", certPath,
				"-requestor-key", keyPath,
				"-challenge", "changeme",
			))
			if code != test.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, test.wantCode, stderr.String())
			}
			if stdout.String() != test.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), test.wantStdout)
			}
			checkContains(t, stderr.String(), test.wantStderr...)
		})
	}
}

func TestSCEPEnrollErrors(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	tests := []struct {
		name       string
		args       []string
		env        map[string]string
		stdin      string
		wantStderr []string
	}{
		{
			name:       "no CSR",
			args:       []string{"scep-enroll", "-requestor-cert", certPath, "-requestor-key", keyPath},
			wantStderr: []string{"certificate signing request is required"},
		},
		{
			name:       "both CSR sources",
			args:       []string{"scep-enroll", "-csr", csrPath, "-stdin", "-requestor-cert", certPath, "-requestor-key", keyPath},
			wantStderr: []string{"-csr and -stdin are mutually exclusive"},
		},
		{
			name:       "no requestor certificate",
			args:       []string{"scep-enroll", "-csr", csrPath},
			wantStderr: []string{"-requestor-cert and -requestor-key are required"},
		},
		{
			name:       "requestor certificate without key",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", certPath},
			wantStderr: []string{"-requestor-cert and -requestor-key are required"},
		},
		{
			name:       "positional argument",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath, "extra"},
			wantStderr: []string{"scep-enroll takes no positional arguments"},
		},
		{
			name:       "conflicting challenge sources",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath, "-challenge", "one"},
			env:        map[string]string{envSCEPChallenge: "two"},
			wantStderr: []string{"conflicting challenge sources", "-challenge", envSCEPChallenge},
		},
		{
			name:       "no challenge on stdin",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath, "-challenge-stdin"},
			wantStderr: []string{"no challenge password on stdin"},
		},
		{
			name:       "empty challenge on stdin",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath, "-challenge-stdin"},
			stdin:      "\n",
			wantStderr: []string{"empty challenge password on stdin"},
		},
		{
			name:       "missing requestor files",
			args:       []string{"scep-enroll", "-csr", csrPath, "-requestor-cert", filepath.Join(t.TempDir(), "missing.pem"), "-requestor-key", filepath.Join(t.TempDir(), "missing.key")},
			wantStderr: []string{"loading the SCEP requestor certificate"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeSCEPClient{}
			cmd, _, stderr := newSCEPTestApp(test.env, test.stdin, fake.factory())
			code := cmd.run(t.Context(), withSCEPGlobal(test.args...))
			if code != exitError {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitError, stderr.String())
			}
			checkContains(t, stderr.String(), test.wantStderr...)
		})
	}
}

func TestSCEPEnrollNilResponse(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	fake := &fakeSCEPClient{
		enroll: func(context.Context, []byte, adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
			return nil, nil
		},
	}
	cmd, _, stderr := newSCEPTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
		"-challenge", "changeme",
	))
	if code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "the library returned no response")
}

func TestSCEPPollIssued(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempCSR(t, "scep-enrolled")

	var gotOpts adcs.SCEPPollOptions
	fake := &fakeSCEPClient{
		poll: func(_ context.Context, opts adcs.SCEPPollOptions) (*adcs.SCEPResponse, error) {
			gotOpts = opts
			return &adcs.SCEPResponse{
				Status:      adcs.StatusIssued,
				RequestID:   opts.RequestID,
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, stdout, stderr := newSCEPTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-poll",
		"-requestid", "txn-pending",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
	))
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if gotOpts.RequestID != "txn-pending" {
		t.Errorf("RequestID = %q, want %q", gotOpts.RequestID, "txn-pending")
	}
	if gotOpts.Subject.CommonName != "scep-enrolled" {
		t.Errorf("Subject.CommonName = %q, want %q", gotOpts.Subject.CommonName, "scep-enrolled")
	}
	if gotOpts.SelfSigned == nil {
		t.Error("SelfSigned is nil, want the requestor certificate")
	}
	if stdout.String() != testCertPEM {
		t.Errorf("stdout = %q, want %q", stdout.String(), testCertPEM)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestSCEPPollDispositions(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempCSR(t, "scep-enrolled")

	tests := []struct {
		name       string
		response   *adcs.SCEPResponse
		wantCode   int
		wantStdout string
		wantStderr []string
	}{
		{
			name:       "still pending",
			response:   &adcs.SCEPResponse{Status: adcs.StatusPending, RequestID: "txn-pending"},
			wantCode:   exitPending,
			wantStderr: []string{"still pending", "scep-poll"},
		},
		{
			name:       "refused",
			response:   &adcs.SCEPResponse{Status: adcs.StatusError, RequestID: "txn-pending", FailReason: "badRequest (2)"},
			wantCode:   exitDenied,
			wantStderr: []string{"refused", "badRequest (2)"},
		},
		{
			name:       "issued",
			response:   &adcs.SCEPResponse{Status: adcs.StatusIssued, RequestID: "txn-pending", Certificate: []byte(testCertPEM)},
			wantCode:   exitOK,
			wantStdout: testCertPEM,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeSCEPClient{
				poll: func(context.Context, adcs.SCEPPollOptions) (*adcs.SCEPResponse, error) {
					return test.response, nil
				},
			}
			cmd, stdout, stderr := newSCEPTestApp(nil, "", fake.factory())
			code := cmd.run(t.Context(), withSCEPGlobal(
				"scep-poll",
				"-requestid", "txn-pending",
				"-csr", csrPath,
				"-requestor-cert", certPath,
				"-requestor-key", keyPath,
			))
			if code != test.wantCode {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, test.wantCode, stderr.String())
			}
			if stdout.String() != test.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), test.wantStdout)
			}
			checkContains(t, stderr.String(), test.wantStderr...)
		})
	}
}

func TestSCEPPollErrors(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempCSR(t, "scep-enrolled")

	tests := []struct {
		name       string
		args       []string
		wantStderr []string
	}{
		{
			name:       "no request id",
			args:       []string{"scep-poll", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath},
			wantStderr: []string{"-requestid is required"},
		},
		{
			name:       "no CSR",
			args:       []string{"scep-poll", "-requestid", "txn-1", "-requestor-cert", certPath, "-requestor-key", keyPath},
			wantStderr: []string{"certificate signing request is required"},
		},
		{
			name:       "no requestor certificate",
			args:       []string{"scep-poll", "-requestid", "txn-1", "-csr", csrPath},
			wantStderr: []string{"-requestor-cert and -requestor-key are required"},
		},
		{
			name:       "positional argument",
			args:       []string{"scep-poll", "-requestid", "txn-1", "-csr", csrPath, "-requestor-cert", certPath, "-requestor-key", keyPath, "extra"},
			wantStderr: []string{"scep-poll takes no positional arguments"},
		},
		{
			name:       "invalid CSR",
			args:       []string{"scep-poll", "-requestid", "txn-1", "-csr", tempFile(t, "bad.csr", []byte("not a request")), "-requestor-cert", certPath, "-requestor-key", keyPath},
			wantStderr: []string{"parsing the certificate signing request"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake := &fakeSCEPClient{}
			cmd, _, stderr := newSCEPTestApp(nil, "", fake.factory())
			code := cmd.run(t.Context(), withSCEPGlobal(test.args...))
			if code != exitError {
				t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitError, stderr.String())
			}
			checkContains(t, stderr.String(), test.wantStderr...)
		})
	}
}

func TestSCEPClientConstructionError(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	fake := &fakeSCEPClient{newErr: errors.New("the client could not be built")}
	cmd, _, stderr := newSCEPTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), withSCEPGlobal(
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
		"-challenge", "changeme",
	))
	if code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "creating SCEP client", "the client could not be built")
}

func TestSCEPEndpointEnvFallback(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	fake := &fakeSCEPClient{
		enroll: func(context.Context, []byte, adcs.SCEPOptions) (*adcs.SCEPResponse, error) {
			return &adcs.SCEPResponse{
				Status:      adcs.StatusIssued,
				RequestID:   "txn-1",
				Certificate: []byte(testCertPEM),
			}, nil
		},
	}

	cmd, _, stderr := newSCEPTestApp(
		map[string]string{envSCEPURL: testSCEPURL},
		"",
		fake.factory(),
	)
	code := cmd.run(t.Context(), []string{
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
		"-challenge", "changeme",
	})
	if code != exitOK {
		t.Fatalf("run() = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if fake.config.BaseURL != testSCEPURL {
		t.Errorf("config.BaseURL = %q, want %q from %s", fake.config.BaseURL, testSCEPURL, envSCEPURL)
	}
}

func TestSCEPMissingEndpoint(t *testing.T) {
	t.Parallel()

	certPath, keyPath := writeRequestorFiles(t)
	csrPath := tempFile(t, "device.csr", []byte(testCSRPEM))

	fake := &fakeSCEPClient{}
	cmd, _, stderr := newSCEPTestApp(nil, "", fake.factory())
	code := cmd.run(t.Context(), []string{
		"scep-enroll",
		"-csr", csrPath,
		"-requestor-cert", certPath,
		"-requestor-key", keyPath,
	})
	if code != exitError {
		t.Fatalf("run() = %d, want %d", code, exitError)
	}
	checkContains(t, stderr.String(), "missing -scep-url", envSCEPURL)
}

func TestCSRSubject(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate the CSR key: %v", err)
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "scep-enrolled"},
	}, key)
	if err != nil {
		t.Fatalf("create the CSR: %v", err)
	}

	junk := pkix.Name{CommonName: "junk-padding", Organization: []string{"EXAMPLE"}}
	mixedDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: junk}, key)
	if err != nil {
		t.Fatalf("create the mixed CSR: %v", err)
	}

	tests := []struct {
		name    string
		input   []byte
		wantCN  string
		wantErr bool
	}{
		{
			name:   "PEM",
			input:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			wantCN: "scep-enrolled",
		},
		{
			name:   "DER",
			input:  der,
			wantCN: "scep-enrolled",
		},
		{
			name:   "mixed RDN",
			input:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: mixedDER}),
			wantCN: "junk-padding",
		},
		{
			name:    "garbage",
			input:   []byte("not a request"),
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			subject, err := csrSubject(test.input)
			if test.wantErr {
				if err == nil {
					t.Fatalf("csrSubject() = %v, want an error", subject)
				}
				return
			}
			if err != nil {
				t.Fatalf("csrSubject() = %v, want no error", err)
			}
			if subject.CommonName != test.wantCN {
				t.Errorf("CommonName = %q, want %q", subject.CommonName, test.wantCN)
			}
		})
	}
}

func TestSCEPChallengeResolution(t *testing.T) {
	t.Parallel()

	challengeFile := tempFile(t, "challenge", []byte("file-value\n"))

	tests := []struct {
		name       string
		value      string
		fromStdin  bool
		env        map[string]string
		stdin      string
		want       string
		wantStderr []string
	}{
		{
			name: "absent",
			want: "",
		},
		{
			name:  "flag",
			value: "flag-value",
			want:  "flag-value",
		},
		{
			name:      "stdin",
			fromStdin: true,
			stdin:     "stdin-value\nrest",
			want:      "stdin-value",
		},
		{
			name: "environment",
			env:  map[string]string{envSCEPChallenge: "env-value"},
			want: "env-value",
		},
		{
			name: "file environment",
			env:  map[string]string{envSCEPChallengeFile: challengeFile},
			want: "file-value",
		},
		{
			name:       "conflicting flag and environment",
			value:      "flag-value",
			env:        map[string]string{envSCEPChallenge: "env-value"},
			wantStderr: []string{"conflicting challenge sources", "-challenge", envSCEPChallenge},
		},
		{
			name:       "no challenge on stdin",
			fromStdin:  true,
			wantStderr: []string{"no challenge password on stdin"},
		},
		{
			name:       "empty challenge on stdin",
			fromStdin:  true,
			stdin:      "\n",
			wantStderr: []string{"empty challenge password on stdin"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			cmd, _, _ := newSCEPTestApp(test.env, test.stdin, nil)
			got, err := cmd.scepChallenge(test.value, test.fromStdin)
			if len(test.wantStderr) > 0 {
				if err == nil {
					t.Fatalf("scepChallenge() = %q, want an error", got)
				}
				for _, want := range test.wantStderr {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q does not contain %q", err.Error(), want)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("scepChallenge() = %v, want no error", err)
			}
			if got != test.want {
				t.Errorf("scepChallenge() = %q, want %q", got, test.want)
			}
		})
	}
}
