// Command adcscli enrolls certificates and fetches revocation data from a
// Microsoft Active Directory Certificate Services (ADCS) deployment.
//
// It speaks the web-enrollment pages (new, pending, templates, ca-cert, chain,
// crl, delta-crl), the certificate enrollment policy web service (policies) and
// the certificate enrollment web service (enroll, query); each command names the
// protocol it uses in its help.
//
// # Usage
//
//	adcscli [global flags] <command> [command flags]
//
// Global flags must precede the command. Run "adcscli -h" for the flag list,
// the credential sources, the command list and examples.
//
// # Exit codes
//
// The process exit code is the machine-readable contract; scripts branch on it.
//
//	0  success: a certificate was issued, or the requested data was written
//	1  usage error, invalid CSR, authentication failure, network or protocol
//	   failure, or any other error
//	2  the certificate request is still pending
//	3  the certificate request was denied by the CA
//	4  the certificate was issued out of band; collect it outside this tool
//
// Status messages go to stderr. Certificate, chain, CRL and template data go to
// stdout, or to the path given with -out, as raw bytes.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/edanko/adcs-go"
)

// programName is the name used in every diagnostic and in the help text. It is
// fixed rather than derived from os.Args[0] so that output stays stable when the
// binary is renamed or run from a test.
const programName = "adcscli"

// Process exit codes. They are documented in the package comment and in the
// help text because they are part of the interface scripts depend on.
const (
	exitOK        = 0
	exitError     = 1
	exitPending   = 2
	exitDenied    = 3
	exitOutOfBand = 4
)

// Environment variables read when the corresponding flag is not given. The
// password variables exist so that credentials never have to appear in the
// process argument list, where any local user can read them.
const (
	envURL               = "ADCS_URL"
	envCEPURL            = "ADCS_CEP_URL"
	envCESURL            = "ADCS_CES_URL"
	envUsername          = "ADCS_USERNAME"
	envPassword          = "ADCS_PASSWORD"
	envPasswordFile      = "ADCS_PASSWORD_FILE"
	envKerberosRealm     = "ADCS_KERBEROS_REALM"
	envKerberosConf      = "ADCS_KERBEROS_CONFIG"
	envKerberosSPN       = "ADCS_KERBEROS_SPN"
	envSCEPURL           = "ADCS_SCEP_URL"
	envSCEPChallenge     = "ADCS_SCEP_CHALLENGE"
	envSCEPChallengeFile = "ADCS_SCEP_CHALLENGE_FILE"
)

// Command names. They appear in the dispatcher, in the command tables and in
// the help text, so they are declared once and cannot drift apart.
const (
	cmdPolicies   = "policies"
	cmdNew        = "new"
	cmdPending    = "pending"
	cmdEnroll     = "enroll"
	cmdQuery      = "query"
	cmdSCEPEnroll = "scep-enroll"
	cmdSCEPPoll   = "scep-poll"
	cmdTemplates  = "templates"
	cmdCACert     = "ca-cert"
	cmdChain      = "chain"
	cmdCRL        = "crl"
	cmdDeltaCRL   = "delta-crl"
	cmdVersion    = "version"
)

// errHelp reports that the user asked for usage. It is not a failure: the
// caller prints the help text and exits 0.
var errHelp = errors.New("help requested")

// globalFlagNames lists the flags accepted before the command. A global flag
// typed after the command is the most common usage mistake, so its name is
// recognised to produce a pointed error instead of "flag provided but not
// defined".
var globalFlagNames = map[string]bool{
	"url":             true,
	"cep-url":         true,
	"ces-url":         true,
	"scep-url":        true,
	"username":        true,
	"password":        true,
	"password-stdin":  true,
	"insecure":        true,
	"root-ca":         true,
	"kerberos-realm":  true,
	"kerberos-config": true,
	"kerberos-spn":    true,
	"client-cert":     true,
	"client-key":      true,
	"timeout":         true,
	"user-agent":      true,
	"retry-attempts":  true,
	"v":               true,
	"version":         true,
}

// app holds the process-wide dependencies of the CLI. Every one of them is a
// field so tests can replace the streams, the environment and client
// construction without touching the network or the real standard streams.
type app struct {
	stdout          io.Writer
	stderr          io.Writer
	stdin           *bufio.Reader
	getenv          func(string) string
	newClient       func(adcs.Config) (enrollmentClient, error)
	newPolicyClient func(adcs.Config) (policyClient, error)
	newCESClient    func(adcs.Config) (cesClient, error)
	newSCEPClient   func(adcs.Config) (scepClient, error)
}

// enrollmentClient is the subset of the library the CLI uses. Declaring it here
// keeps the commands testable with a scripted fake and documents exactly which
// library surface the CLI depends on.
type enrollmentClient interface {
	SubmitRequest(ctx context.Context, csr []byte, template string) (*adcs.Response, error)
	CheckPendingRequest(ctx context.Context, requestID int) (*adcs.Response, error)
	GetCertificate(ctx context.Context, requestID int) ([]byte, error)
	GetCACertificate(ctx context.Context) ([]byte, error)
	GetCertificateChain(ctx context.Context, requestID int) ([]byte, error)
	GetCRL(ctx context.Context) ([]byte, error)
	GetDeltaCRL(ctx context.Context) ([]byte, error)
	ListTemplates(ctx context.Context) ([]adcs.Template, error)
}

// policyClient is the subset of the MS-XCEP policy client the CLI uses.
//
// Only the full collection is declared: GetPoliciesSince exists so a caller can
// cache the policies, and the CLI writes a fresh listing each time, so declaring
// it here would be a dependency the CLI could not justify.
type policyClient interface {
	GetPolicies(ctx context.Context) (*adcs.PolicyResponse, error)
}

// cesClient is the subset of the MS-WSTEP enrollment client the CLI uses.
//
// It mirrors the call pair of the web-enrollment client: submit, then re-check
// the request identifier a pending submission returned. A CES endpoint reports
// the same dispositions as the web pages, so one set of exit codes covers both.
type cesClient interface {
	SubmitRequest(ctx context.Context, csr []byte, template string) (*adcs.EnrollmentResponse, error)
	Renew(
		ctx context.Context,
		csr []byte,
		template string,
		renewal adcs.Renewal,
	) (*adcs.EnrollmentResponse, error)
	CheckRequest(ctx context.Context, requestID int) (*adcs.EnrollmentResponse, error)
}

// scepClient is the subset of the SCEP/NDES client the CLI uses.
//
// It is the same submit-and-recheck pair as the web-enrollment and CES clients:
// Enroll sends the request and Poll asks again for the certificate of a request
// the registration authority queued for approval.
type scepClient interface {
	Enroll(ctx context.Context, csr []byte, opts adcs.SCEPOptions) (*adcs.SCEPResponse, error)
	Poll(ctx context.Context, opts adcs.SCEPPollOptions) (*adcs.SCEPResponse, error)
}

// globalOptions holds the flags shared by every command.
type globalOptions struct {
	url           string
	cepURL        string
	cesURL        string
	scepURL       string
	username      string
	password      string
	auth          string
	passwordStdin bool
	insecure      bool
	rootCA        string
	kerberosRealm string
	kerberosConf  string
	kerberosSPN   string
	clientCert    string
	clientKey     string
	timeout       time.Duration
	userAgent     string
	retryAttempts int
	version       bool
}

// helpText is the static help shown by "<command> -h" and in the global
// command list.
//
// speakers names the service a command talks to, and is written in front of the
// examples of the SOAP commands: which of -url, -cep-url and -ces-url applies is
// the most common question about them.
type helpText struct {
	summary  string
	examples string
	speakers string
}

// fetchCommand describes one read-only endpoint whose response is written
// verbatim. All of them share the same flag handling.
type fetchCommand struct {
	name              string
	requestIDRequired bool
	outHelp           string
	fetch             func(ctx context.Context, client enrollmentClient, requestID int) ([]byte, error)
}

// commandOrder is the order commands appear in the help text.
var commandOrder = []string{
	cmdPolicies,
	cmdNew,
	cmdPending,
	cmdEnroll,
	cmdQuery,
	cmdSCEPEnroll,
	cmdSCEPPoll,
	cmdTemplates,
	cmdCACert,
	cmdChain,
	cmdCRL,
	cmdDeltaCRL,
	cmdVersion,
}

// commandHelp is the long help for each command.
var commandHelp = map[string]helpText{
	cmdPolicies: {
		summary:  "List the certificate enrollment policies the CEP service publishes, with parsed details.",
		speakers: "The CEP endpoint is named by -cep-url (or " + envCEPURL + ").",
		examples: `Example:
  adcscli -cep-url https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP \
      -username 'EXAMPLE\svc-adcs' -password-stdin policies

The CES URI column is the -ces-url to give enroll and query: the highest-priority
endpoint of the first authority that is not renewal-only. AUTH lists the
authentication of every endpoint of that authority, in the same order, so
"(renewal only)" marks an endpoint enroll and query must not use.`,
	},
	cmdNew: {
		summary: "Submit a certificate signing request and write the issued certificate.",
		examples: `Examples:
  adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
      -password-stdin new -template WebServer -csr device.csr -out device.pem

  cat device.csr | adcscli -url https://ca.example.com/certsrv/ \
      -username 'EXAMPLE\svc-adcs' -password-stdin new -stdin -template WebServer

The password line is read first, so -password-stdin works together with -stdin.
A pending request exits 2; a denied request exits 3.`,
	},
	cmdPending: {
		summary: "Check a previously submitted request and write its certificate.",
		examples: `Examples:
  adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
      pending -requestid 42 -out device.pem

Exit code 2 means the request is still pending: run the command again later.`,
	},
	cmdEnroll: {
		summary:  "Submit a certificate signing request through the CES enrollment service and write the issued certificate.",
		speakers: "The CES endpoint is named by -ces-url (or " + envCESURL + "); 'adcscli policies' lists it.",
		examples: `Example:
  adcscli -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
      -username 'EXAMPLE\svc-adcs' -password-stdin enroll -template WebServer \
      -csr device.csr -out device.pem

The password line is read first, so -password-stdin works together with -stdin.
A pending request exits 2; a denied request exits 3.`,
	},
	cmdQuery: {
		summary:  "Check a request through the CES enrollment service and write its certificate.",
		speakers: "The CES endpoint is named by -ces-url (or " + envCESURL + "); 'adcscli policies' lists it.",
		examples: `Example:
  adcscli -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
      -username 'EXAMPLE\svc-adcs' query -requestid 42 -out device.pem

Exit code 2 means the request is still pending: run the command again later.`,
	},
	cmdSCEPEnroll: {
		summary:  "Enroll a certificate through a SCEP/NDES endpoint and write the issued certificate.",
		speakers: "The SCEP endpoint is named by -scep-url (or " + envSCEPURL + ").",
		examples: `Example:
  adcscli -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
      scep-enroll -csr device.csr -requestor-cert requestor.pem \
      -requestor-key requestor.key -challenge-stdin -out device.pem

The requestor certificate signs the SCEP messages and must use the same key as
the CSR. The challenge password is the one the NDES admin page displays; it can
also come from ` + envSCEPChallenge + ` or ` + envSCEPChallengeFile + `.
A pending request exits 2; a refused request exits 3.`,
	},
	cmdSCEPPoll: {
		summary:  "Poll a pending SCEP request and write the issued certificate.",
		speakers: "The SCEP endpoint is named by -scep-url (or " + envSCEPURL + ").",
		examples: `Example:
  adcscli -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
      scep-poll -requestid 'AbCdEf==' -csr device.csr \
      -requestor-cert requestor.pem -requestor-key requestor.key -out device.pem

The CSR names the certificate requested; a still-pending request exits 2: run
the command again later.`,
	},
	cmdTemplates: {
		summary: "List the certificate templates the CA offers, with parsed details.",
		examples: `Example:
  adcscli -url https://ca.example.com/certsrv/ templates`,
	},
	cmdCACert: {
		summary: "Write the CA certificate chain (PEM) to trust.",
		examples: `Example:
  adcscli -url https://ca.example.com/certsrv/ ca-cert -out ca.pem`,
	},
	cmdChain: {
		summary: "Write the PKCS#7 certificate chain for a request ID (PEM).",
		examples: `Example:
  adcscli -url https://ca.example.com/certsrv/ chain -requestid 42 -out chain.p7b`,
	},
	cmdCRL: {
		summary: "Write the CA's base certificate revocation list (PEM).",
		examples: `Example:
  adcscli -url https://ca.example.com/certsrv/ crl -out ca.crl.pem`,
	},
	cmdDeltaCRL: {
		summary: "Write the CA's delta certificate revocation list (PEM).",
		examples: `Example:
  adcscli -url https://ca.example.com/certsrv/ delta-crl -out ca.delta.crl.pem`,
	},
	cmdVersion: {
		summary: "Print version information and exit 0.",
		examples: `Example:
  adcscli version`,
	},
}

// fetchCommands is the flag and behaviour table for the endpoints that stream
// PEM bytes to the output destination.
var fetchCommands = map[string]fetchCommand{
	cmdCACert: {
		name:    cmdCACert,
		outHelp: "write the CA certificate chain here instead of stdout",
		fetch: func(ctx context.Context, client enrollmentClient, _ int) ([]byte, error) {
			return client.GetCACertificate(ctx)
		},
	},
	cmdChain: {
		name:              cmdChain,
		outHelp:           "write the certificate chain here instead of stdout",
		requestIDRequired: true,
		fetch: func(ctx context.Context, client enrollmentClient, requestID int) ([]byte, error) {
			return client.GetCertificateChain(ctx, requestID)
		},
	},
	cmdCRL: {
		name:    cmdCRL,
		outHelp: "write the CRL here instead of stdout",
		fetch: func(ctx context.Context, client enrollmentClient, _ int) ([]byte, error) {
			return client.GetCRL(ctx)
		},
	},
	cmdDeltaCRL: {
		name:    cmdDeltaCRL,
		outHelp: "write the delta CRL here instead of stdout",
		fetch: func(ctx context.Context, client enrollmentClient, _ int) ([]byte, error) {
			return client.GetDeltaCRL(ctx)
		},
	},
}

func main() {
	// Ctrl-C and SIGTERM cancel in-flight requests through the context instead
	// of killing the process mid-write.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	cmd := &app{
		stdout: os.Stdout,
		stderr: os.Stderr,
		stdin:  bufio.NewReader(os.Stdin),
		getenv: os.Getenv,
		newClient: func(cfg adcs.Config) (enrollmentClient, error) {
			client, err := adcs.New(cfg)
			if err != nil {
				return nil, err
			}
			if client == nil {
				return nil, errors.New("library returned no client")
			}
			return client, nil
		},
		newPolicyClient: func(cfg adcs.Config) (policyClient, error) {
			client, err := adcs.NewPolicyClient(cfg)
			if err != nil {
				return nil, err
			}
			if client == nil {
				return nil, errors.New("library returned no client")
			}
			return client, nil
		},
		newCESClient: func(cfg adcs.Config) (cesClient, error) {
			client, err := adcs.NewEnrollmentClient(cfg)
			if err != nil {
				return nil, err
			}
			if client == nil {
				return nil, errors.New("library returned no client")
			}
			return client, nil
		},
		newSCEPClient: func(cfg adcs.Config) (scepClient, error) {
			client, err := adcs.NewSCEPClient(cfg)
			if err != nil {
				return nil, err
			}
			if client == nil {
				return nil, errors.New("library returned no client")
			}
			return client, nil
		},
	}

	code := cmd.run(ctx, os.Args[1:])
	// stop is called explicitly rather than deferred: os.Exit does not run
	// deferred calls, so a defer here would never release the signal handler.
	stop()
	os.Exit(code)
}

// run parses args, dispatches the command and returns the process exit code. It
// never calls os.Exit, so tests exercise the same path as the binary.
func (a *app) run(ctx context.Context, args []string) int {
	opts, rest, err := a.parseGlobal(args)
	if errors.Is(err, errHelp) {
		a.printGlobalUsage(a.stdout)
		return exitOK
	}
	if err != nil {
		printTo(a.stderr, "Run '%s -h' for usage.\n", programName)
		return exitError
	}

	// -v/-version wins over the command, so "adcscli -v new ..." is a version
	// query, not a submission.
	if opts.version {
		return a.printVersion()
	}

	if len(rest) == 0 {
		a.errorf("no command given")
		a.printGlobalUsage(a.stderr)
		return exitError
	}

	command, commandArgs := rest[0], rest[1:]
	switch command {
	case cmdNew:
		return a.cmdNew(ctx, opts, commandArgs)
	case cmdPending:
		return a.cmdPending(ctx, opts, commandArgs)
	case cmdPolicies:
		return a.cmdPolicies(ctx, opts, commandArgs)
	case cmdEnroll:
		return a.cmdEnroll(ctx, opts, commandArgs)
	case cmdQuery:
		return a.cmdQuery(ctx, opts, commandArgs)
	case cmdSCEPEnroll:
		return a.cmdSCEPEnroll(ctx, opts, commandArgs)
	case cmdSCEPPoll:
		return a.cmdSCEPPoll(ctx, opts, commandArgs)
	case cmdTemplates:
		return a.cmdTemplates(ctx, opts, commandArgs)
	case cmdCACert, cmdChain, cmdCRL, cmdDeltaCRL:
		return a.cmdFetch(ctx, opts, commandArgs, fetchCommands[command])
	case cmdVersion:
		return a.cmdVersion(commandArgs)
	default:
		a.errorf("unknown command %q", command)
		a.printGlobalUsage(a.stderr)
		return exitError
	}
}

// parseGlobal parses the flags that precede the command and returns the
// remaining arguments, which start with the command name.
func (a *app) parseGlobal(args []string) (globalOptions, []string, error) {
	var opts globalOptions

	fs := a.globalFlagSet(&opts)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return globalOptions{}, nil, errHelp
		}
		return globalOptions{}, nil, err
	}
	return opts, fs.Args(), nil
}

// registerStrongAuthFlags registers the flags of the authentication and trust
// mechanisms that need their own inputs.
//
// They live in their own function only to keep the flag builder readable: a
// single list of twenty unrelated options hides the one the reader came for.
func (a *app) registerStrongAuthFlags(fs *flag.FlagSet, opts *globalOptions) {
	fs.StringVar(
		&opts.kerberosRealm,
		"kerberos-realm",
		"",
		"Kerberos realm for -auth kerberos, e.g. EXAMPLE.COM (default $ADCS_KERBEROS_REALM)",
	)
	fs.StringVar(
		&opts.kerberosConf,
		"kerberos-config",
		"",
		"path to a krb5.conf for -auth kerberos (default $ADCS_KERBEROS_CONFIG)",
	)
	fs.StringVar(
		&opts.kerberosSPN,
		"kerberos-spn",
		"",
		`service principal name for -auth kerberos, e.g. "HTTP/ca.example.com" (default: the request host)`,
	)
	fs.StringVar(
		&opts.clientCert,
		"client-cert",
		"",
		"path to a PEM client certificate to present to the server",
	)
	fs.StringVar(
		&opts.clientKey,
		"client-key",
		"",
		"path to the PEM private key of -client-cert",
	)
}

// globalFlagSet registers the process-wide flags on opts.
// registerEndpointFlags registers the flags that name the service each client
// talks to.
//
// They live in their own function only to keep globalFlagSet readable: a single
// list of twenty unrelated options hides the one the reader came for.
func registerEndpointFlags(fs *flag.FlagSet, opts *globalOptions) {
	fs.StringVar(
		&opts.url,
		"url",
		"",
		"web-enrollment base URL, e.g. https://ca.example.com/certsrv/ (default $"+envURL+")",
	)
	fs.StringVar(
		&opts.cepURL,
		"cep-url",
		"",
		"MS-XCEP policy service endpoint, e.g. https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP (default $"+envCEPURL+")",
	)
	fs.StringVar(
		&opts.cesURL,
		"ces-url",
		"",
		"MS-WSTEP enrollment service endpoint, e.g. https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES (default $"+envCESURL+")",
	)
	fs.StringVar(
		&opts.scepURL,
		"scep-url",
		"",
		"SCEP/NDES endpoint, e.g. https://ca.example.com/certsrv/mscep/mscep.dll (default $"+envSCEPURL+")",
	)
}

func (a *app) globalFlagSet(opts *globalOptions) *flag.FlagSet {
	fs := a.newFlagSet(programName)

	registerEndpointFlags(fs, opts)
	fs.StringVar(
		&opts.username,
		"username",
		"",
		`account to authenticate as, e.g. EXAMPLE\svc-adcs (default $`+envUsername+")",
	)
	fs.StringVar(
		&opts.password,
		"password",
		"",
		"account password; prefer -password-stdin or the "+envPassword+"/"+envPasswordFile+" environment",
	)
	fs.BoolVar(
		&opts.passwordStdin,
		"password-stdin",
		false,
		"read the password as the first line of stdin",
	)
	fs.StringVar(
		&opts.auth,
		"auth",
		"auto",
		"authentication mode: auto, basic, ntlm, username, digest or kerberos (case-insensitive)",
	)
	fs.BoolVar(
		&opts.insecure,
		"insecure",
		false,
		"skip TLS certificate verification (mutually exclusive with -root-ca)",
	)
	fs.StringVar(
		&opts.rootCA,
		"root-ca",
		"",
		"path to a PEM bundle of trusted CA certificates",
	)
	a.registerStrongAuthFlags(fs, opts)
	fs.DurationVar(
		&opts.timeout,
		"timeout",
		30*time.Second,
		"per-attempt HTTP timeout; a negative value disables it",
	)
	fs.StringVar(
		&opts.userAgent,
		"user-agent",
		"",
		"User-Agent header to send instead of the library default",
	)
	fs.IntVar(
		&opts.retryAttempts,
		"retry-attempts",
		0,
		"total attempts including the first (0 uses the library default of 3; 1 disables retries)",
	)
	fs.BoolVar(
		&opts.version,
		"v",
		false,
		"print version information and exit",
	)
	fs.BoolVar(
		&opts.version,
		"version",
		false,
		"print version information and exit",
	)

	return fs
}

// newFlagSet returns a flag set that reports parse errors on stderr and prints
// no usage block of its own: the caller decides which stream gets the usage and
// when.
func (a *app) newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	fs.Usage = func() {}
	return fs
}

// parseCommand parses one command's flags and handles -h. The done result
// reports that code is final; when done is false the flags parsed cleanly.
func (a *app) parseCommand(fs *flag.FlagSet, command string, args []string) (code int, done bool) {
	err := fs.Parse(args)
	if err == nil {
		return exitOK, false
	}
	if errors.Is(err, flag.ErrHelp) {
		a.printCommandUsage(a.stdout, command, fs)
		return exitOK, true
	}
	// The parser already wrote the underlying reason to stderr; add the fix
	// that applies most often.
	if name := misplacedGlobalFlag(args); name != "" {
		a.errorf("-%s is a global flag; it must precede the command", name)
	} else {
		a.errorf("invalid flags for %s", command)
	}
	printTo(a.stderr, "Run '%s %s -h' for usage.\n", programName, command)
	return exitError, true
}

// printCommandUsage writes one command's help: summary, flags, examples and a
// pointer to the global flags.
func (a *app) printCommandUsage(w io.Writer, command string, fs *flag.FlagSet) {
	help := commandHelp[command]

	printTo(w, "%s - %s\n\n", command, help.summary)
	printTo(w, "Usage:\n  %s [global flags] %s [flags]\n\n", programName, command)
	if help.speakers != "" {
		printTo(w, "%s\n\n", help.speakers)
	}
	printTo(w, "Flags:\n")
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(a.stderr)
	if help.examples != "" {
		printTo(w, "\n%s\n", help.examples)
	}
	printTo(
		w,
		"\nGlobal flags (see '%s -h') must precede the command.\nExit codes: 0 issued, 1 error, 2 pending, 3 denied, 4 out of band.\n",
		programName,
	)
}

// printGlobalUsage writes the top-level help: synopsis, global flags,
// credentials, commands, exit codes and examples.
// printStrongAuthUsage prints the authentication modes that need their own
// inputs. It is separate from the rest of the usage so that neither the caller
// nor this list has to stay readable inside a hundred-line literal.
func (a *app) printStrongAuthUsage(w io.Writer) {
	printTo(w, `  digest               answer an HTTP Digest challenge; the password never crosses
                       the wire, so use it where the directory allows digest
  kerberos             obtain a Kerberos service ticket and present it as a
                       SPNEGO Negotiate token (needs -kerberos-realm and, when the
                       host name does not resolve, -kerberos-config)
`)
}

func (a *app) printGlobalUsage(w io.Writer) {
	var opts globalOptions
	fs := a.globalFlagSet(&opts)

	printTo(w, `%s enrolls certificates and fetches revocation data from a Microsoft Active
Directory Certificate Services (ADCS) deployment: the web-enrollment pages, the
certificate enrollment policy web service, the certificate enrollment web
service and a SCEP/NDES endpoint.

Usage:
  %s [global flags] <command> [command flags]

Global flags (must precede the command):
`, programName, programName)
	fs.SetOutput(w)
	fs.PrintDefaults()
	fs.SetOutput(a.stderr)

	printTo(w, `
Credentials (use exactly one source; a conflict is an error):
  -password-stdin      one line of stdin, CR/LF stripped
  %-20s the password itself, e.g. changeme
  %-20s path to a file holding the password
  -password            accepted for compatibility, but visible to other users

Transport security:
  -insecure            skip certificate verification (labs only)
  -root-ca FILE        trust this PEM bundle instead of the system roots
  -client-cert FILE    present this PEM client certificate (with -client-key)
  -client-key FILE     the private key of -client-cert

Authentication (global -auth MODE):
  auto                 answer the server's challenge; anonymous when no credentials
                       are configured (default)
  basic                send the password as a Basic header, so use TLS
  ntlm                 send NTLM only; never falls back to Basic, even when the
                       server offers it
  username             send a WS-Security username token inside the SOAP message
                       (the CEP/CES username/password mode); the transport is
                       left anonymous and the password is plaintext over TLS
`, envPassword, envPasswordFile)

	a.printStrongAuthUsage(w)

	printTo(w, `
Commands:
`)
	for _, name := range commandOrder {
		printTo(w, "  %-10s %s\n", name, commandHelp[name].summary)
	}

	printTo(w, `
Exit codes:
  0  success; a certificate was issued
  1  usage error, invalid CSR, authentication failure, network or protocol
     failure, or any other error
  2  the certificate request is still pending
  3  the certificate request was denied by the CA
  4  the certificate was issued out of band; collect it outside this tool

Data goes to stdout or to -out as raw bytes; diagnostics go to stderr.

`)

	a.printExamplesUsage(w)

	printTo(w, `
Two SOAP endpoints complement web enrollment: policies talks to the MS-XCEP
policy service named by -cep-url, and enroll and query talk to the MS-WSTEP
enrollment service named by -ces-url; the CES URI column of policies lists the
-ces-url to use, and AUTH lists each endpoint of the authority in listing order.
Both are the service.svc endpoint, not a base URL, and both fall back to %s and
%s when the flag is absent.

A SCEP/NDES endpoint is named by -scep-url (falling back to %s): scep-enroll
sends the request, and scep-poll asks again for the certificate of a request the
registration authority queued for approval.
`, envCEPURL, envCESURL, envSCEPURL)
}

// printExamplesUsage prints the worked examples of the usage text. It is a
// separate function so the surrounding prose stays short enough to read.
func (a *app) printExamplesUsage(w io.Writer) {
	printTo(w, `Examples:
  # Password from a file, certificate written to a file
  export %s=/etc/adcs/password
  %s -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
      new -template WebServer -csr device.csr -out device.pem

  # CSR and password both from stdin; certificate to stdout
  cat device.csr | %s -url https://ca.example.com/certsrv/ \
      -username 'EXAMPLE\svc-adcs' -password-stdin new -stdin -template WebServer

  # Check a pending request (exit code 2 means still pending)
  %s -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
      pending -requestid 42 -out device.pem

  # Trust the CA and download its revocation list
  %s -url https://ca.example.com/certsrv/ ca-cert -out ca.pem
  %s -url https://ca.example.com/certsrv/ crl -out ca.crl.pem

  # List the policies the CEP service publishes; the CES URI column names the
  # -ces-url that enroll and query take
  %s -cep-url https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP \
      -username 'EXAMPLE\svc-adcs' -password-stdin policies

  # Enroll and re-check over the CES enrollment service
  cat device.csr | %s -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
      -username 'EXAMPLE\svc-adcs' -password-stdin enroll -stdin -template WebServer
  %s -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
      -username 'EXAMPLE\svc-adcs' query -requestid 42 -out device.pem

  # Enroll a device through SCEP/NDES, with the challenge password on stdin
  %s -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
      scep-enroll -csr device.csr -requestor-cert requestor.pem \
      -requestor-key requestor.key -challenge-stdin -out device.pem
`, envPasswordFile, programName, programName, programName,
		programName, programName, programName, programName, programName, programName)
}

// printVersion writes the build identity and exits successfully.
func (a *app) printVersion() int {
	if err := a.writeStdout([]byte(versionLine() + "\n")); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// versionLine describes the CLI, the library it is built against and the
// toolchain. The legacy CLI printed the version and then exited 1, which broke
// "adcscli -v" in scripts; the exit code is now 0.
func versionLine() string {
	cliVersion := "devel"
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		cliVersion = info.Main.Version
	}
	libraryVersion := cmp.Or(adcs.Version, "devel")
	return fmt.Sprintf(
		"%s %s (library %s, go %s, %s/%s)",
		programName,
		cliVersion,
		libraryVersion,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
	)
}

// cmdVersion implements the version command.
func (a *app) cmdVersion(args []string) int {
	fs := a.newFlagSet(programName + " version")
	if code, done := a.parseCommand(fs, "version", args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError("version", fmt.Errorf("version takes no arguments (got %q)", fs.Arg(0)))
	}
	return a.printVersion()
}

// cmdNew implements the new command.
func (a *app) cmdNew(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " new")

	var (
		csrPath      string
		csrStdin     bool
		templateName string
		outPath      string
	)
	fs.StringVar(
		&csrPath,
		"csr",
		"",
		`path to the certificate signing request (PEM or DER); "-" reads stdin`,
	)
	fs.BoolVar(&csrStdin, "stdin", false, "read the certificate signing request from stdin")
	fs.StringVar(&templateName, "template", "", "short name of the certificate template (required)")
	fs.StringVar(&outPath, "out", "", "write the issued certificate here instead of stdout")

	if code, done := a.parseCommand(fs, "new", args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError("new", fmt.Errorf("new takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if err := validateCSRSource(csrPath, csrStdin); err != nil {
		return a.usageError("new", err)
	}
	if templateName == "" {
		return a.usageError("new", errors.New("-template is required"))
	}

	// The client is built before the CSR is read so that -password-stdin can
	// consume the first stdin line and -stdin can read the rest.
	client, err := a.client(opts)
	if err != nil {
		return a.fail(err)
	}

	csr, err := a.readCSR(csrPath, csrStdin)
	if err != nil {
		return a.fail(err)
	}
	if len(bytes.TrimSpace(csr)) == 0 {
		return a.usageError("new", errors.New("the certificate signing request is empty"))
	}

	response, err := client.SubmitRequest(ctx, csr, templateName)
	if err != nil {
		return a.fail(err)
	}
	if response == nil {
		return a.fail(errors.New("submitting request: the library returned no response"))
	}
	return a.finishEnrollment(ctx, client, outPath, response)
}

// cmdPending implements the pending command.
func (a *app) cmdPending(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " pending")

	var (
		requestID int
		outPath   string
	)
	fs.IntVar(&requestID, "requestid", 0, "request ID to check (required, positive)")
	fs.StringVar(&outPath, "out", "", "write the issued certificate here instead of stdout")

	if code, done := a.parseCommand(fs, "pending", args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError("pending", fmt.Errorf("pending takes no positional arguments (got %q)", fs.Arg(0)))
	}
	if requestID <= 0 {
		return a.usageError("pending", errors.New("-requestid is required and must be positive"))
	}

	client, err := a.client(opts)
	if err != nil {
		return a.fail(err)
	}

	response, err := client.CheckPendingRequest(ctx, requestID)
	if err != nil {
		return a.fail(fmt.Errorf("checking request %d: %w", requestID, err))
	}
	if response == nil {
		return a.fail(errors.New("checking request: the library returned no response"))
	}
	return a.finishEnrollment(ctx, client, outPath, response)
}

// cmdPolicies implements the policies command.
func (a *app) cmdPolicies(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " " + cmdPolicies)

	var outPath string
	fs.StringVar(&outPath, "out", "", "write the policy listing here instead of stdout")

	if code, done := a.parseCommand(fs, cmdPolicies, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			cmdPolicies,
			fmt.Errorf("%s takes no positional arguments (got %q)", cmdPolicies, fs.Arg(0)),
		)
	}

	client, err := a.policyClient(opts)
	if err != nil {
		return a.fail(err)
	}

	response, err := client.GetPolicies(ctx)
	if err != nil {
		return a.fail(fmt.Errorf("listing certificate enrollment policies: %w", err))
	}
	if response == nil {
		return a.fail(errors.New("listing certificate enrollment policies: the library returned no response"))
	}

	var buf bytes.Buffer
	if err := writePolicyTable(&buf, response.Policies); err != nil {
		return a.fail(fmt.Errorf("formatting policy listing: %w", err))
	}
	if err := a.writeOutput(outPath, buf.Bytes()); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// cmdEnroll implements the enroll command.
func (a *app) cmdEnroll(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " " + cmdEnroll)

	var (
		csrPath       string
		csrStdin      bool
		templateName  string
		outPath       string
		renewCertPath string
		renewKeyPath  string
	)
	fs.StringVar(
		&csrPath,
		"csr",
		"",
		`path to the certificate signing request (PEM or DER); "-" reads stdin`,
	)
	fs.BoolVar(&csrStdin, "stdin", false, "read the certificate signing request from stdin")
	fs.StringVar(&templateName, "template", "", "short name of the certificate template (required)")
	fs.StringVar(&outPath, "out", "", "write the issued certificate here instead of stdout")
	fs.StringVar(
		&renewCertPath,
		"renew-cert",
		"",
		"renew: path to the certificate being renewed, PEM (with -renew-key)",
	)
	fs.StringVar(
		&renewKeyPath,
		"renew-key",
		"",
		"renew: path to the private key of -renew-cert",
	)

	if code, done := a.parseCommand(fs, cmdEnroll, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			cmdEnroll,
			fmt.Errorf("%s takes no positional arguments (got %q)", cmdEnroll, fs.Arg(0)),
		)
	}
	if err := validateCSRSource(csrPath, csrStdin); err != nil {
		return a.usageError(cmdEnroll, err)
	}
	if templateName == "" {
		return a.usageError(cmdEnroll, errors.New("-template is required"))
	}

	// A key-based renewal authenticates the connection with the very
	// certificate it renews, so the renewal pair is the client certificate
	// unless the operator named a different one.
	if renewCertPath != "" && opts.clientCert == "" {
		opts.clientCert = renewCertPath
		opts.clientKey = renewKeyPath
	}

	// The client is built before the CSR is read so that -password-stdin can
	// consume the first stdin line and -stdin can read the rest.
	client, err := a.cesClient(opts)
	if err != nil {
		return a.fail(err)
	}

	csr, err := a.readCSR(csrPath, csrStdin)
	if err != nil {
		return a.fail(err)
	}
	if len(bytes.TrimSpace(csr)) == 0 {
		return a.usageError(cmdEnroll, errors.New("the certificate signing request is empty"))
	}

	var response *adcs.EnrollmentResponse

	if renewCertPath != "" || renewKeyPath != "" {
		// A fresh declaration here would shadow err, and the failure the
		// renewal reports would then be lost to the check below.
		var renewal adcs.Renewal

		renewal, err = loadRenewal(renewCertPath, renewKeyPath)
		if err != nil {
			return a.usageError(cmdEnroll, err)
		}

		response, err = client.Renew(ctx, csr, templateName, renewal)
	} else {
		response, err = client.SubmitRequest(ctx, csr, templateName)
	}

	if err != nil {
		return a.fail(err)
	}
	if response == nil {
		return a.fail(errors.New("submitting request: the library returned no response"))
	}
	return a.finishCESEnrollment(response, outPath)
}

// cmdQuery implements the query command.
func (a *app) cmdQuery(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " " + cmdQuery)

	var (
		requestID int
		outPath   string
	)
	fs.IntVar(&requestID, "requestid", 0, "request ID to check (required, positive)")
	fs.StringVar(&outPath, "out", "", "write the issued certificate here instead of stdout")

	if code, done := a.parseCommand(fs, cmdQuery, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			cmdQuery,
			fmt.Errorf("%s takes no positional arguments (got %q)", cmdQuery, fs.Arg(0)),
		)
	}
	if requestID <= 0 {
		return a.usageError(cmdQuery, errors.New("-requestid is required and must be positive"))
	}

	client, err := a.cesClient(opts)
	if err != nil {
		return a.fail(err)
	}

	response, err := client.CheckRequest(ctx, requestID)
	if err != nil {
		return a.fail(fmt.Errorf("checking request %d: %w", requestID, err))
	}
	if response == nil {
		return a.fail(errors.New("checking request: the library returned no response"))
	}
	return a.finishCESEnrollment(response, outPath)
}

// scepFlags holds the flags shared by scep-enroll and scep-poll.
type scepFlags struct {
	csrPath       string
	csrStdin      bool
	requestorCert string
	requestorKey  string
	outPath       string
}

// registerSCEPFlags registers the flags shared by the SCEP commands.
func registerSCEPFlags(fs *flag.FlagSet, flags *scepFlags) {
	fs.StringVar(
		&flags.csrPath,
		"csr",
		"",
		`path to the certificate signing request (PEM or DER); "-" reads stdin`,
	)
	fs.BoolVar(&flags.csrStdin, "stdin", false, "read the certificate signing request from stdin")
	fs.StringVar(
		&flags.requestorCert,
		"requestor-cert",
		"",
		"path to the certificate that signs the SCEP messages, PEM (with -requestor-key)",
	)
	fs.StringVar(&flags.requestorKey, "requestor-key", "", "path to the private key of -requestor-cert")
	fs.StringVar(&flags.outPath, "out", "", "write the issued certificate here instead of stdout")
}

// validateSCEPFlags checks the flags shared by the SCEP commands.
func validateSCEPFlags(flags *scepFlags) error {
	if err := validateCSRSource(flags.csrPath, flags.csrStdin); err != nil {
		return err
	}
	if flags.requestorCert == "" || flags.requestorKey == "" {
		return errors.New("-requestor-cert and -requestor-key are required")
	}
	return nil
}

// cmdSCEPEnroll implements the scep-enroll command.
//
// Unlike the CES commands, SCEP has no template flag: the template a SCEP
// enrollment lands in is chosen by the registration authority's configuration.
// The requestor certificate signs the SCEP messages and must carry the key of
// the CSR, because the certificate the CA issues carries that key.
func (a *app) cmdSCEPEnroll(ctx context.Context, opts globalOptions, args []string) int {
	var (
		flags          scepFlags
		challenge      string
		challengeStdin bool
	)

	fs := a.newFlagSet(programName + " " + cmdSCEPEnroll)
	registerSCEPFlags(fs, &flags)
	fs.StringVar(
		&challenge,
		"challenge",
		"",
		"enrollment challenge password; prefer -challenge-stdin or the "+envSCEPChallenge+"/"+envSCEPChallengeFile+" environment",
	)
	fs.BoolVar(
		&challengeStdin,
		"challenge-stdin",
		false,
		"read the challenge password as the first line of stdin",
	)

	if code, done := a.parseCommand(fs, cmdSCEPEnroll, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			cmdSCEPEnroll,
			fmt.Errorf("%s takes no positional arguments (got %q)", cmdSCEPEnroll, fs.Arg(0)),
		)
	}
	if err := validateSCEPFlags(&flags); err != nil {
		return a.usageError(cmdSCEPEnroll, err)
	}

	// The client is built before the challenge and the CSR are read so that
	// -password-stdin can consume the first stdin line, -challenge-stdin the
	// next, and -stdin the rest.
	client, err := a.scepClient(opts)
	if err != nil {
		return a.fail(err)
	}

	challengeValue, err := a.scepChallenge(challenge, challengeStdin)
	if err != nil {
		return a.usageError(cmdSCEPEnroll, err)
	}

	requestor, err := loadRequestor(flags.requestorCert, flags.requestorKey)
	if err != nil {
		return a.usageError(cmdSCEPEnroll, err)
	}

	csr, err := a.readCSR(flags.csrPath, flags.csrStdin)
	if err != nil {
		return a.fail(err)
	}
	if len(bytes.TrimSpace(csr)) == 0 {
		return a.usageError(cmdSCEPEnroll, errors.New("the certificate signing request is empty"))
	}

	response, err := client.Enroll(ctx, csr, adcs.SCEPOptions{
		Challenge:  challengeValue,
		SelfSigned: requestor,
	})
	if err != nil {
		return a.fail(err)
	}
	if response == nil {
		return a.fail(errors.New("submitting SCEP request: the library returned no response"))
	}

	return a.finishSCEP(response, flags.outPath)
}

// cmdSCEPPoll implements the scep-poll command.
//
// A SCEP poll repeats the names of the certificate requested rather than a
// signing request, so the subject is read from the CSR the enrollment was made
// with instead of being assembled from a name string.
func (a *app) cmdSCEPPoll(ctx context.Context, opts globalOptions, args []string) int {
	var (
		flags     scepFlags
		requestID string
	)

	fs := a.newFlagSet(programName + " " + cmdSCEPPoll)
	registerSCEPFlags(fs, &flags)
	fs.StringVar(&requestID, "requestid", "", "SCEP transaction identifier to poll (required)")

	if code, done := a.parseCommand(fs, cmdSCEPPoll, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			cmdSCEPPoll,
			fmt.Errorf("%s takes no positional arguments (got %q)", cmdSCEPPoll, fs.Arg(0)),
		)
	}
	if requestID == "" {
		return a.usageError(cmdSCEPPoll, errors.New("-requestid is required"))
	}
	if err := validateSCEPFlags(&flags); err != nil {
		return a.usageError(cmdSCEPPoll, err)
	}

	client, err := a.scepClient(opts)
	if err != nil {
		return a.fail(err)
	}

	requestor, err := loadRequestor(flags.requestorCert, flags.requestorKey)
	if err != nil {
		return a.usageError(cmdSCEPPoll, err)
	}

	csr, err := a.readCSR(flags.csrPath, flags.csrStdin)
	if err != nil {
		return a.fail(err)
	}
	if len(bytes.TrimSpace(csr)) == 0 {
		return a.usageError(cmdSCEPPoll, errors.New("the certificate signing request is empty"))
	}

	subject, err := csrSubject(csr)
	if err != nil {
		return a.usageError(cmdSCEPPoll, err)
	}

	response, err := client.Poll(ctx, adcs.SCEPPollOptions{
		RequestID:  requestID,
		Subject:    subject,
		SelfSigned: requestor,
	})
	if err != nil {
		return a.fail(err)
	}
	if response == nil {
		return a.fail(errors.New("polling SCEP request: the library returned no response"))
	}

	return a.finishSCEP(response, flags.outPath)
}

// scepClient builds the MS-SCEP client from the global flags.
func (a *app) scepClient(opts globalOptions) (scepClient, error) {
	cfg, err := a.configFor(opts, opts.scepURL, envSCEPURL, "-scep-url")
	if err != nil {
		return nil, err
	}
	client, err := a.newSCEPClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating SCEP client: %w", err)
	}
	if client == nil {
		return nil, errors.New("creating SCEP client: the library returned no client")
	}
	return client, nil
}

// loadRequestor loads the certificate and key that sign the SCEP messages.
func loadRequestor(certPath, keyPath string) (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading the SCEP requestor certificate: %w", err)
	}
	return &pair, nil
}

// csrSubject returns the subject of a certificate signing request in PEM or DER
// form.
func csrSubject(csr []byte) (pkix.Name, error) {
	der := csr
	if block, _ := pem.Decode(csr); block != nil {
		der = block.Bytes
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return pkix.Name{}, fmt.Errorf("parsing the certificate signing request: %w", err)
	}
	return request.Subject, nil
}

// scepChallenge resolves the enrollment challenge password from the command
// flags and the environment, rejecting conflicting sources the same way the
// password sources are rejected.
func (a *app) scepChallenge(flagValue string, fromStdin bool) (string, error) {
	sources := []string{}
	if flagValue != "" {
		sources = append(sources, "-challenge")
	}
	if fromStdin {
		sources = append(sources, "-challenge-stdin")
	}
	if a.getenv(envSCEPChallenge) != "" {
		sources = append(sources, envSCEPChallenge)
	}
	if a.getenv(envSCEPChallengeFile) != "" {
		sources = append(sources, envSCEPChallengeFile)
	}
	if len(sources) > 1 {
		return "", fmt.Errorf("conflicting challenge sources: %s (use exactly one)", strings.Join(sources, ", "))
	}
	if len(sources) == 0 {
		return "", nil
	}

	switch sources[0] {
	case "-challenge":
		return flagValue, nil
	case "-challenge-stdin":
		return a.readChallengeStdin()
	case envSCEPChallenge:
		return a.getenv(envSCEPChallenge), nil
	default:
		return a.readChallengeFile(a.getenv(envSCEPChallengeFile))
	}
}

// readChallengeStdin reads the challenge password as one line of stdin.
func (a *app) readChallengeStdin() (string, error) {
	line, err := a.stdin.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading the challenge password from stdin: %w", err)
	}
	if line == "" {
		return "", errors.New("no challenge password on stdin")
	}
	challenge := strings.TrimRight(line, "\r\n")
	if challenge == "" {
		return "", errors.New("empty challenge password on stdin")
	}
	return challenge, nil
}

// readChallengeFile reads the challenge password from a file.
func (a *app) readChallengeFile(path string) (string, error) {
	// The path is the operator's own ADCS_SCEP_CHALLENGE_FILE setting.
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied challenge file path.
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", envSCEPChallengeFile, err)
	}
	challenge := strings.TrimRight(string(data), "\r\n")
	if challenge == "" {
		return "", fmt.Errorf("empty challenge password in %s", envSCEPChallengeFile)
	}
	return challenge, nil
}

// finishSCEP maps a SCEP CertRep onto the CLI's output and exit codes.
//
// A SCEP refusal is a status, not an error, so it is reported the same way a
// denial from the other protocols is; a pending request exits 2 so a script can
// retry it.
func (a *app) finishSCEP(response *adcs.SCEPResponse, outPath string) int {
	switch response.Status {
	case adcs.StatusIssued:
		if len(response.Certificate) == 0 {
			return a.fail(fmt.Errorf(
				"request %q was issued but the server returned no certificate",
				response.RequestID,
			))
		}
		if err := a.writeOutput(outPath, response.Certificate); err != nil {
			return a.fail(err)
		}
		return exitOK
	case adcs.StatusPending:
		if response.RequestID != "" {
			a.errorf(
				"request %q is still pending; re-check with '%s scep-poll -requestid %q' and the same -csr/-requestor-cert/-requestor-key flags",
				response.RequestID,
				programName,
				response.RequestID,
			)
		} else {
			a.errorf("the SCEP request is still pending")
		}
		return exitPending
	case adcs.StatusError:
		message := "the SCEP request was refused by the registration authority"
		if response.FailReason != "" {
			message += ": " + response.FailReason
		}
		a.errorf("%s", message)
		return exitDenied
	default:
		a.errorf("the SCEP request reported status %s", response.Status)
		return exitError
	}
}

// cmdTemplates implements the templates command.
func (a *app) cmdTemplates(ctx context.Context, opts globalOptions, args []string) int {
	fs := a.newFlagSet(programName + " templates")

	var outPath string
	fs.StringVar(&outPath, "out", "", "write the template listing here instead of stdout")

	if code, done := a.parseCommand(fs, "templates", args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError("templates", fmt.Errorf("templates takes no positional arguments (got %q)", fs.Arg(0)))
	}

	client, err := a.client(opts)
	if err != nil {
		return a.fail(err)
	}

	templates, err := client.ListTemplates(ctx)
	if err != nil {
		return a.fail(fmt.Errorf("listing certificate templates: %w", err))
	}

	var buf bytes.Buffer
	if err := writeTemplateTable(&buf, templates); err != nil {
		return a.fail(fmt.Errorf("formatting template listing: %w", err))
	}
	if err := a.writeOutput(outPath, buf.Bytes()); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// cmdFetch implements ca-cert, chain, crl and delta-crl.
func (a *app) cmdFetch(ctx context.Context, opts globalOptions, args []string, spec fetchCommand) int {
	fs := a.newFlagSet(programName + " " + spec.name)

	var (
		requestID int
		outPath   string
	)
	fs.StringVar(&outPath, "out", "", spec.outHelp)
	if spec.requestIDRequired {
		fs.IntVar(&requestID, "requestid", 0, "request ID whose certificate chain to fetch (required, positive)")
	}

	if code, done := a.parseCommand(fs, spec.name, args); done {
		return code
	}
	if fs.NArg() > 0 {
		return a.usageError(
			spec.name,
			fmt.Errorf("%s takes no positional arguments (got %q)", spec.name, fs.Arg(0)),
		)
	}
	if spec.requestIDRequired && requestID <= 0 {
		return a.usageError(spec.name, errors.New("-requestid is required and must be positive"))
	}

	client, err := a.client(opts)
	if err != nil {
		return a.fail(err)
	}

	data, err := spec.fetch(ctx, client, requestID)
	if err != nil {
		return a.fail(fmt.Errorf("%s: %w", spec.name, err))
	}
	if len(data) == 0 {
		return a.fail(fmt.Errorf("%s: the server returned no data", spec.name))
	}
	if err := a.writeOutput(outPath, data); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// validateCSRSource enforces that exactly one CSR source is selected.
func validateCSRSource(path string, fromStdin bool) error {
	switch {
	case fromStdin && path != "":
		return errors.New("-csr and -stdin are mutually exclusive")
	case !fromStdin && path == "":
		return errors.New(`a certificate signing request is required: use -csr PATH, -csr -, or -stdin`)
	default:
		return nil
	}
}

// loadRenewal loads the certificate being renewed and its private key for a
// key-based renewal. The two name one key pair, so giving only one is an error
// rather than a request the service would reject.
func loadRenewal(certPath, keyPath string) (adcs.Renewal, error) {
	if certPath == "" {
		return adcs.Renewal{}, errors.New("-renew-key requires -renew-cert")
	}

	if keyPath == "" {
		return adcs.Renewal{}, errors.New("-renew-cert requires -renew-key")
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return adcs.Renewal{}, fmt.Errorf("loading the renewal certificate: %w", err)
	}

	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return adcs.Renewal{}, fmt.Errorf("parsing the renewal certificate: %w", err)
	}

	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return adcs.Renewal{}, errors.New("the renewal private key cannot sign")
	}

	return adcs.Renewal{Certificate: certificate, PrivateKey: signer}, nil
}

// readCSR loads the CSR bytes from the selected source. Reading stdin into a
// fresh buffer fixes the legacy bug where the read was handed a nil slice and
// could never succeed.
func (a *app) readCSR(path string, fromStdin bool) ([]byte, error) {
	if fromStdin || path == "-" {
		data, err := io.ReadAll(a.stdin)
		if err != nil {
			return nil, fmt.Errorf("reading certificate signing request from stdin: %w", err)
		}
		return data, nil
	}
	// The path is the operator's own command-line argument.
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied -csr path.
	if err != nil {
		return nil, fmt.Errorf("reading certificate signing request: %w", err)
	}
	return data, nil
}

// client builds the web-enrollment client from the global flags. It runs after
// the command validated its own flags, so a usage error never reads a password
// file or consumes stdin.
func (a *app) client(opts globalOptions) (enrollmentClient, error) {
	cfg, err := a.config(opts)
	if err != nil {
		return nil, err
	}
	client, err := a.newClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}
	if client == nil {
		return nil, errors.New("creating client: the library returned no client")
	}
	return client, nil
}

// policyClient builds the MS-XCEP policy client from the global flags.
//
// It mirrors client, including the ordering guarantee: the command validates its
// own flags before this runs, so a usage error never consumes the password line.
func (a *app) policyClient(opts globalOptions) (policyClient, error) {
	cfg, err := a.configFor(opts, opts.cepURL, envCEPURL, "-cep-url")
	if err != nil {
		return nil, err
	}
	client, err := a.newPolicyClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating policy client: %w", err)
	}
	if client == nil {
		return nil, errors.New("creating policy client: the library returned no client")
	}
	return client, nil
}

// cesClient builds the MS-WSTEP enrollment client from the global flags.
//
// The caller builds the client before reading a CSR so that -password-stdin can
// take the first stdin line and -stdin the rest, exactly as new does.
func (a *app) cesClient(opts globalOptions) (cesClient, error) {
	cfg, err := a.configFor(opts, opts.cesURL, envCESURL, "-ces-url")
	if err != nil {
		return nil, err
	}
	client, err := a.newCESClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating enrollment client: %w", err)
	}
	if client == nil {
		return nil, errors.New("creating enrollment client: the library returned no client")
	}
	return client, nil
}

// config maps the global flags of a web-enrollment command onto a library
// configuration.
func (a *app) config(opts globalOptions) (adcs.Config, error) {
	return a.configFor(opts, opts.url, envURL, "-url")
}

// configFor maps the global flags, environment and credential files onto a
// library configuration for the endpoint named by value or envName.
//
// The endpoint, its flag and its environment variable are parameters because
// each protocol client has its own flag: an error that says "missing -url" while
// the command is enroll sends the reader to the wrong flag.
func (a *app) configFor(
	opts globalOptions,
	value string,
	envName string,
	flagName string,
) (adcs.Config, error) {
	if opts.insecure && opts.rootCA != "" {
		return adcs.Config{}, errors.New("-insecure and -root-ca are mutually exclusive")
	}
	if opts.retryAttempts < 0 {
		return adcs.Config{}, fmt.Errorf("-retry-attempts must not be negative, got %d", opts.retryAttempts)
	}

	baseURL := cmp.Or(value, a.getenv(envName))
	if baseURL == "" {
		return adcs.Config{}, fmt.Errorf("missing %s (or %s)", flagName, envName)
	}

	authMode, err := parseAuthMode(opts.auth)
	if err != nil {
		return adcs.Config{}, err
	}

	username, password, err := a.credentials(opts, authMode)
	if err != nil {
		return adcs.Config{}, err
	}

	kerberosRealm := cmp.Or(opts.kerberosRealm, a.getenv(envKerberosRealm))
	if authMode == adcs.AuthKerberos && kerberosRealm == "" {
		return adcs.Config{}, errors.New(
			"-auth kerberos requires -kerberos-realm (or " + envKerberosRealm + ")",
		)
	}

	cfg := adcs.Config{
		BaseURL:            baseURL,
		Username:           username,
		Password:           password,
		Auth:               authMode,
		KerberosRealm:      kerberosRealm,
		KerberosConfigFile: cmp.Or(opts.kerberosConf, a.getenv(envKerberosConf)),
		KerberosSPN:        cmp.Or(opts.kerberosSPN, a.getenv(envKerberosSPN)),
		Timeout:            opts.timeout,
		Retry:              adcs.RetryPolicy{MaxAttempts: opts.retryAttempts},
		TLSSkipVerify:      opts.insecure,
		UserAgent:          opts.userAgent,
	}
	if err := a.applyTrustMaterial(&cfg, opts); err != nil {
		return adcs.Config{}, err
	}

	return cfg, nil
}

// credentials resolves the username and password and enforces that they are
// given together, and given at all when the mode cannot run anonymously.
func (a *app) credentials(opts globalOptions, authMode adcs.AuthMode) (string, string, error) {
	username := cmp.Or(opts.username, a.getenv(envUsername))

	password, err := a.password(opts)
	if err != nil {
		return "", "", err
	}

	if username != "" && password == "" {
		return "", "", errors.New(
			"a password is required with a username; use -password-stdin, " + envPassword + " or " + envPasswordFile,
		)
	}

	if username == "" && password != "" {
		return "", "", errors.New("a username is required with a password; use -username or " + envUsername)
	}

	// Explicit modes authenticate every request; only auto can run anonymous.
	if authMode != adcs.AuthAuto && (username == "" || password == "") {
		return "", "", fmt.Errorf(
			"-auth %s requires -username and a password",
			authModeName(authMode),
		)
	}

	return username, password, nil
}

// applyTrustMaterial loads the trust material the flags name: a root CA bundle
// and the client certificate, which is a key pair and therefore needs both
// halves.
func (a *app) applyTrustMaterial(cfg *adcs.Config, opts globalOptions) error {
	if opts.rootCA != "" {
		pem, err := os.ReadFile(opts.rootCA)
		if err != nil {
			return fmt.Errorf("reading -root-ca: %w", err)
		}

		cfg.RootCAPEM = pem
	}

	switch {
	case opts.clientCert == "" && opts.clientKey != "":
		return errors.New("-client-key requires -client-cert")
	case opts.clientCert != "" && opts.clientKey == "":
		return errors.New("-client-cert requires -client-key")
	case opts.clientCert == "":
		return nil
	}

	certificate, err := tls.LoadX509KeyPair(opts.clientCert, opts.clientKey)
	if err != nil {
		return fmt.Errorf("loading the client certificate: %w", err)
	}

	cfg.ClientCertificate = &certificate

	return nil
}

// parseAuthMode maps the -auth flag onto a library authentication mode. The
// value is case-insensitive so "NTLM" and "ntlm" mean the same thing.
func parseAuthMode(value string) (adcs.AuthMode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "auto":
		return adcs.AuthAuto, nil
	case "basic":
		return adcs.AuthBasic, nil
	case "ntlm":
		return adcs.AuthNTLM, nil
	case "username", "username-password", "message":
		return adcs.AuthUsernamePassword, nil
	case "digest":
		return adcs.AuthDigest, nil
	case "kerberos", "spnego":
		return adcs.AuthKerberos, nil
	default:
		return adcs.AuthAuto, fmt.Errorf(
			"invalid -auth %q: use auto, basic, ntlm, username, digest or kerberos", value,
		)
	}
}

// authModeName returns the -auth spelling of a mode, for error messages.
func authModeName(mode adcs.AuthMode) string {
	switch mode {
	case adcs.AuthBasic:
		return "basic"
	case adcs.AuthNTLM:
		return "ntlm"
	case adcs.AuthUsernamePassword:
		return "username"
	case adcs.AuthDigest:
		return "digest"
	case adcs.AuthKerberos:
		return "kerberos"
	default:
		return "auto"
	}
}

// passwordSources lists which credential inputs are in use, in a fixed order.
// Exactly one is allowed: silently preferring one source over another makes the
// wrong password the hardest kind of bug to see.
func (a *app) passwordSources(opts globalOptions) []string {
	sources := []string{}
	if opts.password != "" {
		sources = append(sources, "-password")
	}
	if opts.passwordStdin {
		sources = append(sources, "-password-stdin")
	}
	if a.getenv(envPassword) != "" {
		sources = append(sources, envPassword)
	}
	if a.getenv(envPasswordFile) != "" {
		sources = append(sources, envPasswordFile)
	}
	return sources
}

// password resolves the password from the single configured source.
func (a *app) password(opts globalOptions) (string, error) {
	sources := a.passwordSources(opts)
	if len(sources) > 1 {
		return "", fmt.Errorf("conflicting password sources: %s (use exactly one)", strings.Join(sources, ", "))
	}
	if len(sources) == 0 {
		return "", nil
	}

	switch sources[0] {
	case "-password":
		return opts.password, nil
	case "-password-stdin":
		return a.readPasswordStdin()
	case envPassword:
		return a.getenv(envPassword), nil
	default:
		return a.readPasswordFile(a.getenv(envPasswordFile))
	}
}

// readPasswordStdin reads exactly one line from stdin and strips the trailing
// CR/LF. The rest of stdin stays buffered for the command, so
// "-password-stdin new -stdin" can take both values from one pipe.
func (a *app) readPasswordStdin() (string, error) {
	line, err := a.stdin.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading password from stdin: %w", err)
	}
	if line == "" {
		return "", errors.New("no password on stdin")
	}
	password := strings.TrimRight(line, "\r\n")
	if password == "" {
		return "", errors.New("empty password on stdin")
	}
	return password, nil
}

// readPasswordFile reads a password from a file named by ADCS_PASSWORD_FILE.
// Only line endings are trimmed: trailing spaces can be part of a password.
func (a *app) readPasswordFile(path string) (string, error) {
	// The path is the operator's own ADCS_PASSWORD_FILE setting.
	data, err := os.ReadFile(path) // #nosec G304 -- operator-supplied ADCS_PASSWORD_FILE path.
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", envPasswordFile, err)
	}
	password := strings.TrimRight(string(data), "\r\n")
	if password == "" {
		return "", fmt.Errorf("empty password in %s", envPasswordFile)
	}
	return password, nil
}

// finishEnrollment turns an enrollment response into output and the documented
// exit code. The exit code, not the text, is the machine-readable contract.
func (a *app) finishEnrollment(
	ctx context.Context,
	client enrollmentClient,
	outPath string,
	response *adcs.Response,
) int {
	switch response.Status {
	case adcs.StatusIssued:
		return a.writeCertificate(ctx, client, outPath, response)
	case adcs.StatusOutOfBand:
		a.errorf(
			"request %d was issued out of band; collect the certificate outside this tool",
			response.RequestID,
		)
		return exitOutOfBand
	case adcs.StatusPending:
		a.reportPending(response)
		return exitPending
	case adcs.StatusDenied:
		a.reportDenied(response)
		return exitDenied
	default:
		a.errorf("request %d: status %s", response.RequestID, response.Status)
		a.reportDetail(response)
		return exitError
	}
}

// writeCertificate writes the certificate carried by an issued response,
// fetching it by request ID when the server did not embed it in the page.
func (a *app) writeCertificate(
	ctx context.Context,
	client enrollmentClient,
	outPath string,
	response *adcs.Response,
) int {
	certificate := response.Certificate
	if len(certificate) == 0 && response.RequestID > 0 {
		fetched, err := client.GetCertificate(ctx, response.RequestID)
		if err != nil {
			return a.fail(fmt.Errorf("fetching certificate for request %d: %w", response.RequestID, err))
		}
		certificate = fetched
	}
	if len(certificate) == 0 {
		return a.fail(fmt.Errorf("request %d was issued but the server returned no certificate", response.RequestID))
	}
	if err := a.writeOutput(outPath, certificate); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// finishCESEnrollment turns a CES enrollment response into output and the
// documented exit code.
//
// It maps the statuses exactly as finishEnrollment does, so a script that
// branches on the exit code works against either service. The one difference is
// the re-check hint: a CES request is not visible to pending, which speaks the
// web-enrollment pages, so it has to name query.
func (a *app) finishCESEnrollment(response *adcs.EnrollmentResponse, outPath string) int {
	switch response.Status {
	case adcs.StatusIssued:
		return a.writeCESCertificate(outPath, response)
	case adcs.StatusOutOfBand:
		a.errorf(
			"request %d was issued out of band; collect the certificate outside this tool",
			response.RequestID,
		)
		return exitOutOfBand
	case adcs.StatusPending:
		a.reportCESPending(response)
		return exitPending
	case adcs.StatusDenied:
		a.reportCESDenied(response)
		return exitDenied
	default:
		a.errorf("request %d: status %s", response.RequestID, response.Status)
		if message := strings.TrimSpace(response.DispositionMessage); message != "" {
			printTo(a.stderr, "%s: server details:\n%s\n", programName, message)
		}
		return exitError
	}
}

// writeCESCertificate writes the certificate an issued CES response carries.
//
// Unlike the web-enrollment client, the CES client has no separate fetch call: an
// issued answer carries its certificate, so an issued status without one is a
// protocol failure rather than a reason to ask the server again.
func (a *app) writeCESCertificate(outPath string, response *adcs.EnrollmentResponse) int {
	if len(response.Certificate) == 0 {
		return a.fail(fmt.Errorf("request %d was issued but the server returned no certificate", response.RequestID))
	}
	if err := a.writeOutput(outPath, response.Certificate); err != nil {
		return a.fail(err)
	}
	return exitOK
}

// reportCESPending explains how to collect a still-pending CES request.
//
// The re-check hint names query, not pending: the two commands speak different
// protocols, and a request submitted through CES is not visible to the
// web-enrollment pages. The disposition text is written on its own line so the
// hint line scripts may parse stays exact.
func (a *app) reportCESPending(response *adcs.EnrollmentResponse) {
	if response.RequestID > 0 {
		a.errorf(
			"request %d is still pending; re-check with '%s query -requestid %d' and the same global flags",
			response.RequestID,
			programName,
			response.RequestID,
		)
	} else {
		a.errorf("the certificate request is still pending")
	}
	if disposition := strings.TrimSpace(response.DispositionMessage); disposition != "" {
		a.errorf("server disposition: %s", disposition)
	}
}

// reportCESDenied explains a denial, including the disposition message.
func (a *app) reportCESDenied(response *adcs.EnrollmentResponse) {
	message := "the certificate request was denied by the CA"
	if response.RequestID > 0 {
		message = fmt.Sprintf("request %d was denied by the CA", response.RequestID)
	}
	if response.DispositionMessage != "" {
		message += ": " + response.DispositionMessage
	}
	a.errorf("%s", message)
}

// reportPending explains how to collect a still-pending request.
func (a *app) reportPending(response *adcs.Response) {
	if response.RequestID > 0 {
		a.errorf(
			"request %d is still pending; re-check with '%s pending -requestid %d' and the same global flags",
			response.RequestID,
			programName,
			response.RequestID,
		)
		return
	}
	a.errorf("the certificate request is still pending")
}

// reportDenied explains a denial, including the CA's disposition message.
func (a *app) reportDenied(response *adcs.Response) {
	message := "the certificate request was denied by the CA"
	if response.RequestID > 0 {
		message = fmt.Sprintf("request %d was denied by the CA", response.RequestID)
	}
	if response.DispositionMessage != "" {
		message += ": " + response.DispositionMessage
	}
	a.errorf("%s", message)
	a.reportDetail(response)
}

// reportDetail adds the server-side detail block, when the CA supplied one.
func (a *app) reportDetail(response *adcs.Response) {
	if details := strings.TrimSpace(response.Details); details != "" {
		printTo(a.stderr, "%s: server details:\n%s\n", programName, details)
	}
}

// writeOutput writes data to path, or to stdout when path is empty or "-". A
// failed write is reported, never ignored: a silently missing certificate file
// is the most expensive thing this tool can hide from its caller.
func (a *app) writeOutput(path string, data []byte) error {
	if path == "" || path == "-" {
		return a.writeStdout(data)
	}
	// Certificates, CRLs and template listings are public material; no key or
	// password ever reaches this function, so 0644 is the intended mode, and the
	// path is the operator's own -out argument.
	if err := os.WriteFile(path, data, 0o644); err != nil { // #nosec G306,G703 -- public certificate material, operator-supplied -out path.
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// writeStdout writes data to stdout and reports the error, which is otherwise
// easy to drop when the reader of a pipe goes away.
func (a *app) writeStdout(data []byte) error {
	if _, err := a.stdout.Write(data); err != nil {
		return fmt.Errorf("writing to stdout: %w", err)
	}
	return nil
}

// writeTemplateTable renders templates as an aligned, one-line-per-template
// table. The columns are stable so the output stays grep- and cut-friendly.
func writeTemplateTable(w io.Writer, templates []adcs.Template) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)

	printTo(
		tw,
		"NAME\tKIND\tKEY SPEC\tKEY FLAGS\tENROLLMENT FLAGS\tPRIVATE KEY FLAGS\tSUBJECT FLAGS\tRA SIGS\tOID\tVERSION\tCSP\tDISPLAY NAME\n",
	)
	for _, template := range templates {
		printTo(
			tw,
			"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n",
			template.Name,
			templateKindName(template.Kind),
			template.KeySpec,
			template.KeyFlags,
			template.EnrollmentFlags,
			template.PrivateKeyFlags,
			template.SubjectFlags,
			template.RASignatures,
			dashIfEmpty(template.OID),
			templateVersion(template),
			dashIfEmpty(strings.Join(template.CryptoProviders, ",")),
			template.DisplayName,
		)
	}
	return tw.Flush()
}

// policyTableHeader names the columns of the policies table, in order.
var policyTableHeader = []string{
	"NAME",
	"OID",
	"SCHEMA",
	"ENROLL",
	"AUTO-ENROLL",
	"KEY SPEC",
	"MIN KEY",
	"VALIDITY",
	"RENEWAL",
	"SUBJECT FLAGS",
	"ENROLLMENT FLAGS",
	"PRIVATE KEY FLAGS",
	"GENERAL FLAGS",
	"AUTH",
	"CES URI",
}

// policyRow is one rendered line of the policies table.
//
// The cells are decided field by field rather than inside the printer so that
// the empty-value rules can be tested without a tabwriter, and so that every
// column has exactly one owner.
type policyRow struct {
	name            string
	oid             string
	schema          string
	enroll          string
	autoEnroll      string
	keySpec         string
	minKeyLength    string
	validity        string
	renewal         string
	subjectFlags    string
	enrollmentFlags string
	privateKeyFlags string
	generalFlags    string
	auth            string
	cesURI          string
}

// newPolicyRow renders one policy as table cells.
//
// Empty strings become "-" so a cut field never shifts; booleans, durations and
// flag masks keep the spelling the library already uses, which is what makes the
// listing comparable with the templates table.
func newPolicyRow(policy adcs.EnrollmentPolicy) policyRow {
	return policyRow{
		name:            dashIfEmpty(policy.Name),
		oid:             dashIfEmpty(policy.OID),
		schema:          strconv.Itoa(policy.Schema),
		enroll:          strconv.FormatBool(policy.Enroll),
		autoEnroll:      strconv.FormatBool(policy.AutoEnroll),
		keySpec:         strconv.Itoa(policy.KeySpec),
		minKeyLength:    strconv.Itoa(policy.MinKeyLength),
		validity:        policy.Validity.String(),
		renewal:         policy.Renewal.String(),
		subjectFlags:    policy.SubjectNameFlags.String(),
		enrollmentFlags: policy.EnrollmentFlags.String(),
		privateKeyFlags: policy.PrivateKeyFlags.String(),
		generalFlags:    fmt.Sprintf("0x%08X", policy.GeneralFlags),
		auth:            policyAuthenticationCell(policy.Authorities),
		cesURI:          policyCESURICell(policy.Authorities),
	}
}

// writePolicyTable renders policies as an aligned, one-line-per-policy table.
// The columns are stable in the same spirit as writeTemplateTable, so the
// listing stays grep- and cut-friendly.
func writePolicyTable(w io.Writer, policies []adcs.EnrollmentPolicy) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)

	printTo(tw, "%s\n", strings.Join(policyTableHeader, "\t"))
	for _, policy := range policies {
		writePolicyRow(tw, newPolicyRow(policy))
	}
	return tw.Flush()
}

// writePolicyRow writes one already-rendered policy row.
func writePolicyRow(w io.Writer, row policyRow) {
	printTo(
		w,
		"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
		row.name,
		row.oid,
		row.schema,
		row.enroll,
		row.autoEnroll,
		row.keySpec,
		row.minKeyLength,
		row.validity,
		row.renewal,
		row.subjectFlags,
		row.enrollmentFlags,
		row.privateKeyFlags,
		row.generalFlags,
		row.auth,
		row.cesURI,
	)
}

// policyAuthenticationCell renders the authentication of the policy's first
// authority: one entry per endpoint, in the order the endpoints are listed,
// joined with ",". An endpoint marked renewal-only carries a trailing
// "(renewal only)" so the cell explains why policyCESURICell skipped it.
//
// A policy can publish several endpoints that accept different authentication;
// joining them keeps that visible in one cell. A policy with no authority, or an
// authority with no endpoint, renders "-".
func policyAuthenticationCell(authorities []adcs.CertificateAuthority) string {
	authority, ok := firstAuthority(authorities)
	if !ok {
		return "-"
	}

	names := make([]string, 0, len(authority.URIs))
	for _, uri := range authority.URIs {
		name := uri.ClientAuthentication.String()
		if uri.RenewalOnly {
			name += " (renewal only)"
		}
		names = append(names, name)
	}
	return dashIfEmpty(strings.Join(names, ","))
}

// policyCESURICell renders the enrollment endpoint an enroll or query command
// should use: the highest-priority endpoint of the policy's first authority that
// is not renewal-only.
//
// Priority orders endpoints, lower value first; the first endpoint in listing
// order wins a tie. A renewal-only endpoint answers a new enrollment with a
// refusal, so it is skipped here and left visible in the AUTH cell. Reporting
// one URI keeps the listing one line per policy; the complete set stays
// available from the library for a caller that wants it.
func policyCESURICell(authorities []adcs.CertificateAuthority) string {
	authority, ok := firstAuthority(authorities)
	if !ok {
		return "-"
	}

	best := adcs.CertificateAuthorityURI{}
	found := false

	for _, uri := range authority.URIs {
		if uri.RenewalOnly {
			continue
		}

		if !found || uri.Priority < best.Priority {
			best = uri
			found = true
		}
	}

	if !found {
		return "-"
	}
	return dashIfEmpty(best.URL)
}

// firstAuthority returns the first authority of a policy, if it has one.
func firstAuthority(authorities []adcs.CertificateAuthority) (adcs.CertificateAuthority, bool) {
	if len(authorities) == 0 {
		return adcs.CertificateAuthority{}, false
	}
	return authorities[0], true
}

// templateKindName renders a template kind without relying on the library
// defining a String method for it.
func templateKindName(kind adcs.TemplateKind) string {
	switch kind {
	case adcs.TemplateEnterprise:
		return "Enterprise"
	case adcs.TemplateOffline:
		return "Offline"
	default:
		return "Unknown"
	}
}

// templateVersion renders the certificate type extension version.
func templateVersion(template adcs.Template) string {
	if template.MajorVersion == 0 && template.MinorVersion == 0 {
		return "-"
	}
	return strconv.Itoa(template.MajorVersion) + "." + strconv.Itoa(template.MinorVersion)
}

// dashIfEmpty keeps empty cells visible in the table.
func dashIfEmpty(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// exitCode maps an error to the documented exit code. Every typed error the
// library can return is inspected here so a denied request cannot masquerade as
// a generic failure.
func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	if disposition, ok := errors.AsType[*adcs.DispositionError](err); ok {
		return exitCodeForStatus(disposition.Status)
	}
	switch {
	case errors.Is(err, adcs.ErrRequestDenied):
		return exitDenied
	case errors.Is(err, adcs.ErrInvalidConfig),
		errors.Is(err, adcs.ErrInvalidCSR),
		errors.Is(err, adcs.ErrUnauthorized),
		errors.Is(err, adcs.ErrNotFound),
		errors.Is(err, adcs.ErrUnexpectedResponse):
		return exitError
	}
	return exitError
}

// exitCodeForStatus maps an enrollment status to the documented exit code.
func exitCodeForStatus(status adcs.Status) int {
	switch status {
	case adcs.StatusIssued:
		return exitOK
	case adcs.StatusPending:
		return exitPending
	case adcs.StatusDenied:
		return exitDenied
	case adcs.StatusOutOfBand:
		return exitOutOfBand
	default:
		return exitError
	}
}

// fail reports err on stderr and returns the exit code it maps to. Errors are
// handled exactly once: printed here, not also returned to a caller that would
// print them again.
func (a *app) fail(err error) int {
	if errors.Is(err, context.Canceled) {
		a.errorf("interrupted")
		return exitError
	}
	a.errorf("%s", describeError(err))
	return exitCode(err)
}

// describeError renders a library error for a human. The typed errors carry
// server-side detail that the library's Error string may not repeat, and the
// CA's denial reason is the single most useful line this tool can print, so it
// is appended once rather than assumed.
func describeError(err error) string {
	message := err.Error()
	if disposition, ok := errors.AsType[*adcs.DispositionError](err); ok {
		message = appendDetail(message, disposition.Message)
		message = appendDetail(message, strings.TrimSpace(disposition.Details))
	}
	if httpError, ok := errors.AsType[*adcs.HTTPError](err); ok {
		message = appendDetail(message, strings.TrimSpace(httpError.Body))
	}
	return message
}

// appendDetail adds detail to message unless detail is empty or already part of
// the message, so a well-worded library error is not repeated.
func appendDetail(message, detail string) string {
	if detail == "" || strings.Contains(message, detail) {
		return message
	}
	return message + ": " + detail
}

// usageError reports command-line misuse: one actionable line, a pointer to the
// command's help, and the usage exit code. The full usage block is not dumped;
// it is one flag away for the reader who needs it.
func (a *app) usageError(command string, err error) int {
	a.errorf("%s", err)
	printTo(a.stderr, "Run '%s %s -h' for usage.\n", programName, command)
	return exitError
}

// printTo writes formatted text to w and deliberately discards the write error.
// The destinations are the process's own terminal, pipe or an in-memory
// formatter: a failed write there cannot be acted on, and the exit code already
// reports the command's outcome. Keeping the discard here is what lets the rest
// of the file stay free of per-call error plumbing.
func printTo(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

// errorf writes one diagnostic line to stderr, prefixed with the program name.
func (a *app) errorf(format string, args ...any) {
	printTo(a.stderr, "%s: %s\n", programName, fmt.Sprintf(format, args...))
}

// misplacedGlobalFlag reports the first argument that names a global flag. The
// stdlib parser stops at the command, so a global flag typed after it is
// rejected as unknown; naming the mistake turns a confusing error into a fix.
func misplacedGlobalFlag(args []string) string {
	for _, arg := range args {
		name, ok := strings.CutPrefix(arg, "-")
		if !ok || name == "" {
			continue
		}
		name, _, _ = strings.Cut(name, "=")
		if globalFlagNames[name] {
			return name
		}
	}
	return ""
}
