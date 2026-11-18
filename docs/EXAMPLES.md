# Examples

Task-oriented recipes for the library and the CLI. Every Go program below is
complete: it compiles as written and needs only the module. Shared placeholders:
`https://ca.example.com/certsrv/`, `EXAMPLE\svc-adcs`, `changeme`, `WebServer`.

Credentials come from the environment. The examples read `ADCS_USERNAME` and
`ADCS_PASSWORD`; the CLI reads the `ADCS_*` variables described in
[README.md](../README.md#command-line).

## Submit a CSR and save the certificate

`SubmitRequest` validates the CSR locally, submits it, and returns a `Response`
whose `Status` says what the CA did. When the request is issued, `Certificate`
holds the PEM certificate.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	resp, err := client.SubmitRequest(ctx, csr, "WebServer")
	if err != nil {
		// A denial, an authorization failure or a server error is an error.
		return fmt.Errorf("submit request: %w", err)
	}

	switch resp.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("cert.pem", resp.Certificate, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}

		fmt.Printf("wrote cert.pem for request %d\n", resp.RequestID)
	case adcs.StatusPending:
		fmt.Printf("request %d is pending approval\n", resp.RequestID)
	case adcs.StatusOutOfBand:
		return fmt.Errorf("request %d: collect the certificate outside web enrollment", resp.RequestID)
	default:
		return fmt.Errorf("request %d: unexpected status %s", resp.RequestID, resp.Status)
	}

	return nil
}
```

A CA configured to require approval answers `StatusPending` instead. That is not
an error: poll it, as the next recipe does. An out-of-band issuance reports
`StatusOutOfBand` with no certificate — `Status.Issued()` is true for it, but
there is nothing to download, so match `StatusIssued` when you want the PEM.

## Poll a pending request until it is issued

`CheckPendingRequest` is a read, so it is retried by the client's retry policy.
Poll at your own interval anyway: the CA's approval is a human or workflow event,
and hammering the endpoint does not make it happen sooner.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	resp, err := client.SubmitRequest(ctx, csr, "WebServer")
	if err != nil {
		return fmt.Errorf("submit request: %w", err)
	}

	// Double the interval up to a ceiling: an approval can take an hour, and a
	// one-second poll for an hour is 3600 requests against IIS.
	interval := time.Second

	for resp.Status == adcs.StatusPending {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for request %d: %w", resp.RequestID, ctx.Err())
		case <-time.After(interval):
		}

		if interval < 30*time.Second {
			interval *= 2
		}

		resp, err = client.CheckPendingRequest(ctx, resp.RequestID)
		if err != nil {
			return fmt.Errorf("check request %d: %w", resp.RequestID, err)
		}
	}

	if resp.Status != adcs.StatusIssued {
		return fmt.Errorf("request %d is %s: %s",
			resp.RequestID, resp.Status, resp.DispositionMessage)
	}

	if err := os.WriteFile("cert.pem", resp.Certificate, 0o600); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}

	fmt.Printf("request %d issued\n", resp.RequestID)

	return nil
}
```

A denial does not reach the loop: `SubmitRequest` and `CheckPendingRequest`
return a `*adcs.DispositionError` for a denied, unauthorised or failed request,
and `errors.Is(err, adcs.ErrRequestDenied)` identifies it. The response is `nil`
in that case; the error carries the disposition message and the server's
diagnostics block.

## Build a trust bundle from the CA certificate and CRL

A host that must trust what this CA issues needs the CA certificate; a host that
validates revocation needs the CRL. `ParseCRL` accepts PEM or DER, so it works
with what the CA serves and with a CRL you already have.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	caPEM, err := client.GetCACertificate(ctx)
	if err != nil {
		return fmt.Errorf("get CA certificate: %w", err)
	}

	if err := os.WriteFile("ca.pem", caPEM, 0o644); err != nil {
		return fmt.Errorf("write CA certificate: %w", err)
	}

	crlPEM, err := client.GetCRL(ctx)
	if err != nil {
		return fmt.Errorf("get CRL: %w", err)
	}

	if err := os.WriteFile("crl.pem", crlPEM, 0o644); err != nil {
		return fmt.Errorf("write CRL: %w", err)
	}

	// ParseCRL accepts the PEM the client returned, or DER.
	crl, err := adcs.ParseCRL(crlPEM)
	if err != nil {
		return fmt.Errorf("parse CRL: %w", err)
	}

	fmt.Printf("CRL updated %s, next update %s\n",
		crl.ThisUpdate.Format(time.RFC3339), crl.NextUpdate.Format(time.RFC3339))

	return nil
}
```

`safe` is not the word for a bare CA certificate: what you distribute is a
*trust anchor*, so fetch it once over a channel you already trust and ship it
with the host. See [Trust a private CA](#trust-a-private-ca-instead-of-disabling-verification).

If the CA publishes a delta CRL, `GetDeltaCRL` returns it in the same PEM form.

## List templates and pick one by display name

An operator knows the template by its display name ("Web Server"); the API wants
the short name. List the templates and resolve it. The listing also carries the
enrollment settings, so a caller can assert that a template is usable before
submitting.

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	templates, err := client.ListTemplates(ctx)
	if err != nil {
		return fmt.Errorf("list templates: %w", err)
	}

	const wanted = "Web Server"

	var shortName string

	for _, tmpl := range templates {
		if tmpl.Kind != adcs.TemplateEnterprise {
			continue
		}

		fmt.Printf("%-24s %s\n", tmpl.Name, tmpl.DisplayName)

		if tmpl.DisplayName == wanted {
			shortName = tmpl.Name
		}
	}

	if shortName == "" {
		return errors.New("no enterprise template is displayed as " + wanted)
	}

	fmt.Printf("using template %q for %q\n", shortName, wanted)

	return nil
}
```

`Template.Name` is the value a submission takes; `Template.DisplayName` is what
the CA console shows. The remaining fields describe the enrollment settings:
`Kind`, `KeySpec`, `KeyFlags`, `EnrollmentFlags`, `PrivateKeyFlags`,
`SubjectFlags`, `RASignatures`, `CryptoProviders`, `OID`, `MajorVersion`,
`MinorVersion` and the unparsed `Raw` value.

`ListTemplateNames` returns just the short names when a listing is all you need.

## Trust a private CA instead of disabling verification

`TLSSkipVerify` is the tempting shortcut, and it is the wrong one: it turns off
verification for every request, including the one that carries the password. Set
`RootCAPEM` to the CA's certificate instead, which keeps verification on.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	// rootPEM comes from the CA installation, a configuration-management
	// repository or a secret store - not from the server being authenticated.
	rootPEM, err := os.ReadFile("lab-root.pem")
	if err != nil {
		return fmt.Errorf("read root certificate: %w", err)
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:   "https://ca.example.com/certsrv/",
		Username:  os.Getenv("ADCS_USERNAME"),
		Password:  os.Getenv("ADCS_PASSWORD"),
		RootCAPEM: rootPEM,
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	caPEM, err := client.GetCACertificate(ctx)
	if err != nil {
		return fmt.Errorf("get CA certificate: %w", err)
	}

	// A trust-store file for hosts that must validate this CA.
	if err := os.WriteFile("ca.pem", caPEM, 0o644); err != nil {
		return fmt.Errorf("write CA certificate: %w", err)
	}

	fmt.Println("connection verified against the configured root")

	return nil
}
```

`RootCAPEM` accepts a PEM bundle of one or more certificates; a bundle with no
parsable certificate is rejected by `New` with `ErrInvalidConfig`. `RootCAs`
takes precedence over `RootCAPEM` when both are set.

To keep the public roots trusted as well, start from `x509.SystemCertPool()`,
call `AppendCertsFromPEM(rootPEM)` on it, and pass the result as `Config.RootCAs`
instead. Setting either field replaces the system trust store for that client, so
only the pool variant keeps the platform roots.

`TLSSkipVerify` cannot be combined with `RootCAs` or `RootCAPEM`: `New` rejects
that configuration with `ErrInvalidConfig` rather than silently picking one.

## Retry transient failures, and inspect what failed

Reads are retried by default. Set `Config.Retry` when the CA is slow or the
network is unreliable. `SubmitRequest` is never retried, because a second attempt
could file a second request; that is a property of the operation, not a setting.

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/edanko/adcs-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
		Retry: adcs.RetryPolicy{
			MaxAttempts:    5,                     // total attempts, including the first
			InitialBackoff: 500 * time.Millisecond, // doubles per attempt
			MaxBackoff:     10 * time.Second,       // ceiling, and the Retry-After cap
		},
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	_, err = client.CheckPendingRequest(ctx, 42)

	switch {
	case err == nil:
		return nil
	case errors.Is(err, adcs.ErrNotFound):
		return fmt.Errorf("no request with that id: %w", err)
	case errors.Is(err, adcs.ErrUnauthorized):
		return fmt.Errorf("check the service account: %w", err)
	case errors.Is(err, adcs.ErrRequestDenied):
		// The CA denied it. The typed error carries the reason it reported.
		if disp, ok := errors.AsType[*adcs.DispositionError](err); ok {
			return fmt.Errorf("denied: %s: %s", disp.Message, disp.Details)
		}

		return err
	}

	// A non-2xx response carries the status and a truncated body.
	if httpErr, ok := errors.AsType[*adcs.HTTPError](err); ok {
		return fmt.Errorf("CA returned HTTP %d: %s", httpErr.StatusCode, httpErr.Body)
	}

	return err
}
```

`MaxAttempts: 1` disables retrying entirely. A `Retry-After` header from the
server replaces the computed delay, in seconds or as an HTTP date, and is capped
at 24 hours.

## Keep your own interface for dependency injection

The package exports a concrete `*Client` and no interface. Declare the narrow
interface your application needs where it consumes the client; `*Client`
satisfies it and a test can substitute a fake.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/edanko/adcs-go"
)

// Enroller depends on the two operations it uses, not on *adcs.Client.
type Enroller interface {
	SubmitRequest(ctx context.Context, csr []byte, template string) (*adcs.Response, error)
	CheckPendingRequest(ctx context.Context, requestID int) (*adcs.Response, error)
}

// EnrollmentService collects a certificate, polling while the CA holds the
// request for approval.
type EnrollmentService struct {
	ca Enroller
}

// NewEnrollmentService wires a client into the service.
func NewEnrollmentService(ca Enroller) *EnrollmentService {
	return &EnrollmentService{ca: ca}
}

// Collect submits the request if requestID is zero, then polls it.
func (s *EnrollmentService) Collect(ctx context.Context, csr []byte, requestID int) (*adcs.Response, error) {
	if requestID == 0 {
		resp, err := s.ca.SubmitRequest(ctx, csr, "WebServer")
		if err != nil {
			return nil, err
		}

		requestID = resp.RequestID

		if resp.Status.Issued() {
			return resp, nil
		}
	}

	return s.ca.CheckPendingRequest(ctx, requestID)
}

func main() {
	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: "EXAMPLE\\svc-adcs",
		Password: "changeme",
	})
	if err != nil {
		log.Fatal(err)
	}

	svc := NewEnrollmentService(client)
	fmt.Printf("%T\n", svc)
}
```

## Bringing your own transport

The default configuration authenticates against every scheme IIS offers,
including a site with **Extended Protection: Required**, which needs an NTLM
implementation that computes the TLS channel binding token — that implementation
is what this module depends on.

Set `Config.HTTPClient` when you want to own the HTTP stack anyway: to add
observability, to share a client with the rest of your program, or to use a
different NTLM implementation. The client uses the supplied client exactly as
given and adds no authentication of its own, but it still sets the credentials as
a Basic header on every request, which is where a negotiator reads them from.

The program below plugs in a negotiator of your own. It defines a placeholder
`customNegotiator` so that the example compiles as written; replace it with your
implementation and the rest stays the same.

```go
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	adcs "github.com/edanko/adcs-go"
)

// customNegotiator stands in for the NTLM implementation you supply.
// It must forward the request and perform the NTLM exchange, including the
// tls-server-end-point channel binding token that Extended Protection requires.
type customNegotiator struct {
	next http.RoundTripper
}

func (n customNegotiator) RoundTrip(request *http.Request) (*http.Response, error) {
	// Your NTLM exchange here: read the credentials with request.BasicAuth(),
	// answer the WWW-Authenticate challenge, and bind the token to the TLS
	// connection of this request.
	return n.next.RoundTrip(request)
}

func main() {
	base := &http.Transport{
		Proxy:             http.ProxyFromEnvironment,
		ForceAttemptHTTP2: false,
	}

	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		Timeout:  30 * time.Second,
		HTTPClient: &http.Client{
			Transport: customNegotiator{next: base},
		},
	})
	if err != nil {
		log.Fatalf("configure client: %v", err)
	}

	names, err := client.ListTemplateNames(context.Background())
	if err != nil {
		log.Fatalf("list templates: %v", err)
	}

	fmt.Printf("%d templates available\n", len(names))
}
```

`-auth`/`Config.Auth` still selects the mode, and `AuthNTLM` keeps its promise
even here: the Basic header is stripped before the request leaves the process,
so the password is never sent as cleartext Basic.

## CLI recipes

The CLI is a thin wrapper over the same package, so these are the shell-level
equivalents. Global flags come before the subcommand; see
[README.md](../README.md#command-line) for the full list.

Submit a CSR, keeping the password out of the process argument list:

```sh
read -rs ADCS_PASSWORD && export ADCS_PASSWORD
adcscli -url https://ca.example.com/certsrv/ \
        -username 'EXAMPLE\svc-adcs' \
        new -csr device.csr -template WebServer -out cert.pem
```

The exit code says what happened: `0` issued, `2` pending, `3` denied, `4`
issued out of band, `1` anything else. A pending request is not a failure, so a
script branches on it rather than treating it as one:

```sh
if adcscli ... new -csr device.csr -template WebServer; then
  echo "issued"
else
  case $? in
    2) echo "pending - collect it later by request id" ;;
    3) echo "denied by the CA" ;;
    4) echo "issued out of band - collect it outside adcscli" ;;
    *) echo "failed" ;;
  esac
fi
```

Check a pending request and pipe the certificate straight into inspection tools
(program data goes to stdout, everything else to stderr):

```sh
adcscli -url https://ca.example.com/certsrv/ \
        -username 'EXAMPLE\svc-adcs' -password-stdin \
        pending -requestid 42 -out - | openssl x509 -noout -text
```

Discover a template name, then fetch the CA certificate and CRL:

```sh
adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' templates
adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' ca-cert -out ca.pem
adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' crl -out crl.pem
```

`new -stdin` reads the CSR from stdin. With `-password-stdin`, the password line
is consumed first, so the rest of stdin is the CSR:

```sh
{ printf '%s\n' "$ADCS_PASSWORD"; cat device.csr; } |
  adcscli -url https://ca.example.com/certsrv/ -username 'EXAMPLE\svc-adcs' \
          -password-stdin new -stdin -template WebServer -out cert.pem
```

For a lab CA, pass `-root-ca lab-root.pem` instead of `-insecure`. The two are
mutually exclusive.

Where the CA must be proven not to fall back to Basic, add `-auth ntlm` to the
global flags; the default, `-auth auto`, answers whichever challenge the server
issues. Use `-auth basic` only over TLS, because it sends the password
pre-emptively.
