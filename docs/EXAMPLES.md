# Examples

Task-oriented recipes for the library and the CLI. Every Go program below is
complete: it compiles as written and needs only the module. Shared placeholders:
`https://ca.example.com/certsrv/`, `EXAMPLE\svc-adcs`, `changeme`, `WebServer`.

Credentials come from the environment. The examples read `ADCS_USERNAME` and
`ADCS_PASSWORD`, and the authentication recipes read their own
`ADCS_KERBEROS_*` / `ADCS_DIGEST_*` variables. The CLI reads the `ADCS_*`
variables described in [README.md](../README.md#command-line).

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

## Discover policies, and cache the answer

`NewPolicyClient` talks to the CEP service, which publishes the templates the
caller may enroll and the CES endpoints that issue them. `GetPolicies` is the
full read; `GetPoliciesSince` asks only for what changed after a policy time the
caller already holds, and reports `NotChanged` when nothing did. A program that
wants the caching form reads the previous time from wherever it stores it.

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

	client, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:  os.Getenv("ADCS_CEP_URL"),
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	// The time of the cached collection. A zero time means "no cache", which
	// asks for everything, exactly like GetPolicies.
	var lastUpdate time.Time

	if raw := os.Getenv("ADCS_POLICY_LAST_UPDATE"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return fmt.Errorf("parse ADCS_POLICY_LAST_UPDATE: %w", err)
		}

		lastUpdate = parsed
	}

	response, err := client.GetPoliciesSince(ctx, lastUpdate)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	if response.NotChanged {
		fmt.Println("the policy collection is unchanged; keep the cached copy")

		return nil
	}

	for _, policy := range response.Policies {
		ces := "none"

		if url, ok := cesURI(policy.Authorities); ok {
			ces = url
		}

		fmt.Printf("%-24s %-40s enroll=%-5t ces=%s\n",
			policy.Name, policy.OID, policy.Enroll, ces)
	}

	// Store this and pass it as lastUpdate next time. The service answers
	// policiesNotChanged for a lastUpdate at or after its own policy time.
	fmt.Printf("next update in %s; cache this answer and pass %s next time\n",
		response.NextUpdate, time.Now().UTC().Format(time.RFC3339))

	return nil
}

// cesURI returns the highest-priority endpoint that accepts new enrollments.
func cesURI(authorities []adcs.CertificateAuthority) (string, bool) {
	var (
		best  adcs.CertificateAuthorityURI
		found bool
	)

	for _, authority := range authorities {
		for _, uri := range authority.URIs {
			if uri.RenewalOnly {
				continue
			}

			if !found || uri.Priority < best.Priority {
				best = uri
				found = true
			}
		}
	}

	return best.URL, found
}
```

`PolicyResponse.Authorities` carries the CAs with their `Certificate` parsed, and
each `EnrollmentPolicy` resolves its OID, its template flags and its own
`Authorities` from the answer's tables. `PolicyResponse.NotChanged` is what the
service reports when it has nothing newer than the `lastUpdate` it was given;
`GetPoliciesSince` is the call that asks about a previous copy.

## Pick the CES endpoint for a template

The CES URL is deployment-specific, so the policy service is the only supported
source of it. A policy names one or more authorities, each with one URI per
configured endpoint, and the fields on `CertificateAuthorityURI` decide which one
a caller can use:

- `Priority` orders them: lower is better.
- `RenewalOnly` excludes an endpoint from a new enrollment.
- `ClientAuthentication` is a **bitmask** of the authentication the endpoint
  accepts, so one URI can accept more than one mode.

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

	policyClient, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:  os.Getenv("ADCS_CEP_URL"),
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	response, err := policyClient.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	policy, err := findPolicy(response, "WebServer")
	if err != nil {
		return err
	}

	if !policy.Enroll {
		return fmt.Errorf("the account may not enroll against %q", policy.Name)
	}

	// The client negotiates NTLM, which a transport-Kerberos IIS endpoint
	// accepts; use ClientAuthenticationAnonymous when no credentials are set.
	endpoint, err := cesEndpoint(policy, adcs.ClientAuthenticationKerberos)
	if err != nil {
		return err
	}

	fmt.Printf("%s is issued by %s\n", policy.Name, endpoint)

	return nil
}

// findPolicy resolves a template short name against a policy response.
func findPolicy(response *adcs.PolicyResponse, name string) (adcs.EnrollmentPolicy, error) {
	for _, policy := range response.Policies {
		if policy.Name == name {
			return policy, nil
		}
	}

	return adcs.EnrollmentPolicy{}, errors.New("the policy service does not publish a template named " + name)
}

// cesEndpoint returns the highest-priority endpoint of the policy's authorities
// that is not renewal-only and accepts the wanted authentication.
func cesEndpoint(policy adcs.EnrollmentPolicy, wanted adcs.ClientAuthentication) (string, error) {
	var (
		best  adcs.CertificateAuthorityURI
		found bool
	)

	for _, authority := range policy.Authorities {
		if !authority.EnrollPermission {
			continue
		}

		for _, uri := range authority.URIs {
			if uri.RenewalOnly || uri.ClientAuthentication&wanted == 0 {
				continue
			}

			if !found || uri.Priority < best.Priority {
				best = uri
				found = true
			}
		}
	}

	if !found {
		return "", fmt.Errorf("no endpoint of %q accepts %s", policy.Name, wanted)
	}

	return best.URL, nil
}
```

Do not derive a CES URL from the CA host name. A deployment reached at an IP
address in one network may publish an endpoint on a DNS name that only resolves
in another, and the virtual-directory name encodes the authentication mode.

## Enroll through CES, and handle the dispositions

`NewEnrollmentClient` takes the full CES endpoint. `SubmitRequest` validates the
CSR with the same code web enrollment uses, submits it, and returns an
`EnrollmentResponse` whose `Status` says what the CA did:

- `StatusIssued` — the certificate is in `Certificate` (PEM), and the chain is in
  `Chain` (PEM `PKCS#7`).
- `StatusPending` — the CA queued the request for approval. The error is **nil**;
  `RequestID` is what to poll.
- `StatusDenied` — a `*DispositionError`, with the CA's reason in `Message`.
- `StatusOutOfBand` — issued through another channel; there is no certificate
  here to collect.
- `StatusError` — a `*DispositionError`: the CA failed while processing.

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

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	client, err := adcs.NewEnrollmentClient(adcs.Config{
		BaseURL:  os.Getenv("ADCS_CES_URL"),
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	response, err := client.SubmitRequest(ctx, csr, "WebServer")
	if err != nil {
		// A denial is a *DispositionError carrying the CA's reason.
		if errors.Is(err, adcs.ErrRequestDenied) {
			return fmt.Errorf("the CA denied the request: %w", err)
		}

		return fmt.Errorf("submit request: %w", err)
	}

	switch response.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("cert.pem", response.Certificate, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}

		if err := os.WriteFile("chain.pem", response.Chain, 0o644); err != nil {
			return fmt.Errorf("write chain: %w", err)
		}

		// The chain is populated here; for a pending answer it is not a chain.
		fmt.Printf("request %d issued\n", response.RequestID)

		return nil
	case adcs.StatusPending:
		fmt.Printf("request %d is pending approval; poll it with CheckRequest\n", response.RequestID)

		return nil
	case adcs.StatusOutOfBand:
		return fmt.Errorf("request %d: collect the certificate outside CES", response.RequestID)
	default:
		return fmt.Errorf("request %d: unexpected status %s", response.RequestID, response.Status)
	}
}
```

`EnrollmentResponse.Certificate` is nil until the request is issued, which is the
reliable signal that there is nothing to install yet. Do not read `Chain` before
`Status`: on a pending answer the protocol puts a CMC status document there, and
the client cannot tell the two apart for you.

## Poll a pending CES request

`CheckRequest` asks the CA about a request `SubmitRequest` queued. It is a read
and is retried by the client's retry policy; poll at your own interval anyway,
because an approval is a human or workflow event.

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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	client, err := adcs.NewEnrollmentClient(adcs.Config{
		BaseURL:  os.Getenv("ADCS_CES_URL"),
		Username: os.Getenv("ADCS_USERNAME"),
		Password: os.Getenv("ADCS_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	response, err := client.SubmitRequest(ctx, csr, "WebServer")
	if err != nil {
		return fmt.Errorf("submit request: %w", err)
	}

	// The identifier stays usable for the whole loop: a failed CheckRequest
	// returns a nil response, so response.RequestID would not survive it.
	requestID := response.RequestID
	interval := 2 * time.Second

	for response.Status == adcs.StatusPending {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for request %d: %w", requestID, ctx.Err())
		case <-time.After(interval):
		}

		if interval < 30*time.Second {
			interval *= 2
		}

		response, err = client.CheckRequest(ctx, requestID)
		if err != nil {
			// A denial surfaces here as a *DispositionError.
			if errors.Is(err, adcs.ErrRequestDenied) {
				return fmt.Errorf("the CA denied request %d: %w", requestID, err)
			}

			return fmt.Errorf("check request %d: %w", requestID, err)
		}
	}

	if response.Status != adcs.StatusIssued {
		return fmt.Errorf("request %d is %s: %s",
			requestID, response.Status, response.DispositionMessage)
	}

	if err := os.WriteFile("cert.pem", response.Certificate, 0o600); err != nil {
		return fmt.Errorf("write certificate: %w", err)
	}

	fmt.Printf("request %d issued\n", requestID)

	return nil
}
```

The loop is the same shape as the web-enrollment one, and for the same reason:
there is no server-side wait primitive, so the polling interval is the caller's
policy.

## Reuse one configuration across CEP and CES

The two clients take the same `Config`; only `BaseURL` differs. Build the
configuration once so that credentials, TLS trust, timeout and retry policy
cannot drift between the discovery call and the enrollment call.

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

	rootPEM, err := os.ReadFile("lab-root.pem")
	if err != nil {
		return fmt.Errorf("read root certificate: %w", err)
	}

	base := adcs.Config{
		Username:  os.Getenv("ADCS_USERNAME"),
		Password:  os.Getenv("ADCS_PASSWORD"),
		RootCAPEM: rootPEM, // verification stays on
		Retry: adcs.RetryPolicy{
			MaxAttempts:    3,
			InitialBackoff: 500 * time.Millisecond,
			MaxBackoff:     10 * time.Second,
		},
	}

	policyConfig := base
	policyConfig.BaseURL = os.Getenv("ADCS_CEP_URL")

	policyClient, err := adcs.NewPolicyClient(policyConfig)
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	response, err := policyClient.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	// Resolve the template and the endpoint that issues it. The lookup is
	// inline here so that the program needs no other file; the previous recipe
	// factors the same logic into helpers.
	var policy adcs.EnrollmentPolicy

	for _, candidate := range response.Policies {
		if candidate.Name == "WebServer" {
			policy = candidate
		}
	}

	if policy.Name == "" {
		return errors.New(`the policy service does not publish a template named "WebServer"`)
	}

	var (
		best     adcs.CertificateAuthorityURI
		endpoint string
		found    bool
	)

	for _, authority := range policy.Authorities {
		for _, uri := range authority.URIs {
			if uri.RenewalOnly || uri.ClientAuthentication&adcs.ClientAuthenticationKerberos == 0 {
				continue
			}

			if !found || uri.Priority < best.Priority {
				best = uri
				found = true
			}
		}
	}

	if !found {
		return errors.New("no endpoint of the policy accepts transport Kerberos")
	}

	endpoint = best.URL

	enrollmentConfig := base
	enrollmentConfig.BaseURL = endpoint

	enrollmentClient, err := adcs.NewEnrollmentClient(enrollmentConfig)
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read CSR: %w", err)
	}

	enrolled, err := enrollmentClient.SubmitRequest(ctx, csr, policy.Name)
	if err != nil {
		if errors.Is(err, adcs.ErrRequestDenied) {
			return fmt.Errorf("the CA denied the request: %w", err)
		}

		return fmt.Errorf("submit request: %w", err)
	}

	switch enrolled.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("cert.pem", enrolled.Certificate, 0o600); err != nil {
			return fmt.Errorf("write certificate: %w", err)
		}

		return nil
	case adcs.StatusPending:
		return fmt.Errorf("request %d is pending approval", enrolled.RequestID)
	default:
		return fmt.Errorf("request %d: unexpected status %s", enrolled.RequestID, enrolled.Status)
	}
}
```

The configuration is copied per client because `BaseURL` differs; every other
field is identical by construction. Each client builds its own HTTP client,
because NTLM is connection-bound; passing the same `Config.HTTPClient` to both
constructors is how a caller makes them share one transport instead.

## Renew a certificate with its existing key

A renewal-only CES rejects a PKCS#10 request: key-based renewal must carry a
PKCS#7 document signed with the key of the certificate being renewed.
`EnrollmentClient.Renew` builds it. The key never leaves the process.

```go
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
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
	pair, err := tls.LoadX509KeyPair("device.pem", "device-key.pem")
	if err != nil {
		return fmt.Errorf("load the current certificate: %w", err)
	}

	certificate, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse the current certificate: %w", err)
	}

	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("the private key of device.pem cannot sign")
	}

	csr, err := os.ReadFile("device.csr")
	if err != nil {
		return fmt.Errorf("read the new CSR: %w", err)
	}

	client, err := adcs.NewEnrollmentClient(adcs.Config{
		BaseURL:           os.Getenv("ADCS_CES_URL"),
		ClientCertificate: &pair, // the endpoint's own certificate authentication
	})
	if err != nil {
		return fmt.Errorf("create enrollment client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	response, err := client.Renew(ctx, csr, "WebServer", adcs.Renewal{
		Certificate: certificate,
		PrivateKey:  signer,
	})
	if err != nil {
		return fmt.Errorf("renew certificate: %w", err)
	}

	switch response.Status {
	case adcs.StatusIssued:
		if err := os.WriteFile("device-new.pem", response.Certificate, 0o600); err != nil {
			return fmt.Errorf("write the renewed certificate: %w", err)
		}

		fmt.Printf("request %d renewed\n", response.RequestID)
	case adcs.StatusPending:
		fmt.Printf("request %d is pending approval\n", response.RequestID)
	default:
		return fmt.Errorf("request %d: status %s: %s",
			response.RequestID, response.Status, response.DispositionMessage)
	}

	return nil
}
```

The request is accepted by the CA and the renewal completes: `Renew` is
verified end to end by `TestIntegrationCESRenew`, which renews a live certificate
and checks a different one comes back. A deployment needs a KBR-enabled template
with the Client Authentication EKU and Read+Enroll for the CES service account,
on top of the key-based-renewal installation described in
[OPERATIONS.md](OPERATIONS.md#certificate-authentication-with-key-based-renewal),
and the request must use the template the old certificate came from.

`Renew` rejects a nil certificate, a nil private key and a key that does not
match the certificate with `ErrInvalidConfig` before anything is sent, so a
mis-wired program fails locally.

The CLI equivalent is `enroll` with the renewal pair; both flags are required
together, and when `-client-cert` is not given the renewal pair doubles as the
TLS client certificate:

```sh
adcscli -ces-url https://ca.example.com/ca-ca_CES_KeyBasedRenewal/service.svc/CES \
        enroll -template WebServer -csr device.csr \
        -renew-cert device.pem -renew-key device-key.pem -out device-new.pem
```

Pass `-client-cert`/`-client-key` explicitly when the TLS client certificate is a
different pair from the one being renewed.

## Authenticate with Kerberos, Digest or a client certificate

Authentication is selected once on the configuration, and the endpoint decides
which mode it will accept. The three recipes below show the non-NTLM options; all
of them are transport-level, so they work for every client in the package.

### Kerberos

`AuthKerberos` needs the realm; a `krb5.conf` is optional when the KDC can be
found through the domain's DNS SRV records.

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

	client, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:            "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP",
		Auth:               adcs.AuthKerberos,
		Username:           os.Getenv("ADCS_USERNAME"),
		Password:           os.Getenv("ADCS_PASSWORD"),
		KerberosRealm:      os.Getenv("ADCS_KERBEROS_REALM"),
		KerberosConfigFile: os.Getenv("ADCS_KERBEROS_CONFIG"),
	})
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	policies, err := client.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies over Kerberos: %w", err)
	}

	fmt.Printf("%d policies over Kerberos\n", len(policies.Policies))

	return nil
}
```

The optional `KerberosSPN` overrides the default `HTTP/<request host>` when the
service principal registered for the application pool is spelled differently.

### Digest

`AuthDigest` needs no extra field: the transport answers the server's Digest
challenge with a hash, so the password never leaves the process. The account must
be stored with reversible encryption on the domain.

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
		Auth:     adcs.AuthDigest,
		Username: os.Getenv("ADCS_DIGEST_USERNAME"),
		Password: os.Getenv("ADCS_DIGEST_PASSWORD"),
	})
	if err != nil {
		return fmt.Errorf("create client: %w", err)
	}

	templates, err := client.ListTemplates(ctx)
	if err != nil {
		return fmt.Errorf("list templates over Digest: %w", err)
	}

	fmt.Printf("%d templates over Digest\n", len(templates))

	return nil
}
```

Digest and Kerberos both keep the Basic header off the wire, so a proxy that logs
headers sees no password.

### A client certificate

`Config.ClientCertificate` presents an X.509 certificate in the TLS handshake, for
a deployment installed with certificate authentication. `Config.TLSConfig` can
carry it too, and is the place for any other TLS setting.

Certificate authentication is verified for CEP policy discovery: a request with a
CA-issued certificate carrying the Client Authentication EKU and a UPN SAN, made
to a key-based-renewal CEP instance, returns `GetPoliciesResponse` with HTTP 200
(and HTTP 403 without it). The instance must be installed with
`-KeyBasedRenewal`; an instance without it answers
`anonymous or un-authenticated caller`. The
[setup recipe](OPERATIONS.md#certificate-authentication-with-key-based-renewal)
has the exact cmdlets.

```go
package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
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

	certificate, err := tls.LoadX509KeyPair("enrollee.pem", "enrollee-key.pem")
	if err != nil {
		return fmt.Errorf("load the client certificate: %w", err)
	}

	client, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:           "https://ca.example.com/KeyBasedRenewal_ADPolicyProvider_CEP_Certificate/service.svc/CEP",
		ClientCertificate: &certificate, // appended to TLSConfig.Certificates
	})
	if err != nil {
		return fmt.Errorf("create policy client: %w", err)
	}

	policies, err := client.GetPolicies(ctx)
	if err != nil {
		return fmt.Errorf("get enrollment policies: %w", err)
	}

	// A TLSConfig composes with the certificate when other TLS settings are
	// needed as well.
	fmt.Printf("%d policies over a client certificate\n", len(policies.Policies))

	return nil
}
```

A key-based-renewal CEP instance publishes only the templates configured for KBR,
so an empty `Policies` slice is normal until one is set up, not a failure.

For a renewal on that endpoint, use `Renew` (see
[Renew a certificate with its existing key](#renew-a-certificate-with-its-existing-key))
rather than `SubmitRequest`: a renewal-only CES rejects PKCS#10 and needs the
PKCS#7 document `Renew` builds. That request completes against a correctly
configured CES; see
[PROTOCOL.md](PROTOCOL.md#key-based-renewal-over-ces).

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

The web-service commands take `-cep-url` or `-ces-url` instead of `-url`, and the
same credential and TLS flags apply. `policies` reads the CEP endpoint and prints
a table whose last column is the CES URI to hand to `enroll` and `query`:

```sh
adcscli -cep-url https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP \
        -username 'EXAMPLE\svc-adcs' -password-stdin policies
```

Enroll through CES, and check a request it queued:

```sh
adcscli -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
        -username 'EXAMPLE\svc-adcs' -password-stdin \
        enroll -template WebServer -csr device.csr -out device.pem

adcscli -ces-url https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES \
        -username 'EXAMPLE\svc-adcs' -password-stdin \
        query -requestid 42 -out device.pem
```

The exit codes are the same as for `new` and `pending`: `0` issued, `2` pending,
`3` denied, `4` issued out of band, `1` anything else. `-out -` writes the PEM to
stdout, so a CES-issued certificate pipes into inspection tools the same way.

Enroll a device through SCEP/NDES. SCEP signs each message with a requestor
certificate, which for a new enrollment is a self-signed pair using the key of
the CSR:

```sh
# One key for the requestor certificate and the CSR, so the issued certificate
# carries the device key.
openssl req -newkey rsa:2048 -nodes -keyout device.key -out device.csr \
        -subj "/CN=device.example.com"
openssl req -x509 -key device.key -out requestor.pem -days 1 \
        -subj "/CN=scep-requestor" \
        -addext "keyUsage=critical,digitalSignature,keyEncipherment"

read -rs ADCS_SCEP_CHALLENGE && export ADCS_SCEP_CHALLENGE
adcscli -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
        scep-enroll -csr device.csr -requestor-cert requestor.pem \
        -requestor-key device.key -out device.pem
```

The challenge password is the one the NDES admin page
(`/certsrv/mscep_admin/`) displays; `-challenge-stdin` reads it as the first
line of stdin. If the authority queues the request, `scep-enroll` exits 2 and
prints the transaction ID; collect it with `scep-poll`, repeating the same names:

```sh
adcscli -scep-url https://ca.example.com/certsrv/mscep/mscep.dll \
        scep-poll -requestid 'AbCdEf==' -csr device.csr \
        -requestor-cert requestor.pem -requestor-key device.key -out device.pem
```

A SCEP refusal carries the authority's `failInfo` rather than a disposition
message; the CLI prints it on stderr and exits 3.
