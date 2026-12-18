// Package adcs implements clients for the certificate services of a Microsoft
// Active Directory Certificate Services (ADCS) deployment.
//
// Four protocols are spoken, one client type each:
//
//   - [New] returns a [Client] for the classic *web enrollment* pages, the IIS
//     "certsrv" virtual directory: a set of Classic ASP pages that wrap the
//     certificate authority's request API behind an HTML form. The client
//     submits a PKCS#10 request, reads the disposition the HTML page reports, and
//     downloads the issued certificate, its chain, the CA certificate and the
//     revocation lists.
//   - [NewPolicyClient] returns a [PolicyClient] for the *Certificate Enrollment
//     Policy* web service (MS-XCEP): it publishes the certificate templates an
//     enrollee may request and the enrollment service endpoints that issue them.
//   - [NewEnrollmentClient] returns an [EnrollmentClient] for the *Certificate
//     Enrollment* web service (MS-WSTEP): it issues certificates over SOAP,
//     reports a request it queued for approval as pending, and renews a
//     certificate with the key of the one it replaces ([EnrollmentClient.Renew]).
//   - [NewSCEPClient] returns a [SCEPClient] for a *Network Device Enrollment
//     Service* (MS-SCEP): it issues certificates over the SCEP protocol, for
//     devices that can speak neither SOAP nor the web enrollment pages, and polls
//     a request the registration authority queued for approval
//     ([SCEPClient.Poll]).
//
// The policy service is how a client discovers the enrollment service endpoint
// to use: [PolicyResponse.FindPolicy] picks a template and
// [EnrollmentPolicy.SelectEndpoint] chooses the endpoint that accepts the
// client's authentication, and that endpoint's URL is what [NewEnrollmentClient]
// takes. Web enrollment needs neither: its URL is the one the certificate
// authority publishes.
//
// # Common behaviour
//
// Every client is created from a [Config] and is safe for concurrent use. The
// configuration, the one HTTP client and the retry policy are shared: one client
// and one transport per lifetime, because NTLM authenticates a connection rather
// than a request.
//
// Requests that ask the certificate authority to issue a certificate are never
// retried. Reads — checking a pending request, downloading certificates and
// revocation lists, fetching policies — are retried on transient failures
// according to [Config.Retry]. Errors can be traced to a cause with [errors.Is],
// for example [ErrRequestDenied] or [ErrUnauthorized]; a refusal the server
// explained carries its own text in a [DispositionError], whichever protocol it
// arrived on.
//
// The web-enrollment protocol is HTML scraping and is therefore only as stable
// as the server pages it reads; see docs/PROTOCOL.md for the markers relied on
// and for the SOAP request shapes of the two web services.
//
// # Quick start
//
// The program below discovers the enrollment service to use from the policy
// service and issues a certificate over it.
//
//	import (
//		"context"
//		"errors"
//
//		"github.com/edanko/adcs-go"
//	)
//
//	func enroll(policyURL, password string, csr []byte) (*adcs.EnrollmentResponse, error) {
//		cfg := adcs.Config{
//			Username: `EXAMPLE\svc-adcs`,
//			Password: password,
//		}
//
//		policyCfg := cfg
//		policyCfg.BaseURL = policyURL
//
//		policy, err := adcs.NewPolicyClient(policyCfg)
//		if err != nil {
//			return nil, err
//		}
//
//		ctx := context.Background()
//
//		policies, err := policy.GetPolicies(ctx)
//		if err != nil {
//			return nil, err
//		}
//
//		webServer, ok := policies.FindPolicy("WebServer")
//		if !ok {
//			return nil, errors.New("the policy service does not publish WebServer")
//		}
//
//		// Choose the endpoint that accepts a new enrollment with this client's
//		// authentication.
//		endpoint, err := webServer.SelectEndpoint(cfg)
//		if err != nil {
//			return nil, err
//		}
//
//		enrollmentCfg := cfg
//		enrollmentCfg.BaseURL = endpoint.URL
//
//		enrollment, err := adcs.NewEnrollmentClient(enrollmentCfg)
//		if err != nil {
//			return nil, err
//		}
//
//		return enrollment.SubmitRequest(ctx, csr, webServer.Name)
//	}
package adcs
