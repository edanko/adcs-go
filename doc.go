// Package adcs implements a client for the Microsoft Active Directory
// Certificate Services (ADCS) web-enrollment interface.
//
// The interface is the "certsrv" virtual directory of an IIS server: a set of
// Classic ASP pages that wrap the CertificateAuthority.Request COM object. The
// client submits a PKCS#10 certificate signing request to
// "certsrv/certfnsh.asp", reads the disposition the HTML page reports, and
// downloads the issued certificate, its chain, the CA certificate and the
// revocation lists from "certsrv/certnew.cer", "certsrv/certnew.p7b" and
// "certsrv/certcrl.crl". The wire protocol is described in docs/PROTOCOL.md.
//
// A [Client] is created from a [Config] and is safe for concurrent use:
//
//	client, err := adcs.New(adcs.Config{
//		BaseURL:  "https://ca.example.com/certsrv/",
//		Username: `EXAMPLE\svc-adcs`,
//		Password: password,
//	})
//	if err != nil {
//		return err
//	}
//
//	response, err := client.SubmitRequest(ctx, csrPEM, "WebServer")
//	if err != nil {
//		return err
//	}
//
//	switch response.Status {
//	case adcs.StatusIssued:
//		// response.Certificate is the issued certificate in PEM encoding.
//	case adcs.StatusPending:
//		// Approval is required; poll with client.CheckPendingRequest.
//	}
//
// Requests that ask the certificate authority to issue a certificate are never
// retried. Reads — checking a pending request, downloading certificates and
// revocation lists — are retried on transient failures according to
// [Config.Retry]. Errors can be traced to a cause with [errors.Is], for example
// [ErrRequestDenied] or [ErrUnauthorized]; failed dispositions carry the
// server's own explanation in a [DispositionError].
//
// The enrollment protocol is HTML scraping and is therefore only as stable as
// the server pages it reads; see docs/PROTOCOL.md for the markers relied on.
package adcs
