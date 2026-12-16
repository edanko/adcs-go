module github.com/edanko/adcs-go

go 1.27.0

require (
	// This fork of Azure/go-ntlmssp tracks upstream master and adds the one
	// capability it lacks: the GSS channel binding (tls-server-end-point) that
	// IIS requires when the web enrollment site runs with "Extended Protection:
	// Required", the hardened setting. Without it the handshake completes and is
	// then rejected with 401, which is indistinguishable from a wrong password.
	// The fork also sends the service principal name in MsvAvTargetName.
	//
	// It is required directly rather than through a replace, because a replace is
	// honoured only by the main module: one here would fix this repository's own
	// builds and be invisible to every program importing this package.
	//
	// Staying on upstream master matters for more than freshness: the 2022 fork of
	// this library that this package used before predated the fix for
	// CVE-2026-32952 (a malformed NTLM challenge could panic any process
	// transporting authentication through it), and that fork has no advisory
	// entry, so vulnerability scanners could not see it either.
	github.com/edanko/go-ntlmssp v0.2.0
	// gokrb5 is the Kerberos implementation behind AuthKerberos: it runs the AS
	// and TGS exchanges and encodes the SPNEGO "Negotiate" token that the
	// transport presents. It is a direct dependency because the transport
	// calls its client and SPNEGO header helpers itself, and v8 is its current
	// major version; the one release it needs is a stable one rather than a
	// pseudo-version of a development branch.
	github.com/jcmturner/gokrb5/v8 v8.4.4
	// smallstep/pkcs7 builds and parses the CMS SignedData and EnvelopedData
	// layers of a SCEP pkiMessage. It is pinned to the version smallstep/scep
	// itself requires, so the two share one CMS implementation.
	github.com/smallstep/pkcs7 v0.2.3
	// smallstep/scep supplies the SCEP message, status and failInfo types and
	// the CA-certificate and certificate-selector helpers; it is a server-side
	// library, so the client message construction lives in this package on top
	// of smallstep/pkcs7. The two are direct requirements because both are
	// imported directly and their exported API is part of this package's
	// implementation.
	github.com/smallstep/scep v0.1.0
	golang.org/x/net v0.63.0
)

require (
	github.com/hashicorp/go-uuid v1.0.3 // indirect
	github.com/jcmturner/aescts/v2 v2.0.0 // indirect
	github.com/jcmturner/dnsutils/v2 v2.0.0 // indirect
	github.com/jcmturner/gofork v1.7.6 // indirect
	github.com/jcmturner/goidentity/v6 v6.0.1 // indirect
	github.com/jcmturner/rpc/v2 v2.0.3 // indirect
	golang.org/x/crypto v0.59.0 // indirect
)
