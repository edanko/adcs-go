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
	golang.org/x/net v0.63.0
)
