package adcs

import "fmt"

// Status is the outcome of a certificate request, as reported by the server
// that answers it: the HTML page of web enrollment, the disposition message of
// the enrollment web service, or the pkiStatus of a SCEP CertRep.
//
// The zero value, [StatusUnknown], means the answer carried none of the markers
// a status is derived from. A client that receives it must not assume success.
type Status int

// Request statuses reported by the enrollment server.
const (
	// StatusUnknown is the status of a page that matched no known marker. The
	// disclosure codes of the protocol that have no page of their own are also
	// reported as unknown rather than guessed.
	StatusUnknown Status = iota
	// StatusIssued means the certificate authority issued the certificate.
	StatusIssued
	// StatusPending means the request is queued for an approval decision and
	// has not been resolved yet.
	StatusPending
	// StatusDenied means the certificate authority refused the request. A
	// request whose certificate was issued and then revoked is reported the
	// same way, because the server renders both on the same page.
	StatusDenied
	// StatusOutOfBand means the certificate was issued through a channel other
	// than web enrollment, so this page cannot download it.
	StatusOutOfBand
	// StatusIncomplete means the request was not completed. The server renders
	// an incomplete request on the same page as a failed one, so a parsed page
	// reports [StatusError] instead; the value exists to describe a raw
	// disposition code.
	StatusIncomplete
	// StatusError means the server failed while processing the request.
	StatusError
	// StatusUnauthorized means the server rejected the client credentials, or
	// answered with an HTTP 401.
	StatusUnauthorized
)

// String returns the name of the status.
func (s Status) String() string {
	switch s {
	case StatusUnknown:
		return "unknown"
	case StatusIssued:
		return "issued"
	case StatusPending:
		return "pending"
	case StatusDenied:
		return "denied"
	case StatusOutOfBand:
		return "issued out of band"
	case StatusIncomplete:
		return "incomplete"
	case StatusError:
		return "error"
	case StatusUnauthorized:
		return "unauthorized"
	default:
		return fmt.Sprintf("Status(%d)", int(s))
	}
}

// Issued reports whether the request produced a certificate that can be
// downloaded. It is true for [StatusIssued] and [StatusOutOfBand].
func (s Status) Issued() bool {
	return s == StatusIssued || s == StatusOutOfBand
}
