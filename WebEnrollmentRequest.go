package adcs

import "context"

// WebEnrollmentRequest interface is implemented by the
// various kinds of requests that can be performed
type WebEnrollmentRequest interface {
	Submit(ctx context.Context) (WebEnrollmentResponse, error)
	GetServer() *WebEnrollmentServer
}
