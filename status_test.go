package adcs

import "testing"

func TestStatusString(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status Status
		want   string
	}{
		"unknown":        {status: StatusUnknown, want: "unknown"},
		"issued":         {status: StatusIssued, want: "issued"},
		"pending":        {status: StatusPending, want: "pending"},
		"denied":         {status: StatusDenied, want: "denied"},
		"out of band":    {status: StatusOutOfBand, want: "issued out of band"},
		"incomplete":     {status: StatusIncomplete, want: "incomplete"},
		"error":          {status: StatusError, want: "error"},
		"unauthorized":   {status: StatusUnauthorized, want: "unauthorized"},
		"unknown number": {status: Status(99), want: "Status(99)"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := test.status.String(); got != test.want {
				t.Errorf("Status(%d).String() = %q, want %q", int(test.status), got, test.want)
			}
		})
	}
}

func TestStatusIssued(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status Status
		want   bool
	}{
		"issued":             {status: StatusIssued, want: true},
		"issued out of band": {status: StatusOutOfBand, want: true},
		"pending":            {status: StatusPending, want: false},
		"denied":             {status: StatusDenied, want: false},
		"error":              {status: StatusError, want: false},
		"unknown":            {status: StatusUnknown, want: false},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := test.status.Issued(); got != test.want {
				t.Errorf("%s.Issued() = %t, want %t", test.status, got, test.want)
			}
		})
	}
}
