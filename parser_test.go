package adcs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseResponse(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		file            string
		wantStatus      Status
		wantRequestID   int
		wantDisposition string
		wantDetails     string
	}{
		"issued": {
			file:          "issued.html",
			wantStatus:    StatusIssued,
			wantRequestID: 4711,
		},
		"pending after submission": {
			file:          "pending-new.html",
			wantStatus:    StatusPending,
			wantRequestID: 4712,
		},
		"pending after a check": {
			file:          "pending-check.html",
			wantStatus:    StatusPending,
			wantRequestID: 4712,
		},
		"denied": {
			file:            "denied.html",
			wantStatus:      StatusDenied,
			wantRequestID:   4713,
			wantDisposition: "The request was denied by the certificate template policy.",
		},
		"revoked is reported as denied": {
			file:            "revoked.html",
			wantStatus:      StatusDenied,
			wantRequestID:   4714,
			wantDisposition: "The certificate was revoked after issuance.",
		},
		"issued out of band": {
			file:       "outofband.html",
			wantStatus: StatusOutOfBand,
		},
		"server error": {
			file:       "error.html",
			wantStatus: StatusError,
			wantDetails: strings.Join([]string{
				"Request Mode: newreq - fixture request",
				"Disposition: 1 - Error",
				"Disposition message: The fixture template is not published by this CA.",
				"Result: The fixture server rejected the request",
			}, "\n"),
		},
		"unauthorized by body text": {
			file:       "unauthorized.html",
			wantStatus: StatusUnauthorized,
		},
		"unknown page": {
			file:       "unknown.html",
			wantStatus: StatusUnknown,
		},
		"malformed markup still classifies": {
			file:          "malformed.html",
			wantStatus:    StatusPending,
			wantRequestID: 0,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			const url = "https://ca.example.com/certsrv/certfnsh.asp"

			response := parseResponse(readTestdata(t, test.file), url)

			if response.Status != test.wantStatus {
				t.Errorf("Status = %v, want %v", response.Status, test.wantStatus)
			}

			if response.RequestID != test.wantRequestID {
				t.Errorf("RequestID = %d, want %d", response.RequestID, test.wantRequestID)
			}

			if response.DispositionMessage != test.wantDisposition {
				t.Errorf(
					"DispositionMessage = %q, want %q",
					response.DispositionMessage, test.wantDisposition,
				)
			}

			if response.Details != test.wantDetails {
				t.Errorf("Details = %q, want %q", response.Details, test.wantDetails)
			}

			if response.URL != url {
				t.Errorf("URL = %q, want %q", response.URL, url)
			}

			if response.Status.Issued() && response.Certificate != nil {
				t.Error("parseResponse must not download a certificate")
			}
		})
	}
}

func TestParseResponseFallbacks(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body string
		want Status
	}{
		"empty document": {
			body: "",
			want: StatusUnknown,
		},
		"issued sentence": {
			body: `<p>The certificate you requested was issued to you.</p>`,
			want: StatusIssued,
		},
		"pending received sentence": {
			body: `<p>Your certificate request has been received.</p>`,
			want: StatusPending,
		},
		"pending still sentence": {
			body: `<p>Your certificate request is still pending.</p>`,
			want: StatusPending,
		},
		"denied sentence": {
			body: `<p>Your certificate request was denied.</p>`,
			want: StatusDenied,
		},
		"revoked sentence": {
			body: `<p>Your certificate was issued, and then revoked.</p>`,
			want: StatusDenied,
		},
		"unauthorized sentence": {
			body: `<p>Unauthorized: Access is denied due to invalid credentials.</p>`,
			want: StatusUnauthorized,
		},
		"sentence split across markup": {
			body: "<p>Your certificate request has been\nreceived.</p>",
			want: StatusPending,
		},
		"out of band title wins over issued": {
			body: `<P ID=locPageTitle> <B> Certificate Issued Out Of Band </B></P>`,
			want: StatusOutOfBand,
		},
		"title wins over body sentence": {
			body: `<P ID=locPageTitle> <B> Certificate Request Denied </B></P>` +
				`<p>Your certificate request has been received.</p>`,
			want: StatusDenied,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := parseResponse([]byte(test.body), "").Status; got != test.want {
				t.Errorf("Status = %v, want %v", got, test.want)
			}
		})
	}
}

func TestParseResponseRequestIDPrecedence(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		body string
		want int
	}{
		"download link": {
			body: `<a href="certnew.cer?ReqID=999&amp;Enc=b64">download</a>` +
				`<p>Your Request Id is 111.</p>`,
			want: 999,
		},
		"request id paragraph": {
			body: `<p id=locInfoReqID>Your Request Id is 222.</p>`,
			want: 222,
		},
		"reason paragraph": {
			body: `<p id=locInfoReqIDandReason>Your Request Id is 333. ` +
				`The disposition message is "no".</p>`,
			want: 333,
		},
		"zero identifier is ignored": {
			body: `<a href="certnew.cer?ReqID=0&amp;Enc=b64">download</a>`,
			want: 0,
		},
		"unrelated link": {
			body: `<a href="certnew.cer?ReqID=abc">download</a>`,
			want: 0,
		},
		"no identifier": {
			body: `<p>nothing to see</p>`,
			want: 0,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := parseResponse([]byte(test.body), "").RequestID; got != test.want {
				t.Errorf("RequestID = %d, want %d", got, test.want)
			}
		})
	}
}

func TestParseTemplateOptions(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		file string
		want []string
	}{
		"list": {
			file: "templates.html",
			want: []string{
				testTemplateEnterprise,
				testTemplateOffline,
				"E;MachineEnrollment;1;3;33;16;1;2;;;0;0;0;Machine Enrollment",
			},
		},
		"placeholder only": {
			file: "templates-empty.html",
			want: nil,
		},
		"different select": {
			file: "other-select.html",
			want: nil,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got := parseTemplateOptions(readTestdata(t, test.file))

			if len(got) != len(test.want) {
				t.Fatalf("parseTemplateOptions() = %v, want %v", got, test.want)
			}

			for index, value := range test.want {
				if got[index] != value {
					t.Errorf("value %d = %q, want %q", index, got[index], value)
				}
			}
		})
	}

	t.Run("malformed markup", func(t *testing.T) {
		t.Parallel()

		if got := parseTemplateOptions([]byte("<select id=lbCertTemplateID><option value=")); got != nil {
			t.Errorf("parseTemplateOptions() = %v, want nil", got)
		}
	})
}

func FuzzParseResponse(f *testing.F) {
	for _, file := range []string{
		"issued.html",
		"pending-new.html",
		"denied.html",
		"outofband.html",
		"error.html",
		"malformed.html",
	} {
		//nolint:gosec // G304: the path is this test's own fixture under testdata.
		body, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			f.Fatalf("read %s: %v", file, err)
		}

		f.Add(string(body))
	}

	f.Add("")
	f.Add("<P ID=locPageTitle> <B> Certificate Issued </B></P>")
	f.Add(`<a href="certnew.cer?ReqID=12&amp;Enc=b64">x</a>`)
	f.Add("<dl><dt>a:</dt><dd>b</dd></dl>")
	f.Add(strings.Repeat("<p>", 1000))

	f.Fuzz(func(t *testing.T, body string) {
		response := parseResponse([]byte(body), "https://ca.example.com/certsrv/certfnsh.asp")
		if response == nil {
			t.Fatal("parseResponse() = nil, want a response")
		}

		if response.Status < StatusUnknown || response.Status > StatusUnauthorized {
			t.Fatalf("Status = %v, want a defined status", response.Status)
		}

		if response.RequestID < 0 {
			t.Fatalf("RequestID = %d, want a non-negative id", response.RequestID)
		}
	})
}

// readTestdata returns the named fixture from testdata.
func readTestdata(t *testing.T, name string) []byte {
	t.Helper()

	//nolint:gosec // G304: name is a constant fixture filename in this package.
	body, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read testdata/%s: %v", name, err)
	}

	return body
}
