package adcs

import (
	"crypto/md5" // #nosec G501 -- RFC 7616 defines MD5 for HTTP Digest authentication.
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Digest fixtures. The user name and password are RFC 7616's public example
// credentials; the domain form is what an Active Directory deployment writes.
const (
	digestTestRealm    = "ca.example.com"
	digestTestNonce    = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
	digestTestOpaque   = "FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS"
	digestTestUser     = "svc-adcs"
	digestTestDomain   = `EXAMPLE\svc-adcs`
	digestTestPassword = "changeme"
)

// digestTestAccount is the credential set a test server checks.
type digestTestAccount struct {
	username string
	password string
	realm    string
}

// newDigestTestAccount returns the account of one test.
func newDigestTestAccount(username string) digestTestAccount {
	return digestTestAccount{
		username: username,
		password: digestTestPassword,
		realm:    digestTestRealm,
	}
}

// config returns the configuration that selects the digest transport.
func (a digestTestAccount) config() Config {
	return Config{
		BaseURL:  "https://" + a.realm + "/certsrv/",
		Username: a.username,
		Password: a.password,
		Auth:     AuthDigest,
	}
}

// digestSeenRequest is one request a test server answered.
type digestSeenRequest struct {
	method        string
	uri           string
	authorization string
	body          []byte
}

// digestRequestLog records what a test server saw.
type digestRequestLog struct {
	mu      sync.Mutex
	entries []digestSeenRequest
}

// add records one request.
func (l *digestRequestLog) add(request digestSeenRequest) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.entries = append(l.entries, request)
}

// snapshot returns a copy of the recorded requests.
func (l *digestRequestLog) snapshot() []digestSeenRequest {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.entries)
}

// digestFailure carries a server-side authentication failure back to the test.
type digestFailure struct {
	mu  sync.Mutex
	err error
}

// set records the failure the handler found.
func (f *digestFailure) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.err = err
}

// get returns the recorded failure, if any.
func (f *digestFailure) get() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.err
}

// readDigestRequest reads one request into the form the log keeps.
func readDigestRequest(request *http.Request) digestSeenRequest {
	body, _ := io.ReadAll(request.Body)

	return digestSeenRequest{
		method:        request.Method,
		uri:           request.URL.RequestURI(),
		authorization: request.Header.Get("Authorization"),
		body:          body,
	}
}

// writeDigestChallenge answers with the Digest challenge of one exchange. An
// empty qop or algorithm leaves the parameter out, which is how the RFC 2069
// form is produced.
func writeDigestChallenge(
	w http.ResponseWriter,
	account digestTestAccount,
	nonce, qop, algorithm string,
	stale bool,
) {
	parameters := make([]string, 0, 6)
	parameters = append(
		parameters,
		"realm="+quoteDigestValue(account.realm),
		"nonce="+quoteDigestValue(nonce),
	)

	if qop != "" {
		parameters = append(parameters, "qop="+quoteDigestValue(qop))
	}

	if algorithm != "" {
		parameters = append(parameters, "algorithm="+algorithm)
	}

	if stale {
		parameters = append(parameters, "stale=true")
	}

	w.Header().Set("WWW-Authenticate", digestScheme+" "+strings.Join(parameters, ", "))
	w.WriteHeader(http.StatusUnauthorized)
}

// digestServerResponse recomputes the response value of an answer the way an
// authenticating server does, independently of the code under test.
func digestServerResponse(
	params map[string]string,
	account digestTestAccount,
	method, uri string,
) (string, error) {
	algorithmName := strings.ToUpper(params["algorithm"])
	session := false

	if base, found := strings.CutSuffix(algorithmName, "-SESS"); found {
		algorithmName, session = base, true
	}

	var newHash func() hash.Hash

	switch algorithmName {
	case "", "MD5":
		newHash = md5.New // #nosec G401 -- RFC 7616 defines MD5 for digest authentication.
	case "SHA-256":
		newHash = sha256.New
	default:
		return "", fmt.Errorf("the test server does not implement algorithm %q", params["algorithm"])
	}

	hashDigest := func(values ...string) string {
		digest := newHash()
		_, _ = io.WriteString(digest, strings.Join(values, ":"))

		return hex.EncodeToString(digest.Sum(nil))
	}

	// The hash covers the user name as the header spelled it, so a client that
	// strips the domain does not authenticate the account it claims. A real
	// server removes the quoted-pair escaping before hashing, which is what
	// lets a DOMAIN\user name survive the wire.
	ha1 := hashDigest(
		unescapeDigestValue(params["username"]),
		unescapeDigestValue(account.realm),
		account.password,
	)
	if session {
		ha1 = hashDigest(ha1, params["nonce"], params["cnonce"])
	}

	ha2 := hashDigest(method, uri)

	if params["qop"] == "" {
		return hashDigest(ha1, params["nonce"], ha2), nil
	}

	return hashDigest(ha1, params["nonce"], params["nc"], params["cnonce"], params["qop"], ha2), nil
}

// verifyDigestAnswer parses an Authorization header and checks it the way a
// server does, returning the parameters when it is a valid answer. An empty
// nonce skips the check that the answer names the nonce the server issued.
func verifyDigestAnswer(
	header, method, uri string,
	account digestTestAccount,
	nonce string,
) (map[string]string, error) {
	// The scheme and its first parameter are separated by a space: a comma
	// there ("Digest, username=...") is what IIS rejects as malformed, so the
	// test server checks the exact spelling rather than tolerating both.
	if !strings.HasPrefix(header, digestScheme+" ") {
		return nil, fmt.Errorf("the answer does not begin with %q: %q", digestScheme+" ", header)
	}

	challenges := parseDigestChallenges(header)

	var params map[string]string

	for _, challenge := range challenges {
		if strings.EqualFold(challenge.scheme, digestScheme) {
			params = challenge.params

			break
		}
	}

	if params == nil {
		return nil, fmt.Errorf("the answer carries no Digest challenge: %q", header)
	}

	for _, field := range []struct {
		name string
		want string
	}{
		{name: "username", want: account.username},
		{name: "realm", want: account.realm},
		{name: "uri", want: uri},
		{name: "nonce", want: nonce},
	} {
		if field.want != "" && unescapeDigestValue(params[field.name]) != field.want {
			return nil, fmt.Errorf(
				"the answer sets %s=%q, want %q",
				field.name, params[field.name], field.want,
			)
		}
	}

	expected, err := digestServerResponse(params, account, method, uri)
	if err != nil {
		return nil, err
	}

	if params["response"] != expected {
		return nil, fmt.Errorf(
			"the answer sets response=%q, want %q",
			params["response"], expected,
		)
	}

	return params, nil
}

// unescapeDigestValue removes the quoted-pair escaping a client applies inside a
// quoted-string, which is what an RFC-conforming server does before it uses a
// parameter.
func unescapeDigestValue(value string) string {
	var unescaped strings.Builder

	for index := 0; index < len(value); index++ {
		if value[index] == '\\' && index+1 < len(value) {
			index++
		}

		unescaped.WriteByte(value[index])
	}

	return unescaped.String()
}

// newDigestTestTransport returns the transport under test over base.
func newDigestTestTransport(
	t *testing.T,
	base http.RoundTripper,
	account digestTestAccount,
) *digestTransport {
	t.Helper()

	transport := newDigestTransport(base, account.config())
	digest, ok := transport.(*digestTransport)
	if !ok {
		t.Fatalf("newDigestTransport() = %T, want *digestTransport", transport)
	}

	return digest
}

// TestDigestChallengeParsing covers the WWW-Authenticate forms IIS and RFC 7616
// servers emit.
func TestDigestChallengeParsing(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		value         string
		wantRealm     string
		wantNonce     string
		wantOpaque    string
		wantQOP       []string
		wantAlgorithm string
		wantNamed     bool
		wantStale     bool
		wantNil       bool
		wantErr       string
	}{
		"minimum": {
			value:         `Digest realm="ca.example.com", nonce="n1"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantAlgorithm: "MD5",
		},
		"quoted qop": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5",
		},
		"quoted qop list": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth,auth-int"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth", "auth-int"},
			wantAlgorithm: "MD5",
		},
		"quoted qop list with spaces": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth, auth-int"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth", "auth-int"},
			wantAlgorithm: "MD5",
		},
		"unquoted qop": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop=auth`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5",
		},
		"unquoted qop list": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop=auth,auth-int`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth", "auth-int"},
			wantAlgorithm: "MD5",
		},
		"opaque and algorithm": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth", opaque="op1", algorithm=SHA-256`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantOpaque:    "op1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "SHA-256",
			wantNamed:     true,
		},
		"md5-sess": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth", algorithm=md5-sess`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5-sess",
			wantNamed:     true,
		},
		"sha-256-sess": {
			value:         `Digest realm="ca.example.com", nonce="n1", algorithm=SHA-256-sess`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantAlgorithm: "SHA-256-sess",
			wantNamed:     true,
		},
		"stale": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth", stale=true`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5",
			wantStale:     true,
		},
		"escaped quoted value is verbatim": {
			value:         `Digest realm="ca\"\\example", nonce="n1"`,
			wantRealm:     `ca\"\\example`,
			wantNonce:     "n1",
			wantAlgorithm: "MD5",
		},
		"strongest digest wins": {
			value:         `Digest realm="ca.example.com", nonce="n1", qop="auth", algorithm=MD5, Digest realm="ca.example.com", nonce="n2", qop="auth", algorithm=SHA-256`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n2",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "SHA-256",
			wantNamed:     true,
		},
		"IIS advanced digest, no space after commas, realm last": {
			value:         `Digest qop="auth",algorithm=MD5-sess,nonce="+Upgraded+v1abc",charset=utf-8,realm="Digest"`,
			wantRealm:     "Digest",
			wantNonce:     "+Upgraded+v1abc",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5-sess",
			wantNamed:     true,
		},
		"RFC 2617 spaced form": {
			value:         `Digest realm="testrealm@host.com", qop="auth,auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41", algorithm=MD5`,
			wantRealm:     "testrealm@host.com",
			wantNonce:     "dcd98b7102dd2f0e8b11d0f600bfb0c093",
			wantOpaque:    "5ccc069c403ebaf9f0171e9517f40e41",
			wantQOP:       []string{"auth", "auth-int"},
			wantAlgorithm: "MD5",
			wantNamed:     true,
		},
		"RFC 2069 form": {
			value:         `Digest realm="r", nonce="n", algorithm=MD5`,
			wantRealm:     "r",
			wantNonce:     "n",
			wantAlgorithm: "MD5",
			wantNamed:     true,
		},
		"bare scheme carries no realm": {
			value:   `Digest`,
			wantErr: "no realm",
		},
		"combined schemes": {
			value:         `Negotiate, NTLM, Digest realm="ca.example.com", nonce="n1", qop="auth"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantQOP:       []string{"auth"},
			wantAlgorithm: "MD5",
		},
		"separate header lines": {
			value:         `Negotiate, Digest realm="ca.example.com", nonce="n1"`,
			wantRealm:     digestTestRealm,
			wantNonce:     "n1",
			wantAlgorithm: "MD5",
		},
		"unterminated quoted value": {
			value:         `Digest nonce="n1", realm="unterminated`,
			wantRealm:     "unterminated",
			wantNonce:     "n1",
			wantAlgorithm: "MD5",
		},
		"no digest challenge": {
			value:   `Negotiate, NTLM`,
			wantNil: true,
		},
		"empty": {
			value:   "",
			wantNil: true,
		},
		"no realm": {
			value:   `Digest nonce="n1", qop="auth"`,
			wantErr: "no realm",
		},
		"no nonce": {
			value:   `Digest realm="ca.example.com", qop="auth"`,
			wantErr: "no nonce",
		},
		"unknown algorithm": {
			value:   `Digest realm="ca.example.com", nonce="n1", algorithm=SHA-512-256`,
			wantErr: "unsupported algorithm",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			challenge, err := parseDigestChallenge(test.value)

			if test.wantErr != "" {
				if err == nil {
					t.Fatalf("parseDigestChallenge(%q) = %+v, want error", test.value, challenge)
				}

				if !errors.Is(err, ErrUnexpectedResponse) {
					t.Errorf("parseDigestChallenge(%q) error = %v, want an ErrUnexpectedResponse", test.value, err)
				}

				if !strings.Contains(err.Error(), test.wantErr) {
					t.Errorf("parseDigestChallenge(%q) error = %v, want it to mention %q", test.value, err, test.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("parseDigestChallenge(%q) error = %v, want success", test.value, err)
			}

			if test.wantNil {
				if challenge != nil {
					t.Fatalf("parseDigestChallenge(%q) = %+v, want no Digest challenge", test.value, challenge)
				}

				return
			}

			if challenge == nil {
				t.Fatalf("parseDigestChallenge(%q) = nil, want a challenge", test.value)
			}

			if challenge.realm != test.wantRealm {
				t.Errorf("realm = %q, want %q", challenge.realm, test.wantRealm)
			}

			if challenge.nonce != test.wantNonce {
				t.Errorf("nonce = %q, want %q", challenge.nonce, test.wantNonce)
			}

			if challenge.opaque != test.wantOpaque {
				t.Errorf("opaque = %q, want %q", challenge.opaque, test.wantOpaque)
			}

			if !slices.Equal(challenge.qop, test.wantQOP) {
				t.Errorf("qop = %v, want %v", challenge.qop, test.wantQOP)
			}

			if challenge.algorithm.name != test.wantAlgorithm {
				t.Errorf("algorithm = %q, want %q", challenge.algorithm.name, test.wantAlgorithm)
			}

			if challenge.algorithmNamed != test.wantNamed {
				t.Errorf("algorithmNamed = %t, want %t", challenge.algorithmNamed, test.wantNamed)
			}

			if challenge.stale != test.wantStale {
				t.Errorf("stale = %t, want %t", challenge.stale, test.wantStale)
			}
		})
	}
}

// TestDigestChooseQOP pins the quality of protection the client answers with.
func TestDigestChooseQOP(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		qop     []string
		want    string
		wantErr bool
	}{
		"none":                  {qop: nil, want: ""},
		"empty":                 {qop: []string{}, want: ""},
		"auth":                  {qop: []string{"auth"}, want: "auth"},
		"auth first":            {qop: []string{"auth", "auth-int"}, want: "auth"},
		"auth second":           {qop: []string{"auth-int", "auth"}, want: "auth"},
		"case insensitive":      {qop: []string{"AUTH"}, want: "auth"},
		"auth-int only":         {qop: []string{"auth-int"}, wantErr: true},
		"auth-int and unknown":  {qop: []string{"auth-int", "garbage"}, wantErr: true},
		"empty list yields nil": {qop: nil, want: ""},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			challenge := &digestChallenge{qop: test.qop}

			got, err := challenge.chooseQOP()

			if test.wantErr {
				if err == nil {
					t.Fatalf("chooseQOP(%v) = %q, want error", test.qop, got)
				}

				if !errors.Is(err, ErrUnexpectedResponse) {
					t.Errorf("chooseQOP(%v) error = %v, want an ErrUnexpectedResponse", test.qop, err)
				}

				return
			}

			if err != nil {
				t.Fatalf("chooseQOP(%v) error = %v, want success", test.qop, err)
			}

			if got != test.want {
				t.Errorf("chooseQOP(%v) = %q, want %q", test.qop, got, test.want)
			}
		})
	}
}

// TestDigestResponse checks the response hash against the published RFC 7616
// and RFC 2617 vectors, and against the same formulas for the variants those
// documents do not tabulate.
func TestDigestResponse(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		algorithm string
		username  string
		password  string
		realm     string
		nonce     string
		cnonce    string
		nc        string
		qop       string
		uri       string
		method    string
		want      string
	}{
		// RFC 7616 section 3.9.1: the MD5 answer to its SHA-256-and-MD5
		// challenge.
		"RFC 7616 MD5": {
			algorithm: "MD5",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "00000001",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "8ca523f5e9506fed4657c9700eebdbec",
		},
		// The SHA-256 answer to the same challenge.
		"RFC 7616 SHA-256": {
			algorithm: "SHA-256",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "00000001",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1",
		},
		// RFC 2617 section 3.5: the worked example every RFC 2617 client is
		// measured against.
		"RFC 2617 MD5": {
			algorithm: "MD5",
			username:  "Mufasa",
			password:  "Circle Of Life",
			realm:     "testrealm@host.com",
			nonce:     "dcd98b7102dd2f0e8b11d0f600bfb0c093",
			cnonce:    "0a4f113b",
			nc:        "00000001",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "6629fae49393a05397450978507c4ef1",
		},
		// The same vector with the nonce count advanced, which is what a reused
		// nonce produces.
		"RFC 7616 MD5 second answer": {
			algorithm: "MD5",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "00000002",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "4b5d595ecf2db9df612ea5b45cd97101",
		},
		// RFC 2069 form, which IIS still emits when qop is absent.
		"RFC 2069 MD5": {
			algorithm: "MD5",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "",
			qop:       "",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "7b2cc3b30e75b4777ea31027084363fd",
		},
		"RFC 2069 SHA-256": {
			algorithm: "SHA-256",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "",
			qop:       "",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "a1306b0595a6c7fe96c448631fb5cfbd5107bd1fe1da729d978dd7446b812363",
		},
		// The -sess variants are computed from the same inputs with the session
		// A1 of RFC 7616 section 3.4.2.
		"MD5-sess": {
			algorithm: "MD5-sess",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "00000001",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "e783283f46242139c486a698fec7211d",
		},
		"SHA-256-sess": {
			algorithm: "SHA-256-sess",
			username:  "Mufasa",
			password:  "Circle of Life",
			realm:     "http-auth@example.org",
			nonce:     digestTestNonce,
			cnonce:    "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
			nc:        "00000001",
			qop:       "auth",
			uri:       "/dir/index.html",
			method:    http.MethodGet,
			want:      "2fd51b3a77ad75bad6afad6003e818d767133c46d9e2749e7f5232ae1ea3efd7",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			algorithm, err := parseDigestAlgorithm(test.algorithm)
			if err != nil {
				t.Fatalf("parseDigestAlgorithm(%q) error = %v, want success", test.algorithm, err)
			}

			got := digestResponse(digestResponseInput{
				algorithm: algorithm,
				username:  test.username,
				password:  test.password,
				realm:     test.realm,
				nonce:     test.nonce,
				cnonce:    test.cnonce,
				nc:        test.nc,
				qop:       test.qop,
				uri:       test.uri,
				method:    test.method,
			})

			if got != test.want {
				t.Errorf("digestResponse() = %q, want %q", got, test.want)
			}
		})
	}
}

// TestDigestAlgorithmParsing pins the algorithms the client answers and the
// canonical spelling it echoes.
func TestDigestAlgorithmParsing(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		value       string
		wantName    string
		wantSession bool
		wantErr     bool
	}{
		"absent is MD5": {value: "", wantName: "MD5"},
		"MD5":           {value: "MD5", wantName: "MD5"},
		"lowercase":     {value: "md5", wantName: "MD5"},
		"MD5-sess":      {value: "MD5-sess", wantName: "MD5-sess", wantSession: true},
		"SHA-256":       {value: "SHA-256", wantName: "SHA-256"},
		"SHA-256-sess":  {value: "sha-256-sess", wantName: "SHA-256-sess", wantSession: true},
		"padded":        {value: "  MD5  ", wantName: "MD5"},
		"SHA-512-256":   {value: "SHA-512-256", wantErr: true},
		"SHA-1":         {value: "SHA-1", wantErr: true},
		"garbage":       {value: "nonsense", wantErr: true},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := parseDigestAlgorithm(test.value)

			if test.wantErr {
				if err == nil {
					t.Fatalf("parseDigestAlgorithm(%q) = %+v, want error", test.value, got)
				}

				if !errors.Is(err, ErrUnexpectedResponse) {
					t.Errorf("parseDigestAlgorithm(%q) error = %v, want an ErrUnexpectedResponse", test.value, err)
				}

				return
			}

			if err != nil {
				t.Fatalf("parseDigestAlgorithm(%q) error = %v, want success", test.value, err)
			}

			if got.name != test.wantName {
				t.Errorf("name = %q, want %q", got.name, test.wantName)
			}

			if got.session != test.wantSession {
				t.Errorf("session = %t, want %t", got.session, test.wantSession)
			}

			if got.newHash == nil {
				t.Error("newHash = nil, want a hash constructor")
			}
		})
	}
}

// TestDigestFormatNonceCount pins the eight-digit nonce count.
func TestDigestFormatNonceCount(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		count uint32
		want  string
	}{
		"first":     {count: 1, want: "00000001"},
		"tenth":     {count: 10, want: "0000000a"},
		"padded":    {count: 255, want: "000000ff"},
		"full":      {count: 0xdeadbeef, want: "deadbeef"},
		"maximum":   {count: 0xffffffff, want: "ffffffff"},
		"zero":      {count: 0, want: "00000000"},
		"large-ish": {count: 0x10000000, want: "10000000"},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := formatDigestNC(test.count); got != test.want {
				t.Errorf("formatDigestNC(%d) = %q, want %q", test.count, got, test.want)
			}
		})
	}
}

// TestDigestQuoteValue pins the header quoting, including the backslash of a
// domain-qualified user name.
func TestDigestQuoteValue(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		value string
		want  string
	}{
		"plain":     {value: "Mufasa", want: `"Mufasa"`},
		"empty":     {value: "", want: `""`},
		"domain":    {value: digestTestDomain, want: `"EXAMPLE\\svc-adcs"`},
		"quote":     {value: `a"b`, want: `"a\"b"`},
		"backslash": {value: `a\b`, want: `"a\\b"`},
		"opaque":    {value: digestTestOpaque, want: `"` + digestTestOpaque + `"`},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := quoteDigestValue(test.value); got != test.want {
				t.Errorf("quoteDigestValue(%q) = %s, want %s", test.value, got, test.want)
			}
		})
	}
}

// TestDigestNonceCount pins the counter shared by concurrent answers: it
// advances per nonce, is bounded, and never repeats a value under contention.
func TestDigestNonceCount(t *testing.T) {
	t.Parallel()

	transport := newDigestTestTransport(t, http.DefaultTransport, newDigestTestAccount(digestTestUser))

	for want := uint32(1); want <= 3; want++ {
		if got := transport.nonceCount("nonce-a"); got != want {
			t.Fatalf("nonceCount(%q) = %d, want %d", "nonce-a", got, want)
		}
	}

	if got := transport.nonceCount("nonce-b"); got != 1 {
		t.Errorf("nonceCount(%q) = %d, want 1: every nonce has its own counter", "nonce-b", got)
	}

	if got := transport.nonceCount("nonce-a"); got != 4 {
		t.Errorf("nonceCount(%q) = %d, want 4", "nonce-a", got)
	}

	for index := range digestMaxNonces + 4 {
		transport.nonceCount(fmt.Sprintf("rotating-%d", index))

		transport.mu.Lock()
		size := len(transport.nonces)
		transport.mu.Unlock()

		if size > digestMaxNonces {
			t.Fatalf("the nonce map holds %d entries, want at most %d", size, digestMaxNonces)
		}
	}

	const (
		goroutines = 8
		perRoutine = 25
	)

	var wg sync.WaitGroup

	seen := make(map[uint32]bool)
	var mu sync.Mutex

	for range goroutines {
		wg.Go(func() {
			for range perRoutine {
				count := transport.nonceCount("concurrent")

				mu.Lock()
				if seen[count] {
					t.Errorf("nonce count %d was handed out twice", count)
				}

				seen[count] = true
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	if want := goroutines * perRoutine; len(seen) != want {
		t.Errorf("the transport handed out %d distinct nonce counts, want %d", len(seen), want)
	}
}

// TestDigestTransportAuthenticates covers the whole exchange against a server
// that checks the answer and looks at the body it received.
func TestDigestTransportAuthenticates(t *testing.T) {
	t.Parallel()

	payload := soapEnvelope(
		actionRequestToken,
		"https://ca.example.com/ca/service.svc/CES",
		`<x:RequestSecurityToken/>`,
		"",
	)

	tests := map[string]struct {
		username  string
		qop       string
		algorithm string
		wantEcho  string
	}{
		"plain user": {
			username:  digestTestUser,
			qop:       "auth",
			algorithm: "MD5",
			wantEcho:  "MD5",
		},
		"domain user": {
			username:  digestTestDomain,
			qop:       "auth,auth-int",
			algorithm: "SHA-256",
			wantEcho:  "SHA-256",
		},
		"no algorithm named": {
			username:  digestTestUser,
			qop:       "auth",
			algorithm: "",
			wantEcho:  "",
		},
		"legacy no qop": {
			username:  digestTestUser,
			qop:       "",
			algorithm: "MD5",
			wantEcho:  "MD5",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			account := newDigestTestAccount(test.username)

			var (
				log     digestRequestLog
				failure digestFailure
			)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				log.add(readDigestRequest(request))

				if request.Header.Get("Authorization") == "" {
					writeDigestChallenge(w, account, digestTestNonce, test.qop, test.algorithm, false)

					return
				}

				if _, err := verifyDigestAnswer(
					request.Header.Get("Authorization"),
					request.Method,
					request.URL.RequestURI(),
					account,
					digestTestNonce,
				); err != nil {
					failure.set(err)
					w.WriteHeader(http.StatusForbidden)

					return
				}

				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("authenticated"))
			}))
			t.Cleanup(server.Close)

			client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

			request, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodPost,
				server.URL+"/certsrv/certfnsh.asp?Mode=newreq",
				strings.NewReader(payload),
			)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
			}

			request.Header.Set("Content-Type", soapContentType)

			response, err := client.Do(request)
			if err != nil {
				t.Fatalf("Do() error = %v, want success (server failure: %v)", err, failure.get())
			}

			defer func() { _ = response.Body.Close() }()

			authenticated, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatalf("ReadAll() error = %v, want success", err)
			}

			if response.StatusCode != http.StatusOK {
				t.Fatalf(
					"Do() status = %s, want 200 (server failure: %v)",
					response.Status, failure.get(),
				)
			}

			if string(authenticated) != "authenticated" {
				t.Errorf("the protected body = %q, want %q", authenticated, "authenticated")
			}

			entries := log.snapshot()

			if len(entries) != 2 {
				t.Fatalf("the server saw %d requests, want 2: the probe and one answer", len(entries))
			}

			if entries[0].authorization != "" {
				t.Errorf("the probe carried Authorization %q, want none", entries[0].authorization)
			}

			for index, entry := range entries {
				if string(entry.body) != payload {
					t.Errorf("request %d body = %q, want the submitted envelope", index+1, entry.body)
				}
			}

			if strings.HasPrefix(entries[1].authorization, "Basic") {
				t.Errorf("the answer used Basic authentication: %q", entries[1].authorization)
			}

			if !strings.Contains(entries[1].authorization, "username="+quoteDigestValue(test.username)) {
				t.Errorf(
					"the answer does not carry username=%s: %q",
					quoteDigestValue(test.username), entries[1].authorization,
				)
			}

			params, err := verifyDigestAnswer(
				entries[1].authorization,
				entries[1].method,
				entries[1].uri,
				account,
				digestTestNonce,
			)
			if err != nil {
				t.Fatalf("the answer does not verify: %v", err)
			}

			if got, want := params["uri"], entries[1].uri; got != want {
				t.Errorf("the answer hashes uri=%q, want the request target %q", got, want)
			}

			if algorithm := params["algorithm"]; algorithm != test.wantEcho {
				t.Errorf("the answer sets algorithm=%q, want %q", algorithm, test.wantEcho)
			}

			if test.qop == "" {
				if params["qop"] != "" || params["nc"] != "" || params["cnonce"] != "" {
					t.Errorf(
						"the RFC 2069 answer carries qop=%q nc=%q cnonce=%q, want none",
						params["qop"], params["nc"], params["cnonce"],
					)
				}

				if params["opaque"] != "" {
					t.Errorf("the answer sets opaque=%q, want none", params["opaque"])
				}

				return
			}

			if params["qop"] != digestQOPAuth {
				t.Errorf("the answer sets qop=%q, want %q", params["qop"], digestQOPAuth)
			}

			if params["nc"] != "00000001" {
				t.Errorf("the answer sets nc=%q, want the first nonce count", params["nc"])
			}

			if params["cnonce"] == "" {
				t.Error("the answer sets no cnonce")
			}

			for _, secret := range []string{digestTestPassword} {
				if strings.Contains(entries[1].authorization, secret) {
					t.Errorf("the answer leaks the password: %q", entries[1].authorization)
				}
			}
		})
	}
}

// TestDigestTransportNonReplayableBody pins the body capture for a request whose
// body cannot be reopened: the bytes have to survive the probe in memory.
func TestDigestTransportNonReplayableBody(t *testing.T) {
	t.Parallel()

	account := newDigestTestAccount(digestTestUser)
	payload := "<s:Envelope>a body the server has to see twice</s:Envelope>"

	var log digestRequestLog

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		log.add(readDigestRequest(request))

		if request.Header.Get("Authorization") == "" {
			writeDigestChallenge(w, account, digestTestNonce, "auth", "MD5", false)

			return
		}

		if _, err := verifyDigestAnswer(
			request.Header.Get("Authorization"),
			request.Method,
			request.URL.RequestURI(),
			account,
			digestTestNonce,
		); err != nil {
			w.WriteHeader(http.StatusForbidden)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

	// io.NopCloser gives the request a body it cannot reopen, so the transport
	// has to read it before the first attempt consumes it.
	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodPost,
		server.URL+"/certsrv/certfnsh.asp",
		io.NopCloser(strings.NewReader(payload)),
	)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	if request.GetBody != nil {
		t.Fatal("the request has a GetBody, want a body that cannot be replayed")
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v, want success", err)
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("Do() status = %s, want 200", response.Status)
	}

	entries := log.snapshot()

	if len(entries) != 2 {
		t.Fatalf("the server saw %d requests, want 2", len(entries))
	}

	if string(entries[0].body) != payload {
		t.Errorf("the probe body = %q, want %q", entries[0].body, payload)
	}

	if string(entries[1].body) != payload {
		t.Errorf("the authenticated body = %q, want %q", entries[1].body, payload)
	}
}

// TestDigestTransportStaleNonce pins the stale=true retry: one fresh answer to
// the new nonce is enough and a second 401 does not loop.
func TestDigestTransportStaleNonce(t *testing.T) {
	t.Parallel()

	const (
		firstNonce  = "stale-first"
		secondNonce = "stale-second"
	)

	account := newDigestTestAccount(digestTestUser)

	var (
		log     digestRequestLog
		failure digestFailure
	)

	current := firstNonce

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		log.add(readDigestRequest(request))

		if request.Header.Get("Authorization") == "" {
			writeDigestChallenge(w, account, current, "auth", "MD5", false)

			return
		}

		if _, err := verifyDigestAnswer(
			request.Header.Get("Authorization"),
			request.Method,
			request.URL.RequestURI(),
			account,
			current,
		); err != nil {
			failure.set(err)
			w.WriteHeader(http.StatusForbidden)

			return
		}

		if current == firstNonce {
			// The nonce expired; the credentials are fine, which is exactly
			// what stale=true tells the client.
			current = secondNonce
			writeDigestChallenge(w, account, current, "auth", "MD5", true)

			return
		}

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		server.URL+"/certsrv/certrqxt.asp",
		nil,
	)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v, want success (server failure: %v)", err, failure.get())
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("Do() status = %s, want 200 (server failure: %v)", response.Status, failure.get())
	}

	entries := log.snapshot()

	if len(entries) != 3 {
		t.Fatalf("the server saw %d requests, want 3: probe, answer, stale answer", len(entries))
	}

	for index, wantNonce := range []string{"", firstNonce, secondNonce} {
		if wantNonce == "" {
			if entries[index].authorization != "" {
				t.Errorf("request %d carried Authorization, want the probe", index+1)
			}

			continue
		}

		challenge, err := parseDigestChallenge(entries[index].authorization)
		if err != nil || challenge == nil {
			t.Fatalf("request %d answer %q does not parse: %v", index+1, entries[index].authorization, err)
		}

		if challenge.nonce != wantNonce {
			t.Errorf("request %d answers nonce %q, want %q", index+1, challenge.nonce, wantNonce)
		}

		if challenge.stale {
			t.Errorf("request %d carried stale=true, which only the server sends", index+1)
		}
	}
}

// TestDigestTransportRejectsEndlessChallenge pins the bound: a server that
// never accepts the answer makes the transport give up with an error rather
// than loop.
func TestDigestTransportRejectsEndlessChallenge(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		stale       bool
		wantRequest int
	}{
		"not stale": {stale: false, wantRequest: 2},
		"stale":     {stale: true, wantRequest: 3},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			account := newDigestTestAccount(digestTestUser)

			var (
				mu       sync.Mutex
				requests int
			)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				requests++
				nonce := fmt.Sprintf("nonce-%d", requests)
				mu.Unlock()

				writeDigestChallenge(w, account, nonce, "auth", "MD5", test.stale)
			}))
			t.Cleanup(server.Close)

			client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

			request, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				server.URL+"/certsrv/certrqxt.asp",
				nil,
			)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
			}

			response, err := client.Do(request)
			if response != nil {
				_ = response.Body.Close()
			}

			if err == nil {
				t.Fatal("Do() error = nil, want the bounded give-up error")
			}

			if !errors.Is(err, ErrUnauthorized) {
				t.Errorf("Do() error = %v, want an ErrUnauthorized", err)
			}

			if strings.Contains(err.Error(), digestTestPassword) {
				t.Errorf("Do() error leaks the password: %v", err)
			}

			mu.Lock()
			got := requests
			mu.Unlock()

			if got != test.wantRequest {
				t.Errorf("the server saw %d requests, want %d", got, test.wantRequest)
			}
		})
	}
}

// TestDigestTransportRejectsUnusableChallenge pins the errors a challenge that
// this client cannot answer produces, before any authenticated answer is sent.
func TestDigestTransportRejectsUnusableChallenge(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		challenge string
		wantErr   string
	}{
		"unknown algorithm": {
			challenge: `Digest realm="ca.example.com", qop="auth", nonce="n1", algorithm=SHA-512-256`,
			wantErr:   "unsupported algorithm",
		},
		"auth-int only": {
			challenge: `Digest realm="ca.example.com", qop="auth-int", nonce="n1"`,
			wantErr:   "no supported qop",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			account := newDigestTestAccount(digestTestUser)

			var (
				mu       sync.Mutex
				requests int
			)

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				requests++
				mu.Unlock()

				w.Header().Set("WWW-Authenticate", test.challenge)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			t.Cleanup(server.Close)

			client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

			request, err := http.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				server.URL+"/certsrv/certrqxt.asp",
				nil,
			)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
			}

			response, err := client.Do(request)
			if response != nil {
				_ = response.Body.Close()
			}

			if err == nil {
				t.Fatalf("Do() error = nil, want one mentioning %q", test.wantErr)
			}

			if !errors.Is(err, ErrUnexpectedResponse) {
				t.Errorf("Do() error = %v, want an ErrUnexpectedResponse", err)
			}

			if !strings.Contains(err.Error(), test.wantErr) {
				t.Errorf("Do() error = %v, want it to mention %q", err, test.wantErr)
			}

			mu.Lock()
			got := requests
			mu.Unlock()

			if got != 1 {
				t.Errorf("the server saw %d requests, want 1: the probe only", got)
			}
		})
	}
}

// TestDigestTransportPassesThroughNonDigestResponse pins that a 401 without a
// Digest challenge belongs to the caller: the transport neither retries nor
// invents an error for it.
func TestDigestTransportPassesThroughNonDigestResponse(t *testing.T) {
	t.Parallel()

	account := newDigestTestAccount(digestTestUser)

	var log digestRequestLog

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		log.add(readDigestRequest(request))

		w.Header().Set("WWW-Authenticate", `Basic realm="ca.example.com"`)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("denied"))
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		server.URL+"/certsrv/certrqxt.asp",
		nil,
	)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v, want the unanswered 401", err)
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("Do() status = %s, want 401", response.Status)
	}

	if entries := log.snapshot(); len(entries) != 1 {
		t.Errorf("the server saw %d requests, want 1", len(entries))
	}
}

// errorReadCloser is a body whose Read or Close fails, which a request cannot
// produce any other way.
type errorReadCloser struct {
	readErr  error
	closeErr error
}

// Read fails with the configured error, or reports the end of the body when
// only Close is meant to fail: a body that returns (0, nil) forever would make
// io.ReadAll spin.
func (e *errorReadCloser) Read([]byte) (int, error) {
	if e.readErr == nil {
		return 0, io.EOF
	}

	return 0, e.readErr
}

// Close fails with the configured error.
func (e *errorReadCloser) Close() error { return e.closeErr }

// digestRoundTripFunc adapts a function to [http.RoundTripper] for the tests
// that need a scripted base.
type digestRoundTripFunc func(*http.Request) (*http.Response, error)

// RoundTrip calls the function.
func (f digestRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

// TestDigestTransportBodyErrors pins the errors a body that cannot be captured
// or reopened produces.
func TestDigestTransportBodyErrors(t *testing.T) {
	t.Parallel()

	const answer = `Digest realm="ca.example.com", nonce="n1", qop="auth"`

	okResponse := func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	}

	tests := map[string]struct {
		request   func(t *testing.T) *http.Request
		base      http.RoundTripper
		wantError string
	}{
		"read failure": {
			request: func(t *testing.T) *http.Request {
				t.Helper()

				request, err := http.NewRequestWithContext(
					t.Context(), http.MethodPost, "https://ca.example.com/certsrv/certfnsh.asp",
					&errorReadCloser{readErr: errors.New("read failed")},
				)
				if err != nil {
					t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
				}

				return request
			},
			base:      digestRoundTripFunc(okResponse),
			wantError: "read request body",
		},
		"close failure": {
			request: func(t *testing.T) *http.Request {
				t.Helper()

				request, err := http.NewRequestWithContext(
					t.Context(), http.MethodPost, "https://ca.example.com/certsrv/certfnsh.asp",
					&errorReadCloser{readErr: nil, closeErr: errors.New("close failed")},
				)
				if err != nil {
					t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
				}

				return request
			},
			base:      digestRoundTripFunc(okResponse),
			wantError: "read request body",
		},
		"reopen failure": {
			request: func(t *testing.T) *http.Request {
				t.Helper()

				request, err := http.NewRequestWithContext(
					t.Context(), http.MethodPost, "https://ca.example.com/certsrv/certfnsh.asp",
					strings.NewReader("body"),
				)
				if err != nil {
					t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
				}

				request.GetBody = func() (io.ReadCloser, error) {
					return nil, errors.New("reopen failed")
				}

				return request
			},
			base: digestRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusUnauthorized,
					Header:     http.Header{"Www-Authenticate": []string{answer}},
					Body:       io.NopCloser(strings.NewReader("denied")),
				}, nil
			}),
			wantError: "reopen request body",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			transport := newDigestTestTransport(t, test.base, newDigestTestAccount(digestTestUser))

			request := test.request(t)

			response, err := transport.RoundTrip(request)
			if response != nil {
				_ = response.Body.Close()
			}

			if err == nil {
				t.Fatalf("RoundTrip() error = nil, want one mentioning %q", test.wantError)
			}

			if !strings.Contains(err.Error(), test.wantError) {
				t.Errorf("RoundTrip() error = %v, want it to mention %q", err, test.wantError)
			}
		})
	}
}

// TestDigestTransportBaseError pins that a failing base transport is reported
// as such, without a digest exchange.
func TestDigestTransportBaseError(t *testing.T) {
	t.Parallel()

	baseErr := errors.New("the connection failed")

	transport := newDigestTestTransport(
		t,
		digestRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, baseErr
		}),
		newDigestTestAccount(digestTestUser),
	)

	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://ca.example.com/certsrv/", nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	response, err := transport.RoundTrip(request)
	if response != nil {
		_ = response.Body.Close()
	}

	if !errors.Is(err, baseErr) {
		t.Errorf("RoundTrip() error = %v, want the base error", err)
	}
}

// trackingReadCloser is a request body that records whether it was closed.
type trackingReadCloser struct {
	reader io.Reader
	closed bool
}

// Read reads from the wrapped reader.
func (t *trackingReadCloser) Read(buffer []byte) (int, error) {
	return t.reader.Read(buffer)
}

// Close records that the body was closed.
func (t *trackingReadCloser) Close() error {
	t.closed = true

	return nil
}

// TestDigestTransportClosesOriginalBody pins that a replayable body of the
// original request is closed even though only its copies travel.
func TestDigestTransportClosesOriginalBody(t *testing.T) {
	t.Parallel()

	base := digestRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	transport := newDigestTestTransport(t, base, newDigestTestAccount(digestTestUser))

	request, err := http.NewRequestWithContext(
		t.Context(), http.MethodPost, "https://ca.example.com/certsrv/certfnsh.asp",
		strings.NewReader("body"),
	)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	body := &trackingReadCloser{reader: request.Body}
	request.Body = body

	response, err := transport.RoundTrip(request)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v, want success", err)
	}

	defer func() { _ = response.Body.Close() }()

	if !body.closed {
		t.Error("the original request body was not closed")
	}
}

// TestDigestTransportConcurrent pins that concurrent answers to one nonce each
// get a distinct nonce count, which is the state a shared client would corrupt.
func TestDigestTransportConcurrent(t *testing.T) {
	t.Parallel()

	account := newDigestTestAccount(digestTestUser)

	var (
		mu     sync.Mutex
		counts = make(map[string]int)
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") == "" {
			writeDigestChallenge(w, account, digestTestNonce, "auth", "MD5", false)

			return
		}

		params, err := verifyDigestAnswer(
			request.Header.Get("Authorization"),
			request.Method,
			request.URL.RequestURI(),
			account,
			digestTestNonce,
		)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)

			return
		}

		mu.Lock()
		counts[params["nc"]]++
		mu.Unlock()

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

	const (
		goroutines = 8
		perRoutine = 5
	)

	var wg sync.WaitGroup

	for range goroutines {
		wg.Go(func() {
			for range perRoutine {
				request, err := http.NewRequestWithContext(
					t.Context(), http.MethodGet, server.URL+"/certsrv/certrqxt.asp", nil,
				)
				if err != nil {
					t.Errorf("http.NewRequestWithContext() error = %v, want success", err)

					return
				}

				response, err := client.Do(request)
				if err != nil {
					t.Errorf("Do() error = %v, want success", err)

					return
				}

				_ = response.Body.Close()

				if response.StatusCode != http.StatusOK {
					t.Errorf("Do() status = %s, want 200", response.Status)
				}
			}
		})
	}

	wg.Wait()

	mu.Lock()
	defer mu.Unlock()

	if want := goroutines * perRoutine; len(counts) != want {
		t.Errorf("the server saw %d distinct nonce counts, want %d", len(counts), want)
	}

	for count, seen := range counts {
		if seen != 1 {
			t.Errorf("the nonce count %q was used %d times, want once", count, seen)
		}
	}
}

// TestDigestTransportIISAdvancedDigest pins the challenge a Windows IIS
// virtual directory with advanced digest issues: no space after the commas, the
// realm last, an unquoted MD5-sess algorithm, a charset parameter the client
// does not model, and a nonce IIS prefixes with "+Upgraded+v1" and expects back
// byte for byte.
func TestDigestTransportIISAdvancedDigest(t *testing.T) {
	t.Parallel()

	const (
		nonce     = "+Upgraded+v1abc"
		challenge = `Digest qop="auth",algorithm=MD5-sess,nonce="` + nonce + `",charset=utf-8,realm="Digest"`
	)

	// The realm is the Windows domain spelled the way the live server spells
	// it; the credentials are the placeholders the rest of the repository uses.
	account := digestTestAccount{
		username: digestTestDomain,
		password: digestTestPassword,
		realm:    "Digest",
	}

	var (
		log     digestRequestLog
		failure digestFailure
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		log.add(readDigestRequest(request))

		if request.Header.Get("Authorization") == "" {
			// IIS offers every enabled scheme as a separate header field.
			w.Header().Add("WWW-Authenticate", challenge)
			w.Header().Add("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		params, err := verifyDigestAnswer(
			request.Header.Get("Authorization"),
			request.Method,
			request.URL.RequestURI(),
			account,
			nonce,
		)
		if err != nil {
			failure.set(err)
			w.WriteHeader(http.StatusForbidden)

			return
		}

		if got := params["nonce"]; got != nonce {
			failure.set(fmt.Errorf("the answer sent nonce %q, want %q", got, nonce))
			w.WriteHeader(http.StatusForbidden)

			return
		}

		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html>templates</html>"))
	}))
	t.Cleanup(server.Close)

	client := &http.Client{Transport: newDigestTransport(http.DefaultTransport, account.config())}

	request, err := http.NewRequestWithContext(
		t.Context(),
		http.MethodGet,
		server.URL+"/certsrv/certrqxt.asp",
		nil,
	)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v, want success", err)
	}

	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("Do() error = %v, want success (server failure: %v)", err, failure.get())
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("Do() status = %s, want 200 (server failure: %v)", response.Status, failure.get())
	}

	entries := log.snapshot()

	if len(entries) != 2 {
		t.Fatalf("the server saw %d requests, want 2: the probe and one answer", len(entries))
	}

	if entries[0].authorization != "" {
		t.Errorf("the probe carried Authorization %q, want none", entries[0].authorization)
	}

	answer, err := parseDigestChallenge(entries[1].authorization)
	if err != nil {
		t.Fatalf("the answer %q does not parse: %v", entries[1].authorization, err)
	}

	if answer == nil {
		t.Fatalf("the answer %q carries no Digest challenge", entries[1].authorization)
	}

	if answer.nonce != nonce {
		t.Errorf("the answer sent nonce %q, want %q byte for byte", answer.nonce, nonce)
	}

	if answer.algorithm.name != "MD5-sess" {
		t.Errorf("the answer selected algorithm %q, want MD5-sess", answer.algorithm.name)
	}

	if !slices.Equal(answer.qop, []string{"auth"}) {
		t.Errorf("the answer sent qop %v, want [auth]", answer.qop)
	}
}

// FuzzParseDigestChallenge checks that a hostile WWW-Authenticate value cannot
// panic the parser or the quality-of-protection selection.
func FuzzParseDigestChallenge(f *testing.F) {
	for _, seed := range []string{
		`Digest realm="ca.example.com", nonce="n1", qop="auth"`,
		`Digest realm="ca.example.com", nonce="n1", qop=auth,auth-int`,
		`Negotiate, NTLM, Digest realm="r", nonce="n", algorithm=SHA-256`,
		`Digest realm="r", nonce="n", opaque="o", stale=true`,
		`Digest`,
		`Digest realm="unterminated`,
		`Digest, realm="r", nonce="n"`,
		``,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(_ *testing.T, value string) {
		challenge, err := parseDigestChallenge(value)
		if err != nil || challenge == nil {
			return
		}

		_, _ = challenge.chooseQOP()
	})
}
