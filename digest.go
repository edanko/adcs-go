package adcs

import (
	"bytes"
	"crypto/md5" // #nosec G501 -- RFC 7616 defines MD5 for HTTP Digest authentication.
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// digestMaxAttempts bounds the exchanges one request costs: the unauthenticated
// probe, one answer to the challenge, and one more if the server reports that
// its nonce went stale. A server that wants a fourth exchange is refusing the
// credentials rather than extending the negotiation, so the transport reports
// the refusal instead of looping.
const digestMaxAttempts = 3

// digestNCWidth is the length of the nc (nonce count) parameter, which RFC 7616
// defines as eight hexadecimal digits.
const digestNCWidth = 8

// digestMaxNonces bounds the per-nonce counters a transport remembers. A server
// hands out a fresh nonce when its own expires, so the live set is the nonce in
// use plus the few a server rotates through; the cap keeps a server that mints
// one per answer from growing the map for as long as the client runs.
const digestMaxNonces = 16

// Parameters of the Digest scheme.
const (
	// digestScheme is the authentication scheme this transport answers.
	digestScheme = "Digest"
	// digestQOPAuth is the only quality of protection implemented: it proves the
	// credentials without hashing the body.
	digestQOPAuth = "auth"
	// digestTokenPunctuation is the punctuation RFC 7230 allows in a token, in
	// addition to digits and letters.
	digestTokenPunctuation = "!#$%&'*+-.^_`|~" // #nosec G101 -- a punctuation set, not a credential.
)

// Digest algorithm strengths, used to pick between the challenges of one
// WWW-Authenticate header. Session and non-session variants hash the same way,
// so they share a strength and the first offered wins.
const (
	digestStrengthMD5    = 1
	digestStrengthSHA256 = 2
)

// newDigestTransport returns a transport that authenticates with HTTP Digest
// authentication (RFC 7616).
//
// The exchange is challenge-driven: the server answers the first request with
// 401 and a WWW-Authenticate: Digest challenge, and the transport answers it
// with a hash of the credentials rather than the password itself.
func newDigestTransport(base http.RoundTripper, cfg Config) http.RoundTripper {
	return &digestTransport{
		base:        base,
		username:    cfg.Username,
		password:    cfg.Password,
		clientNonce: randomDigestNonce,
		nonces:      make(map[string]uint32),
	}
}

// digestTransport answers HTTP Digest challenges for every request of one
// [Config].
//
// It is safe for concurrent use: the nonce count is the only state a digest
// exchange carries from one request to the next, and the counter is read and
// advanced under a mutex.
type digestTransport struct {
	// base performs the HTTP exchanges.
	base http.RoundTripper
	// username and password are the credentials. The password stays in memory:
	// only hashes of it are ever written to the wire.
	username string
	password string
	// clientNonce returns the cnonce of one answer. It is a field so that a
	// test can pin it and compare the response with a published vector.
	clientNonce func() string
	// mu guards nonces.
	mu sync.Mutex
	// nonces is the nonce count per server nonce.
	nonces map[string]uint32
}

// RoundTrip sends request, answers a Digest challenge when one comes back, and
// releases the responses the client ignores while it repeats the exchange.
func (t *digestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	replay, err := captureDigestBody(request)
	if err != nil {
		return nil, err
	}

	attempt, err := newDigestAttempt(request, "", replay)
	if err != nil {
		return nil, err
	}

	response, err := t.base.RoundTrip(attempt)
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller wraps transport errors.
	}

	authorized := false

	// exchange counts the responses seen: the unauthenticated probe is the
	// first, and the loop stops after digestMaxAttempts so that a server which
	// never accepts the answer cannot keep the client here.
	for exchange := 1; exchange <= digestMaxAttempts; exchange++ {
		challenge, challengeErr := digestChallengeFromResponse(response)
		if challengeErr != nil {
			discardDigestResponse(response)

			return nil, challengeErr
		}

		if challenge == nil {
			// Not a Digest negotiation — a Basic challenge, or an endpoint that
			// rejects the credentials without one — so the answer belongs to
			// the caller, which turns a refusal into its own error.
			return response, nil
		}

		if authorized && !challenge.stale {
			// A correct answer was rejected again and the server did not say
			// that its nonce had gone stale: another answer cannot fix this.
			discardDigestResponse(response)

			return nil, fmt.Errorf(
				"%w: digest authentication: the server rejected the credentials after %d attempts",
				ErrUnauthorized, exchange,
			)
		}

		if exchange == digestMaxAttempts {
			break
		}

		authorization, buildErr := t.authorization(request, challenge)
		if buildErr != nil {
			discardDigestResponse(response)

			return nil, buildErr
		}

		discardDigestResponse(response)

		authorized = true

		attempt, err = newDigestAttempt(request, authorization, replay)
		if err != nil {
			return nil, err
		}

		response, err = t.base.RoundTrip(attempt)
		if err != nil {
			return nil, err //nolint:wrapcheck // the caller wraps transport errors.
		}
	}

	discardDigestResponse(response)

	return nil, fmt.Errorf(
		"%w: digest authentication: the server did not accept the credentials after %d attempts",
		ErrUnauthorized, digestMaxAttempts,
	)
}

// authorization builds the Authorization header value that answers challenge
// for request.
//
// The uri is RequestURI: the path and query exactly as they travel on the
// request line, never the absolute URL the client was configured with. That is
// the form a server hashes, and a proxy in front of it forwards the two the same
// way.
func (t *digestTransport) authorization(
	request *http.Request,
	challenge *digestChallenge,
) (string, error) {
	qop, err := challenge.chooseQOP()
	if err != nil {
		return "", err
	}

	// qop=auth and the -sess algorithms both hash the client nonce, and it has
	// to be fresh per answer: a repeated one would let a replayed response
	// through for the lifetime of the server nonce.
	cnonce := ""
	if qop != "" || challenge.algorithm.session {
		cnonce = t.clientNonce()
	}

	nc := ""
	if qop != "" {
		nc = formatDigestNC(t.nonceCount(challenge.nonce))
	}

	uri := request.URL.RequestURI()

	response := digestResponse(digestResponseInput{
		algorithm: challenge.algorithm,
		username:  t.username,
		password:  t.password,
		realm:     challenge.realm,
		nonce:     challenge.nonce,
		cnonce:    cnonce,
		nc:        nc,
		qop:       qop,
		uri:       uri,
		method:    request.Method,
	})

	parameters := make([]string, 0, 9)
	parameters = append(
		parameters,
		"username="+quoteDigestValue(t.username),
		"realm="+quoteDigestValue(challenge.realm),
		"nonce="+quoteDigestValue(challenge.nonce),
		"uri="+quoteDigestValue(uri),
		"response="+quoteDigestValue(response),
	)

	// The no-qop form of RFC 2069 has no nc, no cnonce and no qop parameter:
	// sending them would be answering a challenge the server did not issue.
	if qop != "" {
		parameters = append(
			parameters,
			"qop="+qop,
			"nc="+nc,
			"cnonce="+quoteDigestValue(cnonce),
		)
	}

	if challenge.opaque != "" {
		parameters = append(parameters, "opaque="+quoteDigestValue(challenge.opaque))
	}

	if challenge.algorithmNamed {
		parameters = append(parameters, "algorithm="+challenge.algorithm.name)
	}

	// The scheme is separated from its first parameter by a space, never by a
	// comma: "Digest username=..." is the form of RFC 7616 section 3.5 and the
	// only form IIS accepts, while "Digest, username=..." is rejected outright.
	return digestScheme + " " + strings.Join(parameters, ", "), nil
}

// nonceCount returns the number of answers this transport has sent for nonce,
// starting at one. The counter is taken under the mutex so that a concurrent
// answer to the same challenge cannot reuse it.
func (t *digestTransport) nonceCount(nonce string) uint32 {
	t.mu.Lock()
	defer t.mu.Unlock()

	if _, seen := t.nonces[nonce]; !seen && len(t.nonces) >= digestMaxNonces {
		// Every counter but the one in use is unreachable once the server has
		// moved on, so forgetting them keeps the map the size of the rotation
		// window rather than of the client's uptime.
		clear(t.nonces)
	}

	t.nonces[nonce]++

	return t.nonces[nonce]
}

// digestReplay is the body of the original request and how to send it again.
type digestReplay struct {
	// getBody reopens the body. It is nil for a request without one.
	getBody func() (io.ReadCloser, error)
}

// captureDigestBody records the body of request so that the authenticated
// exchange can send the same bytes.
//
// A form or SOAP post is normally built from a reader that the request
// remembers (GetBody), and then nothing has to be read here. A body that is not
// replayable is read into memory once: the request is about to authenticate, and
// a second attempt cannot be sent without it.
func captureDigestBody(request *http.Request) (digestReplay, error) {
	if request.Body == nil {
		return digestReplay{}, nil
	}

	if request.GetBody != nil {
		// The request was built from a reader the client can reopen, and this
		// body is not the one that will be sent, so it is only closed: the
		// RoundTripper contract asks that the request body be consumed or
		// closed, and this transport consumes copies.
		_ = request.Body.Close()

		return digestReplay{getBody: request.GetBody}, nil
	}

	body, readErr := io.ReadAll(request.Body)
	closeErr := request.Body.Close()

	if readErr != nil || closeErr != nil {
		return digestReplay{}, fmt.Errorf(
			"adcs: read request body for digest authentication: %w",
			errors.Join(readErr, closeErr),
		)
	}

	return digestReplay{getBody: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}}, nil
}

// newDigestAttempt builds the request of one exchange from the original one.
//
// net/http hands the same *http.Request to the RoundTripper for every redirect
// it follows and writes the body of exactly that request value, so the original
// is never sent itself: every exchange gets a copy with a body of its own and,
// with a challenge answered, the Authorization header.
func newDigestAttempt(
	original *http.Request,
	authorization string,
	replay digestReplay,
) (*http.Request, error) {
	attempt := original.Clone(original.Context())

	if replay.getBody != nil {
		body, err := replay.getBody()
		if err != nil {
			return nil, fmt.Errorf("adcs: reopen request body for digest authentication: %w", err)
		}

		attempt.Body = body
	}

	if authorization != "" {
		if attempt.Header == nil {
			attempt.Header = make(http.Header)
		}

		attempt.Header.Set("Authorization", authorization)
	}

	return attempt, nil
}

// discardDigestResponse releases the body of a response this transport handles
// itself. Draining it first lets the connection be reused, which every
// authenticated request of a client depends on.
func discardDigestResponse(response *http.Response) {
	if response == nil || response.Body == nil {
		return
	}

	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBytes))
	_ = response.Body.Close()
}

// digestChallenge is the Digest challenge of a WWW-Authenticate header, with the
// fields this client answers.
type digestChallenge struct {
	// realm scopes the credentials.
	realm string
	// nonce is the server nonce the response hashes.
	nonce string
	// opaque is state the client has to echo, or "" when the server sent none.
	opaque string
	// qop lists the qualities of protection the server offers, or is nil for
	// the RFC 2069 form that predates the parameter.
	qop []string
	// algorithm is the hash the challenge selects.
	algorithm digestAlgorithm
	// algorithmNamed reports whether the challenge spelled the algorithm out.
	// The answer echoes it only when it did.
	algorithmNamed bool
	// stale reports that the server rejected the previous nonce, not the
	// credentials, so that a fresh nonce may succeed.
	stale bool
}

// chooseQOP picks the quality of protection to answer with.
//
// "auth" is the only one implemented: "auth-int" would hash the body into the
// response, and a challenge that offers nothing else cannot be answered by
// pretending it asked for authentication alone.
func (c *digestChallenge) chooseQOP() (string, error) {
	if len(c.qop) == 0 {
		return "", nil
	}

	if slices.ContainsFunc(c.qop, func(option string) bool {
		return strings.EqualFold(option, digestQOPAuth)
	}) {
		return digestQOPAuth, nil
	}

	return "", fmt.Errorf(
		"%w: digest authentication: the challenge offers no supported qop (got %q)",
		ErrUnexpectedResponse, c.qop,
	)
}

// digestAlgorithm is the hash a challenge selects, and whether the session
// variant of it was named.
type digestAlgorithm struct {
	// name is the canonical spelling the Authorization header echoes.
	name string
	// newHash constructs the hash function.
	newHash func() hash.Hash
	// session selects the -sess variant, whose A1 mixes both nonces.
	session bool
	// strength orders the algorithms when a server offers several.
	strength int
}

// parseDigestAlgorithm resolves the hash a challenge names. An absent algorithm
// is MD5, the RFC 2069 default that RFC 7616 keeps.
func parseDigestAlgorithm(value string) (digestAlgorithm, error) {
	algorithm := digestAlgorithm{}

	name := strings.ToUpper(strings.TrimSpace(value))

	if base, session := strings.CutSuffix(name, "-SESS"); session {
		name = base
		algorithm.session = true
	}

	switch name {
	case "", "MD5":
		// RFC 7616 defines MD5 for interoperability with the RFC 2617 servers
		// that IIS still is, so the weak primitive is part of the scheme rather
		// than a choice made here.
		algorithm.name = "MD5"
		algorithm.newHash = md5.New // #nosec G401 -- RFC 7616 defines MD5 for digest authentication.
		algorithm.strength = digestStrengthMD5
	case "SHA-256":
		algorithm.name = "SHA-256"
		algorithm.newHash = sha256.New
		algorithm.strength = digestStrengthSHA256
	default:
		return digestAlgorithm{}, fmt.Errorf(
			"%w: digest authentication: unsupported algorithm %q",
			ErrUnexpectedResponse, value,
		)
	}

	if algorithm.session {
		algorithm.name += "-sess"
	}

	return algorithm, nil
}

// digestResponseInput is everything the response hash is computed over.
type digestResponseInput struct {
	algorithm digestAlgorithm
	username  string
	password  string
	realm     string
	nonce     string
	cnonce    string
	nc        string
	qop       string
	uri       string
	method    string
}

// digestResponse computes the response value of a Digest answer, following
// RFC 7616 sections 3.4.1 and 3.4.2.
func digestResponse(input digestResponseInput) string {
	ha1 := digestHash(input.algorithm.newHash, input.username, input.realm, input.password)
	if input.algorithm.session {
		ha1 = digestHash(input.algorithm.newHash, ha1, input.nonce, input.cnonce)
	}

	ha2 := digestHash(input.algorithm.newHash, input.method, input.uri)

	if input.qop == "" {
		// RFC 2069: the response covers the nonces and the body hash only.
		return digestHash(input.algorithm.newHash, ha1, input.nonce, ha2)
	}

	return digestHash(
		input.algorithm.newHash,
		ha1, input.nonce, input.nc, input.cnonce, input.qop, ha2,
	)
}

// digestHash returns the hexadecimal digest of values joined with colons, which
// is the construction every Digest parameter hash shares.
func digestHash(newHash func() hash.Hash, values ...string) string {
	digest := newHash()

	// hash.Hash never returns an error from Write, whatever its caller does
	// with the other results.
	_, _ = io.WriteString(digest, strings.Join(values, ":"))

	return hex.EncodeToString(digest.Sum(nil))
}

// formatDigestNC renders a nonce count as the eight lowercase hexadecimal
// digits the nc parameter takes.
func formatDigestNC(count uint32) string {
	return fmt.Sprintf("%0*x", digestNCWidth, count)
}

// randomDigestNonce returns the cnonce of one answer.
func randomDigestNonce() string {
	return rand.Text()
}

// quoteDigestValue renders value as the quoted-string of a Digest parameter,
// escaping the two characters RFC 7230 requires a quoted-string to escape:
// DQUOTE and the backslash itself.
//
// The configured spelling is never split into a domain and a user name: IIS
// takes "DOMAIN\user" as the digest username, and stripping the domain would
// silently authenticate a different account. Escaping the backslash is what
// keeps that spelling intact through a conforming parser, which removes the
// quoting slash before the server compares the name; it is also what curl sends
// for the same kind of account.
func quoteDigestValue(value string) string {
	var quoted strings.Builder

	quoted.Grow(len(value) + 2)
	quoted.WriteByte('"')

	for index := range len(value) {
		character := value[index]
		if character == '"' || character == '\\' {
			quoted.WriteByte('\\')
		}

		quoted.WriteByte(character)
	}

	quoted.WriteByte('"')

	return quoted.String()
}

// digestChallengeFromResponse returns the Digest challenge of a response, or nil
// when the response is not a 401 that offers one.
//
// Only 401 carries the challenge this scheme answers: a proxy's 407 is a
// different exchange, and repeating a request refused with any other status
// would be guessing.
func digestChallengeFromResponse(response *http.Response) (*digestChallenge, error) {
	if response.StatusCode != http.StatusUnauthorized {
		return nil, nil
	}

	// One header line may carry several challenges, and a server may send
	// several lines; both forms say the same thing.
	value := strings.Join(response.Header.Values("WWW-Authenticate"), ", ")

	return parseDigestChallenge(value)
}

// digestHeaderChallenge is one challenge of a WWW-Authenticate value: its scheme
// and the parameters that followed it, with their names lowercased.
type digestHeaderChallenge struct {
	scheme string
	params map[string]string
}

// parseDigestChallenge returns the Digest challenge of one WWW-Authenticate
// value, or nil when the value offers none.
//
// A value may carry several challenges and several digest challenges, which is
// how IIS advertises every scheme it has enabled; the strongest algorithm this
// client implements is answered.
func parseDigestChallenge(value string) (*digestChallenge, error) {
	return selectDigestChallenge(parseDigestChallenges(value))
}

// selectDigestChallenge turns the Digest challenges among the offered ones into
// the single challenge to answer.
func selectDigestChallenge(challenges []digestHeaderChallenge) (*digestChallenge, error) {
	var (
		selected         *digestChallenge
		selectedStrength int
	)

	for _, offered := range challenges {
		if !strings.EqualFold(offered.scheme, digestScheme) {
			continue
		}

		challenge, err := parseDigestParams(offered.params)
		if err != nil {
			return nil, err
		}

		if selected != nil && challenge.algorithm.strength <= selectedStrength {
			continue
		}

		selected = challenge
		selectedStrength = challenge.algorithm.strength
	}

	return selected, nil
}

// parseDigestParams builds the typed challenge from its parameters, rejecting
// the ones a response cannot be computed without.
func parseDigestParams(params map[string]string) (*digestChallenge, error) {
	challenge := &digestChallenge{
		realm:          params["realm"],
		nonce:          params["nonce"],
		opaque:         params["opaque"],
		qop:            splitDigestQOP(params["qop"]),
		stale:          strings.EqualFold(params["stale"], "true"),
		algorithmNamed: false,
	}

	algorithmName, named := params["algorithm"]
	challenge.algorithmNamed = named

	algorithm, err := parseDigestAlgorithm(algorithmName)
	if err != nil {
		return nil, err
	}

	challenge.algorithm = algorithm

	if challenge.realm == "" {
		return nil, fmt.Errorf(
			"%w: digest authentication: the challenge carries no realm",
			ErrUnexpectedResponse,
		)
	}

	if challenge.nonce == "" {
		return nil, fmt.Errorf(
			"%w: digest authentication: the challenge carries no nonce",
			ErrUnexpectedResponse,
		)
	}

	return challenge, nil
}

// splitDigestQOP splits a qop parameter, which is a comma-separated list of
// tokens, quoted or not.
func splitDigestQOP(value string) []string {
	options := []string{}

	for option := range strings.SplitSeq(value, ",") {
		if trimmed := strings.TrimSpace(option); trimmed != "" {
			options = append(options, trimmed)
		}
	}

	if len(options) == 0 {
		return nil
	}

	return options
}

// parseDigestChallenges splits one WWW-Authenticate value into its challenges.
//
// A header can carry several challenges, comma-separated, and each challenge's
// parameters are comma-separated too, so a comma alone says nothing. Only the
// token that follows it does: a parameter is followed by '=', a new challenge by
// another scheme token. That is what makes a combined header such as
// "Negotiate, NTLM, Digest realm=..." parseable, which is how IIS advertises
// every scheme it has enabled.
//
// A quoted value loses exactly the DQUOTEs that surround it and keeps everything
// between them, while an unquoted one is trimmed. Nothing is unescaped: IIS
// advanced-digest nonces carry a "+Upgraded+" prefix that has to reach the
// Authorization header byte for byte, and a server that chooses to escape a
// character meant the escaping as part of the value.
func parseDigestChallenges(value string) []digestHeaderChallenge {
	challenges := []digestHeaderChallenge{}
	position := 0

	for {
		position = skipDigestSeparators(value, position)
		if position >= len(value) {
			return challenges
		}

		scheme, next := readDigestToken(value, position)
		if scheme == "" {
			// The value does not begin with a token, so it is not a challenge
			// this parser can recover; there is nothing after it to trust.
			return challenges
		}

		position = next

		params := map[string]string{}
		lastParam := ""
		// The first parameter follows the scheme after whitespace alone, as in
		// "Digest realm=...": only further parameters need the comma separator.
		first := true

		for position < len(value) {
			position = skipDigestSpaces(value, position)
			if position >= len(value) {
				break
			}

			if !first && value[position] != ',' {
				break
			}

			if !first {
				position = skipDigestSpaces(value, position+1)
				if position >= len(value) {
					break
				}
			}

			nameStart := position

			name, afterName := readDigestToken(value, position)
			if name == "" {
				// A stray separator: step over it and let the next token be
				// judged on its own.
				position++

				continue
			}

			position = skipDigestSpaces(value, afterName)
			if position >= len(value) || value[position] != '=' {
				// A token without '=' opens the next challenge, with one
				// exception: an unquoted qop list is a run of tokens, so a
				// server may write "qop=auth,auth-int" without quoting it.
				if lastParam == "qop" {
					params["qop"] += "," + name
					position = afterName

					continue
				}

				position = nameStart

				break
			}

			position = skipDigestSpaces(value, position+1)

			var paramValue string
			if position < len(value) && value[position] == '"' {
				paramValue, position = readDigestQuoted(value, position)
			} else {
				paramValue, position = readDigestUnquoted(value, position)
			}

			first = false
			lastParam = strings.ToLower(name)
			params[lastParam] = paramValue
		}

		challenges = append(challenges, digestHeaderChallenge{scheme: scheme, params: params})
	}
}

// readDigestQuoted reads a quoted parameter value starting at its opening
// DQUOTE and returns its content, with the DQUOTEs removed and everything
// between them verbatim.
func readDigestQuoted(value string, position int) (string, int) {
	position++ // the opening DQUOTE

	start := position

	for position < len(value) {
		switch value[position] {
		case '\\':
			// Step over the escaped byte so that an escaped DQUOTE cannot end
			// the string; the backslash itself stays part of the value.
			position += 2
		case '"':
			return value[start:position], position + 1
		default:
			position++
		}
	}

	// An unterminated quoted-string: the rest of the value is the content.
	return value[start:], len(value)
}

// readDigestUnquoted reads an unquoted parameter value, which runs to the next
// comma or to the end of the value.
func readDigestUnquoted(value string, position int) (string, int) {
	start := position

	for position < len(value) && value[position] != ',' {
		position++
	}

	return strings.TrimSpace(value[start:position]), position
}

// skipDigestSeparators skips the whitespace and empty elements between
// challenges.
func skipDigestSeparators(value string, position int) int {
	for position < len(value) && (value[position] == ' ' || value[position] == '\t' || value[position] == ',') {
		position++
	}

	return position
}

// skipDigestSpaces skips the optional whitespace between the tokens of a header.
func skipDigestSpaces(value string, position int) int {
	for position < len(value) && (value[position] == ' ' || value[position] == '\t') {
		position++
	}

	return position
}

// readDigestToken reads a token starting at position.
func readDigestToken(value string, position int) (string, int) {
	start := position

	for position < len(value) && isDigestTokenByte(value[position]) {
		position++
	}

	return value[start:position], position
}

// isDigestTokenByte reports whether character may appear in a token.
func isDigestTokenByte(character byte) bool {
	switch {
	case character >= 'a' && character <= 'z':
		return true
	case character >= 'A' && character <= 'Z':
		return true
	case character >= '0' && character <= '9':
		return true
	default:
		return strings.IndexByte(digestTokenPunctuation, character) >= 0
	}
}
