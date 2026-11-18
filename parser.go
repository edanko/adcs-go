package adcs

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
)

// Page elements and sentences of the web-enrollment server pages that the
// classification is derived from.
const (
	// elementIDPageTitle is the id of the paragraph holding the page title.
	elementIDPageTitle = "locPageTitle"
	// elementIDRequestID is the id of the paragraph announcing a request id.
	elementIDRequestID = "locInfoReqID"
	// elementIDRequestIDAndReason is the id of the paragraph that announces a
	// request id together with the disposition message.
	elementIDRequestIDAndReason = "locInfoReqIDandReason"
	// elementIDTemplateList is the id of the template selection list.
	elementIDTemplateList = "lbCertTemplateID"
	// templateListPlaceholder is the value of the option the server writes when
	// it has no template to offer.
	templateListPlaceholder = "X"

	// markerIssuedOutOfBand and the markers below are the page titles the
	// server uses for each disposition.
	markerIssuedOutOfBand = "Certificate Issued Out Of Band"
	markerIssued          = "Certificate Issued"
	markerPending         = "Certificate Pending"
	markerDenied          = "Certificate Request Denied"
	markerError           = "Error"

	// The sentences below are the fallbacks used when a page carries no title
	// element, which happens with proxies that rewrite the markup.
	fallbackIssued            = "The certificate you requested was issued to you"
	fallbackPendingReceived   = "Your certificate request has been received"
	fallbackPendingStill      = "is still pending"
	fallbackDenied            = "Your certificate request was denied"
	fallbackRevoked           = "was issued, and then revoked"
	fallbackUnauthorized      = "Unauthorized: Access is denied due to invalid credentials"
	fallbackRequestIDTemplate = `Your Request Id is (\d+)`
)

// Patterns matched against the text of a response page.
var (
	// requestIDPattern matches the request id a page announces in prose.
	requestIDPattern = regexp.MustCompile(fallbackRequestIDTemplate)
	// certificateLinkPattern matches the download link of an issued
	// certificate, which carries the request id as a query parameter.
	certificateLinkPattern = regexp.MustCompile(`certnew\.cer\?ReqID=(\d+)`)
	// dispositionPattern matches the disposition message a page quotes.
	dispositionPattern = regexp.MustCompile(`The disposition message is "(.*?)"`)
)

// page holds the facts extracted from one response page in a single parse.
type page struct {
	// title is the normalised text of the page title element.
	title string
	// text is the normalised text of the whole document.
	text string
	// reason is the normalised text of the request-id-and-reason element.
	reason string
	// requestIDText is the normalised text of the request id element.
	requestIDText string
	// links lists the href values of the anchors of the page, in document
	// order.
	links []string
	// details lists the label and value of every DT/DD pair of the page, in
	// document order.
	details []detailPair
}

// detailPair is one labelled value of a server diagnostic block.
type detailPair struct {
	label string
	value string
}

// parseResponse parses one enrollment server page into a [Response]. It never
// fails: an unrecognised page yields [StatusUnknown] so that the caller decides
// what to do with it instead of the parser inventing a status.
func parseResponse(body []byte, url string) *Response {
	parsed := parsePage(body)

	response := &Response{
		Status:             parsed.status(),
		RequestID:          parsed.requestID(),
		DispositionMessage: parsed.disposition(),
		Details:            parsed.errorDetails(),
		URL:                url,
	}

	return response
}

// parsePage extracts the facts of a response page. The document is parsed once
// and every fact is collected during the same walk.
func parsePage(body []byte) *page {
	parsed := &page{}

	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		// html.Parse only fails when its reader fails; with a byte reader it
		// cannot. Keep the branch so a later change cannot turn a parser
		// failure into a panic.
		return parsed
	}

	var (
		titleText    strings.Builder
		text         strings.Builder
		requestID    strings.Builder
		reason       strings.Builder
		pendingLabel string
	)

	walk(document, func(node *html.Node) {
		switch node.Type {
		case html.TextNode:
			text.WriteString(node.Data)

			switch {
			case inSubtree(node, elementIDPageTitle):
				titleText.WriteString(node.Data)
			case inSubtree(node, elementIDRequestID):
				requestID.WriteString(node.Data)
			case inSubtree(node, elementIDRequestIDAndReason):
				reason.WriteString(node.Data)
			}
		case html.ElementNode:
			switch node.Data {
			case "a":
				if href, ok := attribute(node, "href"); ok {
					parsed.links = append(parsed.links, href)
				}
			case "dt":
				pendingLabel = normalizeText(nodeText(node))
			case "dd":
				if pendingLabel == "" {
					return
				}

				parsed.details = append(parsed.details, detailPair{
					label: pendingLabel,
					value: normalizeText(nodeText(node)),
				})

				pendingLabel = ""
			}
		}
	})

	parsed.title = normalizeText(titleText.String())
	parsed.text = normalizeText(text.String())
	parsed.requestIDText = normalizeText(requestID.String())
	parsed.reason = normalizeText(reason.String())

	return parsed
}

// status classifies the page, using the title first and the body sentences only
// as a fallback.
func (p *page) status() Status {
	switch {
	case strings.Contains(p.title, markerIssuedOutOfBand):
		return StatusOutOfBand
	case strings.Contains(p.title, markerIssued):
		return StatusIssued
	case strings.Contains(p.title, markerPending):
		return StatusPending
	case strings.Contains(p.title, markerDenied):
		return StatusDenied
	case strings.Contains(p.title, markerError):
		return StatusError
	}

	switch {
	case strings.Contains(p.text, fallbackIssued):
		return StatusIssued
	case strings.Contains(p.text, fallbackPendingReceived),
		strings.Contains(p.text, fallbackPendingStill):
		return StatusPending
	case strings.Contains(p.text, fallbackDenied),
		strings.Contains(p.text, fallbackRevoked):
		return StatusDenied
	case strings.Contains(p.text, fallbackUnauthorized):
		return StatusUnauthorized
	}

	return StatusUnknown
}

// requestID returns the request id the page reports, preferring the download
// link because it carries the identifier the certificate endpoint accepts.
func (p *page) requestID() int {
	for _, link := range p.links {
		if match := certificateLinkPattern.FindStringSubmatch(link); match != nil {
			if id := parsePositiveInt(match[1]); id > 0 {
				return id
			}
		}
	}

	for _, text := range []string{p.requestIDText, p.reason} {
		if match := requestIDPattern.FindStringSubmatch(text); match != nil {
			if id := parsePositiveInt(match[1]); id > 0 {
				return id
			}
		}
	}

	return 0
}

// disposition returns the disposition message the page quotes, or an empty
// string when it quotes none.
func (p *page) disposition() string {
	match := dispositionPattern.FindStringSubmatch(p.reason)
	if match == nil {
		return ""
	}

	return strings.TrimSpace(match[1])
}

// errorDetails renders the diagnostic block of a server error page as
// "Label: value" lines in document order.
func (p *page) errorDetails() string {
	var lines []string

	for _, detail := range p.details {
		label := strings.TrimSpace(detail.label)
		value := strings.TrimSpace(detail.value)
		if label == "" && value == "" {
			continue
		}

		lines = append(lines, strings.TrimSpace(label+" "+value))
	}

	return strings.Join(lines, "\n")
}

// walk calls visit for every node of the tree rooted at root, in document order.
func walk(root *html.Node, visit func(*html.Node)) {
	stack := []*html.Node{root}

	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		visit(node)

		// Push the children in reverse so that they pop in document order.
		for child := node.LastChild; child != nil; child = child.PrevSibling {
			stack = append(stack, child)
		}
	}
}

// nodeText returns the text content of the subtree rooted at node.
func nodeText(node *html.Node) string {
	var text strings.Builder

	walk(node, func(current *html.Node) {
		if current.Type == html.TextNode {
			text.WriteString(current.Data)
		}
	})

	return text.String()
}

// inSubtree reports whether node has an ancestor, or is itself, an element whose
// id matches id.
func inSubtree(node *html.Node, id string) bool {
	for current := node; current != nil; current = current.Parent {
		if current.Type != html.ElementNode {
			continue
		}

		if value, ok := attribute(current, "id"); ok && value == id {
			return true
		}
	}

	return false
}

// attribute returns the value of the named attribute of node.
func attribute(node *html.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if attr.Key == name {
			return attr.Val, true
		}
	}

	return "", false
}

// normalizeText collapses every run of white space into a single space and trims
// the result, so that a sentence split across markup lines still matches.
func normalizeText(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// parsePositiveInt parses a decimal identifier, returning zero when it is not a
// positive number.
func parsePositiveInt(text string) int {
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}

	return value
}

// parseTemplateOptions returns the value attributes of the template selection
// list, in document order.
//
// The server writes a placeholder option with the value "X" when it has no
// template to offer or when enumerating them failed; that marker is skipped
// because it is not a template.
func parseTemplateOptions(body []byte) []string {
	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		return nil
	}

	var values []string

	walk(document, func(node *html.Node) {
		if node.Type != html.ElementNode || node.Data != "option" {
			return
		}

		if !inSubtree(node, elementIDTemplateList) {
			return
		}

		value, ok := attribute(node, "value")
		if !ok || value == templateListPlaceholder {
			return
		}

		values = append(values, value)
	})

	return values
}
