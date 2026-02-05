package adcs

import (
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

type Parser struct {
	html []byte
}

func NewParser(html []byte) *Parser {
	return &Parser{html: html}
}

func (p *Parser) ParseResponseStatus() (int, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return FAIL, err
	}

	titleText := doc.Find("P#locPageTitle").First().Text()
	bodyText := doc.Find("Body").First().Text()

	if strings.Contains(titleText, "Certificate Issued") || strings.Contains(bodyText, "The certificate you requested was issued to you") {
		return SUCCESS, nil
	}

	if strings.Contains(titleText, "Certificate Pending") || strings.Contains(bodyText, "Your certificate request has been received") {
		return PENDING, nil
	}

	if strings.Contains(titleText, "Certificate Request Denied") || strings.Contains(bodyText, "Your certificate request was denied") {
		return DENIED, nil
	}

	if strings.Contains(bodyText, "Unauthorized: Access is denied due to invalid credentials") {
		return UNAUTHORIZED, nil
	}

	return FAIL, nil
}

func (p *Parser) ParseRequestID() (int, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return -1, err
	}

	status, _ := p.ParseResponseStatus()

	if status == SUCCESS {
		var requestID int
		doc.Find("a").Each(func(i int, s *goquery.Selection) {
			href, exists := s.Attr("href")
			if exists && strings.Contains(href, "certnew.cer?ReqID=") {
				re := regexp.MustCompile(`ReqID=(\d+)`)
				match := re.FindStringSubmatch(href)
				if len(match) == 2 {
					val, err := strconv.Atoi(match[1])
					if err == nil {
						requestID = val
					}
				}
			}
		})
		if requestID > 0 {
			return requestID, nil
		}
	}

	if status == PENDING {
		re := regexp.MustCompile(`Your Request Id is (\d+)`)
		match := re.FindStringSubmatch(string(p.html))
		if len(match) == 2 {
			val, err := strconv.Atoi(match[1])
			if err == nil {
				return val, nil
			}
		}
	}

	return -1, errors.New("request ID not found")
}

func (p *Parser) ParseDispositionMessage() (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return "", err
	}

	resultText := doc.Find("P#locInfoReqIDandReason").First().Text()
	if resultText != "" {
		re := regexp.MustCompile(`The disposition message is "(.*?)"`)
		match := re.FindStringSubmatch(resultText)
		if len(match) == 2 {
			return match[1], nil
		}
	}

	return "", errors.New("disposition message not found")
}

func (p *Parser) ParseErrorDetails() (string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return "", err
	}

	var errorDetails strings.Builder

	doc.Find("DL DT, DL DD").Each(func(i int, s *goquery.Selection) {
		text := strings.TrimSpace(s.Text())
		if text != "" {
			errorDetails.WriteString(text)
			errorDetails.WriteString("\n")
		}
	})

	result := errorDetails.String()
	if result != "" {
		return result, nil
	}

	return "", errors.New("error details not found")
}

type TemplateInfo struct {
	RealName        string
	DisplayName     string
	KeySpec         string
	KeyFlags        string
	EnrollmentFlags string
	PrivateKeyFlags string
	SubjectFlags    string
	RASignature     string
}

func (p *Parser) ParseTemplates() ([]string, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(p.html)))
	if err != nil {
		return nil, err
	}

	var templates []string

	doc.Find("select#lbCertTemplateID option").Each(func(i int, s *goquery.Selection) {
		value, exists := s.Attr("value")
		if exists && value != "X" {
			templates = append(templates, value)
		}
	})

	if len(templates) == 0 {
		return nil, errors.New("no templates found")
	}

	return templates, nil
}
