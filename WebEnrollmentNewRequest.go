package adcs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type WebEnrollmentNewRequest struct {
	webenrollmentserver *WebEnrollmentServer
	csr                 []byte
	template            string
}

func (wer WebEnrollmentNewRequest) stringifyCertificateRequest() string {
	returndata := string(wer.csr)
	returndata = strings.ReplaceAll(returndata, "\r", "")
	returndata = strings.ReplaceAll(returndata, "\n", "")
	returndata = strings.ReplaceAll(returndata, "+", "%2B")
	returndata = strings.ReplaceAll(returndata, " ", "+")
	return returndata
}

func (wer WebEnrollmentNewRequest) certificateRequestBody() io.Reader {
	certRequest := wer.stringifyCertificateRequest()
	params := NewCertificateRequestParams("newreq", certRequest, wer.template)
	return strings.NewReader(params.String())
}

func (wer *WebEnrollmentNewRequest) Submit(ctx context.Context) (WebEnrollmentResponse, error) {
	response := WebEnrollmentResponse{
		webenrollmentrequest: wer,
	}

	httpresponse, err := wer.postHTTPRequest(ctx)
	if err != nil {
		return WebEnrollmentResponse{}, err
	}

	var respbody bytes.Buffer
	respbody.ReadFrom(httpresponse.Body)

	parser := NewParser(respbody.Bytes())
	response.status, _ = parser.ParseResponseStatus()

	switch response.status {
	case SUCCESS:
		response.requestid, _ = parser.ParseRequestID()
		response.certificatedata, err = wer.GetServer().GetCertificate(ctx, response.requestid)
		if err != nil {
			return WebEnrollmentResponse{}, err
		}
	case PENDING:
		response.requestid, _ = parser.ParseRequestID()
	case UNAUTHORIZED:
		return WebEnrollmentResponse{}, errors.New("access is denied due to invalid credentials")
	case DENIED:
		return WebEnrollmentResponse{}, errors.New("request was denied")
	case FAIL:
		errorDetails, _ := parser.ParseErrorDetails()
		if errorDetails != "" {
			return WebEnrollmentResponse{}, fmt.Errorf("request failed: %s", errorDetails)
		}
		return WebEnrollmentResponse{}, errors.New("unknown error has occurred")
	default:
		return WebEnrollmentResponse{}, fmt.Errorf("the request failed and I don't know why\nresponse.status =  %d\nResponse body:%s", response.status, respbody.String())
	}

	return response, nil
}

func (wer *WebEnrollmentNewRequest) GetServer() *WebEnrollmentServer {
	return wer.webenrollmentserver
}

func (wer WebEnrollmentNewRequest) postHTTPRequest(ctx context.Context) (*http.Response, error) {
	client := wer.webenrollmentserver.NewClient()

	postbody := wer.certificateRequestBody()
	req, _ := http.NewRequestWithContext(ctx, "POST", wer.webenrollmentserver.newCertificateRequestURL(), postbody)
	req.SetBasicAuth(wer.webenrollmentserver.Username, wer.webenrollmentserver.Password)
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	return resp, nil
}
