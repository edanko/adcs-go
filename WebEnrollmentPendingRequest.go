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

type WebEnrollmentPendingRequest struct {
	webenrollmentserver *WebEnrollmentServer
	requestid           int
}

func (wepr WebEnrollmentPendingRequest) pendingRequestBody() io.Reader {
	params := NewPendingRequestParams(wepr.requestid)
	return strings.NewReader(params.String())
}

func (wepr *WebEnrollmentPendingRequest) Submit(ctx context.Context) (WebEnrollmentResponse, error) {
	response := WebEnrollmentResponse{
		webenrollmentrequest: wepr,
		requestid:            wepr.requestid,
		status:               PENDING,
	}

	httpresponse, err := wepr.postHTTPRequest(ctx)
	if err != nil {
		return WebEnrollmentResponse{}, err
	}

	var respbody bytes.Buffer
	respbody.ReadFrom(httpresponse.Body)

	parser := NewParser(respbody.Bytes())
	response.status, _ = parser.ParseResponseStatus()

	switch response.status {
	case SUCCESS:
		response.requestid = wepr.requestid
		response.certificatedata, err = wepr.GetServer().GetCertificate(ctx, response.requestid)
		if err != nil {
			return WebEnrollmentResponse{}, err
		}
	case PENDING:
		response.requestid = wepr.requestid
	case UNAUTHORIZED:
		return WebEnrollmentResponse{}, errors.New("unauthorized: Access is denied")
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

func (wepr *WebEnrollmentPendingRequest) GetServer() *WebEnrollmentServer {
	return wepr.webenrollmentserver
}

func (wepr WebEnrollmentPendingRequest) postHTTPRequest(ctx context.Context) (*http.Response, error) {
	client := wepr.webenrollmentserver.NewClient()

	postbody := wepr.pendingRequestBody()
	req, _ := http.NewRequestWithContext(ctx, "POST", wepr.webenrollmentserver.newCertificateRequestURL(), postbody)
	req.SetBasicAuth(wepr.webenrollmentserver.Username, wepr.webenrollmentserver.Password)
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	return resp, nil
}
