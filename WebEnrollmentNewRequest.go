package adcs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"
)

// WebEnrollmentNewRequest handles the current request. It is not expected to be called directly but through the Submit method.
type WebEnrollmentNewRequest struct {
	webenrollmentserver *WebEnrollmentServer
	csr                 []byte
	template            string
}

type certificateRequestParameters struct {
	Mode             string
	TargetStoreFlags int
	SaveCert         string
	CertRequest      string
	CertAttrib       string
	FriendlyType     string
	ThumbPrint       string
}

func (reqParams *certificateRequestParameters) String() string {
	reqParamsReflection := reflect.Indirect(reflect.ValueOf(reqParams))

	var parameters []string
	for i := 0; i < reqParamsReflection.NumField(); i++ {
		parameters = append(parameters, fmt.Sprintf("%s=%s", reqParamsReflection.Type().Field(i).Name, reqParamsReflection.Field(i).Interface()))
	}

	return strings.Join(parameters, "&")
}

func (wer *WebEnrollmentNewRequest) Submit() (WebEnrollmentResponse, error) {
	response := WebEnrollmentResponse{
		webenrollmentrequest: wer,
	}

	httpresponse, err := wer.postHTTPRequest()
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
		response.certificatedata, err = wer.GetServer().GetCertificate(response.requestid)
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

// GetServer retrieves a pointer to the current WebEnrollment server to satisfy the interface
func (wer *WebEnrollmentNewRequest) GetServer() *WebEnrollmentServer {
	return wer.webenrollmentserver
}

func (wer WebEnrollmentNewRequest) postHTTPRequest() (*http.Response, error) {

	client := wer.webenrollmentserver.NewClient()

	postbody := wer.certificateRequestBody()
	req, _ := http.NewRequest("POST", wer.webenrollmentserver.newCertificateRequestURL(), postbody)
	req.SetBasicAuth(wer.webenrollmentserver.Username, wer.webenrollmentserver.Password)
	req.Header.Add("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	return resp, nil
}

func (wer WebEnrollmentNewRequest) stringifyCertificateRequest() string {
	returndata := string(wer.csr)
	returndata = strings.ReplaceAll(returndata, "\r", "")
	returndata = strings.ReplaceAll(returndata, "\n", "")
	returndata = strings.ReplaceAll(returndata, "+", "%2B")
	returndata = strings.ReplaceAll(returndata, " ", "+")
	return returndata
}

func (wer WebEnrollmentNewRequest) certAttributes() string {
	return fmt.Sprintf("CertificateTemplate:%s", url.QueryEscape(wer.template))
}

func (wer WebEnrollmentNewRequest) certificateRequestBody() io.Reader {
	timestamp := time.Now().Format(time.RFC1123)

	thisReqParams := certificateRequestParameters{
		Mode:             "newreq",
		CertRequest:      wer.stringifyCertificateRequest(),
		CertAttrib:       wer.certAttributes(),
		FriendlyType:     fmt.Sprintf("Saved-Request Certificate (%s)", timestamp),
		ThumbPrint:       "",
		TargetStoreFlags: 0,
		SaveCert:         "yes",
	}

	return strings.NewReader(thisReqParams.String())
}
