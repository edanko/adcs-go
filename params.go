package adcs

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"time"
)

type CertificateRequestParams struct {
	Mode             string
	TargetStoreFlags int
	SaveCert         string
	CertRequest      string
	CertAttrib       string
	FriendlyType     string
	ThumbPrint       string
}

func (p *CertificateRequestParams) String() string {
	pReflection := reflect.Indirect(reflect.ValueOf(p))

	var parameters []string
	for i := 0; i < pReflection.NumField(); i++ {
		parameters = append(parameters, fmt.Sprintf("%s=%s", pReflection.Type().Field(i).Name, pReflection.Field(i).Interface()))
	}

	return strings.Join(parameters, "&")
}

func NewCertificateRequestParams(mode, certRequest, template string) *CertificateRequestParams {
	timestamp := time.Now().Format(time.RFC1123)

	return &CertificateRequestParams{
		Mode:             mode,
		TargetStoreFlags: 0,
		SaveCert:         "yes",
		CertRequest:      certRequest,
		CertAttrib:       fmt.Sprintf("CertificateTemplate:%s", url.QueryEscape(template)),
		FriendlyType:     fmt.Sprintf("Saved-Request Certificate (%s)", timestamp),
		ThumbPrint:       "",
	}
}

type PendingRequestParams struct {
	Mode     string
	ReqID    int
	SaveCert string
}

func (p *PendingRequestParams) String() string {
	pReflection := reflect.ValueOf(*p)

	var parameters []string
	for i := 0; i < pReflection.NumField(); i++ {
		fieldName := pReflection.Type().Field(i).Name
		fieldValue := pReflection.Field(i).Interface()

		var formattedValue string
		if fieldName == "ReqID" {
			formattedValue = fmt.Sprintf("%d", fieldValue)
		} else {
			formattedValue = fmt.Sprintf("%s", fieldValue)
		}
		parameters = append(parameters, fmt.Sprintf("%s=%s", fieldName, formattedValue))
	}

	return strings.Join(parameters, "&")
}

func NewPendingRequestParams(reqID int) *PendingRequestParams {
	return &PendingRequestParams{
		Mode:     "chkpnd",
		ReqID:    reqID,
		SaveCert: "yes",
	}
}
