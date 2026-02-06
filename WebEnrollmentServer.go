package adcs

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	ntlmssp "github.com/Azure/go-ntlmssp"
)

// WebEnrollmentServer structure defines the ADCS web enrollment server
type WebEnrollmentServer struct {
	URL                 string
	Username            string
	Password            string
	Timeout             time.Duration
	InsecureSkipVerify  bool
	RootCertificateFile string
	rootCertPool        *x509.CertPool
}

func NewWebEnrollmentServer(url, username, password string) *WebEnrollmentServer {
	return &WebEnrollmentServer{
		URL:      url,
		Username: username,
		Password: password,
		Timeout:  30 * time.Second,
	}
}

// SubmitNewRequest will submit the WebEnrollment reqest and populate the object with the response
func (wes *WebEnrollmentServer) SubmitNewRequest(ctx context.Context, incsr []byte, template string) (WebEnrollmentResponse, error) {
	wer := WebEnrollmentNewRequest{
		webenrollmentserver: wes,
		csr:                 incsr,
		template:            template,
	}
	response, err := wer.Submit(ctx)
	if err != nil {
		return WebEnrollmentResponse{}, err
	}

	return response, nil
}

// CheckPendingRequest will check to see if the request has been completed or not.
func (wes *WebEnrollmentServer) CheckPendingRequest(ctx context.Context, requestid int) (WebEnrollmentResponse, error) {
	wer := WebEnrollmentPendingRequest{
		webenrollmentserver: wes,
		requestid:           requestid,
	}
	response, err := wer.Submit(ctx)
	if err != nil {
		return WebEnrollmentResponse{}, err
	}
	return response, nil
}

func (wes WebEnrollmentServer) newCertificateRequestURL() string {
	return fmt.Sprintf("%s/certfnsh.asp", wes.URL)
}

func (wes WebEnrollmentServer) newCertificateResponseURL() string {
	return fmt.Sprintf("%s/certnew.cer", wes.URL)
}

func (wes WebEnrollmentServer) newCertificateChainURL() string {
	return fmt.Sprintf("%s/certnew.p7b", wes.URL)
}

func (wes WebEnrollmentServer) newCRLURL() string {
	return fmt.Sprintf("%s/certcrl.crl", wes.URL)
}

func (wes WebEnrollmentServer) newTemplatePageURL() string {
	return fmt.Sprintf("%s/certrqxt.asp", wes.URL)
}

func (wes *WebEnrollmentServer) NewClient() *http.Client {
	transport := &http.Transport{
		TLSNextProto: map[string]func(authority string, c *tls.Conn) http.RoundTripper{},
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: wes.InsecureSkipVerify,
	}

	if wes.RootCertificateFile != "" {
		if wes.rootCertPool == nil {
			certPool, err := wes.loadRootCertificates()
			if err == nil {
				tlsConfig.RootCAs = certPool
			}
		} else {
			tlsConfig.RootCAs = wes.rootCertPool
		}
	}

	transport.TLSClientConfig = tlsConfig

	client := &http.Client{
		Transport: ntlmssp.Negotiator{
			RoundTripper: transport,
		},
	}

	if wes.Timeout > 0 {
		client.Timeout = wes.Timeout
	}

	return client
}

func NewClient() *http.Client {
	return &http.Client{
		Transport: ntlmssp.Negotiator{
			RoundTripper: &http.Transport{
				TLSNextProto: map[string]func(authority string, c *tls.Conn) http.RoundTripper{},
			},
		},
	}
}

func (wes *WebEnrollmentServer) loadRootCertificates() (*x509.CertPool, error) {
	certPool := x509.NewCertPool()

	if wes.RootCertificateFile != "" {
		certData, err := os.ReadFile(wes.RootCertificateFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read root certificate file: %w", err)
		}

		if !certPool.AppendCertsFromPEM(certData) {
			return nil, errors.New("failed to append root certificate to pool")
		}
	}

	return certPool, nil
}

func (wes *WebEnrollmentServer) LoadRootCertificate(certData []byte) error {
	certPool := x509.NewCertPool()

	if !certPool.AppendCertsFromPEM(certData) {
		return errors.New("failed to append root certificate to pool")
	}

	wes.rootCertPool = certPool
	return nil
}

func (wes *WebEnrollmentServer) getCertificate(ctx context.Context, requestid string) ([]byte, error) {
	client := wes.NewClient()

	url := fmt.Sprintf("%s?ReqID=%s&Enc=b64", wes.newCertificateResponseURL(), requestid)

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.SetBasicAuth(wes.Username, wes.Password)
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, errors.New("unable to request certificate")
	}

	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)

	return buf.Bytes(), nil
}

func (wes *WebEnrollmentServer) getCertificateChain(ctx context.Context, requestid string) ([]byte, error) {
	client := wes.NewClient()

	url := fmt.Sprintf("%s?ReqID=%s&Enc=b64", wes.newCertificateChainURL(), requestid)

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.SetBasicAuth(wes.Username, wes.Password)
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, errors.New("unable to request certificate chain")
	}

	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)

	return buf.Bytes(), nil
}

func (wes *WebEnrollmentServer) getCRL(ctx context.Context) ([]byte, error) {
	client := wes.NewClient()

	url := wes.newCRLURL()

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.SetBasicAuth(wes.Username, wes.Password)
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, errors.New("unable to request CRL")
	}

	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)

	return buf.Bytes(), nil
}

func (wes *WebEnrollmentServer) GetCertificate(ctx context.Context, requestid int) ([]byte, error) {
	return wes.getCertificate(ctx, strconv.Itoa(requestid))
}

func (wes *WebEnrollmentServer) GetCACertificate(ctx context.Context) ([]byte, error) {
	return wes.getCertificate(ctx, "CACert")
}

func (wes *WebEnrollmentServer) GetCertificateChain(ctx context.Context, requestid int) ([]byte, error) {
	return wes.getCertificateChain(ctx, strconv.Itoa(requestid))
}

func (wes *WebEnrollmentServer) GetCRL(ctx context.Context) ([]byte, error) {
	return wes.getCRL(ctx)
}

func (wes *WebEnrollmentServer) ListTemplates(ctx context.Context) ([]string, error) {
	client := wes.NewClient()

	url := wes.newTemplatePageURL()

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.SetBasicAuth(wes.Username, wes.Password)
	resp, err := client.Do(req)

	if err != nil {
		return nil, err
	}

	if resp.StatusCode != 200 {
		return nil, errors.New("unable to request template page")
	}

	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)

	parser := NewParser(buf.Bytes())
	templates, err := parser.ParseTemplates()
	if err != nil {
		return nil, err
	}

	return templates, nil
}
