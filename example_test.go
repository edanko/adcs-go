package adcs_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/edanko/adcs-go"
)

// ExampleNew shows the configuration of a client. New validates the
// configuration but makes no network call, so this example needs no server.
func ExampleNew() {
	client, err := adcs.New(adcs.Config{
		BaseURL:  "https://ca.example.com/certsrv/",
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
		// When the CA signs its own enrollment server, trust it with RootCAPEM
		// or RootCAs. RootCAPEM must hold a real certificate: a bundle from
		// which nothing can be parsed is rejected instead of silently trusting
		// nothing.
	})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(client != nil)

	// Output: true
}

// ExampleParseTemplateValue decodes the option value the enrollment server uses
// to describe a certificate template.
func ExampleParseTemplateValue() {
	const value = "E;WebServer;1;1;0;16;0;0;" +
		"Microsoft Software Key Storage Provider;1.3.6.1.4.1.311.21.7;1;0;0;Web Server"

	template, err := adcs.ParseTemplateValue(value)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("name:", template.Name)
	fmt.Println("display:", template.DisplayName)
	fmt.Println("key spec:", template.KeySpec)
	fmt.Println("key flags:", template.KeyFlags)
	fmt.Println("exportable:", template.PrivateKeyFlags&adcs.PrivateKeyFlagExportable != 0)
	fmt.Println("oid:", template.OID)

	// Output:
	// name: WebServer
	// display: Web Server
	// key spec: RSA
	// key flags: Signature
	// exportable: true
	// oid: 1.3.6.1.4.1.311.21.7
}

// ExampleClient_ListTemplates lists the templates a certificate authority
// offers. The template selector is the only part of the enrollment interface
// that is worth parsing up front: the names it returns are the values accepted
// by [adcs.Client.SubmitRequest].
func ExampleClient_ListTemplates() {
	const page = `<form><select name=lbCertTemplate id=lbCertTemplateID>
<option value="E;WebServer;1;1;0;16;0;0;Microsoft Software Key Storage Provider;1.3.6.1.4.1.311.21.7;1;0;0;Web Server">Web Server</option>
<option value="O;OfflineRouter;2;2;32;0;1;1;Microsoft RSA SChannel Cryptographic Provider;;0;0;0;Offline Router">Offline Router</option>
<option value="X">(No templates are available)</option>
</select></form>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer server.Close()

	client, err := adcs.New(adcs.Config{BaseURL: server.URL + "/certsrv/"})
	if err != nil {
		fmt.Fprintln(os.Stderr, "new client:", err)
		return
	}

	templates, err := client.ListTemplates(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "list templates:", err)
		return
	}

	for _, template := range templates {
		fmt.Printf("%s (%s)\n", template.Name, template.DisplayName)
	}

	// Output:
	// WebServer (Web Server)
	// OfflineRouter (Offline Router)
}

// ExampleNewPolicyClient shows how a policy service endpoint is configured. Like
// [adcs.New], the constructor validates the configuration but performs no
// network call, so this example needs no server.
func ExampleNewPolicyClient() {
	client, err := adcs.NewPolicyClient(adcs.Config{
		// The full service endpoint, not the virtual directory: CEP
		// deployments name their directories after the authentication they use.
		BaseURL:  "https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP",
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
	})
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println(client != nil)

	// Output: true
}

// ExamplePolicyClient_GetPolicies discovers the certificate templates an
// enrollee may request and the enrollment service that issues them, which is
// what the -ces-url of the command-line tool is.
func ExamplePolicyClient_GetPolicies() {
	const response = `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">` +
		`<s:Body><GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">` +
		`<response><policyID>{11111111-2222-3333-4444-555555555555}</policyID>` +
		`<policiesNotChanged>false</policiesNotChanged><policies><policy>` +
		`<policyOIDReference>0</policyOIDReference><cAs><cAReference>0</cAReference></cAs>` +
		`<attributes><commonName>WebServer</commonName><policySchema>1</policySchema>` +
		`<permission><enroll>true</enroll><autoEnroll>false</autoEnroll></permission>` +
		`<revision><majorRevision>4</majorRevision></revision></attributes></policy></policies></response>` +
		`<cAs><cA><uris><cAURI><clientAuthentication>2</clientAuthentication>` +
		`<uri>https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES</uri>` +
		`<priority>1</priority><renewalOnly>false</renewalOnly></cAURI></uris>` +
		`<enrollPermission>true</enrollPermission><cAReferenceID>0</cAReferenceID></cA></cAs>` +
		`<oIDs><oID><value>1.3.6.1.4.1.311.21.8.1.1.1.16</value><group>9</group>` +
		`<oIDReferenceID>0</oIDReferenceID><defaultName>WebServer</defaultName></oID></oIDs>` +
		`</GetPoliciesResponse></s:Body></s:Envelope>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client, err := adcs.NewPolicyClient(adcs.Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "new policy client:", err)
		return
	}

	policies, err := client.GetPolicies(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, "get policies:", err)
		return
	}

	for _, policy := range policies.Policies {
		fmt.Printf("%s: enroll=%t ces=%s\n",
			policy.Name, policy.Enroll, policy.Authorities[0].URIs[0].URL)
	}

	// Output:
	// WebServer: enroll=true ces=https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES
}

// ExampleEnrollmentClient_CheckRequest asks a pending request for its state. The
// enrollment service answers "Taken Under Submission" until an approval is
// recorded, and the certificate once it is.
func ExampleEnrollmentClient_CheckRequest() {
	const response = `<?xml version="1.0" encoding="utf-8"?>` +
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>` +
		`<RequestSecurityTokenResponseCollection xmlns="http://docs.oasis-open.org/ws-sx/ws-trust/200512">` +
		`<RequestSecurityTokenResponse><DispositionMessage xml:lang="en-US" ` +
		`xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">Taken Under Submission` +
		`</DispositionMessage><RequestID ` +
		`xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollment">42</RequestID>` +
		`</RequestSecurityTokenResponse></RequestSecurityTokenResponseCollection>` +
		`</s:Body></s:Envelope>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()

	client, err := adcs.NewEnrollmentClient(adcs.Config{
		BaseURL:  server.URL,
		Username: `EXAMPLE\svc-adcs`,
		Password: "changeme",
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "new enrollment client:", err)
		return
	}

	checked, err := client.CheckRequest(context.Background(), 42)
	if err != nil {
		fmt.Fprintln(os.Stderr, "check request:", err)
		return
	}

	fmt.Printf("request %d: %v (%s)\n", checked.RequestID, checked.Status, checked.DispositionMessage)

	// Output:
	// request 42: pending (Taken Under Submission)
}
