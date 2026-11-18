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
