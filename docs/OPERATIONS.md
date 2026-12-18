# Operations

What is automated, what must be done by hand, and how to take the repository
live. The pipeline itself is described in [CI.md](CI.md); this page is the
runbook around it. For the architecture, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Automated vs manual

| Concern | Owner |
| --- | --- |
| Build, vet, tests, race detector, coverage floor | `.github/workflows/test.yml` |
| Linting | `.github/workflows/lint.yml` |
| govulncheck, gosec, CodeQL | `.github/workflows/security.yml` |
| Release on tag | `.github/workflows/release.yml` + `.goreleaser.yml` |
| Dependency updates | `renovate.json` (needs the Renovate app installed) |
| **History sanitisation before the first push** | **manual, once, before publication** |
| **Repository settings** | **manual, once** |
| **Secrets for live tests** | **manual, optional** |
| **Cutting a release** | **manual: push a tag** |
| **Credential rotation** | **manual, on your schedule** |

## Before the first push: sanitise the history

The working tree is already clean, but the legacy history is not. A deleted
scratch helper (`cmd/submit`) and a build script (`tools/buildall.sh`) are still
reachable in commits that predate the rewrite, and the helper carried a real
credential, a real certificate signing request and an internal hostname.

Publishing that history would publish a working credential. Treat this as a
release blocker, and treat the credential as compromised regardless: a history
rewrite does not retract objects that already reached any remote, fork or cache.
Rotate it.

The procedure, after the rewrite is committed and the tree is final:

1. **Back up first**, outside the repository:

   ```bash
   git bundle create /path/outside/repo/adcs-preclean.bundle --all
   ```

2. **Remove the offending paths from every commit:**

   ```bash
   git filter-repo --path cmd/ --invert-paths --path tools/ --invert-paths
   ```

3. **Scan every object, not just the working tree.** The scan patterns are the
   credential and identity strings from the incident record — keep them out of
   this file:

   ```bash
   git rev-list --all --objects | git cat-file --batch-check
   git grep -I -n -e '<pattern-from-incident-record>' $(git rev-list --all)
   ```

   The scan must find no credential, no real certificate request
   (`BEGIN CERTIFICATE REQUEST`) outside synthetic test fixtures, no internal
   hostname and no private address.

4. **Repack and confirm the paths are gone:**

   ```bash
   git gc --prune=now --aggressive
   git log --all --oneline -- cmd/ tools/
   ```

   The last command must print nothing.

5. **Push with a lease**, then set up the repository:

   ```bash
   git push --force-with-lease origin main
   ```

Only after that is done should the first tag be created, and only after the
first CI run on `main` is green. If the history was already pushed to a remote,
rotate the credential and treat the internal CA host as disclosed; a rewritten
history is not a recall.

`certsrv/` is a local reference copy of Microsoft's server sources. It must never
be tracked: it is not ours to redistribute and it carries deployment-specific
values. `.gitignore` excludes it; verify with `git log --all -- certsrv/`, which
must be empty.

## Go live, once

1. **Create the repository** and push:

   ```bash
   git remote add origin git@github.com:edanko/adcs-go.git
   git push -u origin main
   ```

   The first push is the first time CI runs. Watch `test.yml` and `lint.yml`
   before tagging anything: those are the only untested-by-construction parts of
   the setup.

2. **Protect `main`** (Settings → Branches → Add branch protection rule):

   - require the status checks listed under
     [Required status checks](CI.md#required-status-checks)
   - require branches to be up to date before merging
   - require conversation resolution
   - do not allow administrators to bypass
   - block force pushes and deletions

   The same settings from the command line, after the first push:

   ```bash
   gh api -X PUT repos/edanko/adcs-go/branches/main/protection --input - <<'JSON'
   {
     "required_status_checks": {
       "strict": true,
       "contexts": ["Test (Go 1.27)", "Test (Go stable)", "Lint"]
     },
     "enforce_admins": true,
     "required_pull_request_reviews": null,
     "restrictions": null,
     "allow_force_pushes": false,
     "allow_deletions": false,
     "required_conversation_resolution": true
   }
   JSON
   ```

   There is deliberately no required review: a sole maintainer cannot approve
   their own pull request, so requiring one would block every merge. Add it when
   a second person can review.

   Once this is in place, direct pushes to `main` are rejected, including your
   own — that is the protection working, not a misconfiguration:

   ```bash
   git switch -c fix/some-change
   git commit -am "fix: ..."
   git push -u origin fix/some-change
   gh pr create --fill
   gh pr merge --squash --delete-branch
   ```

3. **Settings → Actions → General**: set *Workflow permissions* to
   **Read repository contents**. The default is read-only (`contents: read`);
   `release.yml` is the only workflow with `contents: write`, and the
   gosec/CodeQL jobs additionally request `security-events: write` to upload
   SARIF into the Security tab.

4. **Settings → Code security**: enable **Dependabot alerts**, **private
   vulnerability reporting**, **secret scanning** and **secret scanning push
   protection**:

   ```bash
   gh api -X PUT repos/edanko/adcs-go/vulnerability-alerts
   gh api -X PATCH repos/edanko/adcs-go --input - <<'JSON'
   {
     "security_and_analysis": {
       "secret_scanning": {"status": "enabled"},
       "secret_scanning_push_protection": {"status": "enabled"}
     }
   }
   JSON
   ```

   Enable private vulnerability reporting as well, because `SECURITY.md` sends
   reporters to GitHub Security Advisories and that form is unavailable until
   the feature is on.

   Code scanning is free on public repositories; on a private one it needs
   GitHub Advanced Security, and the `Security` workflow skips CodeQL until you
   either make the repository public or set the `ENABLE_CODE_SCANNING`
   repository variable to `true`. On GitHub Free, secret scanning, push
   protection and branch protection are only available on public repositories,
   so a private staging repository will accept neither setting. That is why the
   private-then-public order works: exercise the pipeline privately, then apply
   the settings once the repository is public.

5. **Install the Renovate GitHub App** for the repository. `renovate.json`
   groups Go and GitHub Actions updates, pins actions to commit digests, and
   automerges patch/digest updates once the required checks pass.

6. **Optional — a live-CA test, run manually.** No workflow runs the integration
   test: live CA credentials in CI are a liability, so it stays a manual step.
   Locally, `make test-integration` skips when `ADCS_URL`, `ADCS_USERNAME` and
   `ADCS_PASSWORD` are all unset, and fails on a partial configuration. If you
   later add a CI job for it, it needs repository secrets `ADCS_URL`,
   `ADCS_USERNAME` and `ADCS_PASSWORD` (optionally `ADCS_TEMPLATE`,
   `ADCS_ROOT_CA`), with a dedicated service account whose role may only issue
   against the templates you intend to use.

## First release

The first tag is `v1.0.0`. It is a new module path, so semantic-version history
starts here even though the code descends from `jimmypw/adcs` v1.2.0; the
changelog records that lineage.

```bash
git tag -a v1.0.0 -m "v1.0.0"
git push origin v1.0.0
```

`release.yml` then runs GoReleaser, which builds `adcscli` for the configured
platform matrix and publishes a GitHub Release with:

- archives named `adcs-go_1.0.0_<os>_<arch>.tar.gz` (`zip` on Windows), each
  containing the `adcscli` binary, `LICENSE`, `README` and `CHANGELOG`;
- `adcs-go_1.0.0_checksums.txt`, for `sha256sum -c`;
- a changelog grouped from Conventional Commit prefixes.

The library itself is consumed with
`go get github.com/edanko/adcs-go@v1.0.0`; the binaries are for people who want the
CLI without a toolchain.

Afterwards verify, in this order:

1. the Release page exists and the grouped changelog is correct;
2. the archive names and the checksum file match the template above, and
   `sha256sum -c adcs_1.0.0_checksums.txt` passes on one downloaded archive;
3. `https://pkg.go.dev/github.com/edanko/adcs-go` renders the API docs;
4. the README badges resolve (CI, Go Reference, Go version, license, Go Report
   Card) — they are dead links until the release and the first CI run exist.

Releases after the first follow the same sequence: stamp the CHANGELOG's
`Unreleased` heading with the new version and date (and move the `Unreleased`
comparison link), get the change merged to `main`, wait for the CI run on that
commit, then tag and push. `v1.1.0` was the first of those: the CEP, CES and
SCEP clients with key-based renewal and every authentication mode. `v1.2.0`
followed with endpoint selection, `Renewal.CSR` and a corrected SCEP API; a
release that changes an API introduced in an earlier 1.x release opens its
CHANGELOG with a `Breaking changes vs <previous>` section, as `v1.2.0` does.

## Running the integration test against a lab CA

The integration tests are behind the `integration` build tag, and each skips when
its own endpoint variable is unset: `TestIntegration` for web enrollment,
`TestIntegrationCEP` for the policy service (read-only) and `TestIntegrationCES`
for the enrollment service. `TestIntegration` submits a real request, and
`TestIntegrationCES` does too when `ADCS_CES_ENROLL` is set; point them at a lab
CA only, never at a production CA with a production account.

```sh
export ADCS_URL="https://ca.example.com/certsrv/"
export ADCS_USERNAME="EXAMPLE\\svc-adcs"
export ADCS_PASSWORD="changeme"
export ADCS_TEMPLATE="WebServer"          # optional
export ADCS_INSECURE="false"              # optional, never in production
export ADCS_ROOT_CA="/path/to/lab-root.pem"  # optional, trust the lab CA

export ADCS_CEP_URL="https://ca.example.com/ADPolicyProvider_CEP_Kerberos/service.svc/CEP"
export ADCS_CES_URL="https://ca.example.com/ca-ca_CES_Kerberos/service.svc/CES"
export ADCS_CES_TEMPLATE="WebServer"      # optional, default WebServer
export ADCS_CES_REQUEST_ID="42"           # optional, check an existing request
export ADCS_CES_ENROLL="1"                # opt-in: SUBMITS a request and creates it on the CA
export ADCS_CEP_USERNAME_URL="https://ca.example.com/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP"
export ADCS_CES_USERNAME_URL="https://ca.example.com/ca-ca_CES_UsernamePassword/service.svc/CES"

export ADCS_KERBEROS_REALM="EXAMPLE.COM"   # enables the live Kerberos test
export ADCS_KERBEROS_CONFIG="/etc/krb5.conf"  # optional; DNS SRV discovery otherwise
export ADCS_KERBEROS_SPN="HTTP/ca.example.com"  # optional; default is HTTP/<host>

export ADCS_DIGEST_USERNAME='EXAMPLE\digest'  # enables the live Digest test
export ADCS_DIGEST_PASSWORD="changeme"     # account stored with reversible encryption

export ADCS_CLIENT_CERT="/path/to/client.pem"   # enables the live certificate-auth tests
export ADCS_CLIENT_KEY="/path/to/client.key"
export ADCS_CEP_CERTIFICATE_URL="https://ca.example.com/KeyBasedRenewal_ADPolicyProvider_CEP_Certificate/service.svc/CEP"
export ADCS_CES_CERTIFICATE_URL="https://ca.example.com/ca-ca_CES_Certificate/service.svc/CES"
export ADCS_CES_CERTIFICATE_TEMPLATE="ClientAuth"  # optional, default ClientAuth
export ADCS_CES_RENEWAL_URL="https://ca.example.com/ca-ca_CES_KeyBasedRenewal/service.svc/CES"
export ADCS_CES_RENEWAL_TEMPLATE="User"    # optional, default User

export ADCS_SCEP_URL="https://ca.example.com/certsrv/mscep/mscep.dll"  # enables the live SCEP test
export ADCS_SCEP_CHALLENGE="changeme"      # the challenge password the NDES admin page displays

go test -tags=integration -v ./...
# or
make test-integration
```

The CEP and CES tests are independent of `ADCS_URL`: a deployment can expose the
web services and not `certsrv`, or the other way round, so each family is skipped
on its own. The authentication tests are independent too, and have their own
*credentials* because they are not interchangeable: the Digest account must be
stored with reversible encryption, the Kerberos account must be in the configured
realm, and the username-token endpoints read `ADCS_USERNAME`/`ADCS_PASSWORD`.
`ADCS_CES_ENROLL` is the one switch that turns a read-only live test into a
write; leave it unset unless you intend to create a request, and expect a CA that
requires approval to answer `Taken Under Submission`.

`ADCS_INSECURE` and `ADCS_ROOT_CA` are alternatives. Prefer the lab CA's root
certificate: it exercises the same TLS-trust path a production consumer uses,
whereas `ADCS_INSECURE` proves nothing about verification. The web-enrollment
test skips when `ADCS_URL` is unset, the SOAP tests skip on their own endpoint
variables, and `make test-integration` additionally refuses a partial
configuration (a web or SOAP endpoint without `ADCS_USERNAME`/`ADCS_PASSWORD`, or
credentials without any endpoint). A SCEP/NDES endpoint (`ADCS_SCEP_URL`) is
enough on its own, because SCEP enrollment authenticates with its challenge
password; the SOAP and web tests still skip unless their own variables are set.
That keeps the tests safe to leave in a default `go test ./...` run.

Do not copy anything from a lab run into the repository: no certificate requests,
no issued certificates, no CRLs, no page dumps. Fixtures in `testdata/` are
synthetic by policy — see [ARCHITECTURE.md](ARCHITECTURE.md#testing-strategy).

## Operating against CEP and CES

The web-service endpoints are per-deployment. Their virtual directories are named
by the administrator and, by convention, encode the authentication they were
configured for (`..._Kerberos`, `..._UsernamePassword`), so there is no fixed
path below a host. Take the CEP and CES URLs from the deployment's configuration
or from the CEP answer; never derive one from the other, and never from the CA
host name.

Several authentication families exist and the endpoint decides which one
applies. The same CA normally exposes one virtual directory per family —
`..._Kerberos`, `..._UsernamePassword`, `..._Certificate` — and CEP advertises
each with its authentication type in `clientAuthentication`, so a discovery-first
client can pick one it can satisfy:

- **Transport authentication** (`..._Kerberos`): IIS Windows authentication. The
  client can use `AuthAuto` or `AuthNTLM` (the NTLM handshake the endpoint also
  accepts), or real Kerberos with `AuthKerberos`. This is the default and needs
  no further setup for NTLM.
- **Message authentication** (`..._UsernamePassword`): IIS is anonymous and the
  credentials travel as a WS-Security username token in the SOAP header, so the
  client uses `AuthUsernamePassword` (`-auth username`). The password is a
  plaintext token over TLS. A request without a token is refused with a SOAP
  fault (`An error occurred when verifying security for the message.`), not with
  `401`.
- **Certificate authentication** (`..._Certificate`, `KeyBasedRenewal_…_CEP_Certificate`
  and `<CA>_CES_KeyBasedRenewal`): the caller presents an X.509 client
  certificate in the TLS handshake, so the client uses `Config.ClientCertificate`
  (or `TLSConfig`) and `-client-cert`/`-client-key`. It is verified working end
  to end: CEP policy discovery, CES certificate-authentication enrollment, and
  key-based renewal (`EnrollmentClient.Renew`). See
  [PROTOCOL.md](PROTOCOL.md#certificate-authentication) and the
  [setup recipe](#certificate-authentication-with-key-based-renewal).
- **Digest** has no `clientAuthentication` bit: it is an IIS option on a virtual
  directory whose `clientAuthentication` already lets the caller reach it, and
  the client selects it with `AuthDigest` (`-auth digest`).

To add the username endpoints to an existing deployment:

```powershell
Install-AdcsEnrollmentPolicyWebService -AuthenticationType UserName `
    -SSLCertThumbprint <thumbprint> -Force
Install-AdcsEnrollmentWebService -AuthenticationType UserName `
    -CAConfig '<machine>\<CA-common-name>' `
    -ServiceAccountName '<DOMAIN\svc-ces>' -ServiceAccountPassword <secure-string> `
    -SSLCertThumbprint <thumbprint> -Force
```

The web service instance runs under its application pool, so the username
instance needs the pool to run as a domain service account; adding it next to an
existing Kerberos instance that shares the pool can fail with `SetApplication
PoolCredentials ... ERROR_INVALID_STATE (0x8007139f)`. The workaround is to set
the pool identity before installing (`Stop-WebAppPool`, then
`Set-ItemProperty IIS:\AppPools\WSEnrollmentServer -Name processModel.*`), or to
create the instance and update the CA's `msPKI-Enrollment-Servers` attribute
directly. Restart the CEP policy pool (`Restart-WebAppPool
WSEnrollmentPolicyServer`) after changing that attribute so the answer lists the
new endpoint with its authentication type.

- **A `404` from `policies` is an uninstalled feature, not a credential error.**
  The Certificate Enrollment Policy feature is optional on a CA; a policy
  endpoint that answers `404` means it was not installed, so there is nothing for
  the client to fix.
- **The compact request is the first thing that breaks after a refactor.** CES
  rejects an `AdditionalContext` whose `ContextItem` children are separated by
  whitespace with HTTP 500 and `The attributes are invalid.` — see
  [PROTOCOL.md](PROTOCOL.md#the-envelope-must-be-compact). If that error appears
  after a change to `soap.go` or `enrollment.go`, look for indentation in the
  request before looking anywhere else.
- **A fault is the service's own explanation.** For CES it surfaces as a
  `*DispositionError`: `Message` is the CA's reason text, for example
  `Denied by Policy Module  0x80094800, …`, and `RequestID` is the CA's request
  id when the detail block carries one. A denial matches `ErrRequestDenied`, any
  other reason is `StatusError` and matches `ErrUnexpectedResponse`. For CEP a
  fault has no disposition, so it surfaces as the fault error, its message
  carries the reason and it matches `ErrUnexpectedResponse`. Neither is retried.
- **An approval-required CA answers `Taken Under Submission`.** The client maps
  that to `StatusPending`, and the request stays pending until a manager approves
  it in the CA console; polling does not advance it. `CheckRequest` (CES) or
  `pending` (web enrollment) collects the certificate once it is approved.
- **The CES URL in a CEP answer can be on a different host** than the CEP
  endpoint — an LDAP-derived machine name while the service is reached by another
  name or an address is a common lab layout. Verify DNS and TLS trust for the CES
  host separately; the CEP connection says nothing about it.

### Certificate authentication with key-based renewal

Certificate authentication only works in key-based renewal (KBR) mode, and that
mode is chosen at install time. The verified configuration is:

1. **Install the CEP provider for KBR.** The `-KeyBasedRenewal` switch creates an
   instance named `KeyBasedRenewal_ADPolicyProvider_CEP_Certificate` and sets
   `KeyBasedRenewal=true` in its `appSettings`; that value is the quickest way to
   confirm the instance is configured for certificate authentication:

   ```powershell
   Install-AdcsEnrollmentPolicyWebService -AuthenticationType Certificate `
       -KeyBasedRenewal -SSLCertThumbprint <thumbprint> -Force
   ```

2. **Install the CES as renewal-only with key-based renewal.** The instance is
   named `<CA>_CES_KeyBasedRenewal`; certificate authentication succeeds against
   it, but a renewal is a separate authorization step (see
   [PROTOCOL.md](PROTOCOL.md#key-based-renewal-over-ces)):

   ```powershell
   Install-AdcsEnrollmentWebService -AuthenticationType Certificate `
       -RenewalOnly -AllowKeyBasedRenewal `
       -ServiceAccountName '<DOMAIN\svc-ces>' `
       -ServiceAccountPassword '<password>' `
       -CAConfig '<machine>\<CA-common-name>' `
       -SSLCertThumbprint <thumbprint> -Force
   ```

3. **Make the CES service account a member of the local `IIS_IUSRS` group.**

4. **Grant S4U2Self constrained delegation to the service account:**

   ```powershell
   Set-ADAccountControl -Identity '<svc-ces>' -TrustedToAuthForDelegation $True
   Set-ADUser -Identity '<svc-ces>' -Add @{
       'msDS-AllowedToDelegateTo' = @('HOST/<CA-host>', 'RPCSS/<CA-host>')
   }
   ```

5. **Enable handshake-time client-certificate negotiation** on the SSL binding,
   and use an application `sslFlags` that includes `SslNegotiateCert,
   SslRequireCert`:

   ```powershell
   netsh http show sslcert ipport=0.0.0.0:443
   netsh http update sslcert ipport=0.0.0.0:443 `
       certhash=<thumbprint> appid=<appid-guid> clientcertnegotiation=enable
   ```

6. **Keep the WCF binding's certificate mapping on**, with
   `mapClientCertificateToWindowsAccount="true"`; in a lab also set
   `revocationMode="NoCheck"`, because online revocation checks fail there.

7. **Permit key-based renewal on the template** and give the CES service account
   Read and Enroll on it and on the CA. The template also has to carry the Client
   Authentication EKU. Nothing in the client can compensate for a missing
   template permission.

In KBR mode, CEP "returns only certificate templates that are set for key-based
renewal", so `GetPolicies` may legitimately return no policies and no
authorities until a KBR template is configured. That is not an authentication
failure.

The renewal request itself is built by `EnrollmentClient.Renew`, which sends the
PKCS#7 document a renewal-only CES requires (see
[PROTOCOL.md](PROTOCOL.md#key-based-renewal-over-ces)); the CLI spells it
`enroll -renew-cert <old.pem> -renew-key <old-key.pem>`, with the pair given
together. If the server still refuses, it is the authorization step below, not
the format.

## SCEP/NDES enrollment

`TestIntegrationSCEP` enrolls against an NDES endpoint and gets a certificate
back when `ADCS_SCEP_CHALLENGE` carries the challenge password the registration
authority issues. The CLI wraps the same call as `scep-enroll` (and `scep-poll`
for a request the authority queued), taking `-scep-url`, `-csr`,
`-requestor-cert`, `-requestor-key` and `-challenge-stdin`; see the
[CLI recipes](EXAMPLES.md#cli-recipes). The NDES admin page (`https://<ca-host>/certsrv/mscep_admin/`)
displays it; on a lab that page answers a remote request with 401, so fetch it
from the server itself with default credentials and the host name the CA
certificate covers, for example from an elevated PowerShell on the CA host:

```powershell
$req = [System.Net.HttpWebRequest]::Create('https://<ca-host>/certsrv/mscep_admin/')
$req.UseDefaultCredentials = $true
$body = (New-Object System.IO.StreamReader($req.GetResponse().GetResponseStream())).ReadToEnd()
# The body names the enrollment challenge password.
```

The challenge may be reused and does not expire on a default NDES install.

Two server-side conditions decide whether a SCEP request is accepted:

- **The inner PKCS#10.** A PKCSReq's EnvelopedData content must be the raw
  PKCS#10; in a lab run a nested inner SignedData made NDES answer "cannot
  decode an X509 certificate request".
- **Authorization.** NDES accepts the request when it carries the challenge
  password, or when it is signed by a certificate that chains to a trusted root
  in the Enterprise store and whose subject/SAN match the request. The
  certificate path is the one a device that cannot hold a password uses. Do not
  copy the SID extension (`1.3.6.1.4.1.311.25.2`) from an issued certificate into
  a CSR: NDES rejects it with "contained a security identifier (SID) certificate
  extension".

A refusal is a `*DispositionError` wrapping `ErrRequestDenied`, with the
CertRep's failInfo and failInfoText in its `Message` and the transaction id in
its `TransactionID`, exactly as a refusal over the other protocols; any other
error means no usable CertRep was obtained. Do not put a challenge password in
the repository or shell history; pass it through `ADCS_SCEP_CHALLENGE` for the
test.

## Troubleshooting authentication

An authentication failure has one of two shapes: the deployment rejects the
mechanism (a `401`, a SOAP security fault, or a Kerberos status) or it accepts it
and then treats the caller as somebody else. The first is a configuration
mismatch between `Config.Auth` and the virtual directory; the second is usually a
mapping problem on the server.

**`invalid -auth`.** The CLI accepts `auto`, `basic`, `ntlm`, `username`,
`digest` and `kerberos` (case-insensitive, with `spnego` as an alias for
`kerberos`); anything else is a usage error naming that set. `digest` and
`kerberos` require a username and a password, and `kerberos` also needs
`-kerberos-realm` (or `ADCS_KERBEROS_REALM`) — that is the library's
`Config.KerberosRealm`, and the constructor rejects the mode without it.

**`STATUS_BAD_BINDINGS (0xC000035B)` with `-auth kerberos`.** The endpoint
enforces Extended Protection, and this client's Kerberos implementation
(`gokrb5`) does not compute a TLS channel binding. The server configuration that
triggers it is a WCF binding with
`<extendedProtectionPolicy policyEnforcement="Always" />` plus IIS
`windowsAuthentication` with `extendedProtection tokenChecking="Require"`.
Change those to `WhenSupported` and `Allow`, or use `-auth ntlm`, whose
implementation does provide the binding. There is no client-side switch that
makes Kerberos work against a site that requires the binding.

**`local error: tls: no renegotiation` with a client certificate.** IIS asked for
the certificate by TLS renegotiation, because the HTTP.sys SSL binding has
`clientcertnegotiation` disabled; Go's `crypto/tls` does not implement
renegotiation. Enable handshake-time negotiation and restart the site:

```powershell
netsh http show sslcert ipport=0.0.0.0:443
netsh http update sslcert ipport=0.0.0.0:443 `
    certhash=<thumbprint> appid=<appid-guid> clientcertnegotiation=enable
```

**`anonymous or un-authenticated caller` after a successful TLS handshake.** The
certificate was presented and accepted, but the instance was installed without
key-based renewal (`<add key="KeyBasedRenewal" value="false" />` in the
instance's `web.config`). This is the exact case Microsoft documents:
`-AllowKeyBasedRenewal` accepts "valid client certificates for authentication
that don't directly map to a security principal". Reinstall the CEP instance with
`-KeyBasedRenewal` and the CES instance with `-RenewalOnly -AllowKeyBasedRenewal`
(the [recipe above](#certificate-authentication-with-key-based-renewal)); also
check the WCF binding keeps `mapClientCertificateToWindowsAccount="true"`. A
*verified* request with a CA-issued certificate carrying the Client
Authentication EKU and a UPN SAN then returns HTTP 200 from
`GetPolicies`, and HTTP 403 without the certificate. The installation flags above
fix this symptom; it is a configuration error, not a limitation of the protocol.

**`Attempted to perform an unauthorized operation` from a certificate-mode CES.**
This is the *authentication* stage failing, and the usual cause is the WCF
binding rather than a permission: the `authentication` element must set
`mapClientCertificateToWindowsAccount="true"`. With `"false"` the service cannot
turn the client certificate into a Windows identity and every request fails at
`SecurityTokenService.CheckCaller`. A lab also needs `revocationMode="NoCheck"`.
Once those are set, certificate authentication is verified end to end: the
service issues a certificate and answers 403 when it is absent.

**A key-based renewal is refused as an invalid or new request.** The service
treats the document as a renewal only when the PKCS#10 carries the
`szOID_RENEWAL_CERTIFICATE` attribute (`1.3.6.1.4.1.311.13.1`) naming the
certificate being replaced, and when the token is a **version 1** (PKCS#7
v1.5) SignedData signed directly over the content with no signed attributes.
A CMS v3 document is rejected with `ASN1 bad tag value`; a v1 document without
the attribute is rejected with `the requested property value is empty`. The
request must also use the key of the certificate being renewed, and its template
must match that certificate — otherwise the CA denies it as `conflicting
certificate templates`.

**Digest answers `401` even though the password is right.** The challenge arrives
(so the vdir has Digest enabled) but the answer is computed from a password
recoverable on the server. Check, in order: the `Web-Digest-Auth` feature is
installed (`Install-WindowsFeature Web-Digest-Auth`), Digest authentication is
enabled on the virtual directory, and the account is stored with **reversible
encryption** (`Store password using reversible encryption`); an existing account
usually needs its password set again after that option is enabled. A
domain-joined IIS challenges with
`qop="auth", algorithm=MD5-sess, charset=utf-8, realm="Digest"`; the client
answers `qop=auth` with MD5, MD5-sess, SHA-256 or SHA-256-sess.

**SOAP fault `An error occurred when verifying security for the message.`** The
endpoint is installed with the username authentication type and the request
carried no usable WS-Security token. `-auth username` sends the plaintext token
the service accepts; a digested password is rejected. The URL must be `https`,
because the token is unprotected beyond TLS.

**A `401` that looks like a wrong password.** For NTLM the package cannot
distinguish a rejected credential from a hardened Extended Protection
requirement, because both answer `401`. For any mode, check the endpoint's
advertised type first: `adcscli policies` prints the authentication of each
endpoint in its AUTH column, one entry per endpoint in listing order with
`(renewal only)` marking endpoints that accept no new enrollment, and its CES URI
column names the highest-priority endpoint that is not renewal-only. A mode
mismatch — say `-auth username` against a `_Kerberos` directory — is far more
common than a bad password.

## When ADCS scraping breaks

The pages are not an API, so a Windows update, a different locale package or an
IIS customisation can change the markers the parser looks for. The symptom is
usually `StatusUnknown`, an empty template list, or an error that the request ID
could not be found.

1. **Capture the actual page**, with the raw HTML and the HTTP status, from the
   affected CA. Do not paste it into the repository; it can contain hostnames,
   account names and CA names.
2. **Reduce it to the smallest synthetic fixture** that reproduces the
   classification failure: the marker elements the parser uses, with placeholder
   values. Put it in `testdata/` only after it is synthetic.
3. **Decide which layer changed** using
   [ARCHITECTURE.md](ARCHITECTURE.md#page-classification): title text, body
   sentence, request-ID anchor, or disposition message.
4. **Add the new marker to the classification table**, keeping the priority
   order — out-of-band before issued, and title before body-sentence fallback.
5. **Add a table-test case and a regression fixture**, then run
   `go test -race ./...`.
6. **Update [PROTOCOL.md](PROTOCOL.md)** if the request shape or an endpoint
   changed, not only the parser.

If a page genuinely cannot be classified, prefer `StatusUnknown` with the
captured page available to the caller over guessing a status: a wrong
`StatusIssued` is worse than an explicit unknown.

## Ongoing maintenance

| Cadence | Task |
| --- | --- |
| Weekly | Review Renovate PRs. The `go` directive is excluded from them on purpose: bumping it drops older toolchains for every consumer, so it is a decision, not an update. |
| On every ADCS/IIS change in the environment | Run the integration test against the lab CA before rolling the client out; scraping breakage surfaces there first. |
| When the Security tab turns red | Triage gosec/CodeQL findings. `gosec` runs with `-no-fail` on purpose, so nothing blocks a merge; the SARIF results are the signal. |
| When a test fails on the coverage floor | The floor is 90% for the library package; a drop usually means new code arrived without tests. |
| On your credential policy | Rotate the ADCS service-account password. Use a dedicated account limited to the templates you issue against. |
| When the CA root is reissued | Deploy the new root alongside the old one and add both to `Config.RootCAs` before the CA switches, so connections survive the change. |
| When a new ADCS version ships | Re-read the server ASP sources if you have a licensed copy, and re-check the disposition codes and page markers. |

## Known gaps

- **The Renovate app still has to be installed** from its GitHub App page; there
  is no command-line equivalent. Until it is, `renovate.json` is inert.
- **The live-CA integration test is manual, by decision.** No workflow runs it:
  credentials for a real certificate authority in CI are a liability, and a
  failure there would block unrelated merges. Run `make test-integration` on
  demand, before a rollout and after an ADCS or IIS change.
- **No fixture from a real server.** By policy `testdata/` is synthetic, so a
  marker that only appears in a real page is discovered by a lab run, not by the
  unit tests.
- **Certificate authentication and key-based renewal are verified end to end.**
  `TestIntegrationCESCertificate` enrolls with a client certificate and checks
  that the request without one is refused; `TestIntegrationCESRenew` renews a
  live certificate and gets a different one back. What those runs do not cover
  is a CA that requires an officer to approve a request, which needs a
  ceremony outside the client.
- **Kerberos cannot satisfy a channel-binding requirement.** `gokrb5` does not
  compute a TLS channel binding, so a site that enforces Extended Protection
  (WCF `Always` with IIS `Require`) rejects real Kerberos with
  `STATUS_BAD_BINDINGS`. The only fixes are server-side settings or NTLM.
