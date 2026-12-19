# Test-CertificateChain.ps1

Checks that a certificate chains to a trusted root and is not revoked. The certificate can come from a certificate store, a file, the pipeline or a TLS endpoint such as a web site or an LDAPS port. It changes nothing.

The chain is built by Windows on the server that runs the check, the same way Windows and .NET apps build it. So the result tells you whether that server trusts the certificate and can reach the CRL and OCSP addresses in it. Use `-ComputerName` to run the check on other servers.

## Input

You can give the script certificates in four ways.

- **A store.** With no input at all, it checks every certificate in the local machine Personal (My) store. Use `-StoreName` for another store, or `-Thumbprint` for single certificates. Without `-StoreName`, a thumbprint is looked up in every local machine store.
- **Files.** `-Path` reads DER and Base64 (PEM) .cer and .crt files and .p7b bundles. When a file holds a whole chain, the CA certificates in it are used as intermediates and only the end certificate is checked.
- **Certificate objects** from the pipeline, for example from `Get-ChildItem Cert:\LocalMachine\My`.
- **Endpoints.** `-Endpoint` takes a host name, `host:port` or a URL such as `https://www.contoso.com` or `ldaps://dc01.contoso.com`. The script connects, reads the certificate the server sends and checks it with the intermediates the server sent, like a client would. It also checks that the host name is in the certificate. The service has to start TLS straight away. Services that switch to TLS later, such as SMTP with STARTTLS or RDP, aren't supported.

With `-ComputerName`, a thumbprint or store is read on the remote server. Files and certificate objects are read on your machine and sent to the remote server. An endpoint is contacted from the remote server.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The chain doesn't build to a trusted root. |
| High | A certificate in the chain is revoked, expired or not yet valid, or has a bad signature. |
| High | The certificate is not valid for `-Purpose`. |
| High | The host name of an endpoint is not in its certificate. |
| High | The certificate, file or endpoint can't be read. |
| Medium | Revocation could not be checked. This usually means a CRL or OCSP address can't be reached from the server. |
| Medium | A certificate in the chain expires within `-WarningDays` days (30 by default). |
| Medium | A certificate below the root is signed with SHA-1 or MD5, or has an RSA key under 2048 bits. |
| Medium | An endpoint didn't send its intermediate CA certificates. Clients that can't download them will fail. This is only checked in PowerShell 7. |
| Info | Revocation was not checked because `-RevocationMode` is NoCheck. |

Severity is OK when nothing was found.

## Output

The script returns one object per certificate. The console shows the severity, server, target, subject, days left and findings. Every object also has these properties:

- `Chain` lists each certificate from the one checked up to the root, with its role, thumbprint, expiry date, signature, key and status.
- `ChainValid` and `ChainStatus` show what Windows reported for the whole chain.
- `CrlUrls`, `OcspUrls` and `CAIssuerUrls` show the revocation and issuer addresses in the certificate.
- `DnsNames`, `HostName`, `HostNameMatch`, `TlsProtocol` and `SentCertificates` are filled in for endpoints.
- `Error` says why a certificate or endpoint could not be checked.

Use `Format-List *` to see them all, or `Export-Csv` to save them.

## Things to know

- Revocation is checked online by default. Windows caches CRLs and OCSP answers, so a server can pass for a while after a CRL address stops working. Use `-RevocationMode Offline` to check only against what is cached, or NoCheck to skip revocation.
- `-TimeoutSeconds` (10 by default) applies to the connection, the TLS handshake and each CRL or OCSP download.
- Endpoints are checked for server authentication by default. Other certificates are checked for any purpose unless you set `-Purpose`.
- To check a server behind a load balancer, connect to its IP address and use `-ServerName` for the site name.
- The objects from Get-IisBindingCertificate.ps1 can be piped in. The thumbprint and server of each binding are used.
- Computers from `Get-ADComputer` can be piped in. Each one's Personal store is checked on that computer.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- Read access to the certificate stores you check. Local machine stores need an elevated session for some certificates.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check every certificate in the local machine Personal store
.\Test-CertificateChain.ps1

# Check a web site and an LDAPS port
.\Test-CertificateChain.ps1 -Endpoint www.contoso.com, ldaps://dc01.contoso.com

# Check the local certificates that have a private key
Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.HasPrivateKey } | .\Test-CertificateChain.ps1

# Check whether two web servers trust a certificate file and can check its revocation
.\Test-CertificateChain.ps1 -Path C:\Temp\web.cer -ComputerName WEB01, WEB02 -Purpose ServerAuth

# List the certificates in the WebHosting store on two servers that have a serious problem
.\Test-CertificateChain.ps1 -ComputerName WEB01, WEB02 -StoreName WebHosting | Where-Object { $_.Severity -eq 'High' }

# Check one member of a load balanced farm by IP address
.\Test-CertificateChain.ps1 -Endpoint 10.0.0.21 -ServerName www.contoso.com

# Check every endpoint in a text file, one per line, and save the results
Get-Content -Path .\sites.txt | .\Test-CertificateChain.ps1 -WarningDays 60 |
    Select-Object -Property Target, Severity, Subject, NotAfter, @{ Name = 'Findings'; Expression = { $_.Findings -join ' | ' } } |
    Export-Csv -Path .\chains.csv -NoTypeInformation

# Show the chain for one site
(.\Test-CertificateChain.ps1 -Endpoint www.contoso.com).Chain | Format-Table
```
