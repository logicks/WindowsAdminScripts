# Get-IisBindingCertificate.ps1

Lists the certificate behind every HTTPS binding in IIS on one or more servers, and flags certificates that are expiring, weak or broken. It changes nothing.

It reads the bindings from IIS `applicationHost.config`, and the certificate each one really uses from the HTTP.sys SSL settings, the same list `netsh http show sslcert` shows. It reports when the two don't agree. The certificate itself is read from the local machine certificate store.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The certificate has expired, can't be found in the store, or has no private key. |
| High | HTTP.sys has no certificate for the binding, so HTTPS requests to it fail. |
| Medium | The certificate expires within `-WarningDays` days (30 by default). |
| Medium | The host name of the binding is not in the certificate. |
| Medium | The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits. |
| Medium | The certificate chain can't be built to a trusted root. |
| Medium | IIS and HTTP.sys name different certificates for the binding. |
| Low | The certificate is self-signed. |
| Info | The binding uses the Centralized Certificate Store. The script reports whether the .pfx file for the host name exists, but can't open it without its password. |

Revocation is not checked, so the script works on servers with no internet access.

To replace a certificate on every binding that uses it, see [Update-IisBindingCertificate.ps1](../Update-IisBindingCertificate).

## Output

The script returns one object per binding, with its certificate and findings, and writes no files of its own. Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to check only those sites. Pipe the bindings to [Update-IisBindingCertificate.ps1](../Update-IisBindingCertificate) to replace the certificate on exactly those bindings.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- IIS on each target server.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the HTTPS bindings on this server
.\Get-IisBindingCertificate.ps1

# List the bindings on a farm whose certificates expire within 60 days
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-IisBindingCertificate.ps1 -ComputerName $farm -WarningDays 60 | Where-Object { $_.DaysLeft -lt 60 }

# Get the thumbprints in use on a server
.\Get-IisBindingCertificate.ps1 -ComputerName WEB01.contoso.com | Select-Object -ExpandProperty Thumbprint -Unique
```
