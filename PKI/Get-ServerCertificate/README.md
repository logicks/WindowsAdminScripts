# Get-ServerCertificate.ps1

Lists the certificates in the local machine certificate stores on one or more servers. For each certificate it shows the expiry date, days left, key algorithm and size, signature algorithm, and whether the private key can be exported. It changes nothing.

It's useful for finding certificates that are about to expire before they cause an outage, and for finding weak or exportable keys across many servers at once.

## How it works

By default the script reads the stores that hold server certificates with private keys. These are My (Personal), WebHosting and Remote Desktop. A store that doesn't exist on a server is skipped. Use `-StoreName` to read other stores, such as Root or CA, or `*` for every store.

The local server is read directly. Other servers are read through PowerShell remoting, all at the same time. You can pipe server names in, or objects with a DNSHostName property, such as the output of `Get-ADComputer`.

The script returns one object per certificate. The console shows a short table with the server, subject, days left and severity. Every other property is still on the objects. Use `Format-List *`, `Select-Object` or `Where-Object` to see and filter them. Use `Export-Csv` or `ConvertTo-Json` to save them.

Each object has these properties: ComputerName, Store, Subject, FriendlyName, Issuer, Thumbprint, SerialNumber, NotBefore, NotAfter, DaysLeft, Status, KeyAlgorithm, KeySize, SignatureAlgorithm, HasPrivateKey, Exportable, KeyProvider, SelfSigned, IsCA, DnsNames, EnhancedKeyUsage, Template, Severity and Findings.

Status is Valid, Expiring, Expired or NotYetValid. Template shows the certificate template name when Windows can resolve it, and the template OID when it can't.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The certificate has expired. |
| Medium | The certificate expires within `-WarningDays` days (30 by default), or is not valid yet. |
| Medium | The certificate is signed with SHA-1 or MD5. Self-signed certificates such as roots are not flagged for this, because nothing checks their own signature. |
| Medium | The RSA or DSA key is under 2048 bits, or the ECDSA key is under 256 bits. |
| Low | The private key can be exported. |
| Low | A certificate in My, WebHosting or Remote Desktop is self-signed. |
| Info | The certificate has a private key, but the script could not open it to read the export setting. |

Revocation and chain trust are not checked, so the script works on servers with no internet access.

To see which IIS bindings use a certificate, see [Get-IisBindingCertificate.ps1](../../IIS/Get-IisBindingCertificate).

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- Local admin rights on each target server to read the export setting of private keys. Without them the script still lists the certificates, but Exportable is empty for keys the account can't open.
- WinRM enabled on the targets when you use `-ComputerName` with other servers. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the certificates in the My, WebHosting and Remote Desktop stores on this server
.\Get-ServerCertificate.ps1

# Show every property of each certificate
.\Get-ServerCertificate.ps1 | Format-List -Property *

# Certificates on two servers that expire within 60 days or have expired
.\Get-ServerCertificate.ps1 -ComputerName WEB01, WEB02 | Where-Object { $_.DaysLeft -lt 60 }

# Every domain server with an exportable private key, saved to CSV
Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' |
    .\Get-ServerCertificate.ps1 -AcceptDisclaimer |
    Where-Object { $_.Exportable } |
    Select-Object -Property ComputerName, Store, Subject, Thumbprint, NotAfter, KeyProvider |
    Export-Csv -Path .\ExportableKeys.csv -NoTypeInformation

# Root and intermediate CA certificates with a SHA-1 or MD5 signature
.\Get-ServerCertificate.ps1 -StoreName Root, CA | Where-Object { $_.SignatureAlgorithm -match 'sha1|md5' } |
    Format-Table -Property ComputerName, Store, Subject, SignatureAlgorithm

# Certificates issued from a given template, with their findings, as JSON
.\Get-ServerCertificate.ps1 -ComputerName WEB01 | Where-Object { $_.Template -eq 'WebServer' } | ConvertTo-Json
```
