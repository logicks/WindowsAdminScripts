# Find-OrphanedCertificate.ps1

Finds certificates in the local machine certificate stores that nothing on the server uses. It changes nothing.

Servers collect certificates over the years. Old ones stay behind after a renewal, test certificates are never cleaned up, and expired ones pile up. This script tells you which certificates are still used and by what, so you can clean up the rest with confidence.

## What it checks

By default the script looks at the My (Personal) and WebHosting stores. For each certificate it checks these places on the server:

| Where | What it reads |
| --- | --- |
| HTTP.sys | Every SSL binding, the same list `netsh http show sslcert` shows. This covers IIS, WinRM over HTTPS, AD FS, Web Application Proxy, RD Gateway, Reporting Services and anything else that serves HTTPS through HTTP.sys. |
| IIS | HTTPS and FTPS certificates in `applicationHost.config`, including shared configuration. |
| RDP | The certificate of each RDP listener. |
| LDAPS and Kerberos | On a domain controller, certificates in the NTDS service store. If that store is empty, the certificates the domain controller can pick for LDAPS by itself. Also certificates with the KDC Authentication EKU. |
| AD LDS | Certificates in the service store of each AD LDS instance. |
| SQL Server | The certificate set for each SQL Server instance. |
| WinRM | The certificate of each HTTPS listener. |
| SSTP VPN | The certificate set for the SSTP service of Routing and Remote Access. |
| AD CS | The CA certificates of a certification authority on the server. |
| AD FS | Token signing and decryption certificates, when the AD FS module is installed. |
| Other services | Any service certificate store that holds a copy of the certificate. |
| Entra ID and Intune | Device registration and enrollment certificates. Windows manages these itself, so they always count as in use. |

A certificate is matched by its thumbprint. If the same certificate is in two stores and one copy is used, both copies count as in use.

## What it reports

The script returns one object per certificate that nothing uses. Add `-IncludeInUse` to get every certificate, with the services that use it in the UsedBy property.

Each certificate that isn't in use gets one of these statuses:

| Status | Meaning |
| --- | --- |
| Expired | The certificate has expired. |
| Replaced | A newer certificate with the same subject is in use, or is in the store. This is usually the old certificate left behind after a renewal. |
| NoPrivateKey | The certificate has no private key, so no service on the server can use it. |
| NotForServers | The certificate's EKUs don't allow server authentication. Windows may still use it for things the script can't see, such as 802.1X, VPN or IPsec. |
| Unused | A server certificate that nothing the script checks uses. |

The Notes property explains each status. For a replaced certificate it names the newer certificate and what uses it.

The console shows a short table with the server, status, thumbprint and subject. Every other property is still on the objects. Use `Format-List *` or `Select-Object` to see them all, and `Export-Csv` to save them.

Some programs keep their certificate setting where the script can't read it. Exchange stores it in Active Directory, and some third party programs use their own files. Treat Unused as "worth a look", not "safe to delete", and export a certificate with its private key before you remove it.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the certificates on this server that nothing uses
.\Find-OrphanedCertificate.ps1

# List every certificate on two servers and what uses it
.\Find-OrphanedCertificate.ps1 -ComputerName WEB01, WEB02 -IncludeInUse | Format-List

# Check the Remote Desktop store as well
.\Find-OrphanedCertificate.ps1 -StoreName My, WebHosting, 'Remote Desktop'

# Find expired and replaced certificates on every server in the domain and save them to a CSV file
Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' |
    .\Find-OrphanedCertificate.ps1 -AcceptDisclaimer |
    Where-Object { $_.Status -in 'Expired', 'Replaced' } |
    Select-Object -Property ComputerName, Store, Status, Thumbprint, Subject, NotAfter, @{ Name = 'Notes'; Expression = { $_.Notes -join ' ' } } |
    Export-Csv -Path .\orphaned.csv -NoTypeInformation
```
