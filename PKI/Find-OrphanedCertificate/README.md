# Find-OrphanedCertificate.ps1

Finds stale certificates: ones in the local machine certificate stores that no known service on the server uses. It changes nothing.

Servers collect certificates over the years. Old ones stay behind after a renewal, test certificates are never cleaned up, and expired ones pile up. This script shows which certificates are in use and by what, and gives you a short list of the rest to look into.

It can't prove that a certificate is unused. Any program can open a certificate store and pick a certificate in its own way, and Windows keeps no list of them. See [What it can't see](#what-it-cant-see) before you remove anything.

In AD CS an orphaned certificate is something else: one that a CA issued but that is missing from the CA database, for example after the database was restored from a backup. This script doesn't look for those.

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

### Third-party applications

Add `-CheckApplication` to also look for signs that a third-party or in-house application uses a certificate:

| Where | What it reads |
| --- | --- |
| Configuration files | Files such as `.config`, `.json`, `.xml`, `.ini`, `.conf`, `.yaml` and `.properties` that hold the SHA-1 or SHA-256 thumbprint. It searches Program Files, ProgramData, inetpub, the folders of IIS applications and the folders services run from. Use `-ApplicationPath` to add more folders. Files over 5 MB, log files, and the folders of development tools such as Visual Studio and the Windows SDK are skipped. |
| Registry | Values that hold the thumbprint under `HKLM\SOFTWARE` and in the settings of services. |
| TLS ports | The certificate each program shows on the TCP ports it listens on. This finds programs that pick a certificate by name or keep their settings in a database. |

This can take several minutes on a server with a lot of software. The script connects to each listening port from the server itself, so a program may log a failed connection. That is why the check is off by default.

A match counts as in use, and UsedBy says where it was found. A thumbprint can be left over from an old configuration, so look at the file or value when you expected the certificate to be stale.

### Who can read the private key

KeyReaders lists the accounts that can read the private key, other than SYSTEM and Administrators. Someone usually gave them access because an application needs the certificate. A stale certificate with KeyReaders gets a note, also without `-CheckApplication`.

### What it can't see

Even with `-CheckApplication`, the script can't find these uses:

- A program that picks a certificate by subject, issuer, serial number or friendly name, unless it shows the certificate on a TLS port while the script runs.
- A certificate used only as a client certificate, for signing or for decrypting data.
- A setting in a database, in an encrypted or binary file, in a user's profile or on another computer. Exchange keeps its transport certificate in Active Directory, for example.
- A program that is stopped, runs only now and then, or starts TLS after a plain text greeting, such as SMTP with STARTTLS.

### How certificates are matched

A certificate is matched by its thumbprint. If the same certificate is in two stores and one copy is used, both copies count as in use.

## What it reports

The script returns one object per certificate it found no use for. Add `-IncludeInUse` to get every certificate, with the services that use it in the UsedBy property.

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

Treat Unused as "worth a look", not "safe to delete". Ask the owner of the server, and export a certificate with its private key before you remove it.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the certificates on this server that no known service uses
.\Find-OrphanedCertificate.ps1

# Also look for third-party applications that use a certificate
.\Find-OrphanedCertificate.ps1 -CheckApplication

# Search two more folders, and show why each certificate is listed
.\Find-OrphanedCertificate.ps1 -ApplicationPath D:\Apps, E:\Tomcat |
    Format-List -Property Subject, Status, KeyReaders, Notes

# List every certificate on two servers and what uses it
.\Find-OrphanedCertificate.ps1 -ComputerName WEB01, WEB02 -IncludeInUse | Format-List

# Check the Remote Desktop store as well
.\Find-OrphanedCertificate.ps1 -StoreName My, WebHosting, 'Remote Desktop'

# Find expired and replaced certificates on every server in the domain and save them to a CSV file
Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' |
    .\Find-OrphanedCertificate.ps1 -AcceptDisclaimer |
    Where-Object { $_.Status -in 'Expired', 'Replaced' } |
    Select-Object -Property ComputerName, Store, Status, Thumbprint, Subject, NotAfter, @{ Name = 'Notes'; Expression = { $_.Notes -join ' ' } } |
    Export-Csv -Path .\stale-certificates.csv -NoTypeInformation
```
