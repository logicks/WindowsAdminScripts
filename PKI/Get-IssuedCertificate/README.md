# Get-IssuedCertificate.ps1

Lists certificates from the database of one or more Active Directory Certificate Services (ADCS) CAs. You can filter by template, requester, common name or expiry window. Use it to find the certificates that are about to expire, everything a template has issued, or everything one account has requested. It changes nothing.

It returns one object per certificate, so you can sort, group or export the results with the usual PowerShell commands.

## Filters

| To list | Use |
| --- | --- |
| Certificates that expire within a number of days | `-ExpiresWithinDays 30` |
| Certificates from a template | `-Template WebServer` (name, display name or OID) |
| Certificates an account requested | `-Requester 'CONTOSO\svc-*'` |
| Certificates for a name | `-CommonName '*.contoso.com'` |
| Certificates issued since a date | `-IssuedAfter 2026-01-01` |

You can combine them.

## How it works

The script reads the CA database through the same interface that `certutil -view` uses. By default it only returns issued certificates that haven't expired yet. Add `-IncludeExpired` for expired certificates and `-IncludeRevoked` for revoked ones. Denied and pending requests are never returned.

The template, date and status filters run on the CA, so only matching rows come back. `-Requester` and `-CommonName` accept wildcards. They are checked on the machine running the script after the rows come back. On a large CA, combine them with `-Template` or `-ExpiresWithinDays` so less data has to be read.

The database is read in pages, and each page opens a new view. This keeps every view short, so a large database doesn't run into the CA's view timeout.

A few things to know about the results:

- `-Template` takes the template name, its display name or its OID. The names come from Active Directory. If AD can't be read, the script warns and `-Template` has to match what the CA stores. That is the OID for version 2 and later templates and the name for version 1 templates.
- Certificates issued without a template, for example by a standalone CA, show a TemplateName of `<NoTemplate>`.
- Certificates from a template that was deleted from AD show a TemplateDisplayName of `<DELETED>`.
- Status is Valid, Expired or Revoked. DaysLeft is negative for expired certificates.
- `-IncludeCertificate` also reads the certificate itself. That adds the DNS names from the subject alternative name, the signature algorithm and the certificate object. It reads a lot more data, so filter as much as you can.

If a CA can't be reached, the script warns and carries on with the others. A summary at the end lists any CAs it skipped. Add `-FailOnIncomplete` to end with an error instead, for example in a scheduled task. The certificates from the other CAs still come out first. It also ends with an error in two other cases: when you filter by template, with `-Template` or from the pipeline, and the template names can't be read from AD, because certificates could be missed; and when `-IncludeCertificate` can't read a certificate. With `-CAConfig LocalActive` the warning and the error say when the CertSvc service on this computer is stopped.

The console shows a short table with the common name, requester, template, expiry date, days left, status and CA. Every other property is still on the objects. Use `Format-List *` or `Select-Object` to see them all.

## Output properties

| Property | What it holds |
| --- | --- |
| CertificationAuthority, ComputerName, ConfigString | The CA the certificate came from. |
| RequestID | The request ID in the CA database. |
| SerialNumber, Thumbprint | The serial number and SHA-1 thumbprint of the certificate. |
| CommonName | The common name from the subject. |
| RequesterName | The account that sent the request. |
| TemplateName, TemplateDisplayName, TemplateOID | The template the certificate was issued from. |
| NotBefore, NotAfter, DaysLeft | When the certificate is valid and how many days it has left. |
| Status, RevokedWhen, RevocationReason | Valid, Expired or Revoked, and when and why it was revoked. |
| PublicKeyLength | The key size in bits. |
| DnsNames, SignatureAlgorithm, Certificate | Only with `-IncludeCertificate`. |

## Working with Get-CATemplateDetails

The rows from [Get-CATemplateDetails.ps1](../Get-CATemplateDetails) name the CA and the template, so you can pipe them straight in. That lets you pick templates by their settings and then list the certificates behind them. The rows from this script can also be piped back in to run a second query on the same CAs and templates.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- A CA server, or a machine with the Certification Authority Tools from RSAT. They provide the COM object the script uses to read the CA database. On a server, install them with `Install-WindowsFeature RSAT-ADCS-Mgmt`. On Windows 10 or 11, use `Add-WindowsCapability -Online -Name Rsat.CertificateServices.Tools~~~~0.0.1.0`.
- A domain-joined machine, so the script can find the CAs and read template names from AD.
- The Read or Issue and Manage Certificates permission on each CA, so the script can read the CA database. Local administrators on the CA have it by default.
- Read access to the Certificate Templates container in the AD configuration partition, to show template names. Authenticated users have this by default.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Certificates on the default CA that expire in the next 30 days
.\Get-IssuedCertificate.ps1 -ExpiresWithinDays 30

# Certificates from one template that expire in the next 60 days
.\Get-IssuedCertificate.ps1 -Template WebServer -ExpiresWithinDays 60

# Web server certificates on every enterprise CA that expire in the next 60 days, exported to CSV
.\Get-IssuedCertificate.ps1 -CAConfig All -Template WebServer -ExpiresWithinDays 60 |
    Sort-Object -Property NotAfter |
    Export-Csv -Path C:\Reports\expiring-web.csv -NoTypeInformation

# Valid certificates that service accounts requested from one CA
.\Get-IssuedCertificate.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA' -Requester 'CONTOSO\svc-*'

# Wildcard certificates and the DNS names in each one
.\Get-IssuedCertificate.ps1 -CAConfig All -CommonName '*.contoso.com' -IncludeCertificate |
    Format-List -Property CommonName, DnsNames, NotAfter, CertificationAuthority

# Certificates expiring in 90 days from templates that allow private key export
.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.ExportKey } |
    .\Get-IssuedCertificate.ps1 -ExpiresWithinDays 90

# Certificates issued in the last year by template, including ones that have since expired
.\Get-IssuedCertificate.ps1 -CAConfig All -IncludeExpired -IssuedAfter (Get-Date).AddYears(-1) |
    Group-Object -Property TemplateDisplayName | Sort-Object -Property Count -Descending

# Revoked certificates and why they were revoked
.\Get-IssuedCertificate.ps1 -CAConfig All -IncludeRevoked -IncludeExpired |
    Where-Object { $_.Status -eq 'Revoked' } |
    Format-Table -Property CommonName, RevokedWhen, RevocationReason

# In a scheduled task: end with an error if a CA could not be read
.\Get-IssuedCertificate.ps1 -CAConfig All -ExpiresWithinDays 30 -FailOnIncomplete -AcceptDisclaimer
```
