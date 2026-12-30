# Get-CATemplateDetails.ps1

Lists the certificate templates each Active Directory Certificate Services (ADCS) CA publishes, and counts the valid certificates issued from each one. Each row also shows the template's settings from Active Directory, such as the validity and renewal periods, EKUs, subject name flags, key archival and export, manager approval, superseded templates and who can enroll.

It's useful when you want to know which templates are actually in use before you change or retire one, which templates still have live certificates after they were deleted from AD, and which published templates nobody uses.

## How it works

The script reads every certificate template from the Certificate Templates container in AD, and the list of templates each CA publishes. It then queries each CA's database for certificates that were issued and haven't expired yet, and counts them by template. Revoked, denied, pending and expired certificates aren't counted.

The database is read in pages of 50,000 rows. Each page opens a new view on the CA, so a large database doesn't run into the CA's view timeout. Memory use stays small because the script only keeps a count per template.

Which templates get a row:

| Template | Published | Issued | Listed |
| --- | --- | --- | --- |
| Published on the CA | True | 0 or more | Always. `-IssuedOnly` leaves out the ones with 0. |
| Not published now, but the CA still has valid certificates from it | False | 1 or more | Always |
| In AD, not published on the CA and never used there | False | 0 | Only with `-IncludeUnpublished` |

By default only the default CA is read. Use `-CAConfig All` to compare every CA, or give one by name in the form `server\CA name`. The published list should match the Certificate Templates folder in the Certification Authority console. With `-IncludeUnpublished` the list should match the Certificate Templates console.

A few things to know about the results:

- Issued counts certificates that are still valid. It is not everything the template ever issued.
- A template that was deleted from AD but still has valid certificates shows a TemplateDisplayName of `<DELETED>`. Add `-ExcludeDeleted` to leave those out.
- Certificates issued without a template, for example by a standalone CA, are grouped under `<NoTemplate>`.
- Templates with the DoNotPersistInDB flag never reach the CA database, so their certificates can't be counted.
- A CA that isn't registered in AD, such as a standalone CA, has no list of published templates. Published is empty for it.
- The EKU column shows the application policies for version 2 and later templates. A template with no EKU shows `None (any purpose)`, because a certificate without an EKU can be used for anything.
- The Permissions column lists the Read, Write, FullControl, Enroll and AutoEnroll rights for each account. Deny entries start with `Deny`. If your account can't read the permissions on a template, the column is empty and the script warns.

If a CA can't be queried, for example because its service is stopped, the script warns and carries on with the others. The templates that CA publishes are still listed, because they come from AD, but Issued is empty for them. An empty Issued means the count isn't known, and 0 means there are no valid certificates. Templates the CA no longer publishes can't be listed, and `-IssuedOnly` lists nothing for it.

`-CAConfig LocalActive` is for a CA that has to be running. If the CertSvc service on this computer is stopped, the script ends with an error that says so. Use `-CAConfig Local` to list the templates anyway.

A summary at the end lists any CAs that couldn't be queried. Add `-FailOnIncomplete` to end with an error instead, for example in a scheduled task. It also ends with an error when the permissions on a listed template can't be read. The export file and the rows that could be read still come out first.

The console shows a short table with the template, CA, whether it is published, issued count and validity period. Every other property is still on the objects. Use `Format-List *`, `Select-Object` or `-ExportPath` to see them all.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows, on a domain-joined machine.
- A CA server, or a machine with the Certification Authority Tools from RSAT. They provide the COM objects the script uses to read the CA. On a server, install them with `Install-WindowsFeature RSAT-ADCS-Mgmt`. On Windows 10 or 11, use `Add-WindowsCapability -Online -Name Rsat.CertificateServices.Tools~~~~0.0.1.0`.
- The Read or Issue and Manage Certificates permission on each CA, so the script can read the CA database. Local administrators on the CA have it by default.
- Read access to the Public Key Services container in the AD configuration partition. Authenticated users have this by default.
- `-CAConfig Prompt` uses Out-GridView, so it needs a machine with a desktop. It doesn't work on Server Core.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Templates the default CA publishes, and how many valid certificates each has
.\Get-CATemplateDetails.ps1

# One CA by name
.\Get-CATemplateDetails.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA'

# Every enterprise CA, exported to CSV
.\Get-CATemplateDetails.ps1 -CAConfig All -ExportPath C:\Reports\ca-templates.csv

# Published templates that have no valid certificates
.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.Published -and $_.Issued -eq 0 }

# Templates in AD that a CA doesn't publish
.\Get-CATemplateDetails.ps1 -CAConfig All -IncludeUnpublished | Where-Object { -not $_.Published }

# Certificates that expire in the next 90 days, by template
.\Get-CATemplateDetails.ps1 -CAConfig All -NotAfterMax (Get-Date).AddDays(90) -IssuedOnly

# Who can enroll in each template
.\Get-CATemplateDetails.ps1 -CAConfig All | Format-Table -Property TemplateName, Permissions -Wrap

# Published templates of CAs that could not be queried, so their count is not known
.\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.Published -and $null -eq $_.Issued }

# In a scheduled task: end with an error if anything could not be read
.\Get-CATemplateDetails.ps1 -CAConfig All -ExportPath C:\Reports\ca-templates.csv -FailOnIncomplete -AcceptDisclaimer
```
