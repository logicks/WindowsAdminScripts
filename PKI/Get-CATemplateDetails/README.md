# Get-CATemplateDetails.ps1

Counts the valid issued certificates for each certificate template on one or more Active Directory Certificate Services (ADCS) CAs. Each row also shows the template's settings from Active Directory, such as the validity and renewal periods, EKUs, subject name flags, key archival and export, manager approval, superseded templates and who can enroll.

It's useful when you want to know which templates are actually in use before you change or retire one, which templates still have live certificates after they were deleted from AD, and which published templates nobody uses.

## How it works

The script reads every certificate template from the Certificate Templates container in AD. It then queries each CA's database for certificates that were issued and haven't expired yet, and counts them by template. Revoked, denied, pending and expired certificates aren't counted.

The database is read in pages of 50,000 rows. Each page opens a new view on the CA, so a large database doesn't run into the CA's view timeout. Memory use stays small because the script only keeps a count per template.

A few things to know about the results:

- A template that was deleted from AD but still has valid certificates shows a TemplateDisplayName of `<DELETED>`. Add `-ExcludeDeleted` to leave those out.
- Certificates issued without a template, for example by a standalone CA, are grouped under `<NoTemplate>`.
- Templates with the DoNotPersistInDB flag never reach the CA database, so their certificates can't be counted.
- `-IncludeUnused` adds a row with an Issued count of 0 for each template a CA publishes but has no valid certificates for.
- The EKU column shows the application policies for version 2 and later templates. A template with no EKU shows `None (any purpose)`, because a certificate without an EKU can be used for anything.
- The Permissions column lists the Read, Write, FullControl, Enroll and AutoEnroll rights for each account. Deny entries start with `Deny`.

If a CA can't be reached, the script warns and carries on with the others. A summary at the end lists any CAs it skipped.

The console shows a short table with the template, CA, issued count and validity period. Every other property is still on the objects. Use `Format-List *`, `Select-Object` or `-ExportPath` to see them all.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- The Read or Issue and Manage Certificates permission on each CA, so the script can read the CA database. Local administrators on the CA have it by default.
- Read access to the Public Key Services container in the AD configuration partition. Authenticated users have this by default.
- `-CAConfig Prompt` uses Out-GridView, so it needs a machine with a desktop. It doesn't work on Server Core.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Count certificates per template on the default CA
.\Get-CATemplateDetails.ps1

# Every enterprise CA, exported to CSV
.\Get-CATemplateDetails.ps1 -CAConfig All -ExportPath C:\Reports\ca-templates.csv

# Published templates that have no valid certificates
.\Get-CATemplateDetails.ps1 -CAConfig All -IncludeUnused | Where-Object { $_.Issued -eq 0 }

# Certificates that expire in the next 90 days, by template
.\Get-CATemplateDetails.ps1 -CAConfig All -NotAfterMax (Get-Date).AddDays(90)

# Who can enroll in each template
.\Get-CATemplateDetails.ps1 -CAConfig All | Format-Table -Property TemplateName, Permissions -Wrap
```
