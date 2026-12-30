# Get-CATemplatePermission.ps1

Reports who can change the certificate templates in Active Directory and, if you ask, who can enroll in them. It returns one object per template, account and right, so you can filter, sort or export the results. It changes nothing.

Anyone who can change a template that a CA publishes can often get a certificate that lets them log on as someone else. This report shows you who has those rights so you can check that only the right people do. For the permissions on the CAs and the PKI containers, use [Get-CAPermissionReport.ps1](../Get-CAPermissionReport).

## What it reports

For each template, the script lists the owner and every account that has Full Control or can change permissions, take ownership, write properties or delete the template. Read rights are left out. Add `-IncludeEnroll` to also see who can enroll and autoenroll.

## Which templates it covers

| Option | Templates |
| --- | --- |
| None | Every template in Active Directory. An unpublished template can be published later, so its permissions matter too. |
| `-PublishedOnly` | Only templates that at least one enterprise CA publishes. |
| `-TemplateName` | Only templates whose name or display name matches. Wildcards work, and you can combine it with `-PublishedOnly`. |

The Published property says whether any CA publishes the template, and PublishedOn lists those CAs.

## Reading the results

Each row has a PrincipalCategory:

- **Privileged** is SYSTEM, Administrators, Domain Admins, Enterprise Admins, Schema Admins, domain controllers and Cert Publishers. `-ExcludePrivileged` leaves these out.
- **BroadGroup** is Everyone, Authenticated Users, Users, Domain Users, Domain Computers, guests and anonymous logons.
- **Other** is everyone else. These are rights that someone granted, so they are the ones to review.

A row is marked Risky when a broad group has any right other than Enroll or AutoEnroll. For example, Authenticated Users with write access to a template.

The console shows the main columns. Every other property is still on the objects. Use `Format-List *`, `Select-Object` or `Export-Csv` to see or save them all.

## Incomplete reports

If the permissions on a template can't be read, the script warns and carries on. Add `-FailOnIncomplete` to end with an error instead, for example in a scheduled task. The rows that could be read still come out first, and the error names what was skipped.

An object that your account isn't allowed to see at all looks the same as one that doesn't exist, so the script can't report it.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows, on a domain joined machine.
- Read access to the Public Key Services container in the AD configuration partition. Authenticated users have this by default.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Who can change each template
.\Get-CATemplatePermission.ps1

# Only the rights that were granted beyond the built-in admin groups, on templates that a CA publishes
.\Get-CATemplatePermission.ps1 -PublishedOnly -ExcludePrivileged

# Broad groups that can change a template
.\Get-CATemplatePermission.ps1 | Where-Object { $_.Risky }

# Who can change or enroll in the web server templates
.\Get-CATemplatePermission.ps1 -TemplateName WebServer* -IncludeEnroll

# Published templates that allow the private key to be exported
..\Get-CATemplateDetails\Get-CATemplateDetails.ps1 -CAConfig All | Where-Object { $_.ExportKey } |
    .\Get-CATemplatePermission.ps1 -IncludeEnroll

# Save the full report
.\Get-CATemplatePermission.ps1 | Export-Csv -Path C:\Reports\template-permissions.csv -NoTypeInformation

# In a scheduled task: end with an error if any permissions could not be read
.\Get-CATemplatePermission.ps1 -FailOnIncomplete -AcceptDisclaimer
```
