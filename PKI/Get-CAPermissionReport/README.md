# Get-CAPermissionReport.ps1

Reports who can manage your Active Directory Certificate Services (ADCS) CAs, who can approve certificate requests and who can edit certificate templates. It returns one object per account and right, so you can filter, sort or export the results. It changes nothing.

Anyone who can change a template, publish it on a CA or approve its requests can often get a certificate that lets them log on as someone else. This report shows you where those rights sit so you can check that only the right people have them.

## What it checks

| Object | Rights it reports |
| --- | --- |
| Each CA | Manage CA, Issue and Manage Certificates, and the Auditor and Operator roles if any are set. Members of the local Administrators group on the CA host, because they can take full control of the CA. |
| Each certificate template | The owner, Full Control, and the rights to change permissions, take ownership, write properties or delete the template. |
| PKI containers in AD | The same rights on Public Key Services, Certificate Templates, Enrollment Services and each CA's enrollment service object, Certification Authorities, AIA, CDP, KRA, NTAuthCertificates and OID. |

Read rights are left out. Add `-IncludeEnroll` to also see Read and Enroll on the CA, and Enroll and AutoEnroll on templates.

Each row has a PrincipalCategory:

- **Privileged** is SYSTEM, Administrators, Domain Admins, Enterprise Admins, Schema Admins, domain controllers and Cert Publishers. These have the rights by default.
- **BroadGroup** is Everyone, Authenticated Users, Users, Domain Users, Domain Computers, guests and anonymous logons.
- **Other** is everyone else. These are rights that someone granted, so they are the ones to review.

A row is marked Risky when a broad group has any right other than Read, Enroll or AutoEnroll. For example, Authenticated Users with write access to a template, or Domain Users with Manage CA.

The Note on Issue and Manage Certificates rows says whether certificate manager restrictions are on. When they are off, a certificate manager can approve and revoke requests for every template. A template's PublishedOn column lists the CAs that issue it.

Members of the local Administrators group are listed as they appear in the group. Nested groups are not expanded.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows, on a domain joined machine.
- Read access to the Public Key Services container in the AD configuration partition. Authenticated users have this by default.
- Rights to read the CA configuration. Local administrators on the CA have them. If the CA refuses, the script tries the remote registry, which needs the Remote Registry service on the CA.
- Rights to list the local Administrators group on each CA host.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Report on the default CA, all templates and the PKI containers
.\Get-CAPermissionReport.ps1

# Only the rights that were granted beyond the built-in admin groups, on every CA
.\Get-CAPermissionReport.ps1 -CAConfig All -ExcludePrivileged

# Broad groups that hold a management right
.\Get-CAPermissionReport.ps1 -CAConfig All | Where-Object { $_.Risky }

# Who can manage CA01 and approve its requests
.\Get-CAPermissionReport.ps1 -ComputerName CA01 -Target CA

# Who can edit or enroll in the web server templates
.\Get-CAPermissionReport.ps1 -Target Template -TemplateName WebServer* -IncludeEnroll

# Check every CA that Get-CATemplateDetails finds
..\Get-CATemplateDetails\Get-CATemplateDetails.ps1 -CAConfig All | .\Get-CAPermissionReport.ps1 -Target CA

# Save the full report
.\Get-CAPermissionReport.ps1 -CAConfig All | Export-Csv -Path C:\Reports\ca-permissions.csv -NoTypeInformation
```
