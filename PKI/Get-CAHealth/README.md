# Get-CAHealth.ps1

Checks the health of one or more Active Directory Certificate Services (ADCS) CAs. It looks at the CA certificates, the CRLs, every CDP and AIA location, the CA service and the CA database. It changes nothing.

It returns one object per check result, so you can filter, sort or export the results in the pipeline.

## What it checks

| Check | What it looks at |
| --- | --- |
| Connection | The CA answers requests over DCOM, the same way `certutil -ping` tests it. |
| CACertificate | Each CA signing certificate, its state and when it expires. |
| CRL | The current base and delta CRLs the CA holds. It flags CRLs that have expired, are overdue for a new publication or are close to expiring. |
| CDP | Every CRL distribution point URL the CA puts in the certificates it issues. The script downloads the CRL from each one. |
| DeltaCDP | The delta CRL locations named in each base CRL, checked the same way. |
| AIA | Every AIA URL the CA puts in the certificates it issues. The script downloads the certificate from each one. |
| Service | The Certificate Services (CertSvc) service on the CA server. |
| Database | The size of the CA database and its log files. |
| DatabaseDisk | The free space on the drives that hold the database and the logs. |

For each CDP location the script checks that the CRL can be downloaded and read, that this CA's key signed it, and that it hasn't expired. It also compares the CRL number with the CA's current CRL. A lower number means the location holds an old copy, which usually means publishing to it is failing.

For each AIA location it checks that the file holds this CA's certificate.

HTTP, HTTPS, LDAP and file (UNC) locations are checked. Other kinds of URL are listed with a Status of Info.

A delta CRL URL often has a `+` in its name. IIS rejects those requests unless `allowDoubleEscaping` is turned on. The script points this out when such a download fails.

## Results

Each result has a Status.

| Status | Meaning |
| --- | --- |
| OK | Nothing wrong was found. |
| Warning | Something needs attention soon. Examples are a CA certificate or CRL close to expiring, an overdue CRL, a location with an older CRL, or low disk space. |
| Error | Something is broken now. Examples are an expired CRL or CA certificate, a location that can't be reached, a CRL signed by another key, or a stopped CA service. |
| Info | Something worth knowing that isn't a problem. |

The other properties are CertificationAuthority, ComputerName, Check, Target, Message, Expires, DaysLeft, SizeMB and Config. Expires is the NotAfter date for certificates and the NextUpdate date for CRLs, in local time. SizeMB is set on Database and DatabaseDisk results.

Older CA certificates are only flagged when they are revoked. An older certificate that has expired shows as Info, since a newer one replaced it. CRLs and CDP locations are checked for every CA key whose certificate hasn't expired, because the certificates it signed still need its CRL.

The CA, CRL, CDP and AIA checks run from the machine that runs the script. The Service, Database and DatabaseDisk checks run on the CA server, locally or through PowerShell remoting. If remoting fails, you get a Warning result and the other checks still run. Add `-SkipServerCheck` to leave the server checks out.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- The Read permission on each CA. Authenticated Users have it by default.
- Read access to the Public Key Services container in AD for LDAP locations. Authenticated users have this by default.
- Local admin rights on the CA server and WinRM enabled for the Service, Database and DatabaseDisk checks. These run without remoting when the CA is on the machine running the script.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check the default CA
.\Get-CAHealth.ps1

# Check every enterprise CA and show only what needs attention
.\Get-CAHealth.ps1 -CAConfig All | Where-Object { $_.Status -ne 'OK' }

# Check one CA without PowerShell remoting
.\Get-CAHealth.ps1 -CAConfig 'CA01.contoso.com\Contoso Issuing CA 1' -SkipServerCheck

# Check two CAs given on the pipeline
'CA01.contoso.com\Contoso Issuing CA 1', 'CA02.contoso.com\Contoso Issuing CA 2' | .\Get-CAHealth.ps1

# Check every CA that Get-CATemplateDetails reported on
..\Get-CATemplateDetails\Get-CATemplateDetails.ps1 -CAConfig All | .\Get-CAHealth.ps1 -AcceptDisclaimer

# Show the results for every CDP and AIA location
.\Get-CAHealth.ps1 -CAConfig All | Where-Object { $_.Check -in 'CDP', 'DeltaCDP', 'AIA' } | Format-Table -Property Status, Target, Message -Wrap

# Warn a year before the CA certificate expires
.\Get-CAHealth.ps1 -CAConfig All -CACertificateWarningDays 365

# Save the results to a CSV file
.\Get-CAHealth.ps1 -CAConfig All -AcceptDisclaimer | Export-Csv -Path C:\Reports\ca-health.csv -NoTypeInformation
```
