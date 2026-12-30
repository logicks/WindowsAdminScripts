# Get-DomainControllerCertificate.ps1

Checks the certificate each domain controller presents for LDAPS, and flags certificates that are expired, expiring, untrusted or wrong for the server. It changes nothing.

The script connects to each domain controller on port 636, completes a TLS handshake and checks the certificate it gets back. That is the certificate LDAPS clients really see. So it also catches a domain controller that still serves an old certificate after a new one was installed. A domain controller keeps the certificate it loaded until it restarts or is told to load a new one.

No agent, remoting or admin rights are needed on the domain controllers. The script only has to reach the LDAPS port. Chain trust is checked against the certificate stores of the machine that runs the script, so run it from a machine that trusts the same roots as your LDAPS clients.

Without `-ComputerName` or pipeline input, the script finds every domain controller in the current domain. Use `-Domain` for another domain, or `-Forest` for every domain in the forest. Add `-Port 636, 3269` to check the global catalog port too.

It returns one object per domain controller and port. The console shows the main columns. Every other property is still on the objects. Use `Format-List *`, `Select-Object`, `Export-Csv` or `ConvertTo-Json` to see or save them all. The `Certificate` property holds the certificate itself, for example to export it with `Export-Certificate`.

## What it flags

| Severity | Finding |
| --- | --- |
| High | There is no TLS handshake on the port, so LDAPS doesn't work there. |
| High | The certificate has expired or is not valid yet. |
| High | The certificate has no Server Authentication EKU. |
| High | The name you gave for the domain controller is not in the certificate. |
| High | The certificate chain is not trusted on the machine that runs the script. |
| High | The certificate is revoked. This is only checked with `-CheckRevocation`. |
| Medium | The certificate expires within `-WarningDays` days (30 by default). |
| Medium | The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits. |
| Medium | The handshake used a TLS version older than 1.2. |
| Medium | Revocation could not be checked. This only shows with `-CheckRevocation`. |
| Low | The certificate is self-signed. |

A domain controller with no problems gets a Severity of `OK`.

The name check uses the name exactly as you gave it, because that is the name clients compare with the certificate. A short name like `DC01`, or an alias, is flagged when only the full name of the domain controller is in the certificate. The finding then says that the full name does match. Pass the full name if that is what your clients use. When you pass an IP address, the name is not checked.

The TLS version is the one the domain controller and the machine running the script agree on. If the machine running the script has old TLS versions turned off, a domain controller that only offers them shows as having no LDAPS.

To see which clients use LDAPS before you replace a certificate, see [Audit-LDAPCommunications.ps1](../../ActiveDirectory/Audit-LDAPCommunications).

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- Network access from the machine running the script to port 636 on each domain controller, and to 3269 if you check it.
- A domain-joined machine when the script finds the domain controllers itself. With `-ComputerName` or pipeline input it can run anywhere.
- `-CheckRevocation` needs access to the CRL and OCSP addresses in the certificates.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check every domain controller in the current domain
.\Get-DomainControllerCertificate.ps1

# Check LDAPS and the global catalog port in the whole forest, and show only problems
.\Get-DomainControllerCertificate.ps1 -Forest -Port 636, 3269 | Where-Object { $_.Severity -in 'High', 'Medium' }

# Check the domain controllers in one site, picked with the ActiveDirectory module
Get-ADDomainController -Filter { Site -eq 'London' } | .\Get-DomainControllerCertificate.ps1 -WarningDays 60

# Check two domain controllers by name, including revocation
.\Get-DomainControllerCertificate.ps1 -ComputerName DC01.contoso.com, DC02.contoso.com -CheckRevocation

# Export the results for the forest, soonest expiry first
.\Get-DomainControllerCertificate.ps1 -Forest | Sort-Object -Property DaysLeft | Export-Csv -Path .\ldaps.csv -NoTypeInformation

# Show the findings for each domain controller that has a problem
.\Get-DomainControllerCertificate.ps1 | Where-Object { $_.Severity -ne 'OK' } | Format-List -Property ComputerName, Port, Severity, Findings
```
