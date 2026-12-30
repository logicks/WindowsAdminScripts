# Test-CAConfiguration.ps1

Checks Active Directory Certificate Services (ADCS) CAs for weak or risky settings. It reads the CA configuration on each server and returns one object per finding. It changes nothing.

## What it checks

- **Signing hash.** The hash the CA signs certificates and CRLs with. MD5 and SHA-1 are High.
- **CA certificate.** The key size, the signature algorithm and how long the certificate has left. RSA keys under 2048 bits and ECC keys under 256 bits are High. A SHA-1 signature is High on an issuing CA and Low on a root.
- **EDITF_ATTRIBUTESUBJECTALTNAME2.** With this flag on, anyone who can enroll can put any name in the subject alternative name, such as an admin's UPN. This is known as ESC6.
- **Request encryption.** Without `IF_ENFORCEENCRYPTICERTREQUEST` the CA accepts unencrypted RPC requests, so NTLM can be relayed to it. This is known as ESC11.
- **Security extension.** If the CA leaves the SID extension (`1.3.6.1.4.1.311.25.2`) out of certificates, domain controllers can't use strong certificate mapping. This is known as ESC16.
- **Auditing.** The CA audit filter and the Object Access > Certificate Services audit policy (Audit Certification Services in Group Policy). The CA only writes events to the Security log when both are on.
- **EDITF_AUDITCERTTEMPLATELOAD.** Without this flag the CA doesn't log when a certificate template is loaded (event 4898), changed (4899) or gets new permissions (4900). It is off by default, so expect a Low finding until you turn it on. Microsoft describes it in [Monitoring changes to certificate templates](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/dn786432(v=ws.11)#monitoring-changes-to-certificate-templates).
- **Web enrollment.** CertSrv and Certificate Enrollment Web Service apps in IIS that accept HTTP or don't require Extended Protection. NTLM can be relayed to them to get a certificate. This is known as ESC8.
- **Key storage and role separation.** Shown as Info.

Each finding has a severity of OK, Info, Low, Medium or High and a recommendation. The console shows the server, CA, check, setting and severity. Use `Format-List *` to see the recommendation too.

Web enrollment settings are read from applicationHost.config. Settings made in a web.config file inside the app folder are not checked.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- An elevated session with local admin rights on every CA server.
- WinRM enabled on the CA servers when you use `-ComputerName` or `-AllEnterpriseCA`. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- `-AllEnterpriseCA` needs a domain joined machine. It reads the list of CAs from Active Directory.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check the CA on this server
.\Test-CAConfiguration.ps1

# Check every enterprise CA and show only High and Medium findings
.\Test-CAConfiguration.ps1 -AllEnterpriseCA | Where-Object { $_.Severity -in 'High', 'Medium' }

# Check two CAs and save the results to a CSV file
'CA01.contoso.com', 'CA02.contoso.com' |
    .\Test-CAConfiguration.ps1 -AcceptDisclaimer |
    Export-Csv -Path .\ca-config.csv -NoTypeInformation

# Check the CAs that Get-CATemplateDetails found
..\Get-CATemplateDetails\Get-CATemplateDetails.ps1 -CAConfig All -AcceptDisclaimer |
    Select-Object -Property ComputerName -Unique |
    .\Test-CAConfiguration.ps1 -AcceptDisclaimer

# Show the recommendation for each problem
.\Test-CAConfiguration.ps1 | Where-Object { $_.Severity -ne 'OK' } | Format-List -Property ComputerName, Check, Setting, Severity, Recommendation

# Fail a scheduled run when a CA has a High finding
.\Test-CAConfiguration.ps1 -ComputerName CA01.contoso.com -FailOnSeverity High -AcceptDisclaimer
```
