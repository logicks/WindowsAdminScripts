# Get-RdpCertificate.ps1

Checks the certificate behind each Remote Desktop (RDP) listener on one or more servers. It shows whether the certificate is self-signed or issued by a CA, when it expires, its key size and signature algorithm, and flags anything that makes clients warn or puts the connection at risk. It changes nothing.

It returns one object per listener, so you can filter, sort or export the results with the usual PowerShell commands.

## How it works

The script can check a server in two ways.

By default it runs on each server, locally or through PowerShell remoting. It reads each listener from the registry and the certificate the listener uses from WMI, the same place `Win32_TSGeneralSetting` keeps it. The certificate itself is read from the local machine store. The CertificateSource property shows where the certificate came from.

| CertificateSource | Meaning |
| --- | --- |
| SelfSigned | The listener uses the self-signed certificate Windows creates in the Remote Desktop store. |
| GroupPolicy | The certificate came from the template set in the "Server authentication certificate template" policy. |
| Custom | The certificate was set by hand, for example through WMI or the registry. |

With `-Network` the script connects to the RDP port of each server from the machine you run it on, and reads the certificate the listener sends. This is what a Remote Desktop client sees. It needs no remoting and no admin rights on the target, so it's a quick way to sweep a lot of servers. It also shows which security layers the listener accepts, whether NLA is required and which TLS version was used.

The network check makes three short connections to each server and closes them after the TLS handshake. It never signs in.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The certificate has expired, isn't valid yet, can't be found in the store, or has no private key. |
| High | The certificate has no Server Authentication EKU, so the listener can't use it. |
| High | The listener only uses the RDP Security Layer, so TLS and the certificate aren't used at all. |
| Medium | The certificate expires within `-WarningDays` days (30 by default). |
| Medium | The certificate is self-signed, so clients can't check who they connect to. |
| Medium | The certificate is signed with SHA-1 or MD5, or has an RSA key under 2048 bits. |
| Medium | The certificate chain can't be built to a trusted root. |
| Medium | The server name is not in the certificate. |
| Medium | Group Policy sets a certificate template, but the listener doesn't use a certificate from it. |
| Low | The listener still accepts the RDP Security Layer from clients that don't ask for TLS. |
| Low | Network Level Authentication (NLA) is not required. |
| Info | Remote Desktop is turned off on the server. |

The Severity property holds the highest severity of the findings, or OK when there are none.

A few things to know:

- The chain is checked on the server by default, and on the machine you run the script from with `-Network`. A client that doesn't trust your CA will still warn even when the server trusts it.
- With `-Network` the name check uses the name you gave in `-ComputerName`. It's skipped when you give an IP address.
- Revocation is not checked, so the script works on servers with no internet access.
- The script checks the RDP listeners only. Certificates for RD Gateway, RD Web Access and the RD Connection Broker are set in the deployment and aren't covered.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- For the default check, an elevated session with local admin rights on every target server. WinRM must be enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../../IIS/Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- For `-Network`, only network access to the RDP port of each server.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check the RDP listeners on this server
.\Get-RdpCertificate.ps1

# Check two servers through remoting and show the ones that expire within 60 days
.\Get-RdpCertificate.ps1 -ComputerName RDS01, RDS02 -WarningDays 60 | Where-Object { $_.DaysLeft -lt 60 }

# Sweep every server in the domain over the network and list the ones that still use a self-signed certificate
Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' | .\Get-RdpCertificate.ps1 -Network -AcceptDisclaimer | Where-Object { $_.SelfSigned }

# Check a listener on a non-standard port
.\Get-RdpCertificate.ps1 -ComputerName RDS01.contoso.com -Network -Port 3390

# Show every finding on a server
.\Get-RdpCertificate.ps1 -ComputerName RDS01 | Select-Object -ExpandProperty Findings

# Save the results for a list of servers to a CSV file
.\Get-RdpCertificate.ps1 -ComputerName (Get-Content -Path .\servers.txt) |
    Select-Object -Property ComputerName, Listener, Severity, Subject, Issuer, NotAfter, DaysLeft, KeySize, SignatureAlgorithm, @{ Name = 'Findings'; Expression = { $_.Findings -join ' | ' } } |
    Export-Csv -Path .\rdp-certificates.csv -NoTypeInformation
```
