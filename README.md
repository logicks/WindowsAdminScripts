# WindowsAdminScripts

## Scripts

### [Audit-LDAPCommunications.ps1](Audit-LDAPCommunications.ps1)

Parses Windows Firewall event logs (Event ID 5156) to audit LDAP and LDAPS communications in an Active Directory environment. It identifies client IP addresses communicating with domain controllers over secure LDAP ports (636 and 3269), and highlights domain controllers that have not been observed handling any secure LDAP traffic. Subnet scoping is supported in two modes: exclude specific subnets from results, or restrict results to only clients within specified subnets. The log source can be either a pre-exported `.evtx` file (default) or a live Windows event log by name via `-LogName` (note: live log queries may be slower on busy domain controllers). Alongside optional text files listing DC IPs and CIDR subnets to filter, the script can emit a structured result object via `-PassThru` for downstream processing or export; when used, the formatted console report is suppressed.

#### Requirements

- Windows PowerShell 5.1 or PowerShell 7+ on Windows.
- Event ID 5156 must be logged. Enable the **Audit Filtering Platform Connection** (Success) advanced audit policy on the domain controllers, for example with `auditpol /set /subcategory:"Filtering Platform Connection" /success:enable`.
- Reading the live `Security` log requires an elevated session.

#### Input files

By default the script looks for these files next to itself. Samples are in [examples](examples).

| File | Parameter | Contents |
| --- | --- | --- |
| `ExcludeDCIPs.txt` | `-ExcludedIPPath` | IP addresses of the domain controllers to monitor, one per line |
| `ExcludeSubnets.txt` | `-ExcludedSubnetPath` | CIDR ranges whose clients are left out of the report |
| `IncludeSubnets.txt` | `-IncludedSubnetPath` | CIDR ranges to limit the report to (replaces the exclude file) |
| `ForwardedEvents.evtx` | `-Path` | Exported event log to analyse (or use `-LogName` instead) |

Blank lines and lines starting with `#` are ignored. Subnets can be IPv4 or IPv6 and any size.

#### Examples

```powershell
# Defaults: ExcludeDCIPs.txt, ExcludeSubnets.txt and ForwardedEvents.evtx next to the script
.\Audit-LDAPCommunications.ps1

# Query the live Security log instead of an .evtx file
.\Audit-LDAPCommunications.ps1 -LogName Security

# Only report clients inside specific subnets, and export the result
$result = .\Audit-LDAPCommunications.ps1 -IncludedSubnetPath .\IncludeSubnets.txt -PassThru
$result.ClientIPs | Export-Csv -Path .\LdapClients.csv -NoTypeInformation
```

### [Rotate-MachineKey.ps1](Rotate-MachineKey.ps1)

Rotates the ASP.NET machine keys on IIS servers. Anyone who has a site's machine key can forge ViewState and run code on the server, so the keys need replacing if they were ever exposed, published online, or readable on a server that may have been compromised. The script was written in response to the out of band IIS security update for [CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519), and it follows Microsoft's advice in [Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/).

The script looks in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under your IIS sites. When it finds a `<machineKey>` element with explicit keys, it swaps the `validationKey` and `decryptionKey` values for new random ones of the same length. Nothing else in the file changes, and each file is backed up to `%ProgramData%\MachineKeyRotation` first.

Apps that share a key today will share the new key too. Elements set to AutoGenerate are listed but left alone unless you add `-IncludeAutoGenerate`. Encrypted sections are skipped.

You can run it on one server or on several at once with `-ComputerName`. For a web farm or any group of servers behind a load balancer, add `-WebFarm` and every member gets the same new keys. If you can't use PowerShell remoting, `-WebFarm -KeyFile` lets you run it on each server in turn. The key file can be a local path or a UNC path on a file share. With a share, every server reads the same file, so there is nothing to copy between them. Keep the share locked down to admins, turn on SMB encryption, and delete the file once every server is done.

Changing the keys signs users out, so plan for a short outage. Patch Windows and .NET Framework before you rotate, and try it in a test environment first.

#### Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`.

#### PowerShell remoting

`-ComputerName` runs the script on each server through PowerShell remoting (WinRM). Before you use it:

- Run `Enable-PSRemoting` once on each target server from an elevated prompt. Windows Server has it turned on by default, but it may have been turned off.
- Make sure the servers are domain joined and that you run the script with a domain account from a domain joined machine, such as a jump host. Remoting uses Kerberos, so it fails from a device that is only joined to Microsoft Entra ID.
- Open TCP 5985 from your machine to each server, or 5986 if you use `-UseSSL`.
- Don't add servers to TrustedHosts or turn on CredSSP to get around sign in errors. The script doesn't need either.

If remoting isn't an option, use `-WebFarm -KeyFile` and run the script on each server in turn.

Microsoft's documentation:

- [about_Remote_Requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements) covers what remoting needs on each machine.
- [Enable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting) shows how to turn it on.
- [about_Remote_Troubleshooting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting) helps when a connection fails.

#### Examples

```powershell
# Preview the changes on this server
.\Rotate-MachineKey.ps1 -WhatIf

# Give every member of a web farm the same new keys
.\Rotate-MachineKey.ps1 -ComputerName 'WEB01.contoso.com', 'WEB02.contoso.com' -WebFarm -WhatIf

# No remoting: run this on each farm member, with the key file on an admin only share
.\Rotate-MachineKey.ps1 -WebFarm -KeyFile '\\FILESERVER\MachineKeyRotation$\farmkeys.json' -WhatIf
```
