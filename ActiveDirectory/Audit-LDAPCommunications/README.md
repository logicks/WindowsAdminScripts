# Audit-LDAPCommunications.ps1

Parses Windows Firewall event logs (Event ID 5156) to audit LDAP and LDAPS communications in an Active Directory environment. It identifies client IP addresses communicating with domain controllers over secure LDAP ports (636 and 3269), and highlights domain controllers that have not been observed handling any secure LDAP traffic. Subnet scoping is supported in two modes: exclude specific subnets from results, or restrict results to only clients within specified subnets. The log source can be either a pre-exported `.evtx` file (default) or a live Windows event log by name via `-LogName` (note: live log queries may be slower on busy domain controllers). Alongside optional text files listing DC IPs and CIDR subnets to filter, the script can emit a structured result object via `-PassThru` for downstream processing or export; when used, the formatted console report is suppressed.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+ on Windows.
- Event ID 5156 must be logged. Enable the **Audit Filtering Platform Connection** (Success) advanced audit policy on the domain controllers, for example with `auditpol /set /subcategory:"Filtering Platform Connection" /success:enable`.
- Reading the live `Security` log requires an elevated session.

## Input files

By default the script looks for these files next to itself. Create the ones you need. `Get-Help .\Audit-LDAPCommunications.ps1 -Full` shows the format of each file with an example.

| File | Parameter | Contents |
| --- | --- | --- |
| `ExcludeDCIPs.txt` | `-ExcludedIPPath` | IP addresses of the domain controllers to monitor, one per line |
| `ExcludeSubnets.txt` | `-ExcludedSubnetPath` | CIDR ranges whose clients are left out of the report |
| `IncludeSubnets.txt` | `-IncludedSubnetPath` | CIDR ranges to limit the report to (replaces the exclude file) |
| `ForwardedEvents.evtx` | `-Path` | Exported event log to analyse (or use `-LogName` instead) |

Blank lines and lines starting with `#` are ignored. Subnets can be IPv4 or IPv6 and any size.

Each file is plain text with one entry per line. For example, `ExcludeDCIPs.txt` could hold:

```
# Domain controllers to monitor
10.0.0.10
10.0.0.11
```

and `ExcludeSubnets.txt` or `IncludeSubnets.txt` could hold:

```
# Branch office ranges
10.10.0.0/16
192.168.50.0/24
fd00::/8
```

## Examples

```powershell
# Defaults: ExcludeDCIPs.txt, ExcludeSubnets.txt and ForwardedEvents.evtx next to the script
.\Audit-LDAPCommunications.ps1

# Query the live Security log instead of an .evtx file
.\Audit-LDAPCommunications.ps1 -LogName Security

# Only report clients inside specific subnets, and export the result
$result = .\Audit-LDAPCommunications.ps1 -IncludedSubnetPath .\IncludeSubnets.txt -PassThru
$result.ClientIPs | Export-Csv -Path .\LdapClients.csv -NoTypeInformation
```
