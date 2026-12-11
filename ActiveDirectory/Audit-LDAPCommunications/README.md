# Audit-LDAPCommunications.ps1

Reads Windows Firewall events (Event ID 5156) to show which clients talk to your domain controllers over secure LDAP, on ports 636 and 3269. It also lists the domain controllers that saw no secure LDAP traffic at all.

By default the script reads an exported `.evtx` file. Use `-LogName` to read a live event log instead. A live query can be slow on a busy domain controller.

You can narrow the results by subnet in two ways. Either leave out clients in the subnets you list, or report only clients inside the subnets you list. The domain controller addresses and the subnets come from optional text files, described under Input files.

Add `-PassThru` to get the results as an object you can filter or export. The console report is not shown when you use it.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7+ on Windows.
- Event ID 5156 must be logged. Enable the **Audit Filtering Platform Connection** (Success) advanced audit policy on the domain controllers, for example with `auditpol /set /subcategory:"Filtering Platform Connection" /success:enable`.
- Reading the live `Security` log requires an elevated session.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## How it reads the log

The script asks the event log service only for events with the chosen ID on the LDAPS ports, then reads them one at a time. Memory use depends on how many unique addresses appear, not on how many events there are, so large logs are fine. If you pass more than 20 ports with `-LdapsPorts`, only the event ID is filtered in the query and the ports are checked as each event is read, because the event log service rejects longer queries.

Query filters don't work on some forwarded event logs, such as .evtx files exported from ForwardedEvents on Windows Server 2025. If the filtered read of an .evtx file finds no events, the script reads the file again with no filter and checks the event ID and port of each event itself. That pass is slower because it reads every event. Add `-NoQueryFilter` to skip the filtered read, for example when you already know the filter fails on your logs or when you query a live ForwardedEvents log with `-LogName`.

`-EventId` accepts 5156 (connection permitted, the default), 5157 (connection blocked), 5152 (packet dropped) and 5153 (packet blocked by a more restrictive filter). These are the Windows Filtering Platform events that record a source and a destination address and port. With 5157, 5152 or 5153 the report shows secure LDAP traffic that was blocked or dropped rather than traffic the DCs handled. Event 5157 needs Failure auditing on **Filtering Platform Connection**, and 5152 and 5153 need the **Filtering Platform Packet Drop** subcategory.

If no events match, the script warns and reports zero events instead of failing.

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

# Forwarded events from Windows Server 2025: skip the query filter
.\Audit-LDAPCommunications.ps1 -Path .\ForwardedEvents.evtx -NoQueryFilter

# Only report clients inside specific subnets, and export the result
$result = .\Audit-LDAPCommunications.ps1 -IncludedSubnetPath .\IncludeSubnets.txt -PassThru
$result.ClientIPs | Export-Csv -Path .\LdapClients.csv -NoTypeInformation
```
