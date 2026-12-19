# Get-AppPoolIdentityReport.ps1

Lists the account each IIS app pool runs as on one or more servers, with the apps in each pool, and flags identities that give more access than an app needs. It changes nothing.

Each app pool runs its apps as one Windows account. If that account is too powerful, a flaw in any app in the pool hands that power to an attacker.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The pool runs as LocalSystem. |
| High | The pool runs as an account that is a direct member of the local Administrators group. |
| Medium | Several pools run as the same account, so their apps can read each other's files and keys. |
| Low | The pool runs as NetworkService or LocalService, which other services on the server share. |
| Low | `loadUserProfile` is off, so the pool uses the shared Windows temp folder. |
| Info | The pool has no apps, or an app points to a pool that is not defined. |

The report also shows each pool's .NET runtime version, pipeline mode and whether it runs 32-bit apps.

Membership of Administrators is checked for direct members only. An account that is an administrator through a domain group, such as Domain Admins, is not found. The report lists the groups that are in Administrators so you can check them.

## Output

The script returns one object per app pool, with its findings, and writes no files of its own. Filter with `Where-Object` and pipe to `Export-Csv` to keep a report. Server names can be piped in.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- IIS on each target server.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Report on this server
.\Get-AppPoolIdentityReport.ps1

# Show only the pools with High findings on a farm
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-AppPoolIdentityReport.ps1 -ComputerName $farm | Where-Object { $_.Severity -eq 'High' }
```
