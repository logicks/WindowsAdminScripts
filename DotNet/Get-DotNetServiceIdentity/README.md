# Get-DotNetServiceIdentity.ps1

Lists the Windows services and Linux systemd units that run .NET apps, with the runtime each one uses and the account it runs as. It flags accounts with too much power. It's the service version of [Get-AppPoolIdentityReport](../../IIS/Get-AppPoolIdentityReport). It changes nothing.

A service counts as .NET when it starts `dotnet` with an app `.dll`, when its program has a `.runtimeconfig.json` next to it, when its program is a .NET single-file app, or on Windows when its program is a .NET Framework assembly.

## What it flags

| Severity | Finding |
| --- | --- |
| High | Windows: the service runs as LocalSystem, or as a direct member of the local Administrators group. |
| High | Linux: the unit runs as root, either with `User=root` or with no `User=` line. |
| Medium | Linux: the account is in the sudo, wheel or admin group. |
| Low | Windows: the service runs as NetworkService or LocalService, which other services share. |
| Low | Linux: the unit misses common hardening settings. These are NoNewPrivileges, ProtectSystem, PrivateTmp and ProtectHome. |

Membership of Administrators is checked for direct members only. Drop-in files in `<unit>.service.d` are read on Linux, so a `User=` set there counts.

## Pipeline

Each service has a `Folder`, the folder of its app. Pipe the services to [Find-UnsafeDeserializer.ps1](../Find-UnsafeDeserializer), [Find-VulnerableNuGetPackage.ps1](../Find-VulnerableNuGetPackage), [Find-SelfContainedApp.ps1](../Find-SelfContainedApp) or the other folder scans to check those folders on the server each service runs on.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows. PowerShell 7 and systemd on Linux.
- Read access to the service programs. On Linux, read access to the unit files.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# .NET services on this machine
.\Get-DotNetServiceIdentity.ps1

# .NET services that run as root on two Linux servers
.\Get-DotNetServiceIdentity.ps1 -HostName app01, app02 -UserName admin | Where-Object { $_.Severity -eq 'High' }

# Windows servers from a list, with the findings
Get-Content -Path servers.txt | .\Get-DotNetServiceIdentity.ps1 -AcceptDisclaimer |
    Format-List -Property ComputerName, Service, Account, Runtime, Severity, Findings
```
