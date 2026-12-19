# Test-AspNetCoreConfig.ps1

Checks the settings of deployed ASP.NET Core apps for things that weaken security, such as the Development environment, detailed errors or passwords in plain text. It's the ASP.NET Core version of [Test-AspNetHardening](../../IIS/Test-AspNetHardening) and [Find-PlaintextConfigSecret](../../IIS/Find-PlaintextConfigSecret). It runs on Windows, Linux and macOS, and it changes nothing.

It finds ASP.NET Core apps under the folders you give. For each app it reads the appsettings files, the environment variables set in `web.config` (IIS) or in systemd units (Linux), and the machine-wide environment variables. It works out which environment the app runs in and which settings win, the way ASP.NET Core does.

## What it flags

| Severity | Finding |
| --- | --- |
| High | The app runs in the Development environment. |
| High | Detailed errors are on (`DetailedErrors` or `ASPNETCORE_DETAILEDERRORS`). |
| High | A password, key, token or secret is in plain text in an appsettings file or a connection string. |
| Medium | `AllowedHosts` is `*`, so host filtering is off. |
| Medium | A CORS setting allows any origin. |
| Medium | `RequireHttpsMetadata` is false. |
| Medium | Kestrel listens on plain HTTP on an address other than localhost. |
| Low | Logging is set to Debug or Trace. |
| Low | `appsettings.Development.json` is deployed with an app that doesn't run as Development. |
| Low | `stdoutLogEnabled` is on in `web.config`. |
| Info | `AllowedHosts` isn't set. |

Secrets are checked in every appsettings file, including the ones for other environments. Their values are masked in the output. Placeholders such as `#{Token}#`, `${VAR}` and Key Vault references are ignored.

Settings that the app sets in code, in user secrets, in Azure App Configuration or in IIS app pool environment variables aren't seen. Source folders with a project file are skipped, so the script reports on deployed apps only.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script checks the settings on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- Read access to the app folders. On Linux, read access to the systemd unit files.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Every ASP.NET Core app under D:\Sites
.\Test-AspNetCoreConfig.ps1 -Path D:\Sites

# High findings on two Linux servers
.\Test-AspNetCoreConfig.ps1 -HostName web01, web02 -UserName admin | Where-Object { $_.Severity -eq 'High' }

# Every finding on an IIS farm, saved to CSV
.\Test-AspNetCoreConfig.ps1 -ComputerName WEB01, WEB02 | Export-Csv -Path aspnetcore.csv -NoTypeInformation

# Checks the Shop site on two servers.
.\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 -Site Shop | .\Test-AspNetCoreConfig.ps1
```
