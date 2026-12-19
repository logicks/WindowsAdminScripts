# Find-SelfContainedApp.ps1

Finds .NET apps that ship their own copy of the runtime. Installing .NET updates on the server doesn't patch these apps. They have to be rebuilt and deployed again. The script returns the runtime version each app carries. It runs on Windows, Linux and macOS, and it changes nothing.

## What it finds

| Kind | What it is |
| --- | --- |
| SelfContained | A folder with a `*.runtimeconfig.json` that lists `includedFrameworks`. |
| SingleFileSelfContained | A single-file app (an exe on Windows, an executable with no extension elsewhere) that holds the runtime. |
| SingleFileFrameworkDependent | A single-file app that uses the shared runtime. Only returned with `-IncludeFrameworkDependent`, because the shared runtime gets patched normally. |

Single-file apps are read in place. The script reads the bundle header and the `runtimeconfig.json` stored inside the file. It never runs or loads the app. Compressed bundles work too.

The script returns one object for each framework an app carries, with `Product` and `Version` properties. Pipe it to [Test-DotNetPatchLevel](../Test-DotNetPatchLevel) to see which security fixes each app is missing.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script finds the self-contained apps on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- Read access to the folders you search.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Self-contained apps under D:\Apps
.\Find-SelfContainedApp.ps1 -Path D:\Apps

# The default folders of a Linux server, checked for missing patches
.\Find-SelfContainedApp.ps1 -HostName app01 -UserName admin |
    .\Test-DotNetPatchLevel.ps1 |
    Where-Object { $_.Status -ne 'Current' }

# Every single-file app, including the ones that use the shared runtime
.\Find-SelfContainedApp.ps1 -Path 'C:\Program Files' -IncludeFrameworkDependent

# Finds the self-contained apps of every IIS site on two servers and shows the ones whose bundled runtime is missing security patches.
.\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Find-SelfContainedApp.ps1 | .\Test-DotNetPatchLevel.ps1 | Where-Object { $_.Status -eq 'SecurityMissing' }
```
