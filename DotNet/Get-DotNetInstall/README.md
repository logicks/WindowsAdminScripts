# Get-DotNetInstall.ps1

Lists every .NET runtime, SDK and .NET Framework version installed on one or more machines, with its support status. It runs on Windows, Linux and macOS. It changes nothing.

Each version comes back as an object with its channel, architecture, support phase, end of support date and the latest patch in its channel. The support details come from the release index that Microsoft publishes for .NET. The index is read on the machine that runs the script, so the targets don't need internet access.

## Where it looks

- Windows: `Program Files\dotnet`, `Program Files (x86)\dotnet`, the folders in the dotnet Setup registry key and `DOTNET_ROOT`. The .NET Framework version comes from the registry.
- Linux and macOS: `/usr/share/dotnet`, `/usr/lib/dotnet`, `/usr/lib64/dotnet`, `/opt/dotnet`, `/usr/local/share/dotnet`, the folders named in `/etc/dotnet/install_location*`, the folder of the `dotnet` command on the PATH and `DOTNET_ROOT`.

Empty version folders that an uninstall left behind are skipped, the same way the .NET host skips them.

## Status values

| Status | Meaning |
| --- | --- |
| OutOfSupport | The version gets no more security fixes. |
| EndingSoon | Support ends within `-EndingSoonDays` days. The default is 180. |
| Supported | The version is in support. |
| Preview | A preview or release candidate. |
| Unknown | The version isn't in the release index, or the index couldn't be read. |

.NET Framework 4.7 and later follow the lifecycle of the Windows version they run on, so they show as Supported with no end date. .NET Framework 4.6.2 support ends on 12 January 2027.

Pipe the output to [Test-DotNetPatchLevel](../Test-DotNetPatchLevel) to see which patches and CVE fixes each version is missing.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- Internet access on the machine that runs the script, or a saved copy of `releases-index.json` for `-ReleaseIndex`. Use `-Offline` to skip the support details.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Every .NET version on this machine
.\Get-DotNetInstall.ps1

# Versions on two Linux servers that are out of support or close to it
.\Get-DotNetInstall.ps1 -HostName web01, web02 -UserName admin | Where-Object { $_.Status -ne 'Supported' }

# Windows servers from a list, saved to CSV
Get-Content -Path servers.txt | .\Get-DotNetInstall.ps1 -AcceptDisclaimer | Export-Csv -Path dotnet.csv -NoTypeInformation

# Check every runtime and SDK for missing patches
.\Get-DotNetInstall.ps1 | .\Test-DotNetPatchLevel.ps1
```
