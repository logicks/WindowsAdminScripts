# Find-VulnerableNuGetPackage.ps1

Finds NuGet packages with known security advisories in deployed .NET apps and in source trees. It runs on Windows, Linux and macOS, and it changes nothing.

It reads the package list of every app under the folders you give. Then it checks each package version against the vulnerability data that nuget.org publishes from the GitHub Advisory Database. That's the same data `dotnet list package --vulnerable` uses, but this script works on deployed apps with no SDK and no source code.

## Where it reads package versions

| Source | Notes |
| --- | --- |
| `*.deps.json` | Deployed .NET Core and .NET 5 and later apps. Includes indirect packages. |
| `packages.config` | .NET Framework projects and many deployed .NET Framework web apps. |
| `packages.lock.json` | Projects with lock files. Includes indirect packages. |
| `*.csproj`, `*.vbproj`, `*.fsproj`, `Directory.Packages.props` | PackageReference and PackageVersion items with a fixed version. |
| bin folder DLLs | .NET Framework apps with no package list. The DLL product version is used, so these results have Confidence Low. |

Floating versions such as `1.*` and versions set through MSBuild properties are skipped, because they can't be known without a restore.

The vulnerability data is read on the machine that runs the script, so the targets don't need internet access. Each advisory comes back as its own object, with the severity, a link to the advisory and the affected version range.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script checks the packages on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- Internet access to nuget.org on the machine that runs the script, or a NuGet feed that publishes vulnerability data, given with `-ServiceIndex`.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Vulnerable packages in the apps under D:\Sites
.\Find-VulnerableNuGetPackage.ps1 -Path D:\Sites

# High and Critical advisories on a Linux server
.\Find-VulnerableNuGetPackage.ps1 -HostName app01 -UserName admin -MinimumSeverity High

# Every repository under D:\Repos, saved to CSV
Get-ChildItem -Path D:\Repos -Directory | .\Find-VulnerableNuGetPackage.ps1 | Export-Csv -Path vulnerable.csv -NoTypeInformation

# A full package inventory, clean packages included
.\Find-VulnerableNuGetPackage.ps1 -Path D:\Sites -IncludeClean

# Checks the packages of every IIS app on two servers and shows High and Critical advisories.
.\Get-IisApplication.ps1 -ComputerName WEB01, WEB02 | .\Find-VulnerableNuGetPackage.ps1 -MinimumSeverity High
```
