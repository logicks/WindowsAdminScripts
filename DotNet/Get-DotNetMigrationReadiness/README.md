# Get-DotNetMigrationReadiness.ps1

Rates how hard it would be to move each .NET Framework app or project to modern .NET, and lists what stands in the way. Use it to size a migration, or to find the apps that will stay on .NET Framework. It changes nothing. It runs on Windows, Linux and macOS, so you can scan a source tree anywhere.

## What it finds

| Kind | What it is |
| --- | --- |
| Project | A `.csproj` or `.vbproj` file. Its source files are searched as well. |
| WebApp | A folder with a `web.config` and ASP.NET content or a bin folder. |
| App | An `.exe` with an `.exe.config` next to it. |

Apps that already run on .NET Core or .NET 5 and later come back with Readiness AlreadyModern.

## What it looks for

Blockers set Readiness to Hard. Modern .NET has no direct replacement for these.

- ASP.NET Web Forms
- WCF services (the server side)
- .NET Remoting
- Windows Workflow Foundation
- COM+ through System.EnterpriseServices
- Extra AppDomains
- Code Access Security and partial trust

Work items set Readiness to Moderate. A replacement exists but code has to change.

- ASP.NET MVC and Web API, which move to ASP.NET Core
- ASMX web services
- OWIN and Katana
- ASP.NET Membership and Role providers
- System.Web, such as HttpContext.Current
- Legacy project files and packages.config

Notes don't change the rating. They are Entity Framework 6, WCF clients, Windows Forms, WPF, System.Drawing, the registry and ConfigurationManager. Most of these work on modern .NET but only on Windows, or need an extra package.

An app with none of these is Straightforward.

For deployed apps the script checks content files, `web.config` and the names in the assembly metadata in the bin folder. It finds most uses but not every one. A source tree gives better results.

## Pipeline

Pipe apps from [Get-IisApplication.ps1](../../IIS/Get-IisApplication) or services from [Get-DotNetServiceIdentity.ps1](../Get-DotNetServiceIdentity) to check only their folders. The script rates the apps on the server each one came from, so a farm needs no `-ComputerName`. Folders piped from `Get-ChildItem` are checked on this machine, or on the servers in `-ComputerName`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. PowerShell 7 on Linux and macOS.
- Read access to the folders you search.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Every project under D:\Repos
.\Get-DotNetMigrationReadiness.ps1 -Path D:\Repos

# Count the IIS apps on WEB01 by how hard they are to move
.\Get-DotNetMigrationReadiness.ps1 -ComputerName WEB01 | Group-Object -Property Readiness

# The blockers of every Hard app
.\Get-DotNetMigrationReadiness.ps1 -Path D:\Repos |
    Where-Object { $_.Readiness -eq 'Hard' } |
    Format-List -Property Name, TargetFramework, Blockers

# Rates every IIS app on WEB01.
.\Get-IisApplication.ps1 -ComputerName WEB01 | .\Get-DotNetMigrationReadiness.ps1 | Sort-Object -Property Readiness
```
