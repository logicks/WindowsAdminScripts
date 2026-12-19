# Get-DotNetCompatibility.ps1

Finds .NET processes and applications that run on a runtime older than the version you give it. Use it to find what still needs attention after a .NET security update, or before a runtime version goes out of support.

It doesn't change anything. It only reads processes, files and the registry.

## How it works

The script has two modes.

**Process scan** is the default. It looks at every running process and checks which .NET runtime it has loaded.

- With `-RuntimeType Core` (the default) it reports the .NET Core or .NET 5 and later runtime each process uses. The version comes from the runtime's folder name, or from the runtime file itself for self-contained apps. The default target is 8.0.18.
- With `-RuntimeType Framework` it reports processes on the .NET Framework CLR. .NET Framework 4.x is updated in place for the whole machine, so every process on the v4 CLR runs on the version in the registry Release value. Processes still on the old v2 CLR (.NET Framework 2.0 to 3.5) are reported as 3.5. The default target is 4.8.1.

**Directory scan** runs when you give `-Path`. It searches the folder tree for `*.runtimeconfig.json` files, which every .NET Core and .NET 5 and later app has next to its exe. For each app it works out which installed runtime the app would really start on, using the same roll-forward rules as the .NET host. That means an app built for 8.0.0 with the default Minor policy is reported with the newest 8.0 patch installed on the machine.

A few things to know about the results:

- Each framework an app needs is checked separately. An ASP.NET Core app is checked against the installed Microsoft.AspNetCore.App versions, and a WPF or WinForms app against Microsoft.WindowsDesktop.App. The lowest result decides the status.
- Self-contained apps ship their own copy of the runtime, and Windows Update doesn't patch that copy. They're checked against the version they ship with. If it's too old, the app has to be rebuilt.
- An app that needs a runtime that isn't installed is reported as RequiresUpdate, because it won't start.
- Files that can't be read, and versions that can't be worked out, are reported as Unknown so they don't get lost.

Every result has a Status of RequiresUpdate, OK or Unknown. The console lists the RequiresUpdate and Unknown ones. `-PassThru` sends all results down the pipeline, including the OK ones.

## Known limits

- Single-file published apps keep their runtimeconfig inside the exe, so the directory scan doesn't see them.
- The directory scan checks against the runtimes installed on the machine running the scan. If you scan a share on another server, the results are for this machine, not that server.
- Apps that are started with `dotnet MyApp.dll` have no exe. Add `-IncludeDlls` to find them. This is common for ASP.NET Core sites.
- The `DOTNET_ROLL_FORWARD` environment variable and command line overrides aren't taken into account. Preview runtimes are ignored.
- Without admin rights the process scan can't open service processes, such as IIS worker processes, and skips them. It warns when it skipped any.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- An elevated session for the process scan.
- Read access to the folders you scan.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Running processes on a .NET runtime older than 8.0.18
.\Get-DotNetCompatibility.ps1

# Running processes on a runtime older than 9.0.0
.\Get-DotNetCompatibility.ps1 -TargetVersion 9.0.0

# Processes on .NET Framework older than 4.8.1, or still on the v2 CLR
.\Get-DotNetCompatibility.ps1 -RuntimeType Framework

# Apps under D:\Sites, including ones without an exe, saved to CSV
.\Get-DotNetCompatibility.ps1 -Path D:\Sites -IncludeDlls -OutputPath C:\Reports\dotnet.csv -AcceptDisclaimer

# Every result as objects, then only the self-contained apps
.\Get-DotNetCompatibility.ps1 -Path 'C:\Program Files\' -PassThru -AcceptDisclaimer | Where-Object { $_.SelfContained }
```
