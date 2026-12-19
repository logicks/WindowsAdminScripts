# Get-DotNetCrashReport.ps1

Groups .NET app crashes and unhandled exceptions from the Windows event logs or the Linux journal, so you can see which apps fail most and why. It changes nothing.

## What it reads

On Windows:

| Log | Events |
| --- | --- |
| Application | .NET Runtime 1026 (unhandled exception) and 1023 (fatal runtime error). |
| Application | Application Error 1000 when the faulting module is the .NET runtime, or the exception code is `e0434352`, which is a .NET exception. |
| Application | ASP.NET 4.0.30319.0 1309 (unhandled exception in an ASP.NET app). |
| Application | Errors from the IIS ASP.NET Core Module, such as an app that fails to start. |
| System | WAS 5011 and 5009 (an IIS worker process stopped unexpectedly). |

On Linux it reads the systemd journal for the `Unhandled exception.` line that .NET writes to stderr when an app crashes. The unit name shows which app it was.

Each group shows the app, the exception type, the first stack frame when the event has one, the runtime version, how many times it happened, and when it first and last happened. Use `-Raw` to get every event instead. One crash can show up both as a .NET Runtime event and as an Application Error event, because Windows logs both.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows. PowerShell 7 and systemd on Linux.
- On Linux, root or membership of the systemd-journal group to read the whole journal.
- WinRM on the targets for `-ComputerName`. PowerShell 7 and SSH remoting for `-HostName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# .NET crashes of the last 7 days on this machine
.\Get-DotNetCrashReport.ps1

# The ten most common crashes on two IIS servers in the last 30 days
.\Get-DotNetCrashReport.ps1 -ComputerName WEB01, WEB02 -Days 30 |
    Sort-Object -Property Count -Descending |
    Select-Object -First 10

# Every unhandled exception on a Linux server, saved to CSV
.\Get-DotNetCrashReport.ps1 -HostName app01 -UserName admin -Raw | Export-Csv -Path crashes.csv -NoTypeInformation
```
