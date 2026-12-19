# Clear-AspNetTempFile.ps1

Reports and deletes old files in the Temporary ASP.NET Files folders on one or more IIS servers.

ASP.NET on .NET Framework compiles pages and copies app assemblies into these folders. Old copies aren't always cleaned up, so the folders can grow to many gigabytes. Stale copies can also keep an old version of an app running after a deployment.

## What it does

It cleans these folders:

- `%windir%\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files`
- `%windir%\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`
- The same folders under `v2.0.50727`
- The `tempDirectory` set in the root `web.config`, if any
- Any folder you give with `-Path`

Each app has its own subfolder, and the script reports one row per app folder. It deletes only files last written more than `-OlderThanDays` days ago. The default is 7. Folders left empty are removed.

It asks for confirmation for each server before it deletes anything. Use `-WhatIf` to see what it would delete, and `-Confirm:$false` for unattended runs. Files in use are skipped and counted as Failed. Every run that deletes files writes a CSV log to `-LogFolder`.

ASP.NET rebuilds what it needs on the next request, so the first request to each app after a cleanup is slower. Recycle the app pools or run `iisreset` first, so fewer files are in use.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
- An elevated session with local admin rights on every target server. Without it, only the `-Path` folders are cleaned.
- WinRM on the targets for `-ComputerName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# See how much would be deleted on this server
.\Clear-AspNetTempFile.ps1 -WhatIf

# Delete files older than 30 days on two servers without asking
.\Clear-AspNetTempFile.ps1 -ComputerName WEB01, WEB02 -OlderThanDays 30 -Confirm:$false -AcceptDisclaimer

# Recycle first, then clean everything that isn't in use
iisreset
.\Clear-AspNetTempFile.ps1 -OlderThanDays 0
```
