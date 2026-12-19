# Test-DotNetPatchLevel.ps1

Checks .NET runtime and SDK versions against the latest patch in their channel, and lists the CVEs fixed in the patches that are missing. It changes nothing.

It takes versions from the pipeline, usually from [Get-DotNetInstall](../Get-DotNetInstall) or [Find-SelfContainedApp](../Find-SelfContainedApp), or from `-Version`. For each one it reads the release data that Microsoft publishes for that .NET channel. It counts the newer patches, counts how many of them were security releases and collects the CVE numbers they fixed.

SDKs are compared within their feature band. An 8.0.1xx SDK is checked against the latest 8.0.1xx SDK, not against 8.0.4xx.

## Status values

| Status | Meaning |
| --- | --- |
| Current | The version is the latest patch in its channel or SDK feature band. |
| Behind | Newer patches exist, but none of them fix security issues. |
| SecurityMissing | At least one newer patch fixes security issues. |
| OutOfSupport | The channel gets no more patches. MissingCves still lists what its last patches fixed. |
| Unknown | The version or channel isn't in the release data, or the product is .NET Framework. |

.NET Framework is patched through Windows Update, so it's returned as Unknown with a note.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7, on Windows, Linux or macOS.
- Internet access, or a saved copy of `releases-index.json` and the channel `releases.json` files. Put the channel files next to the index as `<channel>/releases.json` or `<channel>-releases.json` and pass the index with `-ReleaseIndex`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Every runtime and SDK on this machine
.\Get-DotNetInstall.ps1 | .\Test-DotNetPatchLevel.ps1

# One version
.\Test-DotNetPatchLevel.ps1 -Version 8.0.10

# Runtimes on a Linux server that miss security fixes, with the CVE list
.\Get-DotNetInstall.ps1 -HostName web01 -AcceptDisclaimer |
    .\Test-DotNetPatchLevel.ps1 -AcceptDisclaimer |
    Where-Object { $_.Status -eq 'SecurityMissing' } |
    Select-Object -Property ComputerName, Product, Version, LatestVersion, MissingCves

# Self-contained apps that carry an unpatched runtime
.\Find-SelfContainedApp.ps1 -Path D:\Apps | .\Test-DotNetPatchLevel.ps1
```
