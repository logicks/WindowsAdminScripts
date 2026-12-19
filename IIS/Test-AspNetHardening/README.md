# Test-AspNetHardening.ps1

Checks ASP.NET and IIS configuration on one or more servers for settings that weaken security. It changes nothing.

It reads the .NET Framework `machine.config` and root `web.config` files, IIS `applicationHost.config`, and every `web.config` under the IIS sites (or under `-Path`). Each finding names the file and section where the setting is, and the log says how to fix it.

## What it checks

High

- ViewState MAC turned off (`enableViewStateMac="false"`)
- `aspnet:AllowInsecureDeserialization` turned on
- trace output readable from other machines (`trace localOnly="false"`)

Medium

- debug compilation, or tracing turned on
- custom errors off, or IIS detailed errors shown to remote users
- weak `machineKey` algorithms, such as SHA1, MD5, DES or 3DES, or a legacy `compatibilityMode`
- request validation turned off
- session IDs or forms authentication tickets in the URL
- forms authentication without `requireSSL`, or with `protection` other than `All`
- directory browsing turned on
- the legacy encryption switches `aspnet:UseLegacyEncryption` and `aspnet:UseLegacyMachineKeyEncryption`

Low

- cookies without HttpOnly or Secure
- the `X-AspNet-Version`, `X-Powered-By` and `Server` headers
- ViewState encryption turned off
- request validation in .NET 2.0 mode
- Basic authentication turned on

Some settings are unsafe by default when nobody sets them, for example HttpOnly cookies and the version header. Those are reported once per server as `(not set)` when no file sets the safer value.

When `machine.config` has `<deployment retail="true">`, ASP.NET ignores the debug, trace and custom errors settings of every app. Findings for those are then shown as Info.

Sections encrypted with protected configuration can't be read and are listed as not checked.

## Output

The script returns one object per finding, with a Fix property that says what to change, and writes no files of its own. Pipe it to `Export-Csv` to keep a report. Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to check only those apps. Server wide settings that apply to them, for example in `applicationHost.config`, are still reported.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check this server
.\Test-AspNetHardening.ps1

# Check a farm and save the Medium and High findings
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Test-AspNetHardening.ps1 -ComputerName $farm -MinimumSeverity Medium | Export-Csv -Path .\hardening.csv -NoTypeInformation

# Check one app in a release pipeline and fail on any High finding
.\Test-AspNetHardening.ps1 -Path 'D:\Sites\Billing' -FailOnSeverity High -AcceptDisclaimer
```
