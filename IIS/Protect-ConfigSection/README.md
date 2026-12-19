# Protect-ConfigSection.ps1

Encrypts sections of ASP.NET configuration, such as `connectionStrings` or `appSettings`, with protected configuration, on one server or a whole web farm. It can also decrypt them again.

This is what `aspnet_regiis -pef` does, but for every `web.config` on every server in one run, with a check before anything changes and a backup of each file.

## How it works

1. It checks every server first. It stops before anything is changed if a server can't be reached, the session isn't elevated, a `-Path` entry is missing, or the provider is not registered.
2. For an RSA provider it checks that the key container exists, and warns when the key is smaller than 2048 bits. It never creates a key, because a key the provider creates on its own is only 1024 bits. Use [Set-ConfigRsaKey.ps1](../Set-ConfigRsaKey) to create one.
3. It checks which app pool accounts need to read the key and whether they can. With `-GrantAppPoolAccess` it gives them read access.
4. It encrypts each section in memory, decrypts the result to check it, and only then changes the file. Each file is backed up to `%ProgramData%\ProtectConfigSection\<timestamp>` on that server first, in a folder only administrators can read. The new file is written to a temporary file, read back and checked, and then swapped in.

Without `-Path` it works on every `web.config` under the IIS sites. The .NET Framework `machine.config` and root `web.config` are only changed when you name them with `-Path`.

Sections that are already encrypted, sections that point to another file with `configSource`, and sections inside `<location>` tags are all handled. Sections that ASP.NET can't read when encrypted, such as `configProtectedData`, `system.webServer` or `system.web/processModel`, are refused.

## Which provider

Without `-ProviderName` the script uses the default provider from `machine.config`. The RSA provider is the one to use in a web farm, because every server can share the same key. The DPAPI provider uses a key that is different on each server, so a file encrypted on one server can't be read on another.

If the servers in a farm have different RSA keys behind the same provider, the script warns you, because a file copied between them would not decrypt. [Copy-ConfigRsaKey.ps1](../Copy-ConfigRsaKey) copies a key to the other servers.

## Decrypting

`-Unprotect` turns the sections back into plain text on disk. Use it only when you need to edit a section by hand, and encrypt it again afterwards.

Writing a `web.config` restarts the app that uses it. Plan for a short outage.

## Requirements

- Windows PowerShell 5.1 on each target server. The protected configuration providers don't work in PowerShell 7. Servers reached with `-ComputerName` use Windows PowerShell 5.1 by default. For a local run, start the script from `powershell.exe`.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Pipeline and log

Pipe findings from [Find-PlaintextConfigSecret.ps1](../Find-PlaintextConfigSecret) to encrypt exactly the sections that hold them, in those files and on those servers. `-Section` and `-Path` are not used for them. Findings that can't be encrypted this way, such as secrets in JSON files, are skipped with a warning. Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to work on their `web.config` files with `-Section`.

The script returns one object per section with what it did, and always writes a CSV log to `-LogFolder`. The log holds no secret values.

## Examples

```powershell
# Preview, then encrypt connectionStrings in every web.config on this server
.\Protect-ConfigSection.ps1 -WhatIf
.\Protect-ConfigSection.ps1 -GrantAppPoolAccess

# Encrypt connectionStrings and appSettings on a farm with a 4096-bit RSA provider
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Protect-ConfigSection.ps1 -ComputerName $farm -Section connectionStrings, appSettings -ProviderName RsaConfigProvider4096 -GrantAppPoolAccess

# Encrypt the machine key of one app
.\Protect-ConfigSection.ps1 -Path 'D:\Sites\Billing\web.config' -Section system.web/machineKey

# Decrypt connectionStrings of one app to edit it
.\Protect-ConfigSection.ps1 -Path 'D:\Sites\Billing\web.config' -Unprotect

# Encrypt exactly the sections that hold plain text secrets
.\Find-PlaintextConfigSecret.ps1 -ComputerName $farm | Where-Object { $_.CanProtect } | .\Protect-ConfigSection.ps1 -GrantAppPoolAccess
```
