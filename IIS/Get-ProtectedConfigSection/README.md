# Get-ProtectedConfigSection.ps1

Lists the encrypted ASP.NET configuration sections on one or more IIS servers, with the provider and key size that protect each one. Nothing is decrypted and nothing is changed.

It looks in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under the IIS sites (or under `-Path`). Each section is returned with its server, file, section name, provider, whether that is an RSA or DPAPI provider, and for RSA the key container and its key size.

## Pipeline

- Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to read only their folders.
- Pipe sections to [Set-ConfigRsaKey.ps1](../Set-ConfigRsaKey) to move exactly those sections to a new RSA key.

## Requirements

- Windows PowerShell 5.1 on each target server. The RSA provider doesn't work in PowerShell 7. For a local run, start the script from `powershell.exe`.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the encrypted sections on this server
.\Get-ProtectedConfigSection.ps1

# Find the sections on a farm that use a key smaller than 2048 bits
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-ProtectedConfigSection.ps1 -ComputerName $farm | Where-Object { $_.KeySize -and $_.KeySize -lt 2048 }

# Move them to one new 3072-bit key, after a preview
.\Get-ProtectedConfigSection.ps1 -ComputerName $farm | Where-Object { $_.KeySize -and $_.KeySize -lt 2048 } | .\Set-ConfigRsaKey.ps1 -KeySize 3072 -WhatIf
```