# Get-MachineKey.ps1

Lists the ASP.NET `<machineKey>` elements on one or more IIS servers. It changes nothing.

It looks in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under the IIS sites (or under `-Path`), including `<location>` tags and files that `configSource` points to. Encrypted sections are decrypted in memory to read them.

Each element is returned with its server, file and location, whether it has explicit keys or uses AutoGenerate, whether it is encrypted, and a key id. The keys themselves are never shown. The key id is the start of a hash of the keys, so you can see where the same key is used, for example on every member of a farm. The element also carries a SHA-256 hash of each key in the format of Microsoft's list of disclosed keys.

## Pipeline

- Pipe apps from [Get-IisApplication.ps1](../Get-IisApplication) to read only their folders.
- Pipe the elements to [Test-MachineKeyExposure.ps1](../Test-MachineKeyExposure) to check them against Microsoft's list without reading the servers again.
- Pipe the elements to [Rotate-MachineKey.ps1](../Rotate-MachineKey) to rotate only those elements.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7. Use Windows PowerShell 5.1 if any `<machineKey>` is encrypted with the RSA provider.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the machine keys on this server
.\Get-MachineKey.ps1

# Check that the members of a farm share the same key for each app
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-MachineKey.ps1 -ComputerName $farm | Sort-Object -Property File | Format-Table -Property ComputerName, File, KeyId

# Rotate the explicit keys of one site on a farm, after a preview
.\Get-IisApplication.ps1 -ComputerName $farm -Site Shop | .\Get-MachineKey.ps1 | Where-Object { $_.KeyType -eq 'Explicit' } | .\Rotate-MachineKey.ps1 -WebFarm -WhatIf
```