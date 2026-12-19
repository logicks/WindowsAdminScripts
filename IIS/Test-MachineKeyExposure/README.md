# Test-MachineKeyExposure.ps1

Checks the ASP.NET machine keys on one or more IIS servers against the list of publicly disclosed keys that Microsoft published. It changes nothing.

In February 2025 Microsoft reported that it had found more than 3,000 ASP.NET machine keys published in code samples, documentation and public repositories, and that attackers had used one of them for ViewState code injection. Microsoft published SHA-256 hashes of those keys in the [microsoft/mstic](https://github.com/microsoft/mstic/tree/master/RapidReleaseTI) repository. This script compares the keys on your servers with that list. See [Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/) on the Microsoft Security Blog.

## How it works

1. The hash list is downloaded once, on the machine running the script. The target servers don't need internet access. Use `-HashListPath` for a copy you downloaded yourself.
2. On each server it finds every `<machineKey>` element in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under the IIS sites (or under `-Path`). That includes `<location>` tags and files that `configSource` points to. Encrypted sections are decrypted in memory to check them.
3. Each explicit `validationKey` and `decryptionKey` is hashed the same way Microsoft's list is and looked up.

The keys themselves are never shown or logged. Each key is shown by a short ID, the start of its hash, so you can tell keys apart and see where the same key is used.

Keys set to `AutoGenerate` are made by Windows for each server and can't be on the list.

## Pipeline

The script returns one object per element, with `Disclosed` and `Result`, and writes no files of its own. Pipe elements from [Get-MachineKey.ps1](../Get-MachineKey) to check them without reading the servers again, and pipe the disclosed ones to [Rotate-MachineKey.ps1](../Rotate-MachineKey) to rotate only those.

## If a key is on the list

Treat the server as possibly compromised. Check it for signs of compromise first, then replace the key with [Rotate-MachineKey.ps1](../Rotate-MachineKey). Rotating the key alone does not remove a backdoor an attacker may already have left.

## Requirements

- Windows PowerShell 5.1 to check encrypted sections. In PowerShell 7 encrypted sections are listed as not checked.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- Internet access to GitHub on the machine running the script, or a copy of `MachineKeys.csv` given with `-HashListPath`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check this server
.\Test-MachineKeyExposure.ps1

# Check a farm and fail the run if a disclosed key is found
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Test-MachineKeyExposure.ps1 -ComputerName $farm -FailOnExposure -AcceptDisclaimer

# Rotate only the disclosed keys on a farm, after a preview
.\Get-MachineKey.ps1 -ComputerName $farm | .\Test-MachineKeyExposure.ps1 | Where-Object { $_.Disclosed } | .\Rotate-MachineKey.ps1 -WebFarm -WhatIf

# Check one folder with a hash list that was copied to the server by hand
.\Test-MachineKeyExposure.ps1 -HashListPath 'D:\Tools\MachineKeys.csv' -Path 'D:\Sites'
```
