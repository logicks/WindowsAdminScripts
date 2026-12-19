# Get-ConfigRsaKey.ps1

Lists the RSA protected configuration providers on one or more IIS servers, with the key behind each one. It changes nothing.

ASP.NET protected configuration encrypts sections such as `connectionStrings` with a provider. An RSA provider keeps its key in a Windows machine key container. For each RSA provider defined in the .NET Framework `machine.config` and root `web.config` files, the script returns:

- the key container, its key size, and whether the key can be exported
- a short fingerprint of the public key, so you can see whether the members of a farm have the same key
- the accounts that can read the key
- whether it is the default provider, and which files define it

Keys smaller than 2048 bits are flagged in the Note.

To see which sections each provider protects, use [Get-ProtectedConfigSection.ps1](../Get-ProtectedConfigSection). To move sections to a new key, use [Set-ConfigRsaKey.ps1](../Set-ConfigRsaKey).

## Pipeline

Pipe one provider to [Copy-ConfigRsaKey.ps1](../Copy-ConfigRsaKey) to copy its key to other servers.

## Requirements

- Windows PowerShell 5.1 on each target server. The RSA provider doesn't work in PowerShell 7. For a local run, start the script from `powershell.exe`.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the RSA providers on this server
.\Get-ConfigRsaKey.ps1

# Compare the keys of the members of a farm
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-ConfigRsaKey.ps1 -ComputerName $farm | Sort-Object -Property Provider | Format-Table -Property Provider, ComputerName, KeySize, KeyHash

# Copy the key behind one provider from WEB01 to a new member
.\Get-ConfigRsaKey.ps1 -ComputerName WEB01.contoso.com -Provider RsaConfigProvider4096 | .\Copy-ConfigRsaKey.ps1 -ComputerName WEB03.contoso.com -GrantAppPoolAccess
```