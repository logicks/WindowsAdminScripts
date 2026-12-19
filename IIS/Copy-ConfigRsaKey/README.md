# Copy-ConfigRsaKey.ps1

Copies an RSA protected configuration key from one IIS server, or from an exported key file, to other servers. Use it when you add a server to a web farm, or rebuild one, and it needs the key the other members already use to read encrypted configuration.

## How it works

1. It reads the key from `-SourceComputer` (this server by default), or from an XML file made with `aspnet_regiis -px <container> <file> -pri`. With `-ProviderName` it finds the key container from the provider's settings.
2. It checks every target first. It stops before anything is changed if a target can't be reached, the session isn't elevated, or the target already has a container with that name that holds a different key.
3. It imports the key into a machine key container with the same name on each target. Targets that already have the same key are left as they are, so you can run it again safely.
4. It gives read access to the key to SYSTEM, Administrators, any `-GrantAccount` accounts and, with `-GrantAppPoolAccess`, every app pool identity on the target.
5. With `-ProviderName` it also registers that provider on each target, in every .NET Framework `machine.config`, with the same settings as on the source.

The key travels from the source to the machine running the script and on to the targets inside the encrypted remoting session. It is never written to disk, except for the key file you give with `-KeyFile`.

## Exportable keys

The key on the source must be exportable. Keys made by [Set-ConfigRsaKey.ps1](../Set-ConfigRsaKey) are only exportable when it ran with `-Exportable`. The default `NetFrameworkConfigurationKey` made by `aspnet_regiis -pc` is exportable only when `-exp` was given.

If the key can't be exported, create a new key on every member of the farm with Set-ConfigRsaKey.ps1 instead.

The copies are not exportable unless you add `-Exportable`.

## Pipeline and log

Pipe one provider from [Get-ConfigRsaKey.ps1](../Get-ConfigRsaKey) to use it as the source: its server, key container and provider name. Pipe server names to use them as the targets. The script returns one object per target with what it did, and always writes a CSV log to `-LogFolder`. The log holds no keys.

## Requirements

- Windows PowerShell 5.1. Setting the key permissions needs it.
- An elevated session with local admin rights on the source and every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The key is sent to the targets as an argument. If your organization uses PowerShell transcription or module logging, check those policies before you run it.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Check that the key behind a provider on WEB01 can be copied to a new member
.\Copy-ConfigRsaKey.ps1 -SourceComputer WEB01.contoso.com -ComputerName WEB03.contoso.com -ProviderName RsaConfigProvider4096 -GrantAppPoolAccess -WhatIf

# Copy the default key to two servers and let their app pools read it
.\Copy-ConfigRsaKey.ps1 -SourceComputer WEB01.contoso.com -ComputerName WEB03.contoso.com, WEB04.contoso.com -ContainerName NetFrameworkConfigurationKey -GrantAppPoolAccess

# Copy a key from an exported file, then delete the file
.\Copy-ConfigRsaKey.ps1 -KeyFile 'D:\Secure\farmkey.xml' -ContainerName FarmConfigKey -ComputerName WEB03.contoso.com
Remove-Item -Path 'D:\Secure\farmkey.xml'
```
