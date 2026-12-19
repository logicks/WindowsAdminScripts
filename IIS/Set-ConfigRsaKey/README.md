# Set-ConfigRsaKey.ps1

Moves the encrypted sections in your ASP.NET configuration to a new RSA key of the size you pick.

ASP.NET can encrypt sections such as `connectionStrings` or `machineKey` with protected configuration. The RSA provider keeps its key in a Windows machine key container, which is `NetFrameworkConfigurationKey` unless someone set up their own. When `aspnet_regiis` creates that key without a size, Windows makes it 2048 bits. Older servers may still have 1024-bit keys. `aspnet_regiis -pc -size` doesn't always use the size you give it, so check the result with [Get-ConfigRsaKey.ps1](../Get-ConfigRsaKey). An RSA key can't be resized, so moving to a bigger key takes a new key container, a new provider that uses it, and encrypting each section again. This script does all of that, on one server or a whole web farm.

## Finding the keys and sections

[Get-ConfigRsaKey.ps1](../Get-ConfigRsaKey) lists each RSA provider with its key container, key size and readers. [Get-ProtectedConfigSection.ps1](../Get-ProtectedConfigSection) lists every encrypted section with the provider and key size that protect it. Both change nothing.

Pipe sections from `Get-ProtectedConfigSection` to this script to move exactly those sections, on the servers they came from. Every server in one run gets the same new key. The script returns one object per section with what it did, and always writes a CSV log to `-LogFolder`.

## Moving to a new key

Run the script with `-KeySize` set to 1024, 2048, 3072 or 4096. 1024 is only there so you can match an older key. The script warns if you pick it.

1. It checks every server first. If a server can't be reached, the session isn't elevated, a `-Path` entry is missing, or the key container already holds a different key, it stops before anything is changed.
2. It makes one new key in memory on the machine you run it from, and imports that same key into a new machine key container on every server in `-ComputerName`. That way every member of a farm can read the others' configuration. No key file is written to disk. If the import fails on any server, the script removes the container again from the servers where it was created, and changes nothing else.
3. It gives the app pool identities read access to the new key, plus any accounts you list with `-GrantAccount`. SYSTEM and Administrators get full control. For a `web.config` the script finds the app it belongs to in IIS and grants that app's pool. Sections in `machine.config` or the root `web.config` are used by every app, so all app pools are granted.
4. It registers the new provider in each .NET Framework `machine.config` on the server, 32 and 64 bit. With `-SetDefault` it also becomes the default provider, so later `aspnet_regiis -pe` runs use the new key.
5. It decrypts each RSA section in memory and encrypts it again with the new key. The plain text never reaches the disk. Each file is backed up to `%ProgramData%\ConfigRsaKey\<timestamp>` on that server first, in a folder only administrators can read. The new file is written to a temporary file, read back and checked, and then swapped in.

The old key container and the old provider are left in place. Remove them once nothing uses them, for example with `aspnet_regiis -pz NetFrameworkConfigurationKey`. If you remove a key that a section still uses, that app can't start.

Sections protected with the DPAPI provider are never touched. Use `-FromProvider` to only move sections that use a provider you name.

Writing `machine.config` or a `web.config` restarts the apps that use it. Plan for a short outage.

## Different keys for different apps

Each provider has its own key container and key size, so one app can use a 1024-bit key while another uses 4096. Use `-Path` to limit a run to one app, and give the key its own names with `-ProviderName` and `-ContainerName`. The defaults are `RsaConfigProvider<size>` and `ConfigRsaKey<size>`, so two apps with the same key size share a key unless you name them.

Run `Get-ProtectedConfigSection` afterwards to check which key protects each section.

## When something goes wrong

- If a section can't be decrypted, it is skipped and listed as a warning. The other sections still move.
- If any section in a file fails, that file is not written, so it is never half done.
- If the provider can't be registered in `machine.config`, no sections are moved on that server.
- If the run doesn't finish on every server, the script ends with an error after it writes the log. Fix the cause and run the same command again. The key that is already on the servers is reused, and sections that already use the new provider are skipped.

To undo a run, copy the files back from `%ProgramData%\ConfigRsaKey\<timestamp>` on each server. The `manifest.json` in that folder lists where each backup came from. Leave the new key container in place until every file is restored.

## Exportable keys

By default the new key can't be exported. That makes it harder to copy off the server, but it also means a server you add to the farm later can't get the key with `aspnet_regiis -px`. To add a server, run the script again with every member listed and new names for the provider and container, or use `-Exportable` from the start and keep the export somewhere safe.

## Requirements

- Windows PowerShell 5.1 on each target server. The RSA provider doesn't work in PowerShell 7. Servers reached with `-ComputerName` use Windows PowerShell 5.1 by default. For a local run, start the script from `powershell.exe`.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The key is sent to the remote servers as an argument. If your organization uses PowerShell transcription or module logging, check those policies before you run it.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Move every section that uses a key smaller than 2048 bits to one new 3072-bit key on a farm
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-ProtectedConfigSection.ps1 -ComputerName $farm | Where-Object { $_.KeySize -and $_.KeySize -lt 2048 } | .\Set-ConfigRsaKey.ps1 -KeySize 3072

# Preview, then move every RSA section on both members to one new 4096-bit key
.\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 4096 -WhatIf
.\Set-ConfigRsaKey.ps1 -ComputerName $farm -KeySize 4096

# Give one app its own 3072-bit key and leave the others as they are
.\Set-ConfigRsaKey.ps1 -KeySize 3072 -Path 'C:\inetpub\MyApp\web.config' -ProviderName MyAppRsa3072 -ContainerName MyAppKey3072

# Move to a 2048-bit key, make it the default, and let a service account read it
.\Set-ConfigRsaKey.ps1 -KeySize 2048 -SetDefault -GrantAccount 'CONTOSO\svc-web'
```
