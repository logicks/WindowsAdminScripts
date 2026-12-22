# Rotate-MachineKey.ps1

Rotates the ASP.NET machine keys on IIS servers. The machine key protects ViewState, forms authentication tickets and other data that an app hands to the browser. Anyone who has the key can forge that data, and in many cases run code on the server. So it's a secret like any other, and there are plenty of reasons to replace it:

- as part of regular secret rotation
- when a server is decommissioned or rebuilt, or a copy of its configuration has left your control
- when the keys were copied from a sample, a blog post or a public repository
- when a server may have been compromised

## Example: CVE-2026-105519

The out of band IIS security update for [CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) is a good example of why the response often has two parts. Installing the update closes the vulnerability, but it doesn't change the machine keys. If a server was attacked before it was patched, its keys may already have been read, and they would still work after the update. So the steps are:

1. Install the Windows and .NET Framework updates and restart.
2. Check the server for signs of compromise.
3. Rotate the machine keys with this script, so any keys that may have leaked stop working.

Microsoft's [Code injection attacks using publicly disclosed ASP.NET machine keys](https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/) explains how leaked keys are abused and why rotating them matters.

## How it works

The script looks in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under your IIS sites. When it finds a `<machineKey>` element with explicit keys, it swaps the `validationKey` and `decryptionKey` values for new random ones of the same length. The rest of the file keeps its content, encoding and line endings. Spacing and quote style inside a tag may be tidied. Each file is backed up to `%ProgramData%\MachineKeyRotation` first, in a folder that only administrators can read, because the backups hold the old keys.

Each changed file is written to a temporary file, read back to check it, and then swapped in. If a write fails or is interrupted, the original file is still complete.

Apps that share a key today will share the new key too. Elements set to AutoGenerate are listed but left alone unless you add `-IncludeAutoGenerate`. Encrypted sections are decrypted in memory, given new keys and encrypted again with the same provider, so the keys never touch the disk in plain text. The account you run it as needs access to the provider's key on each server. Sections protected with the RSA provider need Windows PowerShell 5.1, because that provider does not work in PowerShell 7.

A `,IsolateApps` or `,IsolateByAppId` modifier after a key is kept. If a `<machineKey>` element uses `configSource`, the script leaves the element alone and rotates the keys in the file it points to.

You can run it on one server or on several at once with `-ComputerName`. For a web farm or any group of servers behind a load balancer, add `-WebFarm` and every member gets the same new keys. If you can't use PowerShell remoting, `-WebFarm -KeyFile` lets you run it on each server in turn. The key file can be a local path or a UNC path on a file share. With a share, every server reads the same file, so there is nothing to copy between them. Keep the share locked down to admins, turn on SMB encryption, and delete the file once every server is done. A local key file is restricted to administrators before any key is written to it. A key file on a share keeps the permissions of its folder.

If you list servers that share a key today and leave out `-WebFarm`, the script warns you before it asks for confirmation, because each server would get a different key.

Changing the keys signs users out, so plan for a short outage. Patch Windows and .NET Framework before you rotate, and try it in a test environment first.

## When something goes wrong

- A `-Path` entry that doesn't exist on a server stops the run before anything is changed.
- Folders the script could not search are listed as warnings before the confirmation prompt. Keys in those places are not rotated, so read the warnings. Typical causes are access denied, site content on a file share that a remote session can't reach, and IIS shared configuration that can't be read.
- If the second phase doesn't finish on every server, the script ends with an error after it writes the log. A scheduled task or pipeline can use that to tell the rotation is incomplete.
- A web farm rotation through `-ComputerName` can be resumed. Fix the cause and run the same command again for all members from the same folder, or with the same `-LogFolder`. The script keeps a small links file next to the log. It holds hashes only, no keys, and tells the script which members already have the new key. Every member then gets the same new key.

## Pipeline and log

Pipe elements from [Get-MachineKey.ps1](../Get-MachineKey) or [Test-MachineKeyExposure.ps1](../Test-MachineKeyExposure) to rotate only those elements, on the servers they came from. Elements that were not piped keep their keys, even in the same file. With `-WebFarm` every server in the run gets the same new keys. Server names can be piped too.

The script returns one object per element with what it did and the run name, and always writes a CSV log to `-LogFolder`. The log holds key ids, not keys.

## Undoing a rotation

Every run that changes files gets a name, which is its timestamp, such as `20261216-154812`. The script prints it at the end with the command to undo that run. The backups for the run are in `%ProgramData%\MachineKeyRotation\<run>` on each server, with a small manifest that records where each file came from. [Get-MachineKeyBackup.ps1](../Get-MachineKeyBackup) lists the runs, and [Restore-MachineKeyBackup.ps1](../Restore-MachineKeyBackup) puts the files of a run back.

```powershell
# List the backup runs on each server
.\Get-MachineKeyBackup.ps1 -ComputerName 'WEB01.contoso.com', 'WEB02.contoso.com'

# Check, then restore the files from one run on both servers
.\Restore-MachineKeyBackup.ps1 -ComputerName 'WEB01.contoso.com', 'WEB02.contoso.com' -Run 20261216-154812 -WhatIf
.\Restore-MachineKeyBackup.ps1 -ComputerName 'WEB01.contoso.com', 'WEB02.contoso.com' -Run 20261216-154812
```

A restore signs users out again. If you rotated because the old keys may have leaked, a restore exposes them again. The backups hold the old keys, so delete the run folders once you know you won't need them.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows. Use Windows PowerShell 5.1 if any section is encrypted with the RSA provider.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## PowerShell remoting

`-ComputerName` runs the script on each server through PowerShell remoting (WinRM). Before you use it:

- Run `Enable-PSRemoting` once on each target server from an elevated prompt. Windows Server has it turned on by default, but it may have been turned off.
- Make sure the servers are domain joined and that you run the script with a domain account from a domain joined machine, such as a jump host. Remoting uses Kerberos, so it fails from a device that is only joined to Microsoft Entra ID.
- Open TCP 5985 from your machine to each server, or 5986 if you use `-UseSSL`.
- Don't add servers to TrustedHosts or turn on CredSSP to get around sign in errors. The script doesn't need either.

If remoting isn't an option, use `-WebFarm -KeyFile` and run the script on each server in turn.

Microsoft's documentation:

- [about_Remote_Requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements) covers what remoting needs on each machine.
- [Enable-PSRemoting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/enable-psremoting) shows how to turn it on.
- [about_Remote_Troubleshooting](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_troubleshooting) helps when a connection fails.

## Recommended steps for a web farm

This is the short version. The [operations guide](../../Examples/MachineKeyRotation/OPERATIONS-GUIDE.md) covers the whole procedure, with a script that shows which key each app uses and a wrapper for unattended runs.

1. **Discover first.** Run [Get-MachineKey.ps1](../Get-MachineKey) to list every `<machineKey>` element it can read on each server, with a key id for each. Discovery reports what is in each configuration file. It doesn't tell you which element each app inherits or uses. Read the warnings and any notes before you go on.

   ```powershell
   $farm = @('WEB01.contoso.com', 'WEB02.contoso.com')
   .\Get-MachineKey.ps1 -ComputerName $farm
   ```

2. **Confirm what each app uses.** For each app you plan to rotate, check where its key really comes from on every server. Check that the key ids match on the servers that should share a key. With `-WebFarm` the script also warns when a key is only on some of the servers.

3. **Scope the rotation with `-Path` and preview it.** List the files you confirmed and check the preview. Then run the same command without `-WhatIf` in a maintenance window. Users are signed out and existing tokens stop working.

   ```powershell
   $paths = @('C:\inetpub\MyApp\web.config')
   .\Rotate-MachineKey.ps1 -WebFarm -ComputerName $farm -Path $paths -WhatIf
   .\Rotate-MachineKey.ps1 -WebFarm -ComputerName $farm -Path $paths
   ```

Some things to know about `-Path`:

- Every `-Path` entry must exist on every server, or the run stops before anything is changed.
- With `-Path` the script doesn't look at `machine.config` or the root `web.config`. If an app takes its key from the root `web.config`, pointing `-Path` at the app's own `web.config` rotates nothing.
- Leave `-Path` out of the real run only when you have checked that every element found on every server should be rotated. That includes the .NET Framework files, which affect every app on the server.

If WinRM isn't available, run `Get-MachineKey.ps1` on each server for the inventory. Then run `-WebFarm -KeyFile` on each server in turn, with the same `-Path`.

If several servers use one `web.config` on a file share, rotate it once. A remote session can't reach the share, so discovery only warns about it and a UNC `-Path` stops the run. Use `-WebFarm -KeyFile` instead. The first server rotates the shared file and the others report it as already rotated.

## Examples

```powershell
# Preview the changes on this server
.\Rotate-MachineKey.ps1 -WhatIf

# Web farm: inventory every member first, then rotate only the files you confirmed
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-MachineKey.ps1 -ComputerName $farm
.\Rotate-MachineKey.ps1 -ComputerName $farm -WebFarm -Path 'C:\inetpub\MyApp\web.config'

# Rotate only the keys that are on Microsoft's list of disclosed keys
.\Get-MachineKey.ps1 -ComputerName $farm | .\Test-MachineKeyExposure.ps1 | Where-Object { $_.Disclosed } | .\Rotate-MachineKey.ps1 -WebFarm

# No remoting: run this on each farm member, with the key file on an admin only share
.\Rotate-MachineKey.ps1 -WebFarm -KeyFile '\\FILESERVER\MachineKeyRotation$\farmkeys.json' -Path 'C:\inetpub\MyApp\web.config'

# List the backups, then undo the newest rotation on every member
.\Get-MachineKeyBackup.ps1 -ComputerName $farm
.\Restore-MachineKeyBackup.ps1 -ComputerName $farm -WhatIf
```
