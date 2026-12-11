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

The script looks in the .NET Framework `machine.config` and root `web.config` files and in every `web.config` under your IIS sites. When it finds a `<machineKey>` element with explicit keys, it swaps the `validationKey` and `decryptionKey` values for new random ones of the same length. Nothing else in the file changes, and each file is backed up to `%ProgramData%\MachineKeyRotation` first.

Apps that share a key today will share the new key too. Elements set to AutoGenerate are listed but left alone unless you add `-IncludeAutoGenerate`. Encrypted sections are decrypted in memory, given new keys and encrypted again with the same provider, so the keys never touch the disk in plain text. The account you run it as needs access to the provider's key on each server.

You can run it on one server or on several at once with `-ComputerName`. For a web farm or any group of servers behind a load balancer, add `-WebFarm` and every member gets the same new keys. If you can't use PowerShell remoting, `-WebFarm -KeyFile` lets you run it on each server in turn. The key file can be a local path or a UNC path on a file share. With a share, every server reads the same file, so there is nothing to copy between them. Keep the share locked down to admins, turn on SMB encryption, and delete the file once every server is done.

Changing the keys signs users out, so plan for a short outage. Patch Windows and .NET Framework before you rotate, and try it in a test environment first.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7 on Windows.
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

## Examples

```powershell
# Preview the changes on this server
.\Rotate-MachineKey.ps1 -WhatIf

# Give every member of a web farm the same new keys
.\Rotate-MachineKey.ps1 -ComputerName 'WEB01.contoso.com', 'WEB02.contoso.com' -WebFarm -WhatIf

# No remoting: run this on each farm member, with the key file on an admin only share
.\Rotate-MachineKey.ps1 -WebFarm -KeyFile '\\FILESERVER\MachineKeyRotation$\farmkeys.json' -WhatIf
```
