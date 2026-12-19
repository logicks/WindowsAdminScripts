# Restore-MachineKeyBackup.ps1

Puts back the configuration files from one [Rotate-MachineKey.ps1](../Rotate-MachineKey) run, on one or more servers, so the old machine keys come back.

## How it works

1. It checks every server first. Each backup must match the hash in the run's manifest, and the file on disk must still be the one the rotation wrote. If any file on any server fails that check, nothing is restored on any server.
2. With several servers, the run must have the same number of backups on every server. Otherwise the servers would end up with different keys.
3. It restores whole files. Files that are already restored are skipped, so a restore that stopped half way can be run again.

`-Run Latest`, the default, picks the newest run that every listed server has. Add `-Path` to restore only some of the files. Add `-Force` to also restore files that were changed after the rotation, which loses those changes, and files that no longer exist. A damaged or missing backup is never restored. If a file was rotated again in a later run, restore the later run first.

A restore signs users out again. If you rotated because the old keys may have leaked, a restore exposes them again.

## Pipeline and log

Pipe runs from [Get-MachineKeyBackup.ps1](../Get-MachineKeyBackup) to restore that run on the servers they were listed for. All piped runs must be the same run. The script returns one object per file with what it did, and always writes a CSV log to `-LogFolder`.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- Backups made by older versions of Rotate-MachineKey.ps1 have no manifest. Get-MachineKeyBackup.ps1 lists them, but they have to be restored by hand.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# Show which files the newest run on this server would restore
.\Restore-MachineKeyBackup.ps1 -WhatIf

# Check, then restore one run on a farm
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Restore-MachineKeyBackup.ps1 -ComputerName $farm -Run 20261216-154812 -WhatIf
.\Restore-MachineKeyBackup.ps1 -ComputerName $farm -Run 20261216-154812 -RestartIIS
```