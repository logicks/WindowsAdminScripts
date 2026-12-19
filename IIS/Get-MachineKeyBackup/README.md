# Get-MachineKeyBackup.ps1

Lists the backups that [Rotate-MachineKey.ps1](../Rotate-MachineKey) made on one or more servers. It changes nothing.

Every rotation that changes files backs them up to `%ProgramData%\MachineKeyRotation\<run>` on each server, where the run is named by its date and time, such as `20261216-154812`. This script returns one object per run and server, with the number of files, how many are still rotated, already restored or changed since, and the folder.

The backups hold the old keys. Delete the run folders once you know you won't need them.

## Pipeline

Pipe a run to [Restore-MachineKeyBackup.ps1](../Restore-MachineKeyBackup) to put its files back on the servers it was listed for.

## Requirements

- Windows PowerShell 5.1 or PowerShell 7.
- An elevated session with local admin rights on every target server. The backups can only be read by administrators.
- WinRM enabled on the targets when you use `-ComputerName`. The [Rotate-MachineKey README](../Rotate-MachineKey/README.md#powershell-remoting) covers what remoting needs.
- The script asks you to accept a disclaimer before it runs. Add `-AcceptDisclaimer` for unattended runs.

## Examples

```powershell
# List the backup runs on this server
.\Get-MachineKeyBackup.ps1

# List the runs from December on a farm
$farm = 'WEB01.contoso.com', 'WEB02.contoso.com'
.\Get-MachineKeyBackup.ps1 -ComputerName $farm -Run '202612*'

# Check what restoring one run would do on every member that has it
.\Get-MachineKeyBackup.ps1 -ComputerName $farm -Run 20261216-154812 | .\Restore-MachineKeyBackup.ps1 -WhatIf
```